using System.Net.Http.Json;
using System.Text.Json;
using IntrusionSentinel.Core.Cloud;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>Needs Microsoft's Kusto emulator at the address in KUSTO_EMULATOR; without it the test is skipped. The GitHub workflow
/// "Azure queries" sets it, and there a missing emulator is a failure.</summary>
public sealed class KqlEngineFactAttribute : FactAttribute
{
    public static readonly string? Address = Environment.GetEnvironmentVariable("KUSTO_EMULATOR");

    public KqlEngineFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Address)) Skip = "KUSTO_EMULATOR is not set: run by the workflow \"Azure queries\"";
    }
}

/// <summary>
/// The queries run on Microsoft's own engine and their answers go through the rules. The rows are invented, in the documented columns
/// (<see cref="KqlTables"/>): this proves the queries and the rules together, not that a real workspace holds such rows (specs/003, T016).
/// </summary>
[Trait("Category", "KqlEngine")]
public sealed class KqlEngineTests : IDisposable
{
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(60) };
    private readonly DateTimeOffset _now = DateTimeOffset.UtcNow;

    public void Dispose() => _http.Dispose();

    [KqlEngineFact]
    public async Task A_hijacked_endpoint_an_internal_address_and_a_call_in_clear_are_found_and_normal_traffic_is_not()
    {
        await Fill("AppDependencies",
            Http("https://model.openai.azure.com/ask"),
            Http("https://models.attacker.example/v1/ask", ("ItemCount", 2)),
            Http("https://models.attacker.example/v1/ask", ("Success", false)),
            Http("http://model.openai.azure.com/ask"),
            Http("http://169.254.169.254/metadata"),
            // No address in Data: the host is in Target, with what the SDK adds after it.
            Row(("Name", "POST /ask"), ("Data", "POST /ask"), ("DependencyType", "HTTP"), ("Target", "Second.Attacker.example:8443 | cid"), ("ItemCount", 1), ("Success", true)),
            Row(("Data", "SELECT 1"), ("DependencyType", "SQL"), ("Target", "tcp:db.database.windows.net,1433 | main"), ("ItemCount", 1), ("Success", true)));

        var found = await Signals(CloudSources.AppInsights);

        Assert.Equal(
            [
                (CloudRules.InsecureCall, "model.openai.azure.com", 1L),
                (CloudRules.InternalAddress, "169.254.169.254", 1L),
                (CloudRules.UnapprovedHost, "models.attacker.example", 3L),
                (CloudRules.UnapprovedHost, "second.attacker.example", 1L),
            ],
            found.Select(s => (s.Rule, s.Subject, s.Count)).OrderBy(s => s.Rule, StringComparer.Ordinal).ThenBy(s => s.Subject, StringComparer.Ordinal));
        Assert.Equal("1", found.Single(s => s.Subject == "models.attacker.example").Details["failed"]);
    }

    [KqlEngineFact]
    public async Task A_call_recorded_two_days_ago_that_arrives_now_is_read_and_one_that_arrived_before_the_window_is_not()
    {
        var old = _now.AddDays(-2);
        await Fill("AppDependencies", Http("https://late.attacker.example/", ("TimeGenerated", old)), Http("https://too-old.attacker.example/", ("TimeGenerated", _now.AddDays(-4))));

        var late = Assert.Single(await Signals(CloudSources.AppInsights));
        Assert.Equal("late.attacker.example", late.Subject);
        Assert.InRange(late.First, old.AddSeconds(-1), old.AddSeconds(1));
        Assert.Empty(await Signals(CloudSources.AppInsights, window: 0));
    }

    [KqlEngineFact]
    public async Task A_database_nobody_approved_is_found()
    {
        await Fill("AppDependencies",
            Row(("Data", "SELECT 1"), ("DependencyType", "SQL"), ("Target", "tcp:db.database.windows.net,1433 | main"), ("ItemCount", 1)),
            Row(("Data", "SELECT 1"), ("DependencyType", "Azure SQL"), ("Target", "203.0.113.9 | main"), ("ItemCount", 4)));

        var db = Assert.Single(await Signals(CloudSources.AppInsights));
        Assert.Equal((CloudRules.UnapprovedDatabase, "203.0.113.9", 4L), (db.Rule, db.Subject, db.Count));
    }

    [KqlEngineFact]
    public async Task Too_many_changes_are_counted_across_two_clock_hours_and_a_few_are_not_reported()
    {
        var hour = new DateTimeOffset(_now.Year, _now.Month, _now.Day, _now.Hour, 0, 0, TimeSpan.Zero).AddHours(-2);
        await Fill("AppRequests",
            Row(("Name", "POST SaveEndpoint"), ("TimeGenerated", hour.AddMinutes(-5)), ("ItemCount", 10), ("Success", true)),
            Row(("Name", "POST SaveEndpoint"), ("TimeGenerated", hour.AddMinutes(5)), ("ItemCount", 11), ("Success", false)),
            Row(("Name", "GET Home"), ("TimeGenerated", hour), ("ItemCount", 500), ("Success", true)));
        var burst = Assert.Single(await Signals(CloudSources.AppInsights));
        Assert.Equal((CloudRules.ConfigurationBurst, "POST SaveEndpoint", 21L, "11"), (burst.Rule, burst.Subject, burst.Count, burst.Details["failed"]));

        await Fill("AppRequests",
            Row(("Name", "POST SaveEndpoint"), ("TimeGenerated", hour.AddHours(-3)), ("ItemCount", 10), ("Success", true)),
            Row(("Name", "POST SaveEndpoint"), ("TimeGenerated", hour), ("ItemCount", 11), ("Success", true)));
        Assert.Empty(await Signals(CloudSources.AppInsights));
    }

    [KqlEngineFact]
    public async Task A_serious_Defender_alert_is_found_once_and_a_closed_or_minor_one_is_not()
    {
        IReadOnlyDictionary<string, object> Alert(string id, string severity, string status, int minutesAgo) => Row(("SystemAlertId", id), ("AlertName", "Alert " + id),
            ("AlertSeverity", severity), ("Status", status), ("CompromisedEntity", "vm-1"), ("ProductName", "Azure Security Center"),
            ("StartTime", _now.AddHours(-1)), ("TimeGenerated", _now.AddMinutes(-minutesAgo)));
        await Fill("SecurityAlert", Alert("open", "High", "New", 30), Alert("open", "High", "InProgress", 10), Alert("closed", "High", "New", 30),
            Alert("closed", "High", "Resolved", 10), Alert("minor", "Low", "New", 10));

        var alert = Assert.Single(await Signals(CloudSources.Defender));
        Assert.Equal((CloudRules.DefenderAlert, "High", "Alert open", "vm-1"), (alert.Rule, alert.Severity, alert.Subject, alert.Details["entity"]));
    }

    [KqlEngineFact]
    public async Task A_login_from_a_new_address_is_found_even_when_its_log_is_late()
    {
        IReadOnlyDictionary<string, object> Login(string ip, string program, DateTimeOffset at, string action = "BATCH COMPLETED") => Row(("Category", "SQLSecurityAuditEvents"),
            ("action_name_s", action), ("server_principal_name_s", "app"), ("client_ip_s", ip), ("application_name_s", program), ("LogicalServerName_s", "db"), ("TimeGenerated", at));
        // The account's own network: used ten days before and on a second day, both before the known period ends.
        await Fill("AzureDiagnostics", Login("198.51.100.10", "Core", _now.AddDays(-10)), Login("198.51.100.10", "Core", _now.AddDays(-9)),
            // A network the account used once, yesterday: the first login of someone who took the account. Not its own yet.
            Login("192.0.2.10", "Core", _now.AddHours(-6)),
            // An IPv4 address written inside an IPv6 one: it has no network, or every such address would share one.
            Login("::ffff:192.0.2.77", "Core", _now.AddDays(-10)), Login("::ffff:192.0.2.77", "Core", _now.AddDays(-9)));
        // The engine alone decides when a row arrives. So "a day ago" is moved: the first row arrived before the known period ended, the rest after.
        await Task.Delay(TimeSpan.FromSeconds(2));
        var knownUntil = DateTimeOffset.UtcNow;
        await Task.Delay(TimeSpan.FromSeconds(2));
        await Append("AzureDiagnostics",
            Login("198.51.100.10", "Core", _now),
            // Dated inside the known period but arrived after it: it must not count itself as known.
            Login("203.0.113.9", "sqlcmd", _now.AddHours(-5)),
            Login("203.0.113.9", "other", _now),
            Login("203.0.113.77", "sqlcmd", _now, "DATABASE AUTHENTICATION FAILED"),
            // Another address of the network the account used before: a login, and not a new origin (specification 014).
            Login("198.51.100.200", "Core", _now),
            // Beside the address of yesterday's first login: that network is not the account's own, so it is said.
            Login("192.0.2.11", "Core", _now),
            Login("::ffff:192.0.2.78", "Core", _now),
            // The same network, another account: what one account did makes nothing known for another.
            Row(("Category", "SQLSecurityAuditEvents"), ("action_name_s", "BATCH COMPLETED"), ("server_principal_name_s", "other"), ("client_ip_s", "198.51.100.201"),
                ("application_name_s", "Core"), ("LogicalServerName_s", "db"), ("TimeGenerated", _now)),
            Row(("Category", "Errors"), ("server_principal_name_s", "app"), ("client_ip_s", "203.0.113.78")));

        // The watch's memory of the servers: one row for the server, with its oldest audit record.
        var servers = CloudRules.Servers(await Query(CloudQueries.For(CloudSources.SqlAudit, CloudRulesTests.Policy, 1440, DateTimeOffset.UtcNow.AddDays(1)).Single(q => q.Id == CloudQueries.SqlServers)));
        Assert.Equal("db", Assert.Single(servers).Server);
        Assert.True(servers[0].First <= _now.AddDays(-9));

        // Without a trusted date the known period ends a day before now; with one, there.
        foreach (var (now, policy) in new[] { (knownUntil.AddDays(1), CloudRulesTests.Policy), (knownUntil.AddDays(2), CloudRulesTests.Policy with { SqlKnownUntil = knownUntil }) })
        {
            var found = (await Signals(CloudSources.SqlAudit, now: now, policy: policy)).Where(s => s.Rule == CloudRules.NewSqlLogin).ToList();
            var login = Assert.Single(found, s => s.Details["address"] == "203.0.113.9");
            Assert.False(login.Details.ContainsKey(CloudRules.Known));
            // The server's oldest audit record, for the learning days (specification 016): ten days before, so it is not learning.
            Assert.True(DateTimeOffset.Parse(login.Details[CloudRules.ServerFirst], System.Globalization.CultureInfo.InvariantCulture) <= _now.AddDays(-9));
            Assert.Equal((CloudRules.NewSqlLogin, "High", "app", "203.0.113.9", "2", "db", 2L),
                (login.Rule, login.Severity, login.Subject, login.Details["address"], login.Details["programs"], login.Details["server"], login.Count));
            var near = Assert.Single(found, s => s.Details["address"] == "198.51.100.200");
            Assert.Equal(("Low", CloudRules.KnownSameNetwork), (near.Severity, near.Details[CloudRules.Known]));
            var other = Assert.Single(found, s => s.Subject == "other");
            Assert.Equal("High", other.Severity);
            Assert.Equal("High", Assert.Single(found, s => s.Details["address"] == "192.0.2.11").Severity);
            Assert.Equal("High", Assert.Single(found, s => s.Details["address"] == "::ffff:192.0.2.78").Severity);
            Assert.Equal(5, found.Count);
        }
    }

    [KqlEngineFact]
    public async Task Sql_injection_that_passed_the_firewall_is_critical_and_a_few_blocked_attempts_are_not_reported()
    {
        static IEnumerable<IReadOnlyDictionary<string, object>> Attack(DateTimeOffset at, string ip, string outcome, int requests, string rule = "942100") =>
            Enumerable.Range(0, requests).SelectMany(i => new[]
            {
                Waf(at, ip, $"{ip}-{i}", rule, "Matched"),
                Waf(at, ip, $"{ip}-{i}", "949110", outcome),
            });
        await Fill("AGWFirewallLogs", [
            .. Attack(_now, "203.0.113.1", "Detected", 2),
            .. Attack(_now, "203.0.113.2", "Blocked", 20),
            .. Attack(_now, "203.0.113.3", "Blocked", 19),
            .. Attack(_now, "203.0.113.4", "Detected", 5, rule: "920350"),
            // One request both detected and blocked did not pass.
            .. Attack(_now, "203.0.113.5", "Detected", 1), Waf(_now, "203.0.113.5", "203.0.113.5-0", "949110", "Blocked"),
            .. Attack(_now, "203.0.113.6", "Detected", 1, rule: "99031001")]);

        foreach (var window in new[] { 60, 1440 })
            Assert.Equal([("203.0.113.1", "Critical", "2", "0"), ("203.0.113.2", "Medium", "0", "20"), ("203.0.113.6", "Critical", "1", "0")],
                (await Signals(CloudSources.Waf, window)).Select(s => (s.Subject, s.Severity, s.Details["passed"], s.Details["blocked"])).OrderBy(s => s.Subject, StringComparer.Ordinal));
    }

    [KqlEngineFact]
    public async Task After_a_stop_blocked_attempts_are_counted_by_hour_and_not_all_together()
    {
        await Fill("AGWFirewallLogs", [.. Enumerable.Range(0, 20).Select(i => Waf(_now.AddHours(i < 10 ? 0 : -3), "203.0.113.7", $"t{i}", "942100", "Blocked"))]);
        Assert.Empty(await Signals(CloudSources.Waf, window: 1440));
        Assert.Equal("20", Assert.Single(await Signals(CloudSources.Waf, window: 60)).Details["blocked"]);
    }

    [KqlEngineFact]
    public async Task The_latest_arrival_is_known_for_every_source()
    {
        var tables = new Dictionary<string, string>
        {
            [CloudSources.AppInsights] = "AppDependencies", [CloudSources.SqlAudit] = "AzureDiagnostics", [CloudSources.Defender] = "SecurityAlert", [CloudSources.Waf] = "AGWFirewallLogs",
        };
        foreach (var source in CloudSources.All)
        {
            var isSql = source == CloudSources.SqlAudit;
            await Fill(tables[source], isSql ? [Row(("Category", "Errors"))] : []);
            Assert.Null(await Latest(source));
            await Append(tables[source], isSql ? Row(("Category", "SQLSecurityAuditEvents")) : Row());
            Assert.InRange(Assert.NotNull(await Latest(source)), _now.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(1));
        }
    }

    private async Task<DateTimeOffset?> Latest(string source) => Assert.Single((await Query(CloudQueries.Freshness(source))).Rows).Time("lastSeen");

    [KqlEngineFact]
    public async Task A_source_that_stopped_has_no_recent_arrival()
    {
        await Fill("AppDependencies");
        Assert.Null(await Latest(CloudSources.AppInsights));
        await Fill("AppDependencies", Http("https://model.openai.azure.com/", ("TimeGenerated", _now.AddDays(-2))));
        Assert.Null(await Latest(CloudSources.AppInsights));
        await Append("AppDependencies", Http("https://model.openai.azure.com/"));
        Assert.InRange(Assert.NotNull(await Latest(CloudSources.AppInsights)), _now.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(1));
    }

    [KqlEngineFact]
    public async Task A_value_from_the_settings_stays_text()
    {
        string[] values = ["a\"]) | take 1 //", "b\\", "c'\n| take 1"];
        var row = Assert.Single((await Query($"let v = {CloudQueries.Literal(values)}; print a = tostring(v[0]), b = tostring(v[1]), c = tostring(v[2]), n = array_length(v)")).Rows);
        Assert.Equal((values[0], values[1], values[2], 3L), (row.Text("a"), row.Text("b"), row.Text("c"), row.Number("n")));
    }

    [KqlEngineFact]
    public async Task Logins_refused_by_the_dozen_are_one_signal_for_the_server_and_say_when_one_of_the_addresses_also_got_in()
    {
        IReadOnlyDictionary<string, object> Login(string server, string ip, string action) => Row(("Category", "SQLSecurityAuditEvents"), ("action_name_s", action),
            ("server_principal_name_s", "admin"), ("client_ip_s", ip), ("application_name_s", "pymssql"), ("LogicalServerName_s", server));
        const string failed = "DATABASE AUTHENTICATION FAILED";
        await Fill("AzureDiagnostics",
        [
            .. Enumerable.Range(0, 12).Select(i => Login("db", $"203.0.113.{9 + i % 3}", failed)),
            // One of the three addresses also has something that succeeded.
            Login("db", "203.0.113.9", "BATCH COMPLETED"),
            // A person who mistypes a password three times, on another server.
            .. Enumerable.Range(0, 3).Select(_ => Login("other", "198.51.100.10", failed)),
            Row(("Category", "Errors"), ("action_name_s", failed), ("LogicalServerName_s", "db"), ("client_ip_s", "203.0.113.50")),
        ]);

        // The everyday window, which counts what arrived in it.
        var refused = Assert.Single(await Signals(CloudSources.SqlAudit, window: 60, now: DateTimeOffset.UtcNow.AddDays(2)), s => s.Rule == CloudRules.RefusedSqlLogins);
        Assert.Equal("203.0.113.9", refused.Details["enteredFrom"]);
        Assert.Equal(("Critical", "db", 12L, "3", "1", "admin", "pymssql"),
            (refused.Severity, refused.Subject, refused.Count, refused.Details["addresses"], refused.Details["entered"], refused.Details["logins"], refused.Details["programs"]));
        Assert.Contains("203.0.113.10", refused.Details["from"]);
        // After a stop the count is by clock hour, and the same dozen is still found.
        Assert.Single(await Signals(CloudSources.SqlAudit, window: 2880, now: DateTimeOffset.UtcNow.AddDays(2)), s => s.Rule == CloudRules.RefusedSqlLogins);
    }

    private static Dictionary<string, object> Request(string ip, string url, string name, string code, double ms = 40, string country = "", string city = "") =>
        Row(("ClientIP", ip), ("ClientCountryOrRegion", country), ("ClientCity", city), ("Url", url), ("Name", name), ("ResultCode", code), ("DurationMs", ms), ("ItemCount", 1),
            ("Success", code.StartsWith('2')));

    [KqlEngineFact]
    public async Task A_place_refused_on_many_addresses_is_found_with_what_it_obtained_and_a_repeated_call_or_a_scanner_is_not()
    {
        Dictionary<string, object> Hidden(string url, string name, string code) => Request("0.0.0.0", url, name, code, country: "Exampleland", city: "Example City");
        await Fill("AppRequests",
        [
            // 21 refused, on six pairs of identifiers; two answered by the same function; one by a public page.
            .. Enumerable.Range(0, 21).Select(i => Hidden($"https://app.example/api/orders/shop-{i % 6}/order-{i % 6}", "Orders", i % 2 == 0 ? "403" : "401")),
            Hidden("https://app.example/api/orders/shop-9/order-9", "Orders", "200"),
            Hidden("https://app.example/api/orders/shop-9/order-9", "Orders", "200"),
            Hidden("https://app.example/", "Home", "200"),
            // A client with an expired session: many refusals, one address of the application.
            .. Enumerable.Range(0, 25).Select(_ => Request("198.51.100.7", "https://app.example/api/me", "Me", "401")),
            // A scanner: pages that do not exist.
            .. Enumerable.Range(0, 30).Select(i => Request("198.51.100.8", $"https://app.example/wp-{i}.php", "GET /{*path}", "404")),
            // The office, which tests: named as known below.
            .. Enumerable.Range(0, 30).Select(i => Request("192.0.2.20", $"https://app.example/api/orders/s-{i}/o-{i}", "Orders", "403")),
        ]);
        var policy = CloudRulesTests.Policy with { KnownPlaces = ["192.0.2.20"] };

        var place = Assert.Single(await Signals(CloudSources.AppInsights, window: 60, policy: policy), s => s.Rule == CloudRules.ExploringRequests);
        // After a stop, by clock hour: the same place is still found.
        Assert.Single(await Signals(CloudSources.AppInsights, policy: policy), s => s.Rule == CloudRules.ExploringRequests);
        Assert.Equal(("High", "Exampleland / Example City", 21L, "6", "2", "Orders"),
            (place.Severity, place.Subject, place.Count, place.Details["paths"], place.Details["answered"], place.Details["functions"]));
        Assert.StartsWith("hidden by the log", place.Details["address"]);
        // A city named as known is everyone in that city: with something answered, the place is still reported.
        var city = CloudRulesTests.Policy with { KnownPlaces = ["192.0.2.20", "exampleland / example city"] };
        Assert.Equal("Exampleland / Example City", Assert.Single(await Signals(CloudSources.AppInsights, policy: city), s => s.Rule == CloudRules.ExploringRequests).Subject);
        // Without the list the office is reported too, by its address, with nothing answered.
        var office = (await Signals(CloudSources.AppInsights)).Single(s => s.Rule == CloudRules.ExploringRequests && s.Subject == "192.0.2.20");
        Assert.Equal(("Medium", false), (office.Severity, office.Details.ContainsKey("address")));
    }

    [KqlEngineFact]
    public async Task Injection_in_the_address_of_a_request_is_found_decoded_and_a_word_of_sql_alone_is_not()
    {
        await Fill("AppRequests",
            Request("198.51.100.7", "https://app.example/api/shop/x%27%20OR%20%271%27%3D%271/ask", "Ask", "200"),
            Request("198.51.100.7", "https://app.example/api/shop/1%3BWAITFOR+DELAY+%270%3A0%3A9%27--/greet", "Greet", "500", ms: 9500),
            Request("198.51.100.7", "https://app.example/api/plans/select%20a%20plan%20and%20continue", "Plans", "200"),
            Request("203.0.113.30", "https://app.example/api/search?q=rock+and+roll", "Search", "200"));

        var tried = Assert.Single(await Signals(CloudSources.AppInsights, window: 60), s => s.Rule == CloudRules.RequestSqlInjection);
        Assert.Equal("1", tried.Details["errors"]);
        Assert.Equal(("High", "198.51.100.7", 2L, "1", "1"), (tried.Severity, tried.Subject, tried.Count, tried.Details["answered"], tried.Details["slow"]));
        Assert.Contains("Ask", tried.Details["functions"]);
        Assert.Contains("Greet", tried.Details["functions"]);
        Assert.NotEmpty(tried.Details["sample"]);

        // One request that nobody answered, from a place: anybody can send it, and it is not a signal by itself.
        await Fill("AppRequests", Request("203.0.113.40", "/api/shop/1%27%20or%20%271/ask", "Ask", "404"));
        Assert.DoesNotContain(await Signals(CloudSources.AppInsights), s => s.Rule == CloudRules.RequestSqlInjection);
    }

    private static Dictionary<string, object> From(string app, string state, string path)
    {
        var row = Request("0.0.0.0", "https://192.0.2.1" + path, "Orders", "403", country: "Exampleland", city: "Example City");
        row["AppRoleName"] = app;
        row["ClientStateOrProvince"] = state;
        return row;
    }

    [KqlEngineFact]
    public async Task One_place_with_two_components_and_one_state_is_one_signal_that_carries_them()
    {
        await Fill("AppRequests",
        [
            // The place is counted as before, across both components, and some rows give no state.
            .. Enumerable.Range(0, 24).Select(i => From(i % 2 == 0 ? "web-one" : "web-two", i % 3 == 0 ? "" : "Example State", $"/api/orders/{i % 6}")),
            .. Enumerable.Range(0, 3).Select(i => From(i % 2 == 0 ? "web-one" : "web-two", "Example State", $"/api/shop/1%27%20or%20%271%27%3D%271/{i}")),
        ]);

        foreach (var window in new[] { 60, 1440 })
        {
            var found = await Signals(CloudSources.AppInsights, window: window);

            var explored = Assert.Single(found, s => s.Rule == CloudRules.ExploringRequests);
            Assert.Equal(("Exampleland / Example City", 27L), (explored.Subject, explored.Count));
            var injected = Assert.Single(found, s => s.Rule == CloudRules.RequestSqlInjection);
            Assert.Equal([("", "web-one"), ("", "web-two"), ("Example State", "web-one"), ("Example State", "web-two")], Pairs(explored));
            Assert.Equal([("Example State", "web-one"), ("Example State", "web-two")], Pairs(injected));
        }
    }

    [KqlEngineFact]
    public async Task The_origins_of_a_place_are_those_of_the_whole_window_and_the_count_is_its_peak_hour_s()
    {
        var hour = new DateTimeOffset(_now.Year, _now.Month, _now.Day, _now.Hour, 0, 0, TimeSpan.Zero);
        Dictionary<string, object> At(int hoursAgo, string app, string state, int i)
        {
            var row = From(app, state, $"/api/orders/{i % 6}");
            row["TimeGenerated"] = hour.AddHours(-hoursAgo).AddMinutes(10).AddSeconds(i);
            return row;
        }
        await Fill("AppRequests",
        [
            .. Enumerable.Range(0, 25).Select(i => At(8, "web-one", "First State", i)),
            .. Enumerable.Range(0, 3).Select(i => At(3, "web-two", "Second State", i)),
        ]);

        var explored = Assert.Single(await Signals(CloudSources.AppInsights, window: 1440), s => s.Rule == CloudRules.ExploringRequests);

        Assert.Equal(25L, explored.Count);
        Assert.Equal([("First State", "web-one"), ("Second State", "web-two")], Pairs(explored));
    }

    private static IEnumerable<(string, string)> Pairs(CloudSignal signal) =>
        signal.Origins!.Select(o => (o.State, o.Component)).OrderBy(o => o.State, StringComparer.Ordinal).ThenBy(o => o.Component, StringComparer.Ordinal);

    [KqlEngineFact]
    public async Task A_separator_inside_a_name_of_the_log_is_a_space_and_makes_no_other_pair()
    {
        await Fill("AppRequests", [.. Enumerable.Range(0, 25).Select(i => From("web|one~two", "Example|State~Here", $"/api/orders/{i % 6}"))]);

        var explored = Assert.Single(await Signals(CloudSources.AppInsights), s => s.Rule == CloudRules.ExploringRequests);

        Assert.Equal([("Example State Here", "web one two")], Pairs(explored));
    }

    [KqlEngineFact]
    public async Task A_place_a_person_named_by_country_and_city_is_still_left_out_when_the_log_gives_a_state()
    {
        await Fill("AppRequests", [.. Enumerable.Range(0, 25).Select(i => From("web-one", "Example State", $"/api/orders/{i % 6}"))]);

        Assert.Single(await Signals(CloudSources.AppInsights), s => s.Rule == CloudRules.ExploringRequests);
        var known = CloudRulesTests.Policy with { KnownPlaces = ["exampleland / example city"] };
        Assert.DoesNotContain(await Signals(CloudSources.AppInsights, policy: known), s => s.Rule == CloudRules.ExploringRequests);
    }

    [KqlEngineFact]
    public async Task The_components_of_the_log_are_the_applications_that_answered_and_the_database_servers()
    {
        await Fill("AppRequests", From("web-one", "", "/"), From("web-one", "", "/"), From("web-two", "", "/"));
        Assert.Equal(["web-one", "web-two"], (await Query(CloudQueries.Components(CloudSources.AppInsights))).Rows.Select(r => r.Text("component")).Order(StringComparer.Ordinal));

        await Fill("AzureDiagnostics", Row(("Category", "SQLSecurityAuditEvents"), ("action_name_s", "BATCH COMPLETED"), ("LogicalServerName_s", "sql-one")),
            Row(("Category", "Errors"), ("LogicalServerName_s", "not-a-database")));
        Assert.Equal("sql-one", Assert.Single((await Query(CloudQueries.Components(CloudSources.SqlAudit))).Rows).Text("component"));
    }

    // The two mistakes the first version of the queries had: the parser is a fair judge of what the engine accepts.
    [KqlEngineFact]
    public async Task The_engine_refuses_what_the_parser_refuses()
    {
        await Fill("AppRequests");
        foreach (var kql in new[] { "AppRequests | summarize first = min(TimeGenerated) | top 1 by first desc", "AppRequests | top 1 by Name desc, Url desc" })
        {
            using var response = await Send("query", kql);
            Assert.True((int)response.StatusCode == 400, $"{(int)response.StatusCode} for {kql}");
        }
    }

    private static Dictionary<string, object> Row(params (string Column, object Value)[] cells)
    {
        var row = new Dictionary<string, object>(StringComparer.Ordinal) { ["TimeGenerated"] = DateTimeOffset.UtcNow };
        foreach (var (column, value) in cells) row[column] = value;
        return row;
    }

    private static Dictionary<string, object> Http(string url, params (string Column, object Value)[] cells) =>
        Row([("Data", url), ("DependencyType", "HTTP"), ("Target", new Uri(url).Host), ("ItemCount", 1), ("Success", true), .. cells]);

    private static Dictionary<string, object> Waf(DateTimeOffset at, string ip, string transaction, string rule, string action) =>
        Row(("TimeGenerated", at), ("ClientIp", ip), ("Hostname", "app.example"), ("TransactionId", transaction), ("RuleId", rule), ("Action", action));

    private async Task<IReadOnlyList<CloudSignal>> Signals(string source, int window = 1440, DateTimeOffset? now = null, CloudPolicy? policy = null)
    {
        var at = now ?? DateTimeOffset.UtcNow;
        var signals = new List<CloudSignal>();
        policy ??= CloudRulesTests.Policy;
        foreach (var q in CloudQueries.For(source, policy, window, at)) signals.AddRange(CloudRules.Read(q.Id, await Query(q), policy, at));
        return signals;
    }

    /// <summary>Empties every table and fills one: each test starts from its own rows only.</summary>
    private async Task Fill(string table, params IReadOnlyDictionary<string, object>[] rows)
    {
        foreach (var (name, columns) in KqlTables.Workspace)
        {
            await Post("mgmt", $".drop table {name} ifexists");
            await Post("mgmt", $".create table {name} ({columns})");
        }
        if (rows.Length > 0) await Append(table, rows);
    }

    private Task Append(string table, params IReadOnlyDictionary<string, object>[] rows) => Post("mgmt", $".append {table} <| {KqlTables.Rows(table, rows)}");

    // The Log Analytics API limits TimeGenerated to the query's days, apart from its text: here the engine is asked to do the same.
    private Task<CloudTable> Query(CloudQuery q) =>
        Query($"set query_datetimescope_column = 'TimeGenerated';\nset query_datetimescope_from = datetime({DateTimeOffset.UtcNow.AddDays(-q.Days).UtcDateTime:yyyy-MM-ddTHH:mm:ssZ});\n{q.Text}");

    // The engine's answer in the shape of the Log Analytics API, so that our own reader takes it.
    private async Task<CloudTable> Query(string kql)
    {
        using var doc = JsonDocument.Parse(await Post("query", kql));
        var table = doc.RootElement.GetProperty("Tables")[0];
        var columns = table.GetProperty("Columns").EnumerateArray().Select(c => new { name = c.GetProperty("ColumnName").GetString() });
        return CloudTable.Parse(JsonSerializer.Serialize(new { tables = new[] { new { name = "PrimaryResult", columns, rows = table.GetProperty("Rows") } } }));
    }

    private async Task<string> Post(string kind, string csl)
    {
        using var response = await Send(kind, csl);
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, $"{(int)response.StatusCode} for {csl[..Math.Min(csl.Length, 300)]}\n{body[..Math.Min(body.Length, 1500)]}");
        return body;
    }

    private Task<HttpResponseMessage> Send(string kind, string csl) =>
        _http.PostAsJsonAsync($"{KqlEngineFactAttribute.Address!.TrimEnd('/')}/v1/rest/{kind}", new { db = "NetDefaultDB", csl });
}
