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
            Http("https://model.openai.azure.com/chat"),
            Http("https://models.attacker.example/v1/chat", ("ItemCount", 2)),
            Http("https://models.attacker.example/v1/chat", ("Success", false)),
            Http("http://model.openai.azure.com/chat"),
            Http("http://169.254.169.254/metadata"),
            // No address in Data: the host is in Target, with what the SDK adds after it.
            Row(("Name", "POST /chat"), ("Data", "POST /chat"), ("DependencyType", "HTTP"), ("Target", "Second.Attacker.example:8443 | cid"), ("ItemCount", 1), ("Success", true)),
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
        await Fill("AzureDiagnostics", Login("198.51.100.10", "Core", _now.AddHours(-6)));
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
            Row(("Category", "Errors"), ("server_principal_name_s", "app"), ("client_ip_s", "203.0.113.78")));

        // Without a trusted date the known period ends a day before now; with one, there.
        foreach (var (now, policy) in new[] { (knownUntil.AddDays(1), CloudRulesTests.Policy), (knownUntil.AddDays(2), CloudRulesTests.Policy with { SqlKnownUntil = knownUntil }) })
        {
            var login = Assert.Single(await Signals(CloudSources.SqlAudit, now: now, policy: policy));
            Assert.Equal((CloudRules.NewSqlLogin, "app", "203.0.113.9", "2", "db", 2L),
                (login.Rule, login.Subject, login.Details["address"], login.Details["programs"], login.Details["server"], login.Count));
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
