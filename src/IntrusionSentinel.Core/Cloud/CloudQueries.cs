using System.Globalization;
using System.Text.Json;

namespace IntrusionSentinel.Core.Cloud;

/// <summary>One question to the workspace. <c>Days</c>: how far back <c>TimeGenerated</c> may go, sent apart from the text.</summary>
public sealed record CloudQuery(string Id, string Source, string Text, int Days);

/// <summary>
/// The KQL, fixed here. Rows are chosen by <c>ingestion_time()</c>, when they reached the workspace, so a late log is still read;
/// Azure replaces a <c>TimeGenerated</c> older than two days, so three days of it are enough. The only values put in the text come
/// from the configuration, as JSON literals: nothing read from a log ever becomes part of a query. No column may be called
/// <c>first</c> or <c>last</c>: KQL reserves them. Pure.
/// </summary>
public static class CloudQueries
{
    public const string Hosts = "hosts";
    public const string Databases = "databases";
    public const string Changes = "changes";
    public const string Defender = "defender";
    public const string SqlLogins = "sql-logins";
    public const string Waf = "waf";
    public const string SqlRefused = "sql-refused";

    /// <summary>Not a rule's question: the oldest audit record of each database server, for the watch's memory of which
    /// servers are in their learning days (specification 016). It gives no signal.</summary>
    public const string SqlServers = "sql-servers";
    public const string Exploring = "exploring";
    public const string Injection = "injection";
    public const string Fresh = "fresh";
    public const string Parts = "components";

    /// <summary>The most rows one question returns; an answer this long is marked as cut.</summary>
    public const int MaxRows = 200;

    private const int RecentDays = 3;
    private const int BaselineDays = 30;

    /// <summary>The questions of one source. The window is in minutes of arrival.</summary>
    public static IReadOnlyList<CloudQuery> For(string source, CloudPolicy policy, int window, DateTimeOffset now) => source switch
    {
        CloudSources.AppInsights =>
        [
            HostCalls(policy, window),
            .. policy.ApprovedDatabases.Count > 0 ? [DatabaseCalls(policy, window)] : Array.Empty<CloudQuery>(),
            .. policy.ChangeOperations.Count > 0 ? [ConfigurationChanges(policy, window)] : Array.Empty<CloudQuery>(),
            .. policy.Runs(CloudRules.ExploringRequests) ? [ExploringRequests(policy, window)] : Array.Empty<CloudQuery>(),
            .. policy.Runs(CloudRules.RequestSqlInjection) ? [InjectionInRequests(window)] : Array.Empty<CloudQuery>(),
        ],
        CloudSources.Defender => [DefenderAlerts(policy, window)],
        CloudSources.SqlAudit =>
        [
            // First: the logins of this same reading are judged with what it says.
            ServersFirstRecord(),
            NewSqlLogins(policy, window, now),
            .. policy.Runs(CloudRules.RefusedSqlLogins) ? [RefusedSqlLogins(policy, window)] : Array.Empty<CloudQuery>(),
        ],
        CloudSources.Waf => [WafSqlInjection(policy, window)],
        _ => throw new ArgumentOutOfRangeException(nameof(source), source, "unknown source"),
    };

    /// <summary>When the source's latest record arrived; null when there is none, within a day for a source that always has data and
    /// within 30 for the others. One value for the whole source: one server that stops while another goes on is not noticed.</summary>
    public static CloudQuery Freshness(string source) => new(Fresh, source, source switch
    {
        CloudSources.AppInsights => "AppDependencies",
        CloudSources.SqlAudit => "AzureDiagnostics\n| where Category == \"SQLSecurityAuditEvents\"",
        CloudSources.Defender => "SecurityAlert",
        CloudSources.Waf => "AGWFirewallLogs",
        _ => throw new ArgumentOutOfRangeException(nameof(source), source, "unknown source"),
    } + $"\n| where TimeGenerated > ago({FreshDays(source)}d)\n| extend arrived = ingestion_time()\n| summarize lastSeen = max(arrived)", FreshDays(source));

    /// <summary>Did the logs of this source ever reach the workspace? It fails, naming what is not there, when the table or a
    /// column the rules read is missing: the database servers share their table with other resources, so their question
    /// names a column that only their audit writes. One row at most.</summary>
    public static CloudQuery Reached(string source) => new(Fresh, source, source switch
    {
        CloudSources.AppInsights => "AppDependencies",
        CloudSources.SqlAudit => "AzureDiagnostics\n| where Category == \"SQLSecurityAuditEvents\" and isnotempty(action_name_s)",
        CloudSources.Defender => "SecurityAlert",
        CloudSources.Waf => "AGWFirewallLogs",
        _ => throw new ArgumentOutOfRangeException(nameof(source), source, "unknown source"),
    } + "\n| where TimeGenerated > ago(1d)\n| summarize lastSeen = max(TimeGenerated)", 1);

    /// <summary>The names the log gives to the parts of the application, in the last day: for the setup and the check of the
    /// regions (specification 017). It gives no signal.</summary>
    public static CloudQuery Components(string source) => new(Parts, source, source switch
    {
        CloudSources.AppInsights => "AppRequests\n| where TimeGenerated > ago(1d)\n| extend component = trim(@\"\\s+\", tostring(AppRoleName))",
        CloudSources.SqlAudit => "AzureDiagnostics\n| where TimeGenerated > ago(1d)\n| where Category == \"SQLSecurityAuditEvents\"\n| extend component = trim(@\"\\s+\", tostring(LogicalServerName_s))",
        _ => throw new ArgumentOutOfRangeException(nameof(source), source, "this source names no component"),
    } + $"\n| where isnotempty(component)\n| distinct component\n| take {MaxRows}", 1);

    private static int FreshDays(string source) => CloudSources.AlwaysHasData(source) ? 1 : BaselineDays;

    private static CloudQuery HostCalls(CloudPolicy p, int window) => new(Hosts, CloudSources.AppInsights, $"""
        AppDependencies
        | where ingestion_time() > ago({window}m)
        | where DependencyType has "http" or Data startswith "http"
        | extend url = parse_url(Data)
        | extend host = tolower(tostring(url.Host)), scheme = tolower(tostring(url.Scheme)), port = tostring(url.Port)
        | extend host = iff(isempty(host), extract(@"^(\[[^\]]+\]|[^:|\s]+)", 1, tolower(Target)), host)
        | where isnotempty(host)
        | where host !in ({Literal(p.ApprovedHosts)}) or scheme == "http"
        | summarize calls = sum(ItemCount), failed = sumif(ItemCount, Success == false), firstSeen = min(TimeGenerated), lastSeen = max(TimeGenerated)
            by host, scheme, port
        | top {MaxRows} by firstSeen desc
        """, RecentDays);

    private static CloudQuery DatabaseCalls(CloudPolicy p, int window) => new(Databases, CloudSources.AppInsights, $"""
        AppDependencies
        | where ingestion_time() > ago({window}m)
        | where DependencyType contains "sql"
        | extend server = extract(@"^(?:tcp:)?([^,|:\s]+)", 1, tolower(Target))
        | where isnotempty(server)
        | where server !in ({Literal(p.ApprovedDatabases)})
        | summarize calls = sum(ItemCount), firstSeen = min(TimeGenerated), lastSeen = max(TimeGenerated) by server
        | top {MaxRows} by firstSeen desc
        """, RecentDays);

    // All the operations together, in every hour that starts at a multiple of ten minutes: neither several operations, nor a peak
    // across two clock hours, nor the longer window after a stop changes the count.
    private static CloudQuery ConfigurationChanges(CloudPolicy p, int window) => new(Changes, CloudSources.AppInsights, $"""
        AppRequests
        | where ingestion_time() > ago({window}m)
        | where Name has_any ({Literal(p.ChangeOperations)})
        | extend slot = bin(TimeGenerated, 10m)
        | mv-expand hour = range(slot - 50m, slot, 10m) to typeof(datetime)
        | summarize calls = sum(ItemCount), failed = sumif(ItemCount, Success == false), firstSeen = min(TimeGenerated), lastSeen = max(TimeGenerated),
            names = strcat_array(make_set(Name, 5), ", ") by hour
        | where calls > {p.ChangesPerHour.ToString(CultureInfo.InvariantCulture)}
        | summarize firstSeen = min(firstSeen), lastSeen = max(lastSeen), arg_max(calls, failed, names)
        | where isnotempty(names)
        | project name = names, calls, failed, firstSeen, lastSeen
        """, RecentDays);

    private static CloudQuery DefenderAlerts(CloudPolicy p, int window) => new(Defender, CloudSources.Defender, $"""
        SecurityAlert
        | where ingestion_time() > ago({window}m)
        | summarize arg_max(TimeGenerated, *) by SystemAlertId
        | where AlertSeverity in~ ({Literal(p.DefenderSeverities)}) and Status !in~ ("Resolved", "Dismissed")
        | project id = SystemAlertId, name = AlertName, severity = AlertSeverity, entity = CompromisedEntity, product = ProductName,
            firstSeen = StartTime, lastSeen = TimeGenerated
        | top {MaxRows} by lastSeen desc
        """, RecentDays);

    // Every server the audit logs show, whether or not anybody new logged in: a server whose clients never change would
    // otherwise never be remembered, and the first login after a month of silence would find it "new".
    private static CloudQuery ServersFirstRecord() => new(SqlServers, CloudSources.SqlAudit, $"""
        AzureDiagnostics
        | where Category == "SQLSecurityAuditEvents" and isnotempty(action_name_s)
        | summarize serverFirst = min(TimeGenerated) by server = LogicalServerName_s
        | where isnotempty(server)
        | sort by serverFirst asc
        | take {CloudState.MaxSqlServers.ToString(CultureInfo.InvariantCulture)}
        """, BaselineDays + 1);

    private static CloudQuery NewSqlLogins(CloudPolicy p, int window, DateTimeOffset now)
    {
        // Without a trusted date the last day is compared with the 30 before it. With one, for at most 30 days: later the logs
        // before it are gone from most workspaces, and every normal login would look new.
        var until = p.SqlKnownUntil is { } d && d < now.AddDays(-1) ? d : now.AddDays(-1);
        if (until < now.AddDays(-BaselineDays)) until = now.AddDays(-BaselineDays);
        // By arrival too: a login that arrives a day late must not count itself as known.
        var from = until.AddDays(-BaselineDays);
        var days = (int)Math.Ceiling((now - from).TotalDays);
        // The network of an address: an account that comes from another address of a network it used before is not a new origin
        // (sameNetwork). By account: what one account did makes nothing known for another. A network counts only when the account
        // used it at least a week before the known period ends, and on more than one day: the first login of someone who took an
        // account, which is reported, must not make the addresses beside it silent the day after. An address that is not one, or
        // an IPv4 address written inside an IPv6 one (all of them would fall in one network), has no network and is never known.
        // Those that are not known come first, so that a cut answer loses the known ones.
        // serverFirst: the oldest audit record of the login's server in the whole period read. A server whose logs are younger
        // than a week has nothing to be compared with: the watch keeps its logins and says them in one summary a day
        // (specification 016).
        var (V4, V6) = (SqlOrigins.SameNetworkV4.ToString(CultureInfo.InvariantCulture), SqlOrigins.SameNetworkV6.ToString(CultureInfo.InvariantCulture));
        return new(SqlLogins, CloudSources.SqlAudit, $"""
            let audit = AzureDiagnostics
                | where Category == "SQLSecurityAuditEvents" and action_name_s !has "FAILED"
                | extend login = tostring(server_principal_name_s), ip = tostring(client_ip_s), program = tostring(application_name_s)
                | extend net = case(ip contains ":" and ip contains ".", "", ip contains ":", parse_ipv6_mask(ip, {V6}), format_ipv4_mask(ip, {V4}));
            let before = audit
                | where TimeGenerated between (datetime({Time(from)}) .. datetime({Time(until)})) and ingestion_time() < datetime({Time(until)});
            let known = before | distinct login, ip, program;
            let servers = AzureDiagnostics
                | where Category == "SQLSecurityAuditEvents" and TimeGenerated > datetime({Time(from)})
                | summarize serverFirst = min(TimeGenerated) by server = LogicalServerName_s;
            let knownNets = before | where isnotempty(net)
                | summarize firstUse = min(TimeGenerated), days = dcount(bin(TimeGenerated, 1d)) by login, net
                | where firstUse < datetime({Time(until.AddDays(-SqlOrigins.EstablishedDays))}) and days >= {SqlOrigins.EstablishedOnDays.ToString(CultureInfo.InvariantCulture)}
                | project login, net, sameNetwork = true;
            audit
            | where TimeGenerated > ago({RecentDays}d) and ingestion_time() > ago({window}m)
            | join kind=leftanti known on login, ip, program
            | summarize calls = count(), programs = dcount(program), program = take_any(program), firstSeen = min(TimeGenerated), lastSeen = max(TimeGenerated)
                by server = LogicalServerName_s, login, ip, net
            | join kind=leftouter knownNets on login, net
            | join kind=leftouter servers on server
            | project server, login, ip, program, programs, calls, firstSeen, lastSeen, sameNetwork = coalesce(sameNetwork, false), serverFirst
            | sort by sameNetwork asc, firstSeen desc
            | take {MaxRows}
            """, days);
    }

    // 942xxx: the CRS and Microsoft's own rules for SQL injection; 99031xxx: Microsoft's threat intelligence ones. One request can
    // match several rules: counted by its transaction. Detected and not blocked: the request reached the application.
    // One that only matched, below the firewall's own threshold, is not counted. After a stop the blocked ones are counted by hour.
    private static CloudQuery WafSqlInjection(CloudPolicy p, int window) => new(Waf, CloudSources.Waf, $"""
        AGWFirewallLogs
        | where ingestion_time() > ago({window}m)
        | summarize sqli = countif(RuleId startswith "942" or RuleId startswith "99031"), detected = countif(Action =~ "Detected"),
            blocked = countif(Action =~ "Blocked"), firstSeen = min(TimeGenerated), lastSeen = max(TimeGenerated)
            by TransactionId, ip = ClientIp, site = Hostname
        | where sqli > 0
        | summarize passed = countif(blocked == 0 and detected > 0), refused = countif(blocked > 0), firstSeen = min(firstSeen), lastSeen = max(lastSeen)
            by ip, site{(window > 75 ? ", hour = bin(firstSeen, 1h)" : "")}
        | summarize passed = sum(passed), refused = max(refused), firstSeen = min(firstSeen), lastSeen = max(lastSeen) by ip, site
        | where passed > 0 or refused >= {p.WafBlockedRequests.ToString(CultureInfo.InvariantCulture)}
        | order by passed desc, refused desc
        | take {MaxRows}
        """, RecentDays);

    // Refused: the login failed, or the server's firewall stopped it. Counted by server: a dozen addresses that try one account are
    // one attempt. In the everyday window all together; after a stop by clock hour, so that a long window does not add up a normal
    // day. "entered": addresses of those refused that the audit also shows with something that succeeded.
    private static CloudQuery RefusedSqlLogins(CloudPolicy p, int window) => new(SqlRefused, CloudSources.SqlAudit, $"""
        let audit = AzureDiagnostics
            | where Category == "SQLSecurityAuditEvents"
            | where TimeGenerated > ago({RecentDays}d) and ingestion_time() > ago({window}m)
            | extend server = tostring(LogicalServerName_s), ip = tostring(client_ip_s), login = tostring(server_principal_name_s),
                program = tostring(application_name_s), bad = action_name_s has "FAILED"
            | where isnotempty(server)
            | extend geo = geo_info_from_ip_address(ip)
            | extend spot = strcat(ip, "|", tostring(todouble(geo.latitude)), "|", tostring(todouble(geo.longitude)));
        let inside = audit | where not(bad) and isnotempty(ip) | distinct server, ip | extend got = 1;
        audit
        | where bad
        | join kind=leftouter inside on server, ip
        | summarize attempts = count(), addresses = dcount(ip), entered = dcountif(ip, got == 1), ips = strcat_array(make_set(ip, 10), ", "),
            enteredIps = strcat_array(make_set_if(ip, got == 1, 5), ", "), positions = strcat_array(make_set(spot, 10), ", "),
            logins = strcat_array(make_set(login, 5), ", "), programs = strcat_array(make_set(program, 5), ", "),
            firstSeen = min(TimeGenerated), lastSeen = max(TimeGenerated)
            by server{(window > 75 ? ", hour = bin(TimeGenerated, 1h)" : "")}
        | where attempts > {p.SqlRefusedLogins.ToString(CultureInfo.InvariantCulture)}
        | summarize gotIn = max(entered), gotInFrom = take_anyif(enteredIps, entered > 0), arg_max(attempts, addresses, ips, positions, logins, programs, firstSeen, lastSeen) by server
        | project server, attempts, addresses, entered = gotIn, enteredIps = coalesce(gotInFrom, ""), ips, positions, logins, programs, firstSeen, lastSeen
        | top {MaxRows} by attempts desc
        """, RecentDays);

    // The place of a request: its address, or the country and the city when the log hides the address (0.0.0.0 or nothing); "?" for
    // one the log does not give, so that the place a person reads is the place a person can name. It is what the log says, not
    // proof: some servers take the address from a header the caller writes.
    private const string Place = """
        | extend ip = trim(@"\s+", tostring(ClientIP)), country = trim(@"\s+", tostring(ClientCountryOrRegion)), city = trim(@"\s+", tostring(ClientCity)),
                state = trim(@"\s+", tostring(column_ifexists("ClientStateOrProvince", ""))), app = trim(@"\s+", tostring(column_ifexists("AppRoleName", "")))
            | extend hidden = isempty(ip) or ip == "0.0.0.0"
            | extend place = iff(hidden, strcat(iff(isempty(country), "?", country), " / ", iff(isempty(city), "?", city)), ip)
            | extend geo = geo_info_from_ip_address(iff(hidden, "", ip))
            | extend lat = todouble(geo.latitude), lon = todouble(geo.longitude)
        """;

    // Refused by a protected function (401, 403), from one place, on several different addresses of the application: one address
    // repeated is a client whose session expired. "answered": what the same place obtained from the functions that refused it.
    // A request for a page that does not exist (404) is not counted: scanners make thousands and reach nothing.
    // A place a person named as known is left out. One named by country and city, where the address is hidden, is everyone
    // there: it is still reported when something answered and the refusals are more than the answers. Normal users of a city are
    // answered far more often than refused; who explores is refused far more often than answered.
    private static CloudQuery ExploringRequests(CloudPolicy p, int window) => new(Exploring, CloudSources.AppInsights, $"""
        let requests = AppRequests
            | where ingestion_time() > ago({window}m)
            {Place}
            | extend path = tostring(parse_url(Url).Path), no = ResultCode in ("401", "403");
        let closed = requests | where no | distinct place, Name;
        let got = requests
            | where ResultCode startswith "2"
            | join kind=inner closed on place, Name
            | summarize answered = sum(ItemCount), functions = strcat_array(make_set(Name, 5), ", ") by place;
        // For the map only, over the whole window and not its worst hour: it changes nothing of what is counted.
        let tried = requests
            | where no
            | summarize states = strcat_array(make_set_if(state, isnotempty(state), 5), "|"), apps = strcat_array(make_set_if(app, isnotempty(app), 50), "|") by place;
        requests
        | where no
        | summarize refused = sum(ItemCount), paths = dcount(path), firstSeen = min(TimeGenerated), lastSeen = max(TimeGenerated),
            lat = take_any(lat), lon = take_any(lon)
            by place, hidden{(window > 75 ? ", hour = bin(TimeGenerated, 1h)" : "")}
        | where refused > {p.RefusedRequests.ToString(CultureInfo.InvariantCulture)} and paths >= {p.RefusedPaths.ToString(CultureInfo.InvariantCulture)}
        | summarize arg_max(refused, paths, firstSeen, lastSeen, lat, lon) by place, hidden
        | join kind=leftouter got on place
        | join kind=leftouter tried on place
        | project place, hidden, refused, paths, answered = coalesce(answered, 0), functions = coalesce(functions, ""), firstSeen, lastSeen, lat, lon,
            states, apps
        | where tolower(place) !in ({Literal(p.KnownPlaces)}) or (hidden and answered > 0 and refused > answered)
        | top {MaxRows} by refused desc
        """, RecentDays);

    /// <summary>The forms of SQL injection looked for in the address of a request, decoded and in lower case. Fixed here: a word of
    /// the SQL language alone ("select a plan") is not one. No brace and no double quote: the text goes in a KQL literal.</summary>
    public const string InjectionForms =
        @"(['\x22)]\s*(or|and)(\s+|\s*['\x22(])[\s('\x22]*\w*['\x22)]*\s*(=|<>|<|>|\blike\b)"
        + @"|['\x22)]\s*(or|and)\s+(true|false|\d+)\s*(--|#|/\*)"
        + @"|\b\d+\s+(or|and)\s+\d+\s*=\s*\d+"
        + @"|union[\s(]+(all[\s(]+)?select\b"
        + @"|waitfor\s+delay|;\s*(drop\s+(table|database)|exec(ute)?\s*(\s(xp_|sp_)|\()|shutdown\b|declare\s+@)"
        + @"|\b(pg_)?sleep\s*\(\s*\d|benchmark\s*\(\s*\d|xp_cmdshell\s*['\x22(]|information_schema\.\w"
        + @"|'\s*(--|/\*))";

    /// <summary>A comment of the SQL language, which is put between two words in place of a space: taken out before the forms are
    /// looked for.</summary>
    public const string SqlComment = @"/\*.*?\*/";

    /// <summary>The forms that make the database wait: only for these does a slow answer say that the injection worked. A request
    /// to a function that is slow by itself, such as one that asks a model, says nothing.</summary>
    public const string TimedForms = @"(waitfor\s+delay|\bsleep\s*\(|benchmark\s*\()";

    /// <summary>Requests with a form of injection from one place before a signal, when none was answered and none was slow: one
    /// request alone, which anybody can send, would let a stranger fill the messages one place at a time.</summary>
    public const int InjectionAtLeast = 3;

    // Slow: a request with a form that makes the database wait, which lasted longer than five seconds: how a blind injection is
    // recognised. Errors: answered with a server error, the usual sign that the fragment reached the database's parser.
    private static CloudQuery InjectionInRequests(int window) => new(Injection, CloudSources.AppInsights, $"""
        AppRequests
        | where ingestion_time() > ago({window}m)
        | extend raw = tostring(Url)
        | extend decoded = url_decode(raw)
        | extend address = replace_regex(replace_string(tolower(iff(isempty(decoded), raw, decoded)), "+", " "), @"{SqlComment}", " ")
        | extend form = extract(@"{InjectionForms}", 1, address)
        | where isnotempty(form)
        {Place}
        | summarize calls = sum(ItemCount), answered = sumif(ItemCount, ResultCode startswith "2"), slow = sumif(ItemCount, DurationMs > 5000 and address matches regex @"{TimedForms}"),
            errors = sumif(ItemCount, ResultCode startswith "5"), functions = strcat_array(make_set(Name, 5), ", "), sample = take_any(form), firstSeen = min(TimeGenerated), lastSeen = max(TimeGenerated),
            lat = take_any(lat), lon = take_any(lon),
            states = strcat_array(make_set_if(state, isnotempty(state), 5), "|"), apps = strcat_array(make_set_if(app, isnotempty(app), 50), "|")
            by place, hidden
        | where answered > 0 or slow > 0 or errors > 0 or calls >= {InjectionAtLeast}
        | top {MaxRows} by calls desc
        """, RecentDays);

    /// <summary>A list as KQL reads it: <c>dynamic(["a","b"])</c>. The JSON writer escapes the quotes.</summary>
    public static string Literal(IEnumerable<string> values) => $"dynamic({JsonSerializer.Serialize(values)})";

    private static string Time(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
}
