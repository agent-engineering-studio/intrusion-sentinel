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
    public const string Fresh = "fresh";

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
        ],
        CloudSources.Defender => [DefenderAlerts(policy, window)],
        CloudSources.SqlAudit => [NewSqlLogins(policy, window, now)],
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

    private static CloudQuery NewSqlLogins(CloudPolicy p, int window, DateTimeOffset now)
    {
        // Without a trusted date the last day is compared with the 30 before it. With one, for at most 30 days: later the logs
        // before it are gone from most workspaces, and every normal login would look new.
        var until = p.SqlKnownUntil is { } d && d < now.AddDays(-1) ? d : now.AddDays(-1);
        if (until < now.AddDays(-BaselineDays)) until = now.AddDays(-BaselineDays);
        // By arrival too: a login that arrives a day late must not count itself as known.
        var from = until.AddDays(-BaselineDays);
        var days = (int)Math.Ceiling((now - from).TotalDays);
        return new(SqlLogins, CloudSources.SqlAudit, $"""
            let audit = AzureDiagnostics
                | where Category == "SQLSecurityAuditEvents" and action_name_s !has "FAILED"
                | extend login = tostring(server_principal_name_s), ip = tostring(client_ip_s), program = tostring(application_name_s);
            let known = audit
                | where TimeGenerated between (datetime({Time(from)}) .. datetime({Time(until)})) and ingestion_time() < datetime({Time(until)})
                | distinct login, ip, program;
            audit
            | where TimeGenerated > ago({RecentDays}d) and ingestion_time() > ago({window}m)
            | join kind=leftanti known on login, ip, program
            | summarize calls = count(), programs = dcount(program), program = take_any(program), firstSeen = min(TimeGenerated), lastSeen = max(TimeGenerated)
                by server = LogicalServerName_s, login, ip
            | top {MaxRows} by firstSeen desc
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

    /// <summary>A list as KQL reads it: <c>dynamic(["a","b"])</c>. The JSON writer escapes the quotes.</summary>
    public static string Literal(IEnumerable<string> values) => $"dynamic({JsonSerializer.Serialize(values)})";

    private static string Time(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
}
