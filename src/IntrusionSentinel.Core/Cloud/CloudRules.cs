using System.Globalization;
using System.Net;
using System.Net.Sockets;
using IntrusionSentinel.Core.Parsing;

namespace IntrusionSentinel.Core.Cloud;

/// <summary>Something a fixed rule recognised. <c>Subject</c> and <c>Details</c> can hold text an attacker chose, cleaned.
/// <c>Count</c> is that of one reading of the workspace, not a total. <c>First</c> and <c>Last</c> are the events' own times;
/// <c>FoundAt</c> and <c>SeenAt</c> are when the watch read them first and last: a log can arrive a day late.</summary>
public sealed record CloudSignal(string Rule, string Severity, string Subject, DateTimeOffset First, DateTimeOffset Last, long Count,
    IReadOnlyDictionary<string, string> Details, string Key)
{
    public DateTimeOffset FoundAt { get; init; }
    public DateTimeOffset SeenAt { get; init; }
}

/// <summary>Rows of <see cref="CloudQueries"/> to signals. Pure.</summary>
public static class CloudRules
{
    public const string UnapprovedHost = "unapproved-host";
    public const string InsecureCall = "insecure-call";
    public const string InternalAddress = "internal-address";
    public const string UnapprovedDatabase = "unapproved-database";
    public const string ConfigurationBurst = "configuration-burst";
    public const string DefenderAlert = "defender-alert";
    public const string NewSqlLogin = "new-sql-login";
    public const string WafSqlInjection = "waf-sql-injection";

    private const int MaxText = 120;

    public static readonly IReadOnlyDictionary<string, string> Checks = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        [UnapprovedHost] = "Is this host yours? If not, find which endpoint, MCP server or data source points to it and who changed it. If it is, add its exact name to Azure:ApprovedHosts. Do not connect to it.",
        [InsecureCall] = "Why does the application call without encryption? Prompts and keys can be read on the way.",
        [InternalAddress] = "Can a user choose the address the application calls? A managed identity's own token request is normal: approve exactly that address, knowing that it is then no longer watched.",
        [UnapprovedDatabase] = "Is this database yours? If not, look for a data source or a connection string that somebody changed.",
        [ConfigurationBurst] = "Was it an import or a release? If not, export the configuration as evidence and compare it with the approved copy.",
        [DefenderAlert] = "Open the alert in Defender for Cloud and give it an owner.",
        [NewSqlLogin] = "Does the account's owner recognise this address and program? The client chooses the program's name: a normal name proves nothing.",
        [WafSqlInjection] = "If requests passed (firewall in detection mode), look for the same times in the application's and the database's logs. Consider prevention mode.",
    };

    public static IReadOnlyList<CloudSignal> Read(string queryId, CloudTable table, CloudPolicy policy, DateTimeOffset now) =>
        table.Rows.Select(r => queryId switch
        {
            CloudQueries.Hosts => Host(r, policy, now),
            CloudQueries.Databases => Database(r, policy, now),
            CloudQueries.Changes => Signal(r, now, ConfigurationBurst, "High", Clean(r.Text("name")), r.Number("calls"), ("failed", Number(r, "failed"))) with { Key = ConfigurationBurst },
            CloudQueries.Defender => Defender(r, now),
            CloudQueries.SqlLogins => SqlLogin(r, now),
            CloudQueries.Waf => Waf(r, now),
            _ => throw new ArgumentOutOfRangeException(nameof(queryId), queryId, "unknown query"),
        }).OfType<CloudSignal>().GroupBy(s => s.Key, StringComparer.Ordinal).Select(Merge).ToList();

    private static CloudSignal? Host(CloudRow r, CloudPolicy policy, DateTimeOffset now)
    {
        var raw = Normal(r.Text("host"));
        var scheme = r.Text("scheme");
        var approved = policy.ApprovedHosts.Contains(raw, StringComparer.OrdinalIgnoreCase);
        var insecure = string.Equals(scheme, "http", StringComparison.OrdinalIgnoreCase);
        if (raw.Length == 0 || (approved && (!insecure || IsInternal(raw)))) return null;
        var (rule, severity) = approved ? (InsecureCall, "Medium") : IsInternal(raw) ? (InternalAddress, "High") : (UnapprovedHost, "Critical");
        return Signal(r, now, rule, severity, Clean(raw), r.Number("calls"), ("scheme", Clean(scheme)), ("port", Clean(r.Text("port"))), ("failed", Number(r, "failed")));
    }

    private static CloudSignal? Database(CloudRow r, CloudPolicy policy, DateTimeOffset now)
    {
        var server = Normal(r.Text("server"));
        return server.Length == 0 || policy.ApprovedDatabases.Contains(server, StringComparer.OrdinalIgnoreCase)
            ? null
            : Signal(r, now, UnapprovedDatabase, "High", Clean(server), r.Number("calls"));
    }

    private static CloudSignal Defender(CloudRow r, DateTimeOffset now)
    {
        var severity = r.Text("severity");
        var signal = Signal(r, now, DefenderAlert, severity is "High" or "Medium" or "Low" ? severity : "High", Clean(r.Text("name")), 1,
            ("entity", Clean(r.Text("entity"))), ("product", Clean(r.Text("product"))));
        return signal with { Key = $"{DefenderAlert}|{Clean(r.Text("id"))}" };
    }

    // By account and address: the client chooses the program's name, and with a new one each time it could bury another login.
    private static CloudSignal SqlLogin(CloudRow r, DateTimeOffset now)
    {
        var (login, ip, program) = (Clean(r.Text("login")), Clean(r.Text("ip")), Clean(r.Text("program")));
        var signal = Signal(r, now, NewSqlLogin, "High", login, r.Number("calls"), ("address", ip), ("program", program), ("programs", Number(r, "programs")), ("server", Clean(r.Text("server"))));
        return signal with { Key = $"{NewSqlLogin}|{login}|{ip}|{Clean(r.Text("server"))}" };
    }

    private static CloudSignal Waf(CloudRow r, DateTimeOffset now)
    {
        var passed = r.Number("passed");
        var refused = r.Number("refused");
        var signal = Signal(r, now, WafSqlInjection, passed > 0 ? "Critical" : "Medium", Clean(r.Text("ip")), passed + refused,
            ("passed", passed.ToString(CultureInfo.InvariantCulture)), ("blocked", refused.ToString(CultureInfo.InvariantCulture)), ("site", Clean(r.Text("site"))));
        // Said again when requests that were all blocked begin to pass.
        return signal with { Key = $"{WafSqlInjection}|{signal.Subject}|{Clean(r.Text("site"))}|{(passed > 0 ? "passed" : "blocked")}" };
    }

    private static CloudSignal Signal(CloudRow r, DateTimeOffset now, string rule, string severity, string subject, long count, params (string Name, string Value)[] details)
    {
        var last = r.Time("lastSeen") ?? now;
        return new CloudSignal(rule, severity, subject, r.Time("firstSeen") ?? last, last, count,
            details.Where(d => d.Value.Length > 0).ToDictionary(d => d.Name, d => d.Value, StringComparer.Ordinal), $"{rule}|{subject}");
    }

    // The same host on two ports or schemes is one signal.
    private static CloudSignal Merge(IGrouping<string, CloudSignal> same)
    {
        var latest = same.MaxBy(s => s.Last)!;
        return latest with { First = same.Min(s => s.First), Count = same.Sum(s => s.Count) };
    }

    /// <summary>An address inside a network, on the machine itself, or the cloud's metadata and platform services.</summary>
    public static bool IsInternal(string host)
    {
        if (host is "localhost" or "metadata.google.internal" || host.EndsWith(".localhost", StringComparison.Ordinal)) return true;
        // Also the odd spellings (2130706433, 0x7f.1): the parser reads them as the application would.
        if (!IPAddress.TryParse(host, out var ip)) return false;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.AddressFamily == AddressFamily.InterNetworkV6) return ip.IsIPv6LinkLocal || ip.IsIPv6UniqueLocal || ip.Equals(IPAddress.IPv6Any);
        var b = ip.GetAddressBytes();
        return b[0] is 0 or 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254)
            || (b[0] == 100 && b[1] is >= 64 and <= 127) || (b[0] == 168 && b[1] == 63 && b[2] == 129 && b[3] == 16);
    }

    private static string Normal(string host) => host.Trim().TrimEnd('.').Trim('[', ']').ToLowerInvariant();

    private static string Number(CloudRow r, string column) => r.Number(column).ToString(CultureInfo.InvariantCulture);

    private static string Clean(string text) => UntrustedText.Clean(text, MaxText) ?? "";
}
