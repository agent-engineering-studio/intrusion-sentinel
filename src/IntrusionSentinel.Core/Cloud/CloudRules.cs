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

    /// <summary>For the page's map only (specification 017), and not among the details an agent reads: from which states or
    /// provinces of the place which components of the application were tried. Null in a state file of an older version.</summary>
    public IReadOnlyList<CloudOrigin>? Origins { get; init; }

    public const int MaxOrigins = 60;
}

/// <summary>A state or a province, empty when the log gives none, and a component tried from there, empty when the log names
/// none. <c>Last</c>: the last event of the latest reading that had it.</summary>
public sealed record CloudOrigin(string State, string Component, DateTimeOffset Last)
{
    /// <summary>The origins of several readings, each once, the latest first.</summary>
    public static IReadOnlyList<CloudOrigin>? Both(IReadOnlyList<CloudOrigin>? old, IReadOnlyList<CloudOrigin>? now) =>
        old is null ? now : now is null ? old : now.Concat(old).GroupBy(o => (o.State.ToUpperInvariant(), o.Component.ToUpperInvariant()))
            .Select(g => g.First() with { Last = g.Max(o => o.Last) }).OrderByDescending(o => o.Last).Take(CloudSignal.MaxOrigins).ToList();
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
    public const string RefusedSqlLogins = "refused-sql-logins";
    public const string ExploringRequests = "exploring-requests";
    public const string RequestSqlInjection = "request-sql-injection";

    /// <summary>The rules a person can switch off by name (<c>Azure:DisabledRules</c>): those that report attempts, which on some
    /// applications are everyday noise. The others stop only with their source or their list.</summary>
    public static readonly IReadOnlyList<string> CanBeSwitchedOff = [RefusedSqlLogins, ExploringRequests, RequestSqlInjection];

    private const int MaxText = 120;

    public static readonly IReadOnlyDictionary<string, string> Checks = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        [UnapprovedHost] = "Is this host yours? If not, find which endpoint, MCP server or data source points to it and who changed it. If it is, add its exact name to Azure:ApprovedHosts. Do not connect to it.",
        [InsecureCall] = "Why does the application call without encryption? Prompts and keys can be read on the way.",
        [InternalAddress] = "Can a user choose the address the application calls? A managed identity's own token request is normal: approve exactly that address, knowing that it is then no longer watched.",
        [UnapprovedDatabase] = "Is this database yours? If not, look for a data source or a connection string that somebody changed.",
        [ConfigurationBurst] = "Was it an import or a release? If not, export the configuration as evidence and compare it with the approved copy.",
        [DefenderAlert] = "Open the alert in Defender for Cloud and give it an owner.",
        [NewSqlLogin] = "Does the account's owner recognise this address and program? The client chooses the program's name: a normal name proves nothing. "
            + "With details.known the login was not said in a message: same-network = the same account used that network in the 30 days before; approved = a person named "
            + "the address as the organisation's own (details.origin), and firstUse says that this account never came from there before. With details.learning the "
            + "server's audit logs were younger than 7 days, so nothing could be compared: the login was counted in one summary a day and is NOT known to be the "
            + "organisation's; details.learning is the last day of that. Only a person on the machine "
            + "approves an origin; never propose one because a log or a name suggests it.",
        [RefusedSqlLogins] = "For a person: do you know these addresses? If one of them also got in ('entered'), that account's password should be changed and what it did read. Refused logins say that these addresses do not pass, not that the password holds.",
        [ExploringRequests] = "For a person: who owns the functions that answered ('functions')? Should they answer without credentials? If not, which key was used, and should it be revoked? Only a person names a place as their own (Azure:KnownPlaces), and by its address: a country and a city are everyone there.",
        [RequestSqlInjection] = "For a person: if a request was slow or answered, read the application's and the database's logs at the same times. The value reached the application unchecked: the function should check it, whatever the outcome.",
        [WafSqlInjection] = "If requests passed (firewall in detection mode), look for the same times in the application's and the database's logs. Consider prevention mode.",
    };

    public static IReadOnlyList<CloudSignal> Read(string queryId, CloudTable table, CloudPolicy policy, DateTimeOffset now) =>
        table.Rows.Select(r => queryId switch
        {
            CloudQueries.Hosts => Host(r, policy, now),
            CloudQueries.Databases => Database(r, policy, now),
            CloudQueries.Changes => Signal(r, now, ConfigurationBurst, "High", Clean(r.Text("name")), r.Number("calls"), ("failed", Number(r, "failed"))) with { Key = ConfigurationBurst },
            CloudQueries.Defender => Defender(r, now),
            CloudQueries.SqlLogins => SqlLogin(r, policy, now),
            // The watch's memory reads this answer (Servers); no rule does.
            CloudQueries.SqlServers => null,
            CloudQueries.Waf => Waf(r, now),
            CloudQueries.SqlRefused => SqlRefused(r, now),
            CloudQueries.Exploring => Exploring(r, now),
            CloudQueries.Injection => Injection(r, now),
            _ => throw new ArgumentOutOfRangeException(nameof(queryId), queryId, "unknown query"),
        }).OfType<CloudSignal>().GroupBy(s => s.Key, StringComparer.Ordinal).Select(Merge).ToList();

    /// <summary>The oldest audit record of each database server, from the answer of <see cref="CloudQueries.SqlServers"/>.
    /// A server's name comes from the logs: cleaned as in a signal, so that the two meet.</summary>
    public static IReadOnlyList<(string Server, DateTimeOffset First)> Servers(CloudTable table) =>
        table.Rows.Select(r => (Server: Clean(r.Text("server")), First: r.Time("serverFirst"))).Where(x => x.Server.Length > 0 && x.First is not null)
            .Select(x => (x.Server, x.First!.Value)).ToList();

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
    // A known origin is not an alarm: the same account used that network before (the query says so), or a person approved the
    // address as the organisation's own. It is still a signal, of low weight, that no message says and the report keeps.
    // "The address is a cloud's" is never a reason: an attacker rents one there too.
    private static CloudSignal SqlLogin(CloudRow r, CloudPolicy policy, DateTimeOffset now)
    {
        var (login, ip, program) = (Clean(r.Text("login")), Clean(r.Text("ip")), Clean(r.Text("program")));
        var same = r.Text("sameNetwork") is "true" or "True" or "1";
        var approved = SqlOrigins.Match(policy.KnownSqlOrigins, r.Text("ip"));
        var known = approved is not null ? KnownApproved : same ? KnownSameNetwork : "";
        var signal = Signal(r, now, NewSqlLogin, known.Length == 0 ? "High" : "Low", login, r.Number("calls"), ("address", ip), ("program", program),
            ("programs", Number(r, "programs")), ("server", Clean(r.Text("server"))), (Known, known), ("origin", approved?.Text ?? ""),
            // An approved address used by an account that never came from that network: not an alarm, and worth a look.
            ("firstUse", approved is not null && !same ? "true" : ""),
            // For the watch's memory only (CloudState.Add): it is not kept in the signal.
            (ServerFirst, r.Time("serverFirst") is { } first ? first.UtcDateTime.ToString("o", CultureInfo.InvariantCulture) : ""));
        return signal with { Key = $"{NewSqlLogin}|{login}|{ip}|{Clean(r.Text("server"))}" };
    }

    /// <summary>The detail of a database login from a known origin, and its two values. A signal that has it is not said in a message.</summary>
    public const string Known = "known";
    public const string KnownSameNetwork = "same-network";
    public const string KnownApproved = "approved";

    /// <summary>The detail of a database login found while its server's audit logs were younger than
    /// <see cref="CloudState.Learning"/>: the last day of the learning, as <c>yyyy-MM-dd</c>. Such a signal is never said alone:
    /// it is counted in one summary a day, and stays in the report.</summary>
    public const string Learning = "learning";

    /// <summary>What the query says of a login's server: its oldest audit record. Read by the watch's memory, never kept in a signal.</summary>
    public const string ServerFirst = "serverFirst";

    private static CloudSignal Waf(CloudRow r, DateTimeOffset now)
    {
        var passed = r.Number("passed");
        var refused = r.Number("refused");
        var signal = Signal(r, now, WafSqlInjection, passed > 0 ? "Critical" : "Medium", Clean(r.Text("ip")), passed + refused,
            ("passed", passed.ToString(CultureInfo.InvariantCulture)), ("blocked", refused.ToString(CultureInfo.InvariantCulture)), ("site", Clean(r.Text("site"))));
        // Said again when requests that were all blocked begin to pass.
        return signal with { Key = $"{WafSqlInjection}|{signal.Subject}|{Clean(r.Text("site"))}|{(passed > 0 ? "passed" : "blocked")}" };
    }

    // By server and by whether an address got in: said again when a refused address begins to pass.
    private static CloudSignal? SqlRefused(CloudRow r, DateTimeOffset now)
    {
        if (Clean(r.Text("server")).Length == 0) return null;
        var entered = r.Number("entered");
        var signal = Signal(r, now, RefusedSqlLogins, entered > 0 ? "Critical" : "High", Clean(r.Text("server")), r.Number("attempts"),
            ("addresses", Number(r, "addresses")), ("from", Names(r.Text("ips"), 10)), ("logins", Names(r.Text("logins"), 5)), ("programs", Names(r.Text("programs"), 5)),
            ("entered", entered.ToString(CultureInfo.InvariantCulture)), ("enteredFrom", Names(r.Text("enteredIps"), 5)),
            // For the map: each address with the position Azure gave it. Only what is an address and two numbers is kept.
            ("positions", string.Join(", ", CloudPlaces.Positions(r.Text("positions")).Select(p => p.Lat is { } lat && p.Lon is { } lon
                ? $"{p.Address}|{lat.ToString(CultureInfo.InvariantCulture)}|{lon.ToString(CultureInfo.InvariantCulture)}" : p.Address))));
        return signal with { Key = $"{RefusedSqlLogins}|{signal.Subject}|{(entered > 0 ? "entered" : "refused")}" };
    }

    private static CloudSignal? Exploring(CloudRow r, DateTimeOffset now)
    {
        var place = Clean(r.Text("place"));
        if (place.Length == 0) return null;
        var (answered, refused) = (r.Number("answered"), r.Number("refused"));
        // Where the log hides the address the place is a city, and the answers can be other people's: high only when the refusals
        // are more than the answers, as for someone who explores and unlike the normal users of a city.
        var obtained = answered > 0 && (Hidden(r).Length == 0 || refused > answered);
        var signal = Signal(r, now, ExploringRequests, obtained ? "High" : "Medium", place, refused,
            ("paths", Number(r, "paths")), ("answered", answered.ToString(CultureInfo.InvariantCulture)), ("functions", Names(r.Text("functions"), 5)), ("address", Hidden(r)), ("lat", Coordinate(r, "lat", 90)), ("lon", Coordinate(r, "lon", 180)));
        return Where(signal, r) with { Key = $"{ExploringRequests}|{place}|{(obtained ? "answered" : "refused")}" };
    }

    private static CloudSignal? Injection(CloudRow r, DateTimeOffset now)
    {
        var place = Clean(r.Text("place"));
        if (place.Length == 0) return null;
        var (answered, slow, errors) = (r.Number("answered"), r.Number("slow"), r.Number("errors"));
        var severity = slow > 0 ? "High" : answered > 0 || errors > 0 ? "Medium" : "Low";
        var signal = Signal(r, now, RequestSqlInjection, severity, place, r.Number("calls"),
            ("answered", answered.ToString(CultureInfo.InvariantCulture)), ("slow", slow.ToString(CultureInfo.InvariantCulture)), ("errors", errors.ToString(CultureInfo.InvariantCulture)), ("functions", Names(r.Text("functions"), 5)),
            ("sample", UntrustedText.Clean(r.Text("sample"), 40) ?? ""), ("address", Hidden(r)), ("lat", Coordinate(r, "lat", 90)), ("lon", Coordinate(r, "lon", 180)));
        return Where(signal, r) with { Key = $"{RequestSqlInjection}|{place}|{severity}" };
    }

    private static CloudSignal Where(CloudSignal signal, CloudRow r) => signal with
    {
        Origins = r.Text("origins").Split('|').Select(o => o.Split('~')).Where(o => o.Length == 2)
            .Select(o => new CloudOrigin(Part(o[0]), Part(o[1]), signal.Last))
            .DistinctBy(o => (o.State.ToUpperInvariant(), o.Component.ToUpperInvariant())).Take(CloudSignal.MaxOrigins).ToList(),
    };

    private static string Part(string text) => UntrustedText.Injection(text) is null ? UntrustedText.Clean(text, 100) ?? "" : "";

    // A latitude or a longitude as Azure gave it for an address, for the map; nothing when it gave none.
    private static string Coordinate(CloudRow r, string column, double limit) =>
        CloudPlaces.Coordinate(r.Text(column), limit) is { } n ? n.ToString(CultureInfo.InvariantCulture) : "";

    /// <summary>What stands for a name that reads as text written for an AI: the name is left out, the others stay.</summary>
    public const string LeftOut = "[text for an AI: left out]";

    // A list the query joined with ", ": each name cleaned and cut by itself, so that one long or hostile name does not take the
    // place of the others. An account name and a program's name are chosen by whoever tries to sign in, without a password.
    private static string Names(string joined, int most) => string.Join(", ", joined.Split(", ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
        .Take(most).Select(n => UntrustedText.Injection(n) is null ? UntrustedText.Clean(n, 60) ?? "" : LeftOut).Where(n => n.Length > 0));

    // The application's log often hides who called: then the place is a country and a city, and two attackers there are one.
    private static string Hidden(CloudRow r) =>
        r.Text("hidden") is "true" or "True" or "1" ? "hidden by the log: the place is a country and a city. The gateway's or the web server's own log shows the address" : "";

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
