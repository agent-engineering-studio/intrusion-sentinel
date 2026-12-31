namespace IntrusionSentinel.Core.Cloud;

/// <summary>The kinds of Azure log the watch reads. Each one can be switched off.</summary>
public static class CloudSources
{
    public const string AppInsights = "app-insights";
    public const string Defender = "defender";
    public const string SqlAudit = "sql-audit";
    public const string Waf = "waf";

    public static readonly IReadOnlyList<string> All = [AppInsights, Defender, SqlAudit, Waf];

    /// <summary>The sources a working application always writes to: no data there is a sign of its own. Defender and the web
    /// firewall write only when something happens, so their silence says nothing.</summary>
    public static bool AlwaysHasData(string source) => source is AppInsights or SqlAudit;
}

/// <summary>What the customer approved, and the thresholds. Hosts are exact names in lower case, never patterns: a pattern such
/// as <c>*.openai.azure.com</c> would also approve a resource the attacker makes in their own subscription.</summary>
public sealed record CloudPolicy(
    IReadOnlyList<string> ApprovedHosts,
    IReadOnlyList<string> ApprovedDatabases,
    IReadOnlyList<string> ChangeOperations,
    int ChangesPerHour,
    IReadOnlyList<string> DefenderSeverities,
    int WafBlockedRequests,
    DateTimeOffset? SqlKnownUntil)
{
    /// <summary>Refused logins to one database server in an hour, above which it is a signal.</summary>
    public int SqlRefusedLogins { get; init; } = 10;

    /// <summary>Requests refused to one place in an hour, above which it is a signal, when they were on at least
    /// <see cref="RefusedPaths"/> different addresses of the application: one address repeated is a client with an expired session.</summary>
    public int RefusedRequests { get; init; } = 20;

    public int RefusedPaths { get; init; } = 5;

    /// <summary>Places a person named as their own, in lower case: an address, or "country / city" as the log writes them.</summary>
    public IReadOnlyList<string> KnownPlaces { get; init; } = [];

    /// <summary>Origins of database logins a person named as the organisation's own (<see cref="SqlOrigins"/>): a login from
    /// one of them is not reported as a new origin, and stays in the report.</summary>
    public IReadOnlyList<SqlOrigin> KnownSqlOrigins { get; init; } = [];

    /// <summary>Rules a person switched off, of those that can be (<see cref="CloudRules.CanBeSwitchedOff"/>).</summary>
    public IReadOnlyList<string> SwitchedOff { get; init; } = [];

    public bool Runs(string rule) => !SwitchedOff.Contains(rule, StringComparer.Ordinal);
}
