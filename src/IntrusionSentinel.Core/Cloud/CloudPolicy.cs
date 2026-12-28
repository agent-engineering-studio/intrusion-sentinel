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
    DateTimeOffset? SqlKnownUntil);
