using IntrusionSentinel.Core.Cloud;

namespace IntrusionSentinel.Server.Cloud;

/// <summary><c>Azure</c>: the settings of <c>Server:Mode=azure</c>. None of them is a secret.</summary>
public sealed class AzureOptions
{
    public const string SectionName = "Azure";
    public const string ManagedIdentity = "managed-identity";
    public const string EnvironmentCredential = "environment";
    public const string AzureCli = "azure-cli";

    /// <summary>The Log Analytics workspace's id (a GUID), from its overview page.</summary>
    public string? WorkspaceId { get; set; }

    /// <summary>The name in the messages and answers.</summary>
    public string Name { get; set; } = "Azure";

    /// <summary><c>managed-identity</c> (default, no secret); <c>environment</c> (AZURE_TENANT_ID, AZURE_CLIENT_ID and a certificate
    /// or secret, for a machine outside Azure); <c>azure-cli</c> (the person signed in with az, to try it out).</summary>
    public string Credential { get; set; } = ManagedIdentity;

    /// <summary>Of a user-assigned identity; empty for the system-assigned one.</summary>
    public string? ManagedIdentityClientId { get; set; }

    /// <summary>Empty: all of them.</summary>
    public List<string> Sources { get; set; } = [];

    public int IntervalSeconds { get; set; } = 60;
    public int SilentMinutes { get; set; } = 120;
    public List<string> ApprovedHosts { get; set; } = [];
    public List<string> ApprovedDatabases { get; set; } = [];
    public List<string> ChangeOperations { get; set; } = [];
    public int ChangesPerHour { get; set; } = 20;
    public List<string> DefenderSeverities { get; set; } = [];
    public int WafBlockedRequests { get; set; } = 20;
    public DateTimeOffset? SqlKnownUntil { get; set; }
    public string? StatePath { get; set; }

    public TimeSpan Interval => TimeSpan.FromSeconds(Math.Clamp(IntervalSeconds, 30, 3600));
    public TimeSpan SilentAfter => TimeSpan.FromMinutes(Math.Max(30, SilentMinutes));

    public CloudLimits Limits => new(SilentAfter, Interval * 3 > TimeSpan.FromMinutes(15) ? Interval * 3 : TimeSpan.FromMinutes(15));

    /// <summary>The rules that do not run with these settings.</summary>
    public IReadOnlyList<string> RulesOff
    {
        get
        {
            var on = ActiveSources;
            var app = on.Contains(CloudSources.AppInsights);
            var off = new List<string>();
            if (!app) off.AddRange([CloudRules.UnapprovedHost, CloudRules.InternalAddress, CloudRules.InsecureCall]);
            if (!app || Policy.ApprovedDatabases.Count == 0) off.Add(CloudRules.UnapprovedDatabase);
            if (!app || Policy.ChangeOperations.Count == 0) off.Add(CloudRules.ConfigurationBurst);
            if (!on.Contains(CloudSources.Defender)) off.Add(CloudRules.DefenderAlert);
            if (!on.Contains(CloudSources.SqlAudit)) off.Add(CloudRules.NewSqlLogin);
            if (!on.Contains(CloudSources.Waf)) off.Add(CloudRules.WafSqlInjection);
            return off;
        }
    }

    public IReadOnlyList<string> ActiveSources => Sources.Count == 0
        ? CloudSources.All
        : CloudSources.All.Where(s => Sources.Contains(s, StringComparer.OrdinalIgnoreCase)).ToList();

    public CloudPolicy Policy => new(Names(ApprovedHosts), Names(ApprovedDatabases), ChangeOperations.Select(o => o.Trim()).Where(o => o.Length > 0).ToList(),
        Math.Max(1, ChangesPerHour), DefenderSeverities.Count == 0 ? ["High"] : DefenderSeverities.Select(s => s.Trim()).ToList(), Math.Max(1, WafBlockedRequests), SqlKnownUntil);

    /// <summary>Stops the start, with the setting's name. <paramref name="forCheck"/>: the list of approved hosts may still be empty.</summary>
    public void Validate(bool forCheck = false)
    {
        if (!Guid.TryParse(WorkspaceId, out _)) throw new InvalidOperationException("Azure:WorkspaceId is not set, or is not the workspace's id (a GUID).");
        if (Credential is not (ManagedIdentity or EnvironmentCredential or AzureCli))
            throw new InvalidOperationException($"Azure:Credential is not valid: expected {ManagedIdentity}, {EnvironmentCredential} or {AzureCli}.");
        if (Sources.FirstOrDefault(s => !CloudSources.All.Contains(s, StringComparer.OrdinalIgnoreCase)) is { } unknown)
            throw new InvalidOperationException($"Azure:Sources: '{unknown}' is not one of {string.Join(", ", CloudSources.All)}.");
        if (DefenderSeverities.FirstOrDefault(s => !Severities.Contains(s.Trim(), StringComparer.OrdinalIgnoreCase)) is { } level)
            throw new InvalidOperationException($"Azure:DefenderSeverities: '{level}' is not one of {string.Join(", ", Severities)}.");
        foreach (var host in ApprovedHosts.Concat(ApprovedDatabases))
            if (Uri.CheckHostName(host.Trim().Trim('[', ']')) == UriHostNameType.Unknown || host.Contains('*'))
                throw new InvalidOperationException($"Azure:ApprovedHosts / ApprovedDatabases: '{host}' is not an exact host name. No wildcard, scheme, port or path: a pattern would also approve an attacker's resource in Azure.");
        if (!forCheck && ActiveSources.Contains(CloudSources.AppInsights) && Policy.ApprovedHosts.Count == 0)
            throw new InvalidOperationException("Azure:ApprovedHosts is empty: every call would be an alert. Run 'azure check' to see the hosts the application calls, or leave app-insights out of Azure:Sources.");
    }

    private static readonly string[] Severities = ["High", "Medium", "Low", "Informational"];

    private static List<string> Names(IEnumerable<string> hosts) =>
        hosts.Select(h => h.Trim().Trim('[', ']').ToLowerInvariant()).Where(h => h.Length > 0).Distinct(StringComparer.Ordinal).ToList();
}
