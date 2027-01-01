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

    /// <summary>Refused logins to one database server in an hour, above which it is reported.</summary>
    public int SqlRefusedLogins { get; set; } = 10;

    /// <summary>Requests refused (401, 403) to one place in an hour, above which it is reported, when they were on at least
    /// <see cref="RefusedPaths"/> different addresses of the application.</summary>
    public int RefusedRequests { get; set; } = 20;

    public int RefusedPaths { get; set; } = 5;

    /// <summary>Places that are yours (the office, a test): an address, or "country / city" as a signal wrote it. Their refused
    /// requests are not reported as exploring.</summary>
    public List<string> KnownPlaces { get; set; } = [];

    /// <summary>Where your own database logins come from: exact addresses, or networks no wider than /16 (IPv4) or /48 (IPv6).
    /// A login from one of them is not reported as a new origin; it stays in the report. Set with <c>azure origins add</c>.</summary>
    public List<string> KnownSqlOrigins { get; set; } = [];

    /// <summary>The Azure regions of the application, for the lines on the page's map: <c>region</c>, or <c>region:component,component</c>.
    /// Set with <c>azure regions set</c>. Everyone who sees the map sees the regions, never the components.</summary>
    public List<string> Regions { get; set; } = [];

    /// <summary>One that cannot be read is left out here; Validate stops the start on it, with its number.</summary>
    public IReadOnlyList<CloudRegion> AppRegions => Regions.Select(r => CloudRegions.TryParse(r, out var region, out _) ? region : null).OfType<CloudRegion>().ToList();

    /// <summary>Rules switched off by name, of <see cref="CloudRules.CanBeSwitchedOff"/>.</summary>
    public List<string> DisabledRules { get; set; } = [];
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
            if (!on.Contains(CloudSources.SqlAudit) || !Policy.Runs(CloudRules.RefusedSqlLogins)) off.Add(CloudRules.RefusedSqlLogins);
            if (!app || !Policy.Runs(CloudRules.ExploringRequests)) off.Add(CloudRules.ExploringRequests);
            if (!app || !Policy.Runs(CloudRules.RequestSqlInjection)) off.Add(CloudRules.RequestSqlInjection);
            return off;
        }
    }

    public IReadOnlyList<string> ActiveSources => Sources.Count == 0
        ? CloudSources.All
        : CloudSources.All.Where(s => Sources.Contains(s, StringComparer.OrdinalIgnoreCase)).ToList();

    /// <summary>The sources a person left out: not expected in this workspace, so not read and not watched there.</summary>
    public IReadOnlyList<string> SourcesOff => CloudSources.All.Except(ActiveSources, StringComparer.Ordinal).ToList();

    public CloudPolicy Policy => new(Names(ApprovedHosts), Names(ApprovedDatabases), ChangeOperations.Select(o => o.Trim()).Where(o => o.Length > 0).ToList(),
        Math.Max(1, ChangesPerHour), DefenderSeverities.Count == 0 ? ["High"] : DefenderSeverities.Select(s => s.Trim()).ToList(), Math.Max(1, WafBlockedRequests), SqlKnownUntil)
    {
        SqlRefusedLogins = Math.Max(1, SqlRefusedLogins),
        RefusedRequests = Math.Max(1, RefusedRequests),
        RefusedPaths = Math.Max(1, RefusedPaths),
        // As a signal writes a place, and also as a message does, with its dots in brackets.
        KnownPlaces = KnownPlaces.Select(p => string.Join(' ', p.Replace("[.]", ".", StringComparison.Ordinal).Split(' ', StringSplitOptions.RemoveEmptyEntries)).ToLowerInvariant()).Where(p => p.Length > 0).Distinct(StringComparer.Ordinal).ToList(),
        SwitchedOff = DisabledRules.Select(r => r.Trim()).Where(r => r.Length > 0).ToList(),
        // One that cannot be read approves nothing here; Validate stops the start on it, with its number.
        KnownSqlOrigins = KnownSqlOrigins.Select(o => SqlOrigins.TryParse(o, out var origin, out _) ? origin : null).OfType<SqlOrigin>()
            .GroupBy(o => o.Text, StringComparer.Ordinal).Select(g => g.First()).ToList(),
    };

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
        if (DisabledRules.FirstOrDefault(r => r.Trim().Length > 0 && !CloudRules.CanBeSwitchedOff.Contains(r.Trim(), StringComparer.Ordinal)) is { } rule)
            throw new InvalidOperationException($"Azure:DisabledRules: '{rule}' is not one of {string.Join(", ", CloudRules.CanBeSwitchedOff)}. The other rules stop with their source (Azure:Sources) or their list.");
        foreach (var host in ApprovedHosts.Concat(ApprovedDatabases))
            if (Uri.CheckHostName(host.Trim().Trim('[', ']')) == UriHostNameType.Unknown || host.Contains('*'))
                throw new InvalidOperationException($"Azure:ApprovedHosts / ApprovedDatabases: '{host}' is not an exact host name. No wildcard, scheme, port or path: a pattern would also approve an attacker's resource in Azure.");
        // The value is not repeated: it is what a person typed, and the number finds it in the file.
        for (var i = 0; i < KnownSqlOrigins.Count; i++)
            if (KnownSqlOrigins[i].Trim().Length > 0 && !SqlOrigins.TryParse(KnownSqlOrigins[i], out _, out var problem))
                throw new InvalidOperationException($"Azure:KnownSqlOrigins:{i}: {problem}.");
        for (var i = 0; i < Regions.Count; i++)
            if (Regions[i].Trim().Length > 0 && !CloudRegions.TryParse(Regions[i], out _, out var problem))
                throw new InvalidOperationException($"Azure:Regions:{i}: {problem}.");
        if (CloudRegions.Problem(AppRegions) is { } wrong) throw new InvalidOperationException($"Azure:Regions: {wrong}.");
        if (!forCheck && ActiveSources.Contains(CloudSources.AppInsights) && Policy.ApprovedHosts.Count == 0)
            throw new InvalidOperationException("Azure:ApprovedHosts is empty: every call would be an alert. Run 'azure check' to see the hosts the application calls, or leave app-insights out of Azure:Sources.");
    }

    private static readonly string[] Severities = ["High", "Medium", "Low", "Informational"];

    private static List<string> Names(IEnumerable<string> hosts) =>
        hosts.Select(h => h.Trim().Trim('[', ']').ToLowerInvariant()).Where(h => h.Length > 0).Distinct(StringComparer.Ordinal).ToList();
}
