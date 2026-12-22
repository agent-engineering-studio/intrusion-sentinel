using System.Security.Claims;
using IntrusionSentinel.Core.Analysis;
using IntrusionSentinel.Core.Geo;
using IntrusionSentinel.Core.Queries;
using IntrusionSentinel.Core.Sources;
using IntrusionSentinel.Server.Authentication;
using IntrusionSentinel.Server.Collector;

namespace IntrusionSentinel.Server.Sources;

/// <summary>Builds the queries of one call: the source of the caller's tenant and host, the shared geography, policy and
/// trusted sources. The toolkit's install records are the local host's: a collector's hosts have none here.</summary>
public sealed class QueryScope(ISourceResolver resolver, IGeoLocator geo, IntrusionPolicy policy, TrustedNetworks? trusted = null,
    IToolkitRecords? records = null)
{
    /// <summary>Null when the host is not one of the tenant's: the caller answers with the hosts it has.</summary>
    public async Task<IntrusionQueries?> OpenAsync(ClaimsPrincipal user, string? host, DateTimeOffset now, CancellationToken ct)
    {
        var source = await resolver.ResolveAsync(Tenant(user), host, now, ct);
        return source is null ? null : new IntrusionQueries(source, geo, policy, trusted, records);
    }

    public IReadOnlyList<string> HostNames(ClaimsPrincipal user) => resolver.HostNames(Tenant(user));

    public static string Tenant(ClaimsPrincipal user) => user.FindFirst(KeyClaims.Tenant)?.Value ?? TenantNames.Default;
}
