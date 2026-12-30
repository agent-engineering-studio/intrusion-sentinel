using IntrusionSentinel.Core.Page;
using IntrusionSentinel.Core.Perimeter;

namespace IntrusionSentinel.Server.Perimeter;

/// <summary>
/// The Azure-only mode (section <c>Perimeter</c>; written by <c>sudo xrc-perimeter</c> in
/// <c>/etc/intrusion-sentinel/perimeter.env</c>, which every unit of the toolkit reads). With <see cref="AzureOnly"/> on,
/// nothing the toolkit sends leaves Microsoft's services: the outside services are not called even when a key of theirs
/// is set, and the places and the dossier come from the customer's own workspace and from Microsoft's intelligence. Off
/// unless a person turns it on.
/// </summary>
public sealed class PerimeterOptions
{
    public const string SectionName = "Perimeter";

    public bool AzureOnly { get; set; }

    /// <summary>The Log Analytics workspace the places of the addresses are asked to.</summary>
    public string? WorkspaceId { get; set; }

    /// <summary>The identity that asks, when the machine has more than one; empty for the system-assigned one.</summary>
    public string? ManagedIdentityClientId { get; set; }

    /// <summary>The places can be asked: the mode is on and a workspace is named.</summary>
    public bool PlacesOn => AzureOnly && !string.IsNullOrWhiteSpace(WorkspaceId);

    public string Describe() => AzureOnly
        ? $"azure-only: on. Refused: {string.Join(", ", OutsidePolicy.Refused(true))}"
        : "azure-only: off";

    public void Validate()
    {
        if (!string.IsNullOrWhiteSpace(WorkspaceId) && !MachineRole.IsGuid(WorkspaceId.Trim()))
            throw new InvalidOperationException("Perimeter:WorkspaceId is not the id of a workspace. Set it again with sudo xrc-perimeter on.");
        if (!string.IsNullOrWhiteSpace(ManagedIdentityClientId) && !MachineRole.IsGuid(ManagedIdentityClientId.Trim()))
            throw new InvalidOperationException("Perimeter:ManagedIdentityClientId is not the client id of an identity. Set it again with sudo xrc-perimeter on.");
    }
}

/// <summary>A call that the Azure-only mode did not let out. The message names the host, never the rest of the address.</summary>
public sealed class PerimeterException(string host)
    : HttpRequestException($"{OutsidePolicy.Mode}: no call to {host}, which is not one of Microsoft's services");

/// <summary>
/// The second guard of the Azure-only mode, on every HTTP client of the server that could be given an address outside
/// Microsoft's services (the alerts, the dossier, the abuse report, the server's place): with the mode on, a request to
/// a host that is not Microsoft's is refused before anything is sent, whoever asked for it. The clients that only ever
/// ask one fixed Microsoft address (the workspace, Azure Resource Manager, the sign-in) are not built on it. The callers check the mode
/// themselves and say why they did not call; this holds when one of them is forgotten. With the mode off it lets
/// everything through. A client behind it follows no redirect in the mode: a redirect would be a second request that
/// this handler does not see.
/// </summary>
public sealed class PerimeterHandler(PerimeterOptions options, HttpMessageHandler inner) : DelegatingHandler(inner)
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        if (options.AzureOnly && !OutsidePolicy.IsMicrosoft(request.RequestUri))
            throw new PerimeterException(request.RequestUri is { IsAbsoluteUri: true } uri ? uri.Host : "an address that is not complete");
        return base.SendAsync(request, ct);
    }

    /// <summary>The handler every outgoing client of the server is built on.</summary>
    /// <summary><paramref name="proxy"/> false: for the machine's own metadata, which is never asked through a proxy.</summary>
    public static HttpMessageHandler Over(PerimeterOptions options, bool redirects = false, bool proxy = true) =>
        new PerimeterHandler(options, new SocketsHttpHandler
        {
            UseProxy = proxy,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            AllowAutoRedirect = redirects && !options.AzureOnly,
            MaxAutomaticRedirections = 3,
        });
}
