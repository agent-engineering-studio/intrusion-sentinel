using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Azure.Core;
using Azure.Identity;
using IntrusionSentinel.Core.Investigation;
using IntrusionSentinel.Core.Perimeter;

namespace IntrusionSentinel.Server.Perimeter;

/// <summary>What Microsoft's intelligence gave for one address, and a note for each part it did not give.</summary>
/// <param name="KeepFor">For how long the answer may be reused: null, as long as any outside answer; zero, not at all.</param>
public sealed record MicrosoftAnswer(RegistryInfo? Registry, ReputationEntry? Reputation, IReadOnlyList<string> Notes, TimeSpan? KeepFor = null);

public interface IMicrosoftIntelligence
{
    Task<MicrosoftAnswer> AskAsync(string ip, CancellationToken ct);
}

/// <summary>
/// The registration and the reputation of an address from Microsoft Graph, with the machine's own identity, in the
/// Azure-only mode. Two readings and nothing else. The identity needs the application permission
/// <c>ThreatIntelligence.Read.All</c>, which a person gives: without it the dossier says which parts are missing and what
/// to give, and no other service is asked in their place. "Refused" and "Microsoft has no record" are told apart.
/// </summary>
public sealed class GraphIntelligence(HttpClient http, Func<CancellationToken, Task<string>> token, ILogger logger) : IMicrosoftIntelligence
{
    public static Func<CancellationToken, Task<string>> IdentityToken(PerimeterOptions o)
    {
        TokenCredential credential = new ManagedIdentityCredential(string.IsNullOrWhiteSpace(o.ManagedIdentityClientId)
            ? ManagedIdentityId.SystemAssigned
            : ManagedIdentityId.FromUserAssignedClientId(o.ManagedIdentityClientId.Trim()));
        return async ct => (await credential.GetTokenAsync(new TokenRequestContext([MicrosoftIntelligence.Scope]), ct)).Token;
    }

    public async Task<MicrosoftAnswer> AskAsync(string ip, CancellationToken ct)
    {
        string bearer;
        try { bearer = await token(ct); }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            logger.LogInformation("Microsoft Graph: no token for the machine's identity ({Error})", ex.GetType().Name);
            return new(null, null, ["registry and reputation: no token for the machine's identity (is this a machine in Azure with a managed identity?)"], Refused);
        }

        var notes = new List<string>();
        var keeps = new List<TimeSpan>();
        var reputation = await ReadAsync(MicrosoftIntelligence.ReputationAddress(ip), bearer, "reputation", notes, keeps, ct) is { } r
            ? MicrosoftIntelligence.Reputation(r, ip) : null;
        RegistryInfo? registry = null;
        if (await ReadAsync(MicrosoftIntelligence.WhoisAddress(ip), bearer, "registry", notes, keeps, ct) is { } w &&
            (registry = MicrosoftIntelligence.Whois(w)) is null)
            notes.Add("registry: Microsoft's record names no owner and no abuse address");
        // The shortest of the two parts: one that was refused or did not answer is asked again soon.
        return new(registry, reputation, notes, keeps.Count == 0 ? null : keeps.Min());
    }

    private static readonly TimeSpan Refused = TimeSpan.FromMinutes(5);

    private async Task<JsonElement?> ReadAsync(Uri address, string bearer, string part, List<string> notes, List<TimeSpan> keeps, CancellationToken ct)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, address);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(10));
            using var response = await http.SendAsync(request, cts.Token);
            switch (response.StatusCode)
            {
                case HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden:
                    keeps.Add(Refused);
                    notes.Add($"{part}: Microsoft Graph refused (give the machine's identity the permission {MicrosoftIntelligence.Permission}; it needs a Microsoft Defender XDR or Microsoft Sentinel licence)");
                    return null;
                case HttpStatusCode.NotFound:
                    notes.Add($"{part}: Microsoft has no record of this address");
                    return null;
            }
            if (!response.IsSuccessStatusCode)
            {
                keeps.Add(Refused);
                notes.Add($"{part}: Microsoft Graph answered {(int)response.StatusCode}");
                return null;
            }
            using var document = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(cts.Token), default, cts.Token);
            return document.RootElement.Clone();
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException || (ex is OperationCanceledException && !ct.IsCancellationRequested))
        {
            // The type only: the message of an HTTP error can hold the address asked.
            logger.LogInformation("Microsoft Graph ({Part}) failed: {Error}", part, ex.GetType().Name);
            keeps.Add(TimeSpan.Zero);
            notes.Add($"{part}: Microsoft Graph did not answer");
            return null;
        }
    }
}
