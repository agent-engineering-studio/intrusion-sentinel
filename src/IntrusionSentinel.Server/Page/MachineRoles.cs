using System.Collections.Concurrent;
using System.Net.Http.Headers;
using Azure.Core;
using Azure.Identity;
using IntrusionSentinel.Core.Page;

namespace IntrusionSentinel.Server.Page;

/// <summary>Whether a person who signed in with Microsoft Entra ID is an administrator of the page.</summary>
public interface IMachineRoles
{
    /// <summary><paramref name="fresh"/>: ask Azure now, whatever is remembered (at the sign-in).</summary>
    Task<bool> IsAdministratorAsync(string objectId, bool fresh, CancellationToken ct);
}

/// <summary>
/// Asks Azure Resource Manager, with the machine's own identity, whether a person holds on this machine the role that
/// lets them sign in to it as administrator (<see cref="MachineRole"/>). Only reads; changes nothing in Azure. An answer is
/// kept for <see cref="PageEntraOptions.RoleCheck"/>, so a role taken away stops counting within that time. No answer
/// (Azure refuses, does not reply, says something unexpected) is "not an administrator", kept one minute: a missing
/// answer is never a yes.
/// </summary>
public sealed class MachineRoles(PageEntraOptions options, HttpClient http, Func<CancellationToken, Task<string>> token, TimeProvider clock,
    ILogger<MachineRoles> logger) : IMachineRoles
{
    private const int MaxPages = 5;
    private const int MaxPeople = 2000;
    private static readonly TimeSpan NoAnswer = TimeSpan.FromMinutes(1);
    private readonly ConcurrentDictionary<string, (bool Administrator, DateTimeOffset Until)> _known = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>A client that follows no redirect: the token goes to Azure Resource Manager and nowhere else.</summary>
    public static HttpClient CreateHttp() => new(new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(15) };

    public static Func<CancellationToken, Task<string>> IdentityToken(PageEntraOptions o)
    {
        TokenCredential credential = new ManagedIdentityCredential(string.IsNullOrWhiteSpace(o.IdentityClientId)
            ? ManagedIdentityId.SystemAssigned
            : ManagedIdentityId.FromUserAssignedClientId(o.IdentityClientId));
        return async ct => (await credential.GetTokenAsync(new TokenRequestContext([MachineRole.Scope]), ct)).Token;
    }

    public async Task<bool> IsAdministratorAsync(string objectId, bool fresh, CancellationToken ct)
    {
        if (!MachineRole.IsGuid(objectId)) return false;
        var now = clock.GetUtcNow();
        if (!fresh && _known.TryGetValue(objectId, out var known) && known.Until > now) return known.Administrator;

        bool administrator;
        TimeSpan keep;
        try
        {
            administrator = await AskAsync(objectId, ct);
            keep = options.RoleCheck;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            // The reason, never the token. The person is a viewer until Azure answers.
            logger.LogWarning("Page: the role of {Account} on the machine could not be read ({Reason}): treated as a viewer", objectId, Reason(ex));
            administrator = false;
            keep = NoAnswer;
        }
        if (_known.Count >= MaxPeople) foreach (var old in _known.Where(e => e.Value.Until <= now).Select(e => e.Key).ToList()) _known.TryRemove(old, out _);
        if (_known.Count < MaxPeople) _known[objectId] = (administrator, now + keep);
        return administrator;
    }

    private async Task<bool> AskAsync(string objectId, CancellationToken ct)
    {
        var bearer = await token(ct);
        Uri? address = MachineRole.Request(options.MachineId, objectId);
        for (var page = 0; address is not null && page < MaxPages; page++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, address);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            using var response = await http.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode) throw new InvalidOperationException($"Azure answered {(int)response.StatusCode}");
            var answer = MachineRole.Read(await response.Content.ReadAsStringAsync(ct), options.MachineId);
            if (answer.Administrator) return true;
            address = answer.Next;
        }
        return false;
    }

    internal static string Reason(Exception ex) => ex switch
    {
        InvalidOperationException or FormatException => ex.Message,
        AuthenticationFailedException => "no token for the machine's identity",
        _ => ex.GetType().Name,
    };
}
