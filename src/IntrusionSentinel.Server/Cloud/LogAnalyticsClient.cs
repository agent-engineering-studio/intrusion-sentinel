using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;
using Azure.Core;
using Azure.Identity;
using IntrusionSentinel.Core.Cloud;
using IntrusionSentinel.Core.Parsing;

namespace IntrusionSentinel.Server.Cloud;

/// <summary>Why a query failed, in words that can be shown: never a token, a tenant or a request.</summary>
public sealed class LogAnalyticsException(string message) : Exception(message);

public interface ILogAnalytics
{
    Task<CloudTable> QueryAsync(CloudQuery query, CancellationToken ct);
}

/// <summary>
/// The Azure Monitor query API: one POST per question, to one fixed address. It only reads: a KQL query cannot change data, and the
/// identity needs only a data reader role. The token goes to <see cref="BaseAddress"/> and nowhere else: redirects are not followed.
/// </summary>
public sealed class LogAnalyticsClient(HttpClient http, TokenCredential credential, AzureOptions options) : ILogAnalytics
{
    public const string BaseAddress = "https://api.loganalytics.azure.com";

    /// <summary>Whom the token is for: the same API by its older name. A tenant may not know the new one (AADSTS500011).</summary>
    public const string Audience = "https://api.loganalytics.io";
    private static readonly string[] Scopes = [Audience + "/.default"];
    private const int ServerSeconds = 60;

    public static HttpClient CreateHttp() => new(new SocketsHttpHandler { AllowAutoRedirect = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5) })
    {
        Timeout = TimeSpan.FromSeconds(ServerSeconds + 15),
        MaxResponseContentBufferSize = 16 * 1024 * 1024,
    };

    /// <summary>Exactly the credential the settings name: never the first that happens to work, which could be a developer's.</summary>
    public static TokenCredential CreateCredential(AzureOptions o) => o.Credential switch
    {
        AzureOptions.EnvironmentCredential => new EnvironmentCredential(),
        AzureOptions.AzureCli => new AzureCliCredential(),
        _ => new ManagedIdentityCredential(string.IsNullOrWhiteSpace(o.ManagedIdentityClientId)
            ? ManagedIdentityId.SystemAssigned
            : ManagedIdentityId.FromUserAssignedClientId(o.ManagedIdentityClientId.Trim())),
    };

    public async Task<CloudTable> QueryAsync(CloudQuery query, CancellationToken ct)
    {
        AccessToken token;
        try { token = await credential.GetTokenAsync(new TokenRequestContext(Scopes), ct); }
        // The library's message can hold tenant ids and addresses: only its kind and Entra's error code are said.
        catch (AuthenticationFailedException ex)
        {
            var code = Regex.Match(ex.Message, @"\bAADSTS[0-9]{1,10}\b").Value;
            throw new LogAnalyticsException($"no token from Microsoft Entra ({options.Credential}, {(code.Length > 0 ? code : ex.GetType().Name)})");
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, $"{BaseAddress}/v1/workspaces/{Guid.Parse(options.WorkspaceId!):D}/query")
        {
            Content = JsonContent.Create(new { query = query.Text, timespan = $"P{query.Days}D" }),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Token);
        request.Headers.TryAddWithoutValidation("Prefer", $"wait={ServerSeconds}");
        try
        {
            using var response = await http.SendAsync(request, ct);
            var body = await response.Content.ReadAsStringAsync(ct);
            return response.IsSuccessStatusCode ? CloudTable.Parse(body) : throw new LogAnalyticsException(Reason(response.StatusCode, body));
        }
        catch (CloudAnswerException ex) { throw new LogAnalyticsException(ex.Message); }
        catch (HttpRequestException ex) { throw new LogAnalyticsException($"the query API cannot be reached ({ex.HttpRequestError})"); }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested) { throw new LogAnalyticsException("the query API did not answer in time"); }
    }

    private static string Reason(HttpStatusCode status, string body)
    {
        var said = Deepest(body);
        return status switch
        {
            HttpStatusCode.Unauthorized => "HTTP 401: the token was refused",
            HttpStatusCode.Forbidden => "HTTP 403: the identity has no permission on the workspace (role Log Analytics Data Reader; a new role takes some minutes)",
            HttpStatusCode.NotFound => "HTTP 404: no such workspace (check Azure:WorkspaceId)",
            HttpStatusCode.TooManyRequests => "HTTP 429: too many queries",
            _ => $"HTTP {(int)status}{(said is null ? "" : ": " + said)}",
        };
    }

    // Azure nests the useful message ("Failed to resolve table…") in innererror.
    private static string? Deepest(string body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("error", out var e)) return null;
            string? message = null;
            for (var depth = 0; depth < 10 && e.ValueKind == JsonValueKind.Object; depth++)
            {
                if (e.TryGetProperty("message", out var m) && m.ValueKind == JsonValueKind.String) message = m.GetString();
                if (!e.TryGetProperty("innererror", out var inner)) break;
                e = inner;
            }
            return UntrustedText.Clean(message, 200);
        }
        catch (JsonException) { return null; }
    }
}
