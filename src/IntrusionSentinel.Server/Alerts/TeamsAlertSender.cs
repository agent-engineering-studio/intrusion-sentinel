using System.Text;
using IntrusionSentinel.Core.Perimeter;

namespace IntrusionSentinel.Server.Alerts;

/// <summary>
/// Microsoft Teams, through a workflow of the Teams Workflows app: one POST of an Adaptive Card of plain text runs
/// (<see cref="TeamsMessage"/>). The workflow's address is the secret: it holds its own signature. So the address is
/// checked before every send, no redirect is followed (it would carry the message to another host), and neither the
/// address nor an exception message is ever returned as it is: every error text is scrubbed first.
/// </summary>
public sealed class TeamsAlertSender(HttpClient http, AlertOptions options) : IAlertSender
{
    /// <summary>
    /// Its own client, not the factory's: the factory's logging handlers write the request URL, which is the secret.
    /// </summary>
    public static HttpClient NewClient(HttpMessageHandler? inner = null) =>
        new(inner ?? new SocketsHttpHandler { AllowAutoRedirect = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5) })
        {
            Timeout = TimeSpan.FromSeconds(15),
        };

    public async Task<AlertSendResult> SendAsync(string text, CancellationToken ct)
    {
        var address = options.Teams.WorkflowUrl?.Trim();
        if (string.IsNullOrEmpty(address)) return new(false, "Teams is not configured");
        if (!TeamsMessage.IsWorkflowAddress(address, out var reason)) return new(false, "Teams: " + reason);
        try
        {
            using var content = new StringContent(TeamsMessage.Card(text), Encoding.UTF8, "application/json");
            using var response = await http.PostAsync(new Uri(address), content, ct);
            if (response.IsSuccessStatusCode) return new(true);
            // The body is not read: a workflow's error page may repeat the address, and says nothing a person can use.
            var status = (int)response.StatusCode;
            var hint = status switch
            {
                >= 300 and < 400 => " (a redirect, not followed)",
                401 or 403 => " (the workflow refuses: was its address replaced?)",
                404 or 410 => " (the workflow no longer exists: make it again in Teams)",
                429 => " (too many messages: Teams asks to wait)",
                _ => "",
            };
            return new(false, $"HTTP {status}{hint}");
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return new(false, TeamsMessage.Scrub($"{ex.GetType().Name}: {ex.Message}", address));
        }
    }
}
