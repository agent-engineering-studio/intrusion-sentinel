namespace IntrusionSentinel.Server.Alerts;

/// <summary>
/// Sends an alert to every channel that is on. The alert counts as sent when at least one channel took it: the callers
/// try again a message that was not sent, and trying again would repeat it in the channel that did take it.
/// <para>
/// So a channel that keeps refusing would lose its alerts without a word. When a channel starts to refuse while another
/// takes the alerts, this is told once for the whole streak: to <c>onRefused</c>, for the log, and with one short notice
/// through the channels that work, so that a person learns that the other is silent. The streak ends when the channel
/// takes a message again. One channel that fails, or throws, never stops the others.
/// </para>
/// </summary>
public sealed class AlertChannels(IReadOnlyList<(string Name, IAlertSender Sender)> channels, Action<string, string>? onRefused = null) : IAlertSender
{
    private readonly HashSet<string> _refusing = [];
    private readonly Lock _gate = new();

    public IReadOnlyList<string> Names { get; } = [.. channels.Select(c => c.Name)];

    public async Task<AlertSendResult> SendAsync(string text, CancellationToken ct)
    {
        if (channels.Count == 0) return new(false, "no alert channel is configured");
        var outcomes = await SendEachAsync(text, ct);
        var refused = outcomes.Where(o => !o.Result.Ok).ToList();
        var ok = refused.Count < outcomes.Count;
        // Nobody took it: the caller logs it and tries again, and no channel is singled out.
        if (!ok) return new(false, Errors(refused));

        var started = new List<string>();
        lock (_gate)
        {
            foreach (var o in outcomes)
            {
                if (o.Result.Ok) _refusing.Remove(o.Name);
                else if (_refusing.Add(o.Name)) started.Add(o.Name);
            }
        }
        foreach (var name in started) onRefused?.Invoke(name, refused.First(o => o.Name == name).Result.Error ?? "no reason");
        if (started.Count > 0)
        {
            // Through the channels that just took the alert. A fixed text: nothing of the error, which a person reads in the log.
            var working = channels.Where(c => outcomes.Any(o => o.Name == c.Name && o.Result.Ok)).ToList();
            await Task.WhenAll(working.Select(c => One(c.Name, c.Sender, Notice(started), ct)));
        }
        return new(true, refused.Count == 0 ? null : Errors(refused));
    }

    /// <summary>The outcome of each channel, one by one: for the test message, which says each.</summary>
    public async Task<IReadOnlyList<(string Name, AlertSendResult Result)>> SendEachAsync(string text, CancellationToken ct) =>
        await Task.WhenAll(channels.Select(c => One(c.Name, c.Sender, text, ct)));

    /// <summary>What a working channel says when another starts to refuse. Both languages: it is said once.</summary>
    public static string Notice(IReadOnlyList<string> silent)
    {
        var names = string.Join(", ", silent.Select(Label));
        return $"⚠ {names}: gli avvisi non arrivano più su questo canale, solo qui. Controlla con: sudo xrc-alerts test\n"
             + $"⚠ {names}: the alerts no longer reach this channel, only here. Check with: sudo xrc-alerts test";
    }

    public static string Label(string channel) => channel == "teams" ? "Teams" : channel == "telegram" ? "Telegram" : channel;

    private static string Errors(IEnumerable<(string Name, AlertSendResult Result)> refused) =>
        string.Join("; ", refused.Select(o => $"{o.Name}: {o.Result.Error ?? "no reason"}"));

    private static async Task<(string Name, AlertSendResult Result)> One(string name, IAlertSender sender, string text, CancellationToken ct)
    {
        try { return (name, await sender.SendAsync(text, ct)); }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            // A sender returns its failures; one that throws is a bug, and its message may hold a secret: only the type.
            return (name, new AlertSendResult(false, ex.GetType().Name));
        }
    }

    /// <summary>
    /// The channels that are on in <paramref name="options"/>, each with its own HTTP client. <paramref name="handler"/>
    /// is for the tests only: the real clients follow no redirect, which a handler given here would have to do itself.
    /// </summary>
    public static AlertChannels From(AlertOptions options, Func<HttpMessageHandler?>? handler = null, Action<string, string>? onRefused = null,
        Perimeter.PerimeterOptions? perimeter = null)
    {
        // The real clients are built on the perimeter's handler: in the Azure-only mode a host that is not Microsoft's is refused.
        if (handler is null && perimeter is not null) handler = () => Perimeter.PerimeterHandler.Over(perimeter);
        var list = new List<(string, IAlertSender)>();
        if (options.TelegramOn)
        {
            var inner = handler?.Invoke();
            var client = inner is null ? new HttpClient(new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5) }) : new HttpClient(inner);
            TelegramAlertSender.Configure(client);
            list.Add(("telegram", new TelegramAlertSender(client, options)));
        }
        if (options.TeamsOn) list.Add(("teams", new TeamsAlertSender(TeamsAlertSender.NewClient(handler?.Invoke()), options)));
        return new AlertChannels(list, onRefused);
    }
}
