namespace IntrusionSentinel.Server.Alerts;

/// <summary>
/// <c>Alerts</c>: messages on the phone when something dangerous appears. Off until a channel is set: Telegram
/// (<c>Telegram:BotToken</c> and <c>Telegram:ChatId</c>, by <c>sudo xrc-alerts telegram</c>) or Microsoft Teams
/// (<c>Teams:WorkflowUrl</c>, by <c>sudo xrc-alerts teams</c>), in /etc/intrusion-sentinel/alerts.env, readable by root
/// and the service only. With both set, every alert goes to both. <c>Language</c> it|en; <c>IntervalSeconds</c> how often the last 24 hours
/// are read again (at least 15); <c>MaxPerHour</c> the most messages in an hour, then one "… and N more";
/// <c>PageUrl</c> the monitoring page's address, added to each message when set; <c>StatePath</c> where what was
/// already said is kept (default: the service's StateDirectory, alerts-state.json).
/// </summary>
public sealed class AlertOptions
{
    public const string SectionName = "Alerts";

    public TelegramOptions Telegram { get; set; } = new();
    public TeamsOptions Teams { get; set; } = new();
    public string Language { get; set; } = "it";
    public int IntervalSeconds { get; set; } = 60;
    public int MaxPerHour { get; set; } = 10;
    public string? PageUrl { get; set; }
    public string? StatePath { get; set; }

    public bool TelegramOn => !string.IsNullOrWhiteSpace(Telegram.BotToken) && !string.IsNullOrWhiteSpace(Telegram.ChatId);

    /// <summary>Set, and an address of a Teams workflow: any other address is never called.</summary>
    public bool TeamsOn => Core.Perimeter.TeamsMessage.IsWorkflowAddress(Teams.WorkflowUrl, out _);

    /// <summary>At least one channel is on.</summary>
    public bool Enabled => TelegramOn || TeamsOn;

    /// <summary>The channels that are on, for the logs: never a secret.</summary>
    public IReadOnlyList<string> Channels => [.. new[] { TelegramOn ? "telegram" : null, TeamsOn ? "teams" : null }.OfType<string>()];

    /// <summary>"on (teams)", "on (telegram, teams)", or why nobody will be warned.</summary>
    public string Describe() => Enabled
        ? $"on ({string.Join(", ", Channels)})"
        : "OFF (no channel configured: nobody will be warned; sudo xrc-alerts telegram, or sudo xrc-alerts teams)";

    /// <summary>The text without the secrets of any channel: the bot's token and the workflow's address.</summary>
    public string Scrub(string text) => Core.Perimeter.TeamsMessage.Scrub(TelegramAlertSender.Scrub(text, Telegram.BotToken), Teams.WorkflowUrl);

    public TimeSpan Interval => TimeSpan.FromSeconds(Math.Max(15, IntervalSeconds));

    public int Cap => Math.Clamp(MaxPerHour, 1, 100);

    public string Lang => string.Equals(Language?.Trim(), "en", StringComparison.OrdinalIgnoreCase) ? "en" : "it";

    /// <summary>
    /// Takes the alerts' settings (the bot token among them, which systemd puts in the service's environment) out of
    /// the environment a child process would inherit: dpkg-query, systemctl and the rest never see the token.
    /// </summary>
    public static void ScrubChildEnvironment(System.Diagnostics.ProcessStartInfo start)
    {
        foreach (var key in start.Environment.Keys.Where(k => k.StartsWith(SectionName + "__", StringComparison.OrdinalIgnoreCase)
                                                             || k.StartsWith(SectionName + ":", StringComparison.OrdinalIgnoreCase)).ToList())
            start.Environment.Remove(key);
    }
}

public sealed class TeamsOptions
{
    /// <summary>Secret: the address holds its own signature. Never logged, never printed, never on a command line.</summary>
    public string? WorkflowUrl { get; set; }
}

public sealed class TelegramOptions
{
    /// <summary>Secret: never logged, never in a URL that is logged, never on a command line.</summary>
    public string? BotToken { get; set; }
    public string? ChatId { get; set; }
}
