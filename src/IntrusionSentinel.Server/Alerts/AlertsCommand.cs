using IntrusionSentinel.Core.Alerts;

namespace IntrusionSentinel.Server.Alerts;

/// <summary>
/// <c>… alerts test [--env-file &lt;file&gt;]</c>: sends one test message to every channel that is on, with the
/// configuration the service uses (<see cref="DefaultEnvFile"/>, the <c>Alerts__*</c> lines <c>xrc-alerts</c> writes),
/// and says the outcome of each. Used by <c>sudo xrc-alerts test</c>: the service exposes nothing to send one. Never
/// prints a secret. <c>… alerts check-teams</c> reads a workflow's address on the input and says whether it is one. Exit 0 sent, 1 not
/// sent (or not configured), 2 usage. Also <c>… alerts chat-id</c> (<see cref="ChatId"/>), for <c>xrc-alerts telegram</c>.
/// </summary>
public static class AlertsCommand
{
    public const string DefaultEnvFile = "/etc/intrusion-sentinel/alerts.env";
    private const string Usage = "uso: alerts test [--env-file <file>] | alerts chat-id --since <secondi unix> --code <codice>";

    public static int Run(string[] args, TextWriter output) =>
        args is ["chat-id", ..] ? ChatId(args[1..], Console.In, output, Console.Error)
        : args is ["check-teams"] ? CheckTeams(Console.In, output)
        : Run(args, output, o => AlertChannels.From(o));

    /// <summary>
    /// <c>… alerts check-teams</c>: the address on the input (never on the command line, where other users could read
    /// it). Exit 0 when it is a Teams workflow's, 1 with the reason when it is not. The reason never repeats it.
    /// </summary>
    internal static int CheckTeams(TextReader input, TextWriter output)
    {
        if (Core.Perimeter.TeamsMessage.IsWorkflowAddress(input.ReadLine(), out var reason)) return 0;
        output.WriteLine(reason);
        return 1;
    }

    /// <summary>
    /// <c>… alerts chat-id --since &lt;unix seconds&gt; --code &lt;code&gt;</c>: reads a <c>getUpdates</c> answer of the
    /// Bot API on the input and prints the private chat that sent exactly <c>code</c> (the one-time code xrc-alerts
    /// shows at the terminal) at or after that time, the latest one, as <c>id TAB name TAB @username</c> (cleaned: it is
    /// whatever that person called themselves). Exit 0 found, 1 none, 2 usage. Anyone can write to a bot: the code is
    /// what ties the chat to the person at the terminal, who then confirms the name.
    /// </summary>
    internal static int ChatId(string[] args, TextReader input, TextWriter output, TextWriter error)
    {
        if (args is not ["--since", var sinceText, "--code", var code] || code.Length < 8 || !long.TryParse(sinceText, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out var since))
        {
            error.WriteLine("uso: alerts chat-id --since <secondi unix> --code <codice>");
            return 2;
        }
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(input.ReadToEnd());
            if (!doc.RootElement.TryGetProperty("result", out var result) || result.ValueKind != System.Text.Json.JsonValueKind.Array) return 1;
            (long Update, long Chat, string Name, string User)? best = null;
            foreach (var u in result.EnumerateArray())
            {
                if (!u.TryGetProperty("update_id", out var uid) || !uid.TryGetInt64(out var update)) continue;
                if (!u.TryGetProperty("message", out var m) || m.ValueKind != System.Text.Json.JsonValueKind.Object) continue;
                if (!m.TryGetProperty("date", out var d) || !d.TryGetInt64(out var date) || date < since) continue;
                if (!m.TryGetProperty("chat", out var chat) || !chat.TryGetProperty("type", out var type) || type.GetString() != "private") continue;
                if (!chat.TryGetProperty("id", out var cid) || !cid.TryGetInt64(out var id)) continue;
                // Only the code shown at the terminal, exactly: anyone can write to a bot.
                if (!m.TryGetProperty("text", out var text) || text.ValueKind != System.Text.Json.JsonValueKind.String || text.GetString()?.Trim() != code) continue;
                var name = string.Join(" ", new[] { "first_name", "last_name" }
                    .Select(k => chat.TryGetProperty(k, out var v) && v.ValueKind == System.Text.Json.JsonValueKind.String ? v.GetString() : null)
                    .OfType<string>());
                var user = chat.TryGetProperty("username", out var un) && un.ValueKind == System.Text.Json.JsonValueKind.String ? "@" + un.GetString() : "";
                if (best is null || update > best.Value.Update) best = (update, id, name, user);
            }
            if (best is not { } b) return 1;
            var clean = Core.Parsing.UntrustedText.Clean(b.Name, 60) ?? "";
            var handle = Core.Parsing.UntrustedText.Clean(b.User, 40)?.Replace(" ", "") ?? "";
            output.WriteLine($"{b.Chat.ToString(System.Globalization.CultureInfo.InvariantCulture)}\t{(clean.Length > 0 ? clean : "?")}\t{handle}");
            return 0;
        }
        catch (System.Text.Json.JsonException)
        {
            error.WriteLine("la risposta di Telegram non è JSON");
            return 1;
        }
    }

    /// <summary>Whether the file of the mode says that it is on, as systemd would read it (quotes and capitals allowed).</summary>
    public static bool AzureOnly(string perimeterFile)
    {
        try
        {
            return File.Exists(perimeterFile) && File.ReadLines(perimeterFile).Select(l => l.Trim()).Any(l =>
                l.StartsWith("Perimeter__AzureOnly=", StringComparison.Ordinal) &&
                string.Equals(l["Perimeter__AzureOnly=".Length..].Trim().Trim('"', '\''), "true", StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    internal static int Run(string[] args, TextWriter output, Func<AlertOptions, AlertChannels> channelsFor, bool? azureOnly = null)
    {
        if (args is not ["test", .. var rest]) { output.WriteLine(Usage); return 2; }
        var file = DefaultEnvFile;
        if (rest is ["--env-file", var f]) file = f;
        else if (rest.Length != 0) { output.WriteLine(Usage); return 2; }

        AlertOptions options;
        try { options = Read(File.ReadAllLines(file)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            output.WriteLine($"{file} non si legge ({ex.GetType().Name}): configura gli avvisi con sudo xrc-alerts telegram, o sudo xrc-alerts teams");
            return 1;
        }
        // The Azure-only mode: the service ignores Telegram, so the test must not send there either, or a person would
        // believe that Telegram warns them.
        if (azureOnly ?? AzureOnly(Cloud.AzureCommand.PerimeterEnvFile))
        {
            if (options.TelegramOn) output.WriteLine("Telegram: non usato nella modalità solo-Azure (azure-only mode): il suo token è ignorato. Nessun messaggio inviato a Telegram.");
            options.Telegram = new TelegramOptions();
            if (!options.Enabled)
            {
                output.WriteLine("Avvisi SPENTI: nella modalità solo-Azure serve Teams (sudo xrc-alerts teams). Nessuno viene avvisato.");
                return 1;
            }
        }
        if (!options.Enabled)
        {
            output.WriteLine($"Avvisi non configurati in {file}: sudo xrc-alerts telegram, o sudo xrc-alerts teams");
            return 1;
        }

        var message = AlertPlanner.Test(options.Lang, Environment.MachineName, options.PageUrl);
        // Each channel says its own outcome: with two, one that works must not hide the other that does not.
        var outcomes = channelsFor(options).SendEachAsync(message.Text, CancellationToken.None).GetAwaiter().GetResult();
        foreach (var (name, result) in outcomes)
            output.WriteLine(result.Ok
                ? $"Messaggio di prova inviato: controlla {Label(name)}."
                : $"Messaggio di prova NON inviato a {Label(name)}: " + options.Scrub(result.Error ?? "nessun motivo"));
        return outcomes.Count > 0 && outcomes.All(o => o.Result.Ok) ? 0 : 1;
    }

    /// <summary>The <c>Alerts__…</c> lines of an environment file, as the service would bind them.</summary>
    public static AlertOptions Read(IEnumerable<string> lines)
    {
        var o = new AlertOptions();
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            var eq = line.IndexOf('=');
            if (eq <= 0) continue;
            var key = line[..eq].Trim();
            var value = line[(eq + 1)..].Trim();
            if (value.Length >= 2 && value[0] == value[^1] && value[0] is '"' or '\'') value = value[1..^1];
            switch (key)
            {
                case "Alerts__Telegram__BotToken": o.Telegram.BotToken = value; break;
                case "Alerts__Telegram__ChatId": o.Telegram.ChatId = value; break;
                case "Alerts__Teams__WorkflowUrl": o.Teams.WorkflowUrl = value; break;
                case "Alerts__Language": o.Language = value; break;
                case "Alerts__PageUrl": o.PageUrl = value; break;
            }
        }
        return o;
    }

    private static string Label(string channel) => channel == "teams" ? "Teams" : "Telegram";
}
