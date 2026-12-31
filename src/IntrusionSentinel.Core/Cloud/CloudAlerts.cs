using System.Globalization;
using IntrusionSentinel.Core.Parsing;

namespace IntrusionSentinel.Core.Cloud;

/// <summary>One message, and the keys it says. <c>Lane</c>: the rule and its severity, which has its own pace.</summary>
public sealed record CloudMessage(string Lane, IReadOnlyList<string> Keys, string Text);

/// <summary>
/// Which messages the state calls for. Each rule and severity has its own pace, one message every <see cref="Pace"/> that
/// lists what is new, the longest waiting first (for a database login from a new origin, the account with the most new
/// addresses first), so a flood of one cannot hold back another. A message stays under <see cref="MaxText"/> characters and a
/// line under <see cref="MaxLine"/>: a channel refuses a longer one, and a refused message would be tried again for ever. What does not fit goes in the next
/// message. The same signal is said again only after <see cref="Repeat"/>, if it is still going on. No two lines of a message
/// are alike: signals that would read the same are one line, which says how many they are. A database login from a new origin
/// is one line for each account, with its addresses and servers; one from a known origin (<see cref="CloudRules.Known"/>) is
/// never said, and stays in the report.
/// Plain text; a name from the logs is cleaned and its dots and colons bracketed, so a phone never makes it a link. Pure.
/// </summary>
public static class CloudAlerts
{
    public const string SourceUnreadable = "source-unreadable";
    public const string SourceSilent = "source-silent";
    public const string SourceIncomplete = "source-incomplete";

    public static readonly TimeSpan Repeat = TimeSpan.FromHours(24);
    public static readonly TimeSpan Pace = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan UnreadableFor = TimeSpan.FromMinutes(10);

    /// <summary>A signal nobody was told about waits this long for a message, by when it was found and not by when it happened.</summary>
    public static readonly TimeSpan Wait = TimeSpan.FromDays(3);
    private static readonly TimeSpan GoingOn = TimeSpan.FromHours(2);
    public const int MaxListed = 10;

    /// <summary>The most addresses, and the most servers, one line names for an account; the rest is a number.</summary>
    public const int MaxAddresses = 5;
    public const int MaxServers = 3;

    /// <summary>The longest line, and the most text of the lines of one message. Telegram refuses more than 4096 characters.</summary>
    public const int MaxLine = 500;
    public const int MaxText = 3000;

    /// <summary>What a person runs on the machine to name an origin as the organisation's own. Said in the message.</summary>
    public const string ApproveCommand = "sudo /opt/intrusion-sentinel/IntrusionSentinel.Server azure origins add <address>";

    private static readonly IReadOnlyDictionary<string, (string It, string En)> Titles = new Dictionary<string, (string, string)>(StringComparer.Ordinal)
    {
        [CloudRules.UnapprovedHost] = ("L'applicazione chiama un host non approvato", "The application calls a host that is not approved"),
        [CloudRules.InternalAddress] = ("L'applicazione chiama un indirizzo interno", "The application calls an internal address"),
        [CloudRules.InsecureCall] = ("Chiamate senza cifratura", "Calls without encryption"),
        [CloudRules.UnapprovedDatabase] = ("Collegamento a un database non approvato", "Connection to a database that is not approved"),
        [CloudRules.ConfigurationBurst] = ("Troppe modifiche alla configurazione", "Too many configuration changes"),
        [CloudRules.DefenderAlert] = ("Avviso grave di Defender", "Serious Defender alert"),
        [CloudRules.NewSqlLogin] = ("Accesso al database da un'origine nuova", "Database login from a new origin"),
        [CloudRules.WafSqlInjection] = ("SQL injection vista dal firewall web", "SQL injection seen by the web firewall"),
        [CloudRules.RefusedSqlLogins] = ("Tentativi di accesso al database respinti", "Database logins refused"),
        [CloudRules.ExploringRequests] = ("Qualcuno esplora le funzioni protette", "Someone explores the protected functions"),
        [CloudRules.RequestSqlInjection] = ("SQL injection tentata nelle richieste", "SQL injection tried in the requests"),
        [SourceUnreadable] = ("Non riesco a leggere i log: non sto sorvegliando", "The logs cannot be read: nothing is being watched"),
        [SourceIncomplete] = ("Troppi dati per leggerli tutti: può mancare qualcosa", "Too much data to read it all: something may be missing"),
        [SourceSilent] = ("I log non arrivano più: non sto sorvegliando", "The logs stopped arriving: nothing is being watched"),
    };

    public static IReadOnlyList<CloudMessage> Plan(CloudState state, IReadOnlyList<string> sources, DateTimeOffset now, CloudLimits limits, string name, string language)
    {
        var it = language != "en";
        var due = new List<(string Rule, string Severity, string Key, string Line)>();
        foreach (var id in sources)
        {
            var s = state.Source(id);
            var status = s.Status(id, now, limits);
            if (status == CloudStatus.Unreadable && now - s.FailingSince >= UnreadableFor) due.Add((SourceUnreadable, "High", $"{SourceUnreadable}|{id}", $"{id}: {Safe(s.Error)}"));
            // Said again as soon as it stops again, not 24 hours later.
            else if (status != CloudStatus.Unreadable) state.Said.Remove($"{SourceUnreadable}|{id}");
            if (status == CloudStatus.Incomplete) due.Add((SourceIncomplete, "High", $"{SourceIncomplete}|{id}", id));
            else if (status == CloudStatus.Ok) state.Said.Remove($"{SourceIncomplete}|{id}");
            if (status == CloudStatus.Silent) due.Add((SourceSilent, "High", $"{SourceSilent}|{id}", s.LastData is { } d ? $"{id}: {(it ? "ultimo dato" : "last data")} {Time(d)}" : $"{id}: {(it ? "nessun dato da un giorno" : "no data for a day")}"));
            else if (status is CloudStatus.Ok or CloudStatus.Incomplete) state.Said.Remove($"{SourceSilent}|{id}");
        }
        due.RemoveAll(d => state.Said.TryGetValue(d.Key, out var said) && now - said < Repeat);
        var lines = due.Select(d => new Entry(d.Rule, d.Severity, [d.Key], d.Line)).ToList();

        var signals = state.Signals.Values.Where(s => Due(state, s, now)).OrderBy(s => state.Said.ContainsKey(s.Key)).ThenBy(s => s.FoundAt).ThenBy(s => s.Last).ToList();
        lines.AddRange(signals.Where(s => s.Rule != CloudRules.NewSqlLogin).Select(s => new Entry(s.Rule, s.Severity, [s.Key], Line(s, it))));
        // A database login from a new origin: one line for each account, the one with the most new addresses first.
        lines.AddRange(signals.Where(s => s.Rule == CloudRules.NewSqlLogin).GroupBy(s => (s.Severity, s.Subject))
            .Select(g => (Signals: g.ToList(), Addresses: g.Select(Address).Distinct(StringComparer.Ordinal).Count()))
            .OrderByDescending(g => g.Addresses)
            .Select(g => new Entry(CloudRules.NewSqlLogin, g.Signals[0].Severity, g.Signals.Select(s => s.Key).ToList(), AccountLine(g.Signals, it))));

        return lines
            .GroupBy(d => (d.Rule, d.Severity))
            .Where(g => !state.LastMessage.TryGetValue(Lane(g.Key), out var last) || now - last >= Pace)
            .Select(g =>
            {
                // No line twice: what reads the same is one line, and it says how many signals it stands for.
                var all = g.GroupBy(d => d.Line, StringComparer.Ordinal).Select(same =>
                {
                    var keys = same.SelectMany(d => d.Keys).Distinct(StringComparer.Ordinal).ToList();
                    var line = same.Key.Length > MaxLine ? same.Key[..MaxLine] + "…" : same.Key;
                    return (Keys: keys, Line: same.Count() == 1 ? line : $"{line} [{keys.Count} {(it ? "segnali" : "signals")}]");
                }).ToList();
                var title = Titles.TryGetValue(g.Key.Rule, out var t) ? it ? t.It : t.En : g.Key.Rule;
                // As many lines as fit: at most MaxListed, and never more text than a channel takes. What is left waits.
                var fit = 0;
                for (var length = 0; fit < all.Count && fit < MaxListed && (fit == 0 || length + all[fit].Line.Length <= MaxText); fit++) length += all[fit].Line.Length;
                var text = all.Take(fit).Select(d => "- " + d.Line).ToList();
                if (all.Count > fit) text.Add(it ? $"… e altri {all.Count - fit}, nei prossimi messaggi" : $"… and {all.Count - fit} more, in the next messages");
                if (g.Key.Rule == CloudRules.NewSqlLogin)
                    text.Add(it
                        ? $"Da fare: chiedi al titolare dell'account se riconosce indirizzo e programma. Se l'origine è vostra, una persona la approva sulla macchina: {ApproveCommand}"
                        : $"To do: ask the account's owner whether they know the address and the program. If the origin is yours, a person approves it on the machine: {ApproveCommand}");
                return new CloudMessage(Lane(g.Key), all.Take(fit).SelectMany(d => d.Keys).ToList(), $"AZURE · {Safe(name)}\n{title}\n{string.Join('\n', text)}");
            }).ToList();
    }

    private sealed record Entry(string Rule, string Severity, IReadOnlyList<string> Keys, string Line);

    private static string Address(CloudSignal s) => s.Details.GetValueOrDefault("address") ?? "";

    // What is new for one account: its addresses, the servers, the program. Every name comes from the logs: each made safe by itself.
    private static string AccountLine(IReadOnlyList<CloudSignal> signals, bool it)
    {
        var latest = signals.OrderByDescending(s => s.Last).ToList();
        var addresses = latest.Select(Address).Where(a => a.Length > 0).Distinct(StringComparer.Ordinal).ToList();
        var servers = latest.Select(s => s.Details.GetValueOrDefault("server") ?? "").Where(x => x.Length > 0).Distinct(StringComparer.Ordinal).ToList();
        var programs = latest.Select(s => s.Details.GetValueOrDefault("program") ?? "").Where(x => x.Length > 0).Distinct(StringComparer.Ordinal).ToList();
        // What is not named is recorded as said with the line: the reader is told where all of it is.
        var more = (int n, int max) => n > max ? it ? $" e altri {n - max}, tutti nel report" : $" and {n - max} more, all in the report" : "";
        var from = addresses.Count == 0 ? "?" : string.Join(", ", addresses.Take(MaxAddresses).Select(Safe)) + more(addresses.Count, MaxAddresses);
        var on = servers.Count == 0 ? "" : (it ? $", su {servers.Count} server (" : $", on {servers.Count} {(servers.Count == 1 ? "server" : "servers")} (")
            + string.Join(", ", servers.Take(MaxServers).Select(Safe)) + more(servers.Count, MaxServers) + ")";
        var with = programs.Count == 0 ? "" : (it ? ", programma " : ", program ") + Safe(programs[0])
            + (programs.Count > 1 ? it ? $" e altri {programs.Count - 1}" : $" and {programs.Count - 1} more" : "")
            + (it ? " (nome scelto dal client)" : " (a name the client chose)");
        var count = it ? addresses.Count == 1 ? "1 indirizzo nuovo" : $"{addresses.Count} indirizzi nuovi" : addresses.Count == 1 ? "1 new address" : $"{addresses.Count} new addresses";
        return $"{Safe(signals[0].Subject)}: {count} ({from}){on}{with} ({(it ? "ultimo" : "last")} {Time(latest[0].Last)})";
    }

    /// <summary>The message left: its keys are not said again for a day.</summary>
    public static void Sent(CloudState state, CloudMessage message, DateTimeOffset now)
    {
        foreach (var key in message.Keys) state.Said[key] = now;
        state.LastMessage[message.Lane] = now;
        foreach (var old in state.Said.Where(x => now - x.Value >= CloudState.Keep).Select(x => x.Key).ToList()) state.Said.Remove(old);
    }

    // Said already: again only if it was read again just now and happened after the message. A database login from a known origin
    // is never said: it is in the report.
    private static bool Due(CloudState state, CloudSignal s, DateTimeOffset now) => !s.Details.ContainsKey(CloudRules.Known) && (state.Said.TryGetValue(s.Key, out var said)
        ? now - said >= Repeat && s.Last > said && now - s.SeenAt < GoingOn && now - s.Last < GoingOn * 3
        : now - s.SeenAt < Wait);

    private static string Lane((string Rule, string Severity) k) => $"{k.Rule}|{k.Severity}";

    private static string Line(CloudSignal s, bool it)
    {
        var what = s.Rule switch
        {
            CloudRules.WafSqlInjection => $"{Safe(s.Subject)} → {Safe(s.Details.GetValueOrDefault("site"))}: {s.Details.GetValueOrDefault("passed")} {(it ? "passate" : "passed")}, {s.Details.GetValueOrDefault("blocked")} {(it ? "bloccate" : "blocked")}",
            CloudRules.RefusedSqlLogins => $"{Safe(s.Subject)}: {s.Count} {(it ? "tentativi da" : "attempts from")} {Detail(s, "addresses")} {(it ? "indirizzi" : "addresses")} ({SafeList(s, "from")}), account {SafeList(s, "logins")}"
                + (Detail(s, "entered") != "0" ? it ? $". ATTENZIONE: {Detail(s, "entered")} di questi indirizzi risulta anche entrato ({SafeList(s, "enteredFrom")})" : $". WARNING: {Detail(s, "entered")} of these addresses also got in ({SafeList(s, "enteredFrom")})" : it ? ", nessuno entrato in questa lettura" : ", none got in in this reading"),
            CloudRules.ExploringRequests => $"{Safe(s.Subject)}{(s.Details.ContainsKey("address") ? it ? " (indirizzo nascosto dal log: il luogo è una città, le risposte possono essere di altri)" : " (address hidden by the log: the place is a city, the answers can be other people's)" : "")}: {s.Count} {(it ? "rifiutate su" : "refused on")} {Detail(s, "paths")} {(it ? "indirizzi diversi" : "different addresses")}"
                + (Detail(s, "answered") != "0" ? it ? $". {Detail(s, "answered")} HANNO AVUTO RISPOSTA da: {SafeList(s, "functions")}" : $". {Detail(s, "answered")} WERE ANSWERED by: {SafeList(s, "functions")}" : it ? ", nessuna ha avuto risposta in questa lettura" : ", none was answered in this reading"),
            CloudRules.RequestSqlInjection => $"{Safe(s.Subject)}: {s.Count} {(it ? "richieste a" : "requests to")} {SafeList(s, "functions")}, {Detail(s, "answered")} {(it ? "con risposta" : "answered")}, {Detail(s, "errors")} {(it ? "con errore del server" : "with a server error")}, {Detail(s, "slow")} {(it ? "fatte attendere" : "made to wait")}",
            _ => Safe(s.Subject),
        };
        return $"{what} ({Time(s.Last)})";
    }

    // A list of names: each made safe by itself, so that one name written for an AI does not blank the others.
    private static string SafeList(CloudSignal s, string name) => s.Details.TryGetValue(name, out var v) && v.Length > 0
        ? string.Join(", ", v.Split(", ", StringSplitOptions.RemoveEmptyEntries).Select(Safe)) : "?";

    // A number the rules wrote: digits, or 0.
    private static string Detail(CloudSignal s, string name) => s.Details.TryGetValue(name, out var v) && v.Length > 0 && v.All(char.IsAsciiDigit) ? v : "0";

    /// <summary>Cleaned and never a link: <c>evil.example</c> becomes <c>evil[.]example</c>. Text written for an AI is left out.</summary>
    public static string Safe(string? text)
    {
        var clean = UntrustedText.Clean(text, 100) ?? "";
        if (clean.Length == 0) return "?";
        return UntrustedText.Injection(clean) is not null ? "[…]"
            : clean.Replace("://", "[:]//", StringComparison.Ordinal).Replace(".", "[.]", StringComparison.Ordinal).Replace("@", "[@]", StringComparison.Ordinal);
    }

    private static string Time(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC";
}
