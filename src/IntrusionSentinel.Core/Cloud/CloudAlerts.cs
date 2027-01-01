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
/// never said, and stays in the report. One found in the first days of a server's audit logs (<see cref="CloudRules.Learning"/>)
/// is never said alone: one summary a day counts them.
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

        var messages = lines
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

        // The learning days of a database server (specification 016): one summary, at most once a day, for what was not said
        // yet. Accounts with a name that did not fit the last one do not wait a day: they follow at the pace of any message.
        var learning = state.Signals.Values.Where(s => IsLearning(s) && !state.Said.ContainsKey(s.Key) && now - s.SeenAt < Wait).ToList();
        if (learning.Count > 0)
        {
            var never = !state.LastMessage.TryGetValue(LearningLane, out var summarised);
            var leftOver = !never && learning.Exists(s => !IsApplicationIdentity(s.Subject) && s.FoundAt <= summarised);
            if (never || now - summarised >= SummaryEvery || (leftOver && now - summarised >= Pace))
            {
                var (text, keys) = Summary(learning, it);
                messages.Add(new CloudMessage(LearningLane, keys, $"AZURE · {Safe(name)}\n{text}"));
            }
        }
        return messages;
    }

    /// <summary>The lane of the summary of the learning days, and how often it is sent.</summary>
    public const string LearningLane = $"{CloudRules.NewSqlLogin}|learning";
    public static readonly TimeSpan SummaryEvery = TimeSpan.FromHours(24);

    /// <summary>The most text of the summary's line of named accounts, the most addresses shown for one account, the most
    /// applications' identities shown with their addresses, and the most servers named.</summary>
    public const int MaxNamedText = 1500;
    public const int MaxNamedAddresses = 2;
    public const int MaxIdentities = 3;
    public const int MaxLearningServers = 5;

    private static bool IsLearning(CloudSignal s) =>
        s.Rule == CloudRules.NewSqlLogin && s.Details.ContainsKey(CloudRules.Learning) && !s.Details.ContainsKey(CloudRules.Known);

    /// <summary>An application's own identity, as the audit log writes it: two ids joined by an at sign. Every other account
    /// is a name somebody chose, a person's or a database's, and the summary says it.</summary>
    public static bool IsApplicationIdentity(string account)
    {
        var at = account.IndexOf('@');
        return at > 0 && Guid.TryParseExact(account[..at], "D", out _) && Guid.TryParseExact(account[(at + 1)..], "D", out _);
    }

    // The summary and the keys it says. Every account that is not an application's identity is named with its addresses, as
    // many as fit: those that do not fit are not marked as said, and come in the next summary. A name from the logs is made
    // safe by itself; every line is cut to a length a channel takes.
    private static (string Text, IReadOnlyList<string> Keys) Summary(IReadOnlyList<CloudSignal> learning, bool it)
    {
        var accounts = learning.GroupBy(s => s.Subject, StringComparer.Ordinal)
            .Select(g => (Account: g.Key, Signals: g.ToList(), Addresses: g.Select(Address).Where(a => a.Length > 0).Distinct(StringComparer.Ordinal).ToList())).ToList();
        var from = (List<string> addresses, int most) => addresses.Count == 0 ? "?"
            : string.Join(", ", addresses.Take(most).Select(Safe)) + (addresses.Count > most ? $", +{addresses.Count - most}" : "");
        var named = accounts.Where(a => !IsApplicationIdentity(a.Account)).OrderBy(a => a.Signals.Min(s => s.FoundAt)).ThenBy(a => a.Account, StringComparer.Ordinal).ToList();
        var shown = new List<string>();
        var said = new List<CloudSignal>();
        foreach (var a in named)
        {
            var one = $"{Safe(a.Account)} ({from(a.Addresses, MaxNamedAddresses)})";
            if (shown.Count > 0 && shown.Sum(x => x.Length + 2) + one.Length > MaxNamedText) break;
            shown.Add(one.Length > MaxLine ? one[..MaxLine] + "…" : one);
            said.AddRange(a.Signals);
        }
        var identities = accounts.Where(a => IsApplicationIdentity(a.Account)).OrderByDescending(a => a.Addresses.Count).ThenBy(a => a.Account, StringComparer.Ordinal).ToList();
        said.AddRange(identities.SelectMany(a => a.Signals));
        // Counted over what this message says: what waits for the next one is said to wait.
        var counted = said.Select(s => s.Subject).Distinct(StringComparer.Ordinal).Count();
        var addresses = said.Select(Address).Where(a => a.Length > 0).Distinct(StringComparer.Ordinal).Count();
        // The day is the watch's own; the server's name comes from the logs.
        var servers = said.Select(s => (Server: s.Details.GetValueOrDefault("server") ?? "", Until: s.Details[CloudRules.Learning]))
            .Where(x => x.Server.Length > 0).GroupBy(x => x.Server, StringComparer.Ordinal)
            .Select(g => (Server: g.Key, Until: g.Max(x => x.Until)!)).OrderBy(x => x.Until, StringComparer.Ordinal).ThenBy(x => x.Server, StringComparer.Ordinal).ToList();
        var more = (int n, int max) => n > max ? it ? $" e altri {n - max}, tutti nel report" : $" and {n - max} more, all in the report" : "";
        var until = (string day) => day.Length == 10 && day.All(c => char.IsAsciiDigit(c) || c == '-') ? day : "?";
        var cut = (string line) => line.Length > MaxNamedText + MaxLine ? line[..(MaxNamedText + MaxLine)] + "…" : line;
        var text = new List<string>
        {
            it ? "Accessi al database: primi giorni dei log" : "Database logins: the first days of the logs",
            it ? $"- {counted} account ({identities.Count} identità di applicazioni) da {addresses} indirizzi, su {servers.Count} server, visti per la prima volta"
               : $"- {counted} account(s) ({identities.Count} applications' identities) from {addresses} address(es), on {servers.Count} server(s), seen for the first time",
        };
        if (shown.Count > 0)
            text.Add(cut((it ? "- Account con un nome: " : "- Accounts with a name: ") + string.Join("; ", shown)
                + (named.Count > shown.Count ? it ? $"; altri {named.Count - shown.Count} nel prossimo riepilogo" : $"; {named.Count - shown.Count} more in the next summary" : "")));
        // A stolen secret of an application logs in as a true identity: the ones that come from the most addresses are shown.
        if (identities.Count > 0)
            text.Add(cut((it ? "- Identità di applicazioni con più indirizzi: " : "- Applications' identities with the most addresses: ")
                + string.Join("; ", identities.Take(MaxIdentities).Select(a => $"{Safe(a.Account)} ({from(a.Addresses, MaxNamedAddresses)})")) + more(identities.Count, MaxIdentities)));
        if (servers.Count > 0)
            text.Add(cut((it ? "- L'apprendimento finisce: " : "- The learning ends: ")
                + string.Join(", ", servers.Take(MaxLearningServers).Select(x => $"{Safe(x.Server)} {until(x.Until)}")) + more(servers.Count, MaxLearningServers)));
        text.Add(it
            ? "Da fare: i log di questi server hanno meno di 7 giorni, quindi non c'è nulla con cui confrontare e ogni accesso risulta nuovo. Nessuno di questi è verificato: guarda account e indirizzi ORA, perché un'origine vista in questi giorni dopo conta come propria dell'account e non verrà più segnalata. Il dettaglio è nel report (intrusion_cloud_alerts). Finito l'apprendimento, un accesso da un'origine mai vista viene detto subito."
            : "To do: the logs of these servers are younger than 7 days, so there is nothing to compare with and every login is new. None of these is checked: look at the accounts and the addresses NOW, because an origin seen in these days counts as the account's own afterwards and will not be said again. The detail is in the report (intrusion_cloud_alerts). When the learning has ended, a login from an origin never seen is said at once.");
        return (string.Join('\n', text), said.Select(s => s.Key).ToList());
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
    private static bool Due(CloudState state, CloudSignal s, DateTimeOffset now) => !s.Details.ContainsKey(CloudRules.Known) && !IsLearning(s) && (state.Said.TryGetValue(s.Key, out var said)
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
