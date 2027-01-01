namespace IntrusionSentinel.Core.Cloud;

public static class CloudStatus
{
    /// <summary>No recent reading: not started yet, or stuck.</summary>
    public const string Waiting = "waiting";
    public const string Ok = "ok";
    public const string Silent = "silent";
    public const string Unreadable = "unreadable";

    /// <summary>In the last day an answer was cut or signals were too many to keep: something may have been missed.</summary>
    public const string Incomplete = "incomplete";
}

/// <summary>Without new data for <c>SilentAfter</c> a source is silent; without a reading for <c>StaleAfter</c> it is not being watched.</summary>
public sealed record CloudLimits(TimeSpan SilentAfter, TimeSpan StaleAfter);

/// <summary>One source as the last readings left it. <c>FailingSince</c>: the first failure of the streak that is still on.</summary>
public sealed class CloudSourceState
{
    public DateTimeOffset? LastRead { get; set; }
    public DateTimeOffset? LastData { get; set; }
    public DateTimeOffset? FreshRead { get; set; }
    public DateTimeOffset? FailingSince { get; set; }
    public DateTimeOffset? CutAt { get; set; }
    public string? Error { get; set; }

    public string Status(string source, DateTimeOffset now, CloudLimits limits) =>
        FailingSince is not null ? CloudStatus.Unreadable
        : CloudSources.AlwaysHasData(source) && FreshRead is not null && (LastData is null || now - LastData > limits.SilentAfter) ? CloudStatus.Silent
        : CutAt is { } cut && now - cut < TimeSpan.FromDays(1) ? CloudStatus.Incomplete
        : LastRead is not { } read || now - read > limits.StaleAfter ? CloudStatus.Waiting
        : CloudStatus.Ok;
}

/// <summary>What the watch knows, kept between runs as JSON: the sources, the signals of the last 30 days, and what was said.</summary>
public sealed class CloudState
{
    public static readonly TimeSpan Keep = TimeSpan.FromDays(30);

    /// <summary>Per rule, so that a flood of one rule never pushes out another's signals.</summary>
    public const int MaxPerRule = 1000;

    public Dictionary<string, CloudSourceState> Sources { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<string, CloudSignal> Signals { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<string, DateTimeOffset> Said { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<string, DateTimeOffset> LastMessage { get; set; } = new(StringComparer.Ordinal);

    /// <summary>For how long a database server learns from its first audit record: the time a network needs to become an
    /// account's own (<see cref="SqlOrigins.EstablishedDays"/>).</summary>
    public static readonly TimeSpan Learning = TimeSpan.FromDays(SqlOrigins.EstablishedDays);

    public const int MaxSqlServers = 500;

    /// <summary>The oldest audit record the watch ever saw of each database server. It only moves back: a gap in the logs, or a
    /// later reading that sees less, never makes a server learn again.</summary>
    public Dictionary<string, DateTimeOffset> SqlServers { get; set; } = new(StringComparer.Ordinal);

    public CloudSourceState Source(string id) => Sources.TryGetValue(id, out var s) ? s : Sources[id] = new CloudSourceState();

    /// <summary>Keeps what one reading recognised. True when a signal nobody was told about had to go: the caller must say it.</summary>
    public bool Add(IEnumerable<CloudSignal> signals, DateTimeOffset now)
    {
        foreach (var s in signals)
        {
            // Another peak of changes, begun after the last one ended, is another signal: the first one is kept under its date.
            if (s.Rule == CloudRules.ConfigurationBurst && Signals.TryGetValue(s.Key, out var before) && s.First > before.Last)
            {
                var past = $"{s.Key}|{before.First.UtcDateTime:yyyy-MM-ddTHH:mm:ss}";
                Signals[past] = before with { Key = past };
                if (Said.Remove(s.Key, out var at)) Said[past] = at;
                Signals.Remove(s.Key);
            }
            Signals.TryGetValue(s.Key, out var old);
            // A login that was found as a new origin stays one: the network it came from can become "known" only because of
            // that same login, and what was reported must not turn quiet by itself. A person's approval does lower it.
            var kept = old is not null && !old.Details.ContainsKey(CloudRules.Known) && s.Details.GetValueOrDefault(CloudRules.Known) == CloudRules.KnownSameNetwork
                ? s with { Severity = old.Severity, Details = s.Details.Where(d => d.Key != CloudRules.Known).ToDictionary(d => d.Key, d => d.Value, StringComparer.Ordinal) }
                : s;
            kept = Learn(kept, old, now);
            kept = kept with { States = Both(old?.States, s.States, CloudSignal.MaxStates), Components = Both(old?.Components, s.Components, CloudSignal.MaxComponents) };
            Signals[s.Key] = old is not null
                ? kept with { First = old.First < s.First ? old.First : s.First, Last = old.Last > s.Last ? old.Last : s.Last, FoundAt = old.FoundAt, SeenAt = now }
                : kept with { FoundAt = now, SeenAt = now };
        }
        foreach (var key in Signals.Where(x => now - x.Value.SeenAt > Keep).Select(x => x.Key).ToList()) Signals.Remove(key);
        // Logins from a known origin go first: no message was ever due for them, and they must not push out what was reported.
        // Then those of a server's learning days, which are said only as a number. Then those already said.
        var over = Signals.GroupBy(x => x.Value.Rule, StringComparer.Ordinal)
            .SelectMany(g => g.OrderBy(x => x.Value.Details.ContainsKey(CloudRules.Known)).ThenBy(x => x.Value.Details.ContainsKey(CloudRules.Learning))
                .ThenBy(x => Said.ContainsKey(x.Key))
                .ThenByDescending(x => x.Value.SeenAt).ThenByDescending(x => x.Value.Last).Skip(MaxPerRule)).Select(x => x.Key).ToList();
        var lost = over.Exists(k => !Said.ContainsKey(k) && !Signals[k].Details.ContainsKey(CloudRules.Known));
        foreach (var key in over) Signals.Remove(key);
        return lost;
    }

    // A signal is read many times, and its first and last are of all the readings: so are its states and its components.
    private static IReadOnlyList<string>? Both(IReadOnlyList<string>? old, IReadOnlyList<string>? now, int most) =>
        old is null ? now : now is null ? old : now.Concat(old).Distinct(StringComparer.OrdinalIgnoreCase).Take(most).ToList();

    /// <summary>Keeps the oldest audit record of each server, from the question asked at every reading of the source. A date
    /// only moves back, and one in the future is not believed. True for a server that is in its learning days now.</summary>
    public void Remember(IEnumerable<(string Server, DateTimeOffset First)> servers, DateTimeOffset now)
    {
        foreach (var (server, first) in servers) Oldest(server, first, now);
    }

    private DateTimeOffset? Oldest(string server, DateTimeOffset? seen, DateTimeOffset now)
    {
        DateTimeOffset? first = SqlServers.TryGetValue(server, out var before) ? before : null;
        if (server.Length > 0 && seen is { } at && at <= now && (first is null || at < first) && (first is not null || SqlServers.Count < MaxSqlServers))
            SqlServers[server] = (first = at).Value;
        return first;
    }

    // A database login read while its server is learning is marked, and weighs less: nothing could say that it is new. The
    // mark stays on a login that is not read again. One that is read again after the learning ended, with a login later
    // than its end, is a login of now: it loses the mark and is said like any other. A known origin has no need of it.
    private CloudSignal Learn(CloudSignal s, CloudSignal? old, DateTimeOffset now)
    {
        if (s.Rule != CloudRules.NewSqlLogin) return s;
        var details = s.Details.Where(d => d.Key is not (CloudRules.ServerFirst or CloudRules.Learning)).ToDictionary(d => d.Key, d => d.Value, StringComparer.Ordinal);
        DateTimeOffset? seen = s.Details.TryGetValue(CloudRules.ServerFirst, out var text)
            && DateTimeOffset.TryParse(text, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var parsed) ? parsed : null;
        var first = Oldest(details.GetValueOrDefault("server") ?? "", seen, now);
        if (first is not { } began || details.ContainsKey(CloudRules.Known)) return s with { Details = details };
        var end = began + Learning;
        var marked = old is not null && old.Details.ContainsKey(CloudRules.Learning);
        if (!(now < end || (marked && s.Last < end))) return s with { Severity = marked && s.Severity == "Medium" ? "High" : s.Severity, Details = details };
        details[CloudRules.Learning] = end.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        return s with { Severity = "Medium", Details = details };
    }
}
