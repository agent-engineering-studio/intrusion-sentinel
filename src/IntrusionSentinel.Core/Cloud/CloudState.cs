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
            Signals[s.Key] = Signals.TryGetValue(s.Key, out var old)
                ? s with { First = old.First < s.First ? old.First : s.First, Last = old.Last > s.Last ? old.Last : s.Last, FoundAt = old.FoundAt, SeenAt = now }
                : s with { FoundAt = now, SeenAt = now };
        }
        foreach (var key in Signals.Where(x => now - x.Value.SeenAt > Keep).Select(x => x.Key).ToList()) Signals.Remove(key);
        // Those already said go first.
        var over = Signals.GroupBy(x => x.Value.Rule, StringComparer.Ordinal)
            .SelectMany(g => g.OrderBy(x => Said.ContainsKey(x.Key)).ThenByDescending(x => x.Value.SeenAt).ThenByDescending(x => x.Value.Last).Skip(MaxPerRule)).Select(x => x.Key).ToList();
        var lost = over.Exists(k => !Said.ContainsKey(k));
        foreach (var key in over) Signals.Remove(key);
        return lost;
    }
}
