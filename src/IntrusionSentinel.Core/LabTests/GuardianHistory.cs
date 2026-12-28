using IntrusionSentinel.Core.Guard;

namespace IntrusionSentinel.Core.LabTests;

/// <summary>One guardian in a sample: its status (<see cref="GuardQueries.StatusOf"/>) and its mode.</summary>
public sealed record GuardianState(string Name, string Status, string? Mode);

/// <summary>The guardians at one moment. <c>SshPasswords</c>: whether sshd accepts passwords, null when not known.</summary>
public sealed record GuardianSample(DateTimeOffset Time, IReadOnlyList<GuardianState> Guardians, bool? SshPasswords)
{
    public static GuardianSample Of(HostFacts facts) => new(facts.Time,
        facts.Guardians.Select(g => new GuardianState(g.Name, GuardQueries.StatusOf(g), g.Mode)).ToList(),
        // With a file it could not read, the setting is a guess.
        facts.Ssh is { Note: null } ssh ? ssh.PasswordAuthentication : null);

    public bool SameAs(GuardianSample other) => SshPasswords == other.SshPasswords && Guardians.SequenceEqual(other.Guardians);
}

/// <summary>
/// How the guardians were while an attack ran. The host only says how it is now, so the lab's service samples it and keeps
/// the changes for a day. Many attacks last a second: the samples just before and just after count too, within
/// <see cref="Reach"/>. When they are missing or disagree, the state is not known, and is never guessed.
/// </summary>
public sealed class GuardianHistory
{
    /// <summary>The host's facts are kept for 30 seconds and read every 10.</summary>
    public static readonly TimeSpan Reach = TimeSpan.FromSeconds(45);
    public static readonly TimeSpan Keep = TimeSpan.FromHours(24);
    public const string Ok = "ok";
    public const string Unknown = "unknown";

    private sealed record Interval(DateTimeOffset First, DateTimeOffset Last, GuardianSample Sample);

    private readonly List<Interval> _intervals = [];

    public void Add(GuardianSample sample)
    {
        if (_intervals.Count > 0)
        {
            var last = _intervals[^1];
            if (sample.Time <= last.Last) return;
            if (sample.Time - last.Last <= Reach && sample.SameAs(last.Sample)) { _intervals[^1] = last with { Last = sample.Time }; return; }
        }
        _intervals.Add(new Interval(sample.Time, sample.Time, sample));
        _intervals.RemoveAll(i => i.Last < sample.Time - Keep);
    }

    /// <summary><c>ok</c>, the failure seen (<c>stopped</c>, <c>log-unreadable</c>, <c>missing</c>), or <c>unknown</c>.</summary>
    public string StatusDuring(string guardian, DateTimeOffset from, DateTimeOffset to)
    {
        string Status(Interval i) => i.Sample.Guardians.FirstOrDefault(g => g.Name == guardian)?.Status ?? "missing";
        // A failure seen while the attack ran is a fact, whatever the other samples say.
        var failed = _intervals.Where(i => i.First <= to && i.Last >= from).Select(Status).FirstOrDefault(s => s != Ok);
        if (failed is not null) return failed;
        return Agreed(from, to, Status) ?? Unknown;
    }

    /// <summary>The guardian's mode, or null when it changed or is not known.</summary>
    public string? ModeDuring(string guardian, DateTimeOffset from, DateTimeOffset to) =>
        Agreed(from, to, i => i.Sample.Guardians.FirstOrDefault(g => g.Name == guardian)?.Mode);

    public bool? SshPasswordsDuring(DateTimeOffset from, DateTimeOffset to) =>
        Agreed(from, to, i => i.Sample.SshPasswords?.ToString()) is { } value ? bool.Parse(value) : null;

    // The value that every sample from the last one before the period to the first one after it gives; null when they
    // disagree or leave a hole.
    private string? Agreed(DateTimeOffset from, DateTimeOffset to, Func<Interval, string?> value)
    {
        var before = _intervals.FindLastIndex(i => i.First <= from);
        var after = _intervals.FindIndex(i => i.Last >= to);
        if (before < 0 || after < 0 || _intervals[before].Last < from - Reach || _intervals[after].First > to + Reach) return null;
        var span = after >= before ? _intervals.GetRange(before, after - before + 1) : _intervals.GetRange(after, before - after + 1);
        for (var i = 1; i < span.Count; i++)
            if (span[i].First - span[i - 1].Last > Reach) return null;
        var values = span.Select(value).Distinct().ToList();
        return values.Count == 1 ? values[0] : null;
    }
}
