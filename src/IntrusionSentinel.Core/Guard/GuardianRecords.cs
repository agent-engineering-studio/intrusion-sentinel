using System.Globalization;

namespace IntrusionSentinel.Core.Guard;

/// <summary>
/// What the install did with one guardian of its default set at its last run. <c>Outcome</c>: <c>installed</c>,
/// <c>present</c> (already there), <c>left-out</c> (a person's choice), <c>unavailable</c> (this machine cannot hold it)
/// or <c>failed</c>. <c>Reason</c> is one of the install's own codes (<see cref="GuardianRecords.Reasons"/>), never text
/// a package printed; <c>Has</c> and <c>Needs</c> are megabytes, for <c>memory</c>.
/// </summary>
public sealed record GuardianOutcome(string Name, string Outcome, string? Reason, long? Has, long? Needs, DateTimeOffset? At);

/// <summary>
/// The install's two records about the guardians, as root wrote them in <c>/var/lib/sentinel-toolkit</c>:
/// <c>guardians.tsv</c> (the outcome of the last run) and <c>guardians-left-out.tsv</c> (the guardians a person left
/// out, with the day). A line that is not exactly what the install writes is dropped: a name outside the list, an
/// outcome or a reason outside theirs, a number that is not one. No record at all is an install of an earlier version.
/// </summary>
public sealed class GuardianRecords
{
    public static readonly GuardianRecords None = new(new Dictionary<string, GuardianOutcome>(), new Dictionary<string, DateOnly>());

    /// <summary>The guardians a plain install puts on every machine, in the install's order.</summary>
    public static readonly IReadOnlyList<string> DefaultSet = ["fail2ban", "crowdsec", "suricata", "falco", "modsecurity", "audit"];

    private static readonly HashSet<string> Names = new(StringComparer.Ordinal)
    {
        "fail2ban", "crowdsec", "suricata", "falco", "modsecurity", "audit", "wireguard", "egressfilter", "remediation", "decoys",
    };
    private static readonly HashSet<string> Outcomes_ = new(StringComparer.Ordinal) { "installed", "present", "left-out", "unavailable", "failed" };

    public static readonly IReadOnlySet<string> Reasons = new HashSet<string>(StringComparer.Ordinal)
    {
        "memory", "kernel", "no-web-server", "web-server-broken", "needs-other", "install-failed",
    };

    public IReadOnlyDictionary<string, GuardianOutcome> Outcomes { get; }

    public IReadOnlyDictionary<string, DateOnly> LeftOut { get; }

    public GuardianRecords(IReadOnlyDictionary<string, GuardianOutcome> outcomes, IReadOnlyDictionary<string, DateOnly> leftOut) =>
        (Outcomes, LeftOut) = (outcomes, leftOut);

    public bool IsEmpty => Outcomes.Count == 0 && LeftOut.Count == 0;

    public static IReadOnlyDictionary<string, GuardianOutcome> ParseOutcomes(string? text)
    {
        var result = new Dictionary<string, GuardianOutcome>(StringComparer.Ordinal);
        foreach (var raw in (text ?? "").Split('\n'))
        {
            var f = raw.TrimEnd('\r').Split('\t');
            if (f.Length != 6 || !Names.Contains(f[0]) || !Outcomes_.Contains(f[1])) continue;
            var reason = f[2].Length == 0 ? null : f[2];
            if (reason is not null && !Reasons.Contains(reason)) continue;
            // Cannot run or failed, always with a reason; the others never.
            if ((f[1] is "unavailable" or "failed") != (reason is not null)) continue;
            if (!Megabytes(f[3], out var has) || !Megabytes(f[4], out var needs)) continue;
            DateTimeOffset? at = DateTimeOffset.TryParseExact(f[5], "yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t) ? t : null;
            result[f[0]] = new GuardianOutcome(f[0], f[1], reason, has, needs, at);
        }
        return result;
    }

    public static IReadOnlyDictionary<string, DateOnly> ParseLeftOut(string? text)
    {
        var result = new Dictionary<string, DateOnly>(StringComparer.Ordinal);
        foreach (var raw in (text ?? "").Split('\n'))
        {
            var f = raw.TrimEnd('\r').Split('\t');
            if (f.Length != 2 || !DefaultSet.Contains(f[0])) continue;
            if (DateOnly.TryParseExact(f[1], "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var day)) result[f[0]] = day;
        }
        return result;
    }

    private static bool Megabytes(string text, out long? value)
    {
        value = null;
        if (text.Length == 0) return true;
        if (text.Length > 9 || !text.All(char.IsAsciiDigit)) return false;
        value = long.Parse(text, CultureInfo.InvariantCulture);
        return true;
    }

    /// <summary>Why the guardian is not there, in a sentence the toolkit writes from the code and the numbers; null
    /// when there is nothing to say.</summary>
    public static string? Sentence(GuardianOutcome? o) => o?.Reason switch
    {
        null => null,
        "memory" when o.Has is { } has && o.Needs is { } needs =>
            $"The install left it out: this machine has {has} MB of memory and it needs {needs}.",
        "memory" => "The install left it out: this machine has too little memory for it.",
        "kernel" => "The install left it out: this machine's kernel has no BTF, which it needs (kernel 5.8 or later).",
        "no-web-server" => "The install left it out: there is no nginx on this machine, and it works inside nginx.",
        "web-server-broken" => "The install left it out: nginx's own test of its configuration failed before any change.",
        "needs-other" => "The install left it out: it needs a guardian that is not on this machine.",
        _ => "Its installation failed at the last run of the install: the reason is in the install's own output.",
    };
}
