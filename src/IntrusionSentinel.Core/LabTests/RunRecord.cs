using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace IntrusionSentinel.Core.LabTests;

/// <summary>What the attacker got: a fact, never the proof of a block.</summary>
public sealed record ObservedCounts(int Accepted, int Refused, int NoAnswer);

/// <summary>One scenario launched, from the record, after the checks. <c>EndedAt</c> null: still going, or interrupted.</summary>
public sealed record RunStep(string RunId, int Step, string Scenario, DateTimeOffset StartedAt, DateTimeOffset? EndedAt, string? Result, ObservedCounts? Observed)
{
    public const string Finished = "finished";
    public const string Failed = "failed";
}

/// <summary>The steps that passed the checks. <c>Rejected</c>: lines refused, whose text is never repeated.
/// <c>OtherVersion</c>: lines written with other expectations, or cut by the limits.</summary>
public sealed record RunRecord(IReadOnlyList<RunStep> Steps, int Rejected, int OtherVersion)
{
    public static readonly RunRecord Empty = new([], 0, 0);
}

/// <summary>
/// Reads the attacker's record (<c>specs/002-lab-test-report/contracts/run-record.md</c>). It is untrusted: a line with an
/// unknown field, an unknown value or an address outside the lab is refused whole, and only identifiers from the
/// toolkit's own copy of the expectations come out. Pure: it receives the text.
/// </summary>
public static partial class RunRecordReader
{
    public const int MaxLines = 2000;
    public const int MaxBytes = 1024 * 1024;
    public const int MaxStep = 50;
    public const int MaxCount = 100_000;
    public static readonly TimeSpan MaxFuture = TimeSpan.FromSeconds(60);

    private static readonly string[] StartFields = ["v", "event", "run", "step", "scenario", "at", "expectations", "tests"];
    private static readonly string[] EndFields = ["v", "event", "run", "step", "at", "result", "observed"];
    private static readonly string[] TestFields = ["id", "sources", "signal", "launched", "blockExpected"];
    private static readonly string[] CountFields = ["accepted", "refused", "noAnswer"];

    private enum Line { Accepted, Rejected, OtherVersion }

    /// <param name="cut">The text is only the newest part of the file: its first line may be half a line.</param>
    public static RunRecord Parse(string text, LabExpectations expectations, DateTimeOffset now, bool cut = false)
    {
        // The last piece has no newline yet: the attacker is still writing it.
        var lines = text.Split('\n')[..^1].Select(l => l.TrimEnd('\r')).ToList();
        if (cut && lines.Count > 0) lines.RemoveAt(0);
        if (lines.Count > MaxLines) { lines.RemoveRange(0, lines.Count - MaxLines); cut = true; }

        var steps = new Dictionary<(string, int), RunStep>();
        var skipped = new HashSet<(string, int)>();
        var (rejected, other) = (0, 0);
        foreach (var line in lines.Where(l => l.Length > 0))
        {
            switch (Read(line, expectations, now, cut, steps, skipped))
            {
                case Line.Rejected: rejected++; break;
                case Line.OtherVersion: other++; break;
            }
        }
        return new RunRecord(steps.Values.OrderBy(s => s.StartedAt).ThenBy(s => s.RunId, StringComparer.Ordinal).ThenBy(s => s.Step).ToList(), rejected, other);
    }

    private static Line Read(string line, LabExpectations expectations, DateTimeOffset now, bool cut,
        Dictionary<(string, int), RunStep> steps, HashSet<(string, int)> skipped)
    {
        try
        {
            using var doc = JsonDocument.Parse(line, new JsonDocumentOptions { MaxDepth = 8 });
            var e = doc.RootElement;
            if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty("event", out var kind) || kind.ValueKind != JsonValueKind.String) return Line.Rejected;
            var start = kind.ValueEquals("start");
            if (!start && !kind.ValueEquals("end") || !HasExactly(e, start ? StartFields : EndFields)) return Line.Rejected;
            if (Int(e, "v", 1, 1) is null || Text(e, "run") is not { } run || !RunId().IsMatch(run) || Int(e, "step", 1, MaxStep) is not { } step
                || Time(e, "at") is not { } at || at > now + MaxFuture) return Line.Rejected;
            var key = (run, step);
            return start ? Start(e, key, at, expectations, steps, skipped) : End(e, key, at, cut, steps, skipped);
        }
        catch (JsonException) { return Line.Rejected; }
        // GetString on text that is not valid Unicode.
        catch (InvalidOperationException) { return Line.Rejected; }
    }

    private static Line Start(JsonElement e, (string Run, int Step) key, DateTimeOffset at, LabExpectations expectations,
        Dictionary<(string, int), RunStep> steps, HashSet<(string, int)> skipped)
    {
        if (Text(e, "expectations") is not { } version || !Sha256().IsMatch(version) || steps.ContainsKey(key) || skipped.Contains(key)) return Line.Rejected;
        if (version != expectations.Version) { skipped.Add(key); return Line.OtherVersion; }
        // The id that goes on is the toolkit's own, not the text of the record.
        if (Text(e, "scenario") is not { } id || expectations.Find(id) is not { Steps: null } scenario || !SameTests(e.GetProperty("tests"), scenario.Tests)) return Line.Rejected;
        steps[key] = new RunStep(key.Run, key.Step, scenario.Scenario, at, null, null, null);
        return Line.Accepted;
    }

    private static Line End(JsonElement e, (string Run, int Step) key, DateTimeOffset at, bool cut,
        Dictionary<(string, int), RunStep> steps, HashSet<(string, int)> skipped)
    {
        var observed = e.GetProperty("observed");
        var result = Text(e, "result") switch { RunStep.Finished => RunStep.Finished, RunStep.Failed => RunStep.Failed, _ => null };
        if (result is null || observed.ValueKind != JsonValueKind.Object || !HasExactly(observed, CountFields)
            || Int(observed, "accepted", 0, MaxCount) is not { } accepted || Int(observed, "refused", 0, MaxCount) is not { } refused
            || Int(observed, "noAnswer", 0, MaxCount) is not { } noAnswer) return Line.Rejected;
        if (skipped.Contains(key)) return Line.OtherVersion;
        if (!steps.TryGetValue(key, out var started)) return cut ? Line.OtherVersion : Line.Rejected;
        if (started.EndedAt is not null || at < started.StartedAt) return Line.Rejected;
        steps[key] = started with { EndedAt = at, Result = result, Observed = new ObservedCounts(accepted, refused, noAnswer) };
        return Line.Accepted;
    }

    private static bool SameTests(JsonElement tests, IReadOnlyList<TestExpectation> expected)
    {
        if (tests.ValueKind != JsonValueKind.Array || tests.GetArrayLength() != expected.Count) return false;
        return tests.EnumerateArray().Zip(expected).All(p =>
            p.First.ValueKind == JsonValueKind.Object && HasExactly(p.First, TestFields)
            && Text(p.First, "id") == p.Second.Id && Text(p.First, "signal") == p.Second.Signal
            && Int(p.First, "launched", 0, MaxCount) == p.Second.Launched
            && p.First.GetProperty("blockExpected").ValueKind == (p.Second.BlockExpected ? JsonValueKind.True : JsonValueKind.False)
            && p.First.GetProperty("sources") is { ValueKind: JsonValueKind.Array } sources
            && sources.EnumerateArray().Select(s => s.ValueKind == JsonValueKind.String ? s.GetString() : null).SequenceEqual(p.Second.Sources));
    }

    private static bool HasExactly(JsonElement e, string[] fields)
    {
        var names = e.EnumerateObject().Select(p => p.Name).ToList();
        return names.Count == fields.Length && fields.All(names.Contains);
    }

    private static string? Text(JsonElement e, string name) => e.GetProperty(name) is { ValueKind: JsonValueKind.String } v ? v.GetString() : null;

    private static int? Int(JsonElement e, string name, int min, int max) =>
        e.GetProperty(name) is { ValueKind: JsonValueKind.Number } v && v.TryGetInt32(out var n) && n >= min && n <= max ? n : null;

    private static DateTimeOffset? Time(JsonElement e, string name) =>
        DateTimeOffset.TryParseExact(Text(e, name), "yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t) ? t : null;

    [GeneratedRegex(@"\Arun-[0-9a-f]{12}\z")]
    private static partial Regex RunId();

    [GeneratedRegex(@"\A[0-9a-f]{64}\z")]
    private static partial Regex Sha256();

    /// <summary>True for an id a run can have.</summary>
    public static bool IsRunId(string id) => RunId().IsMatch(id);
}
