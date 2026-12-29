namespace IntrusionSentinel.Core.LabTests;

public sealed record LabRecordState(string Status, int RejectedLines, int OtherVersionLines);

public sealed record LabTotals(int DetectedAndBlocked, int DetectedNotBlocked, int MissedGuardianGap, int MissedRuleGap, int Inconclusive, int Partial);

/// <summary>One test as the agent reads it: the judgement (<see cref="TestResult"/>) and how it changed since the earlier run.</summary>
public sealed record LabTestRow(string Id, IReadOnlyList<string> Sources, string Expected, IReadOnlyList<string> Reported, string Outcome, string? Reason,
    bool BlockExpected, string? BlockedBy, DateTimeOffset? BlockedAt, DateTimeOffset? SucceededAt, bool BlockTooLate, string? GapGuardian, string? GapState,
    int Launched, int? Seen, int? Blocked, bool CountComparable, bool Partial, bool Disagreement, string Actor, string? Finding, string? Fix,
    string? ComparedWith, string? PreviousOutcome, string Change);

public sealed record LabRunRow(string RunId, int Step, string Scenario, string State, string? Reason, DateTimeOffset From, DateTimeOffset? To,
    IReadOnlyList<string> UnexpectedSignals, IReadOnlyList<LabTestRow> Tests);

/// <summary>The answer of <c>intrusion_lab_report</c>. Every string is one of the toolkit's own, never text of the record or the logs.</summary>
public sealed record LabReportResult(string Host, bool Lab, string Note, LabRecordState Record, LabTotals Totals, IReadOnlyList<LabRunRow> Runs);

public static class LabReport
{
    public const int DefaultTop = 10;
    public const int MaxTop = 100;
    public const string Running = "running";
    public const string Settling = "settling";
    public const string Judged = "judged";
    public const string NothingToDetect = "nothing-to-detect";

    public const string Note =
        "This describes the lab's test server, built to be attacked. Advice for another server needs that server's own intrusion_posture.";

    /// <param name="steps">The steps of the record, some not judged yet.</param>
    /// <param name="results">Every result kept: the comparison looks at all of them, also with one run asked for.</param>
    /// <returns>The report, or null when <paramref name="runId"/> is not a known run.</returns>
    public static LabReportResult? Build(string host, LabRecordState record, IReadOnlyList<RunStep> steps, IReadOnlyList<StepResult> results, string? runId, int top)
    {
        var done = results.Select(r => (r.RunId, r.Step)).ToHashSet();
        var rows = results.Select(r => Row(r, results))
            .Concat(steps.Where(s => !done.Contains((s.RunId, s.Step))).Select(s =>
                new LabRunRow(s.RunId, s.Step, s.Scenario, s.EndedAt is null ? Running : Settling, null, s.StartedAt, s.EndedAt, [], [])))
            .GroupBy(r => r.RunId).OrderByDescending(g => g.Max(r => r.From)).ThenBy(g => g.Key, StringComparer.Ordinal).ToList();
        if (runId is not null)
        {
            rows = rows.Where(g => g.Key == runId).ToList();
            if (rows.Count == 0) return null;
        }
        var shown = rows.Take(Math.Clamp(top, 1, MaxTop)).SelectMany(g => g.OrderBy(r => r.Step)).ToList();
        var tests = shown.SelectMany(r => r.Tests).ToList();
        int Of(string outcome) => tests.Count(t => t.Outcome == outcome);
        return new LabReportResult(host, true, Note, record, new LabTotals(Of(LabOutcomes.Blocked), Of(LabOutcomes.NotBlocked), Of(LabOutcomes.GuardianGap),
            Of(LabOutcomes.RuleGap), Of(LabOutcomes.Inconclusive), tests.Count(t => t.Partial)), shown);
    }

    private static LabRunRow Row(StepResult r, IReadOnlyList<StepResult> all) =>
        new(r.RunId, r.Step, r.Scenario, r.NothingToDetect ? NothingToDetect : Judged, r.Reason, r.From, r.To, r.UnexpectedSignals, r.Tests.Select(t =>
        {
            var change = RunComparer.Compare(r, t, all);
            return new LabTestRow(t.Id, t.Sources, t.Expected, t.Reported, t.Outcome, t.Reason, t.BlockExpected, t.BlockedBy, t.BlockedAt, t.SucceededAt,
                t.BlockTooLate, t.GapGuardian, t.GapState, t.Launched, t.Seen, t.Blocked, t.CountComparable, t.Partial, t.Disagreement, t.Actor, t.Finding, t.Fix,
                change.ComparedWith, change.PreviousOutcome, change.Change);
        }).ToList());
}
