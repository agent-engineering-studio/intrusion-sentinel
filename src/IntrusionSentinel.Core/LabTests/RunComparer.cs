namespace IntrusionSentinel.Core.LabTests;

/// <summary>How a test changed. <c>ComparedWith</c>: the earlier run, null when there is none to compare with.</summary>
public sealed record TestChange(string? ComparedWith, string? PreviousOutcome, string Change);

/// <summary>Compares a test with the latest earlier run of the same scenario that could be judged. Pure.</summary>
public static class RunComparer
{
    public const string Improved = "improved";
    public const string Unchanged = "unchanged";
    public const string Worse = "worse";
    public const string NotComparable = "not-comparable";
    public const string FirstRun = "first-run";

    public static TestChange Compare(StepResult step, TestResult test, IEnumerable<StepResult> all)
    {
        var earlier = all.Where(s => s.Scenario == step.Scenario && s.From < step.From)
            .OrderByDescending(s => s.From).Select(s => (s.RunId, Test: s.Tests.FirstOrDefault(t => t.Id == test.Id))).Where(s => s.Test is not null).ToList();
        if (earlier.Count == 0) return new TestChange(null, null, FirstRun);
        var previous = earlier.FirstOrDefault(s => s.Test!.Outcome != LabOutcomes.Inconclusive);
        if (previous.Test is not { } before) return new TestChange(null, null, NotComparable);
        return new TestChange(previous.RunId, before.Outcome, ChangeOf(before, test));
    }

    private static string ChangeOf(TestResult before, TestResult now)
    {
        // The attack took place then, and the server refuses it now.
        if (now.Outcome == LabOutcomes.Inconclusive) return now.Reason == LabReasons.DidNotTakePlace ? Improved : NotComparable;
        var change = Rank(now.Outcome) - Rank(before.Outcome);
        if (change == 0 && before is { CountComparable: true, Seen: { } then } && now is { CountComparable: true, Seen: { } seen } && before.Launched == now.Launched)
            change = seen != then ? seen - then : (now.Blocked ?? 0) - (before.Blocked ?? 0);
        return change > 0 ? Improved : change < 0 ? Worse : Unchanged;
    }

    private static int Rank(string outcome) => outcome switch { LabOutcomes.Blocked => 2, LabOutcomes.NotBlocked => 1, _ => 0 };
}
