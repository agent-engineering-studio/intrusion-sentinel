using IntrusionSentinel.Core.LabTests;
using Xunit;
using static IntrusionSentinel.Core.Tests.LabTests.LabTestKit;

namespace IntrusionSentinel.Core.Tests.LabTests;

public class RunComparerTests
{
    private const string Blocked = "detected-and-blocked", NotBlocked = "detected-not-blocked", Guardian = "missed-guardian-gap", Rule = "missed-rule-gap", None = "inconclusive";

    private static StepResult Run(int n, TestResult test, int step = 1, string scenario = "web-exploit") =>
        new($"run-{n:x12}", step, scenario, At(n * 100), At(n * 100 + 5), At(n * 100 + 90), false, [], [test]);

    private static TestChange Last(params TestResult[] tests)
    {
        var runs = tests.Select((t, i) => Run(i + 1, t)).ToList();
        return RunComparer.Compare(runs[^1], runs[^1].Tests[0], runs);
    }

    [Theory]
    [InlineData(NotBlocked, Blocked, "improved")]
    [InlineData(Rule, NotBlocked, "improved")]
    [InlineData(Guardian, Blocked, "improved")]
    [InlineData(Blocked, NotBlocked, "worse")]
    [InlineData(NotBlocked, Guardian, "worse")]
    [InlineData(Rule, Guardian, "unchanged")]
    [InlineData(Blocked, Blocked, "unchanged")]
    public void Outcomes_are_ranked(string before, string now, string change) =>
        Assert.Equal(new TestChange("run-000000000001", before, change), Last(GapAdvisorTests.Result(before), GapAdvisorTests.Result(now)));

    [Theory]
    [InlineData(4, 6, true, "improved")]
    [InlineData(6, 4, true, "worse")]
    [InlineData(6, 4, false, "unchanged")]
    public void With_the_same_outcome_the_attacks_seen_decide(int before, int now, bool comparable, string change) =>
        Assert.Equal(change, Last(GapAdvisorTests.Result(NotBlocked, seen: before, comparable: comparable), GapAdvisorTests.Result(NotBlocked, seen: now, comparable: comparable)).Change);

    [Fact]
    public void The_first_run_says_so() => Assert.Equal(new TestChange(null, null, "first-run"), Last(GapAdvisorTests.Result(Blocked)));

    [Fact]
    public void A_run_that_could_not_be_judged_between_two_others_is_skipped() =>
        Assert.Equal(new TestChange("run-000000000001", NotBlocked, "improved"),
            Last(GapAdvisorTests.Result(NotBlocked), GapAdvisorTests.Result(None, reason: "already-banned"), GapAdvisorTests.Result(Blocked)));

    [Fact]
    public void Inconclusive_runs_are_not_comparable()
    {
        Assert.Equal("not-comparable", Last(GapAdvisorTests.Result(NotBlocked), GapAdvisorTests.Result(None, reason: "already-banned")).Change);
        Assert.Equal(new TestChange(null, null, "not-comparable"), Last(GapAdvisorTests.Result(None, reason: "run-failed"), GapAdvisorTests.Result(Blocked)));
    }

    [Fact]
    public void An_attack_the_server_now_refuses_is_an_improvement() =>
        Assert.Equal("improved", Last(GapAdvisorTests.Result(NotBlocked), GapAdvisorTests.Result(None, reason: "attack-did-not-take-place")).Change);

    [Fact]
    public void A_step_of_the_full_night_is_compared_with_the_same_scenario_alone()
    {
        var alone = Run(1, GapAdvisorTests.Result(NotBlocked));
        var other = Run(2, GapAdvisorTests.Result(Blocked), scenario: "hidden-post");
        var night = Run(3, GapAdvisorTests.Result(Blocked), step: 7);
        Assert.Equal("run-000000000001", RunComparer.Compare(night, night.Tests[0], [alone, other, night]).ComparedWith);
    }
}
