using IntrusionSentinel.Core.LabTests;
using IntrusionSentinel.Server.LabTests;
using Xunit;
using static IntrusionSentinel.Core.Tests.LabTests.LabTestKit;

namespace IntrusionSentinel.Core.Tests.LabTests;

public sealed class LabTestStoreTests : IDisposable
{
    private readonly LabServerKit _kit = new();

    public void Dispose() => _kit.Dispose();

    private static StepResult Result(int n, string outcome = "detected-not-blocked", int step = 1) =>
        new($"run-{n:x12}", step, "web-exploit", At(n), At(n + 1), At(n + 80), false, [], [GapAdvisorTests.Result(outcome)]);

    [Fact]
    public void Results_survive_a_restart()
    {
        _kit.Store.Add([Result(1), Result(1, step: 2)]);
        _kit.Restart();
        Assert.Equal([1, 2], _kit.Store.Results.Select(r => r.Step));
        Assert.Equal("detected-not-blocked", _kit.Store.Results[0].Tests[0].Outcome);
    }

    [Fact]
    public void A_judged_step_is_never_replaced()
    {
        _kit.Store.Add([Result(1)]);
        _kit.Store.Add([Result(1, "detected-and-blocked")]);
        Assert.Equal("detected-not-blocked", Assert.Single(_kit.Store.Results).Tests[0].Outcome);
    }

    [Fact]
    public void The_latest_100_runs_are_kept_whole()
    {
        _kit.Store.Add(Enumerable.Range(1, 105).SelectMany(n => new[] { Result(n), Result(n, step: 2) }).ToList());
        Assert.Equal(2 * LabTestStore.MaxRuns, _kit.Store.Results.Count);
        Assert.Equal("run-000000000006", _kit.Store.Results[0].RunId);
    }

    [Theory]
    [InlineData("{ not json")]
    [InlineData("[{}]")]
    [InlineData("[null]")]
    public void A_damaged_file_is_moved_aside(string text)
    {
        _kit.Store.Add([Result(1)]);
        File.WriteAllText(_kit.Options.StatePath!, text);
        _kit.Restart();
        Assert.Empty(_kit.Store.Results);
        Assert.Equal(text, File.ReadAllText(Assert.Single(Directory.GetFiles(Path.GetDirectoryName(_kit.Options.StatePath)!, "*.bad-*"))));
        _kit.Store.Add([Result(2)]);
        _kit.Restart();
        Assert.Single(_kit.Store.Results);
    }
}
