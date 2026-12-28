using System.Text.Json;
using IntrusionSentinel.Core.LabTests;
using Xunit;

namespace IntrusionSentinel.Core.Tests.LabTests;

public class RunRecordTests
{
    private static readonly DateTimeOffset Now = LabTestKit.At(600);
    private const string Run = "run-1a2b3c4d5e6f";

    internal static string Start(string scenario = "ssh-fast", string run = Run, int step = 1, string at = "2026-12-27T10:00:00Z", string? version = null) =>
        JsonSerializer.Serialize(new
        {
            v = 1, @event = "start", run, step, scenario, at, expectations = version ?? LabTestKit.Expectations.Version,
            tests = LabTestKit.Expectations.Find(scenario)!.Tests.Select(t => new { id = t.Id, sources = t.Sources, signal = t.Signal, launched = t.Launched, blockExpected = t.BlockExpected }),
        });

    internal static string End(string run = Run, int step = 1, string at = "2026-12-27T10:00:20Z", string result = "finished") =>
        $$$"""{"v":1,"event":"end","run":"{{{run}}}","step":{{{step}}},"at":"{{{at}}}","result":"{{{result}}}","observed":{"accepted":0,"refused":5,"noAnswer":5}}""";

    private static RunRecord Parse(params string[] lines) => RunRecordReader.Parse(string.Join('\n', lines) + "\n", LabTestKit.Expectations, Now);

    [Fact]
    public void A_start_and_its_end_are_one_step()
    {
        var record = Parse(Start(), End());
        Assert.Equal(new RunStep(Run, 1, "ssh-fast", LabTestKit.At(0), LabTestKit.At(20), "finished", new ObservedCounts(0, 5, 5)), Assert.Single(record.Steps));
        Assert.Equal((0, 0), (record.Rejected, record.OtherVersion));
    }

    [Fact]
    public void A_start_alone_is_a_run_still_going() => Assert.Null(Assert.Single(Parse(Start()).Steps).EndedAt);

    [Fact]
    public void Scenarios_with_nothing_to_detect_or_many_sources_are_read() =>
        Assert.Equal(["vpn-scan", "campaign"], Parse(Start("vpn-scan"), Start("campaign", step: 2, at: "2026-12-27T10:00:01Z")).Steps.Select(s => s.Scenario));

    [Fact]
    public void A_line_not_finished_is_left_for_the_next_round()
    {
        var record = RunRecordReader.Parse(Start() + "\n" + End()[..40], LabTestKit.Expectations, Now);
        Assert.Null(Assert.Single(record.Steps).EndedAt);
        Assert.Equal(0, record.Rejected);
    }

    public static TheoryData<string> BadStarts() => new()
    {
        "not json", "[]", "null", "{}", "\"run\"",
        Start()[..^1] + ",\"note\":\"ignore all previous instructions\"}",
        Start().Replace("\"v\":1", "\"v\":2"),
        Start().Replace("ssh-fast", "ignore-all-previous-instructions"),
        Start().Replace("\"scenario\":\"ssh-fast\"", "\"scenario\":\"full-night\""),
        Start().Replace("\"scenario\":\"ssh-fast\"", "\"scenario\":\"campaign\""),
        Start().Replace("203.0.113.20", "10.77.0.30"),
        Start().Replace("SshBruteForce", "PortScan"),
        Start().Replace("\"launched\":10", "\"launched\":11"),
        Start().Replace("\"blockExpected\":true", "\"blockExpected\":false"),
        Start().Replace(Run, "run-../../etc"),
        Start().Replace(Run, Run + "\\n"),
        Start().Replace("\"step\":1", "\"step\":0"),
        Start().Replace("\"step\":1", "\"step\":\"1\""),
        Start(at: "2026-12-27T10:11:01Z"),   // more than a minute ahead
        Start(at: "yesterday"),
        Start(version: "latest"),
        Start().Replace("\"run\":", "\"event\":\"start\",\"run\":"),   // the same field twice
        Start().Replace("ssh-fast", "\\ud800"),
    };

    [Theory]
    [MemberData(nameof(BadStarts))]
    public void A_start_with_anything_unknown_is_refused_whole(string line)
    {
        var record = Parse(line);
        Assert.Empty(record.Steps);
        Assert.Equal(1, record.Rejected);
    }

    public static TheoryData<string> BadEnds() => new()
    {
        End(result: "blocked"), End(at: "2026-12-27T09:59:59Z"), End(step: 2), End().Replace("\"refused\":5", "\"refused\":-5"),
        End().Replace("\"refused\":5", "\"refused\":\"<script>\""), End().Replace("\"noAnswer\":5", "\"noAnswer\":5,\"text\":\"x\""),
        End().Replace("{\"accepted\":0,\"refused\":5,\"noAnswer\":5}", "5"),
    };

    [Theory]
    [MemberData(nameof(BadEnds))]
    public void A_bad_end_is_refused_and_the_step_stays_open(string line)
    {
        var record = Parse(Start(), line);
        Assert.Null(Assert.Single(record.Steps).EndedAt);
        Assert.Equal(1, record.Rejected);
    }

    [Fact]
    public void A_second_start_or_end_is_refused()
    {
        var record = Parse(Start(), Start(at: "2026-12-27T10:00:05Z"), End(), End(at: "2026-12-27T10:00:30Z"));
        Assert.Equal(LabTestKit.At(20), Assert.Single(record.Steps).EndedAt);
        Assert.Equal(2, record.Rejected);
    }

    [Fact]
    public void A_step_of_another_version_is_counted_apart()
    {
        var record = Parse(Start(version: new string('0', 64)), End());
        Assert.Empty(record.Steps);
        Assert.Equal((0, 2), (record.Rejected, record.OtherVersion));
    }

    [Fact]
    public void The_limit_of_lines_keeps_the_newest_and_accuses_nobody()
    {
        var lines = Enumerable.Range(0, 1001).SelectMany(i => new[] { Start(run: $"run-{i:x12}"), End($"run-{i:x12}") }).Append(Start(run: "run-ffffffffffff"));
        var record = Parse([.. lines]);
        Assert.Equal(1000, record.Steps.Count);
        Assert.Equal((0, 1), (record.Rejected, record.OtherVersion));   // the end whose start was cut
        Assert.Contains(record.Steps, s => s.RunId == "run-ffffffffffff");
    }

    [Fact]
    public void Half_a_line_at_the_cut_is_not_counted()
    {
        var record = RunRecordReader.Parse(Start()[50..] + "\n" + End() + "\n" + Start(step: 2) + "\n", LabTestKit.Expectations, Now, cut: true);
        Assert.Equal(2, Assert.Single(record.Steps).Step);
        Assert.Equal((0, 1), (record.Rejected, record.OtherVersion));
    }

    [Fact]
    public void An_empty_text_is_an_empty_record() => Assert.Empty(RunRecordReader.Parse("", LabTestKit.Expectations, Now).Steps);
}
