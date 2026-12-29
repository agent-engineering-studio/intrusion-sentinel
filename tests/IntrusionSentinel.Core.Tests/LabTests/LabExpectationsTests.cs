using System.Text;
using System.Text.RegularExpressions;
using IntrusionSentinel.Core.LabTests;
using IntrusionSentinel.Core.Models;
using Xunit;

namespace IntrusionSentinel.Core.Tests.LabTests;

public partial class LabExpectationsTests
{
    private static readonly string Scenarios = File.ReadAllText(Path.Combine(LabTestKit.RepoRoot(), "lab/attacker/scenarios.py"));

    [Fact]
    public void Every_scenario_of_the_lab_has_an_expectation() =>
        Assert.Equal(ScenarioRow().Matches(Scenarios).Select(m => m.Groups[1].Value).Order(), LabTestKit.Expectations.Scenarios.Select(s => s.Scenario).Order());

    [Fact]
    public void Every_finding_named_exists_among_the_posture_checks()
    {
        var checks = File.ReadAllText(Path.Combine(LabTestKit.RepoRoot(), "src/IntrusionSentinel.Core/Guard/PostureChecks.cs"));
        var named = LabTestKit.Expectations.Scenarios.SelectMany(s => s.Tests).SelectMany(t => t.Findings.Append(t.Finding)).OfType<string>().Distinct().ToList();
        Assert.NotEmpty(named);
        Assert.All(named, id => Assert.Contains($"\"{id}\"", checks));
    }

    [Fact]
    public void The_sentence_a_person_reads_names_no_type_the_file_leaves_out()
    {
        foreach (Match row in ScenarioRow().Matches(Scenarios))
        {
            var scenario = LabTestKit.Expectations.Find(row.Groups[1].Value)!;
            if (scenario.Steps is not null) continue;
            var said = AnyWord().Matches(row.Value).Select(w => w.Value).Where(w => w != nameof(AttackType.Other) && Enum.GetNames<AttackType>().Contains(w));
            Assert.All(said, type => Assert.Contains(scenario.Tests, t => t.Type.ToString() == type));
        }
    }

    [Fact]
    public void The_steps_of_the_full_night_are_scenarios()
    {
        var steps = LabTestKit.Expectations.Find("full-night")!.Steps!;
        Assert.Equal(11, steps.Count);
        Assert.All(steps, s => Assert.NotEmpty(LabTestKit.Expectations.Find(s)!.Tests));
    }

    [Theory]
    [InlineData("")]
    [InlineData("{\"v\":1,\"scenarios\":[")]
    [InlineData("{\"v\":1,\"scenarios\":[]}")]
    [InlineData("{\"v\":1,\"scenarios\":[null]}")]
    public void A_damaged_file_gives_none(string text) => Assert.Null(LabExpectations.Parse(Encoding.UTF8.GetBytes(text)));

    [Theory]
    [InlineData("type:PortScan", "type:NoSuchAttack")]
    [InlineData("\"needs\": [\"ufw\"]", "\"needs\": [\"clamav\"]")]
    [InlineData("203.0.113.6", "10.77.0.30")]
    [InlineData("\"count\": \"ssh\"", "\"count\": \"guess\"")]
    public void A_value_the_toolkit_does_not_know_gives_none(string from, string to) =>
        Assert.Null(LabExpectations.Parse(Encoding.UTF8.GetBytes(File.ReadAllText(LabTestKit.ExpectationsPath).Replace(from, to, StringComparison.Ordinal))));

    [GeneratedRegex("\"id\": \"([a-z-]+)\", \"phase\".*?(?=\\n    \\{|\\n\\])", RegexOptions.Singleline)]
    private static partial Regex ScenarioRow();

    [GeneratedRegex("[A-Z][A-Za-z]+")]
    private static partial Regex AnyWord();
}
