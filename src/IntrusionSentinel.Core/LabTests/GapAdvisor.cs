using IntrusionSentinel.Core.Fixes;

namespace IntrusionSentinel.Core.LabTests;

/// <summary>
/// For a gap the server's configuration can close: the open posture finding that explains it, and the catalogue fix for that
/// finding. A gap in the toolkit's rules gets neither: no change of the server closes it. Pure, and it proposes nothing.
/// </summary>
public static class GapAdvisor
{
    private static readonly Dictionary<string, string> MissingFinding = new(StringComparer.Ordinal)
    {
        ["fail2ban"] = "fail2ban-missing",
        ["modsecurity"] = "waf-missing",
        ["suricata"] = "ids-missing",
        ["falco"] = "host-monitor-missing",
        ["ufw"] = "firewall-off",
    };

    /// <param name="open">The ids of the posture findings open when the test was judged.</param>
    public static TestResult Advise(TestResult result, TestExpectation test, IReadOnlyCollection<string> open)
    {
        IEnumerable<string> candidates = result.Outcome switch
        {
            LabOutcomes.NotBlocked when result.BlockExpected => test.Findings,
            LabOutcomes.GuardianGap => [$"guardian-stopped-{result.GapGuardian}", $"log-unreadable-{result.GapGuardian}", MissingFinding.GetValueOrDefault(result.GapGuardian!, "")],
            _ => [],
        };
        var finding = candidates.FirstOrDefault(open.Contains);
        return finding is null ? result : result with { Finding = finding, Fix = FixCatalog.All.FirstOrDefault(f => f.Fixes.Contains(finding))?.Id };
    }
}
