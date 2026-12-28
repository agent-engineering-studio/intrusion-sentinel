using IntrusionSentinel.Core.LabTests;
using Xunit;
using static IntrusionSentinel.Core.Tests.LabTests.LabTestKit;

namespace IntrusionSentinel.Core.Tests.LabTests;

public class GapAdvisorTests
{
    internal static TestResult Result(string outcome, bool blockExpected = true, string? guardian = null, string? reason = null, int? seen = null, bool comparable = false, string id = "web-exploit") =>
        new(id, ["203.0.113.9"], "type:WebExploitAttempt", [], outcome, reason, blockExpected, null, null, null, false, guardian, guardian is null ? null : "stopped",
            6, seen, comparable, false, false, "administrator");

    private static readonly TestExpectation Web = Expectations.Find("web-exploit")!.Tests[0];

    private static (string?, string?) Advise(TestResult r, params string[] open)
    {
        var advised = GapAdvisor.Advise(r, Web, open);
        return (advised.Finding, advised.Fix);
    }

    [Fact]
    public void A_web_firewall_that_only_watches_links_its_finding_and_fix() =>
        Assert.Equal(("waf-detection-only", "waf-enable-blocking"), Advise(Result("detected-not-blocked"), "ssh-password-auth", "crowdsec-no-bouncer", "waf-detection-only"));

    [Fact]
    public void The_first_candidate_that_is_open_wins() =>
        Assert.Equal(("crowdsec-no-bouncer", "crowdsec-enable-bouncer"), Advise(Result("detected-not-blocked"), "crowdsec-no-bouncer"));

    [Fact]
    public void A_closed_finding_is_not_named() => Assert.Equal((null, null), Advise(Result("detected-not-blocked")));

    [Theory]
    [InlineData("falco", "guardian-stopped-falco")]
    [InlineData("falco", "log-unreadable-falco")]
    [InlineData("falco", "host-monitor-missing")]
    [InlineData("suricata", "ids-missing")]
    [InlineData("modsecurity", "waf-missing")]
    [InlineData("fail2ban", "fail2ban-missing")]
    [InlineData("ufw", "firewall-off")]
    public void A_guardian_gap_links_what_is_wrong_with_the_guardian(string guardian, string finding) =>
        Assert.Equal(finding, Advise(Result("missed-guardian-gap", guardian: guardian), finding, "ssh-password-auth").Item1);

    [Fact]
    public void A_finding_with_no_fix_in_the_catalogue_has_none() =>
        Assert.Equal(("guardian-stopped-falco", null), Advise(Result("missed-guardian-gap", guardian: "falco"), "guardian-stopped-falco"));

    [Theory]
    [InlineData("missed-rule-gap")]
    [InlineData("inconclusive")]
    [InlineData("detected-and-blocked")]
    public void Nothing_else_is_sent_to_the_administrator(string outcome) =>
        Assert.Equal((null, null), Advise(Result(outcome), "waf-detection-only", "waf-missing", "guardian-stopped-nginx"));

    [Fact]
    public void An_expected_result_asks_for_nothing() => Assert.Equal((null, null), Advise(Result("detected-not-blocked", blockExpected: false), "waf-detection-only"));
}
