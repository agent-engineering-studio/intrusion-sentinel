using IntrusionSentinel.Core.LabTests;
using IntrusionSentinel.Core.Models;
using Xunit;

namespace IntrusionSentinel.Core.Tests.LabTests;

public class AttackCounterTests
{
    private const string Ip = "203.0.113.9";

    private static int? Web(LabTestKit kit) => AttackCounter.Seen("web", AttackType.WebExploitAttempt, kit.Events);

    [Fact]
    public void A_request_seen_by_nginx_and_modsecurity_counts_once() =>
        Assert.Equal(1, Web(new LabTestKit().Web(Ip, 0, "/index.php?id=1").Waf(Ip, 1, "/index.php?id=1%20UNION")));

    [Fact]
    public void A_request_only_modsecurity_saw_is_added() =>
        Assert.Equal(2, Web(new LabTestKit().Web(Ip, 0).Waf(Ip, 0).Waf(Ip, 0, "/contatti.html", method: "POST")));

    [Fact]
    public void Two_equal_requests_count_twice() =>
        Assert.Equal(2, Web(new LabTestKit().Web(Ip, 0).Web(Ip, 1).Waf(Ip, 0).Waf(Ip, 1)));

    [Fact]
    public void The_same_page_much_later_is_another_request() => Assert.Equal(2, Web(new LabTestKit().Web(Ip, 0).Waf(Ip, 3)));

    [Fact]
    public void A_request_of_another_type_does_not_count() => Assert.Equal(1, Web(new LabTestKit().Web(Ip, 0).Web(Ip, 0, "/.env", "env-file")));

    [Fact]
    public void Ssh_counts_the_refused_passwords()
    {
        var kit = new LabTestKit().Wrong(Ip, 0, 1, 2).Login(Ip, 3).Ban(Ip, 4);
        Assert.Equal(3, AttackCounter.Seen("ssh", AttackType.SshBruteForce, kit.Events));
        Assert.Null(AttackCounter.Seen("none", AttackType.PortScan, kit.Events));
    }

    [Theory]
    [InlineData(4, 6, false, true)]
    [InlineData(4, 6, true, false)]    // the ban stopped the rest
    [InlineData(6, 6, true, true)]
    [InlineData(7, 6, false, false)]
    [InlineData(null, 6, false, false)]
    public void The_two_numbers_are_compared_only_when_it_makes_sense(int? seen, int launched, bool banned, bool expected) =>
        Assert.Equal(expected, AttackCounter.Comparable(seen, launched, banned));
}
