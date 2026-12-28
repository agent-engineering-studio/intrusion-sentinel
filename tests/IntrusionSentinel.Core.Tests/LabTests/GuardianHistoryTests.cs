using IntrusionSentinel.Core.LabTests;
using Xunit;
using static IntrusionSentinel.Core.Tests.LabTests.LabTestKit;

namespace IntrusionSentinel.Core.Tests.LabTests;

public class GuardianHistoryTests
{
    private static GuardianHistory Of(params (double At, string Status)[] samples)
    {
        var h = new GuardianHistory();
        foreach (var (at, status) in samples) h.Add(With(Sample(at), "falco", status, "detection"));
        return h;
    }

    [Theory]
    [InlineData("ok", "ok", "ok")]
    [InlineData("stopped", "stopped", "stopped")]
    [InlineData("ok", "stopped", "unknown")]   // it stopped at some moment between the two
    public void A_run_of_a_second_is_judged_by_the_samples_around_it(string before, string after, string expected) =>
        Assert.Equal(expected, Of((-8, before), (12, after)).StatusDuring("falco", At(0), At(1)));

    [Fact]
    public void A_failure_seen_while_the_attack_ran_is_a_fact() =>
        Assert.Equal("stopped", Of((-10, "ok"), (10, "stopped"), (20, "ok"), (40, "ok")).StatusDuring("falco", At(0), At(30)));

    [Fact]
    public void Samples_too_far_away_say_nothing()
    {
        Assert.Equal("unknown", Of((-50, "ok"), (10, "ok")).StatusDuring("falco", At(0), At(1)));
        Assert.Equal("unknown", Of((-10, "ok"), (50, "ok")).StatusDuring("falco", At(0), At(1)));
        Assert.Equal("unknown", new GuardianHistory().StatusDuring("falco", At(0), At(1)));
    }

    [Fact]
    public void A_hole_left_by_a_restart_is_not_filled() =>
        Assert.Equal("unknown", Of((-10, "ok"), (10, "ok"), (100, "ok"), (130, "ok")).StatusDuring("falco", At(0), At(120)));

    [Fact]
    public void A_change_before_the_samples_that_matter_does_not() =>
        Assert.Equal("ok", Of((-30, "stopped"), (-10, "ok"), (10, "ok")).StatusDuring("falco", At(0), At(1)));

    [Fact]
    public void The_mode_and_the_ssh_setting_are_null_when_they_changed()
    {
        var h = new GuardianHistory();
        h.Add(With(Sample(-10), "modsecurity", mode: "detection"));
        h.Add(With(Sample(10, ssh: false), "modsecurity", mode: "blocking"));
        h.Add(With(Sample(20, ssh: false), "modsecurity", mode: "blocking"));
        Assert.Null(h.ModeDuring("modsecurity", At(0), At(1)));
        Assert.Null(h.SshPasswordsDuring(At(0), At(1)));
        Assert.Equal("blocking", h.ModeDuring("modsecurity", At(12), At(15)));
        Assert.False(h.SshPasswordsDuring(At(12), At(15)));
    }

    [Fact]
    public void A_guardian_nobody_mentions_is_missing() =>
        Assert.Equal("missing", Of((-10, "ok"), (10, "ok")).StatusDuring("clamav", At(0), At(1)));
}
