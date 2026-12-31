using IntrusionSentinel.Core.Trials;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Trials;

public sealed class TrialPermitsTests
{
    private const string Anna = "11111111-2222-3333-4444-555555555555";
    private static readonly DateTimeOffset Now = new(2026, 12, 30, 9, 0, 0, TimeSpan.Zero);
    private static readonly IReadOnlyList<TrialTarget> Targets = TrialPermits.Targets([
        new TrialTarget("staging.app.example", false, ""),
        new TrialTarget("app.example", true, "prod"),
    ]);

    private static TrialPermitRequest Ask(string host = "staging.app.example", int minutes = 30, string? kept = "shared folder, security, 2026-12",
        DateTimeOffset? from = null, DateTimeOffset? until = null) => new(host, minutes, kept, from, until);

    private static TrialPermit Permit(TrialPermitRequest? request = null)
    {
        var (permit, error) = TrialPermits.Issue(request ?? Ask(), "code", Anna, "anna@example.org", Targets, Now);
        Assert.Null(error);
        return permit!;
    }

    [Theory]
    [InlineData("203.0.113.7")]
    [InlineData("localhost")]
    [InlineData("*.app.example")]
    [InlineData("app.example:8443")]
    [InlineData("https://app.example")]
    [InlineData("app.example/path")]
    [InlineData("app..example")]
    [InlineData("")]
    public void A_target_is_an_exact_host_name_and_nothing_wider(string host) =>
        Assert.Empty(TrialPermits.Targets([new TrialTarget(host, false, "")]));

    [Fact]
    public void Targets_are_lower_case_once_each_and_at_most_twenty()
    {
        var targets = TrialPermits.Targets([new TrialTarget(" App.Example ", true, "prod"), new TrialTarget("app.example", false, ""), null,
            new TrialTarget("b.example", false, "not a name")]);
        Assert.Equal([new TrialTarget("app.example", true, "prod")], targets);
        Assert.Equal(TrialPermits.MaxTargets, TrialPermits.Targets(Enumerable.Range(0, 40).Select(n => new TrialTarget($"a{n}.example", false, ""))).Count);
    }

    [Fact]
    public void A_permit_names_the_operator_the_host_and_the_time_and_keeps_no_code()
    {
        var permit = Permit();
        Assert.Equal((Anna, "anna@example.org", "staging.app.example", false), (permit.ObjectId, permit.Name, permit.Host, permit.Production));
        Assert.Equal((Now, Now.AddMinutes(30)), (permit.IssuedAt, permit.ExpiresAt));
        Assert.Equal(TrialPermits.IdOf("code"), permit.Id);
        Assert.DoesNotContain("code", permit.Id);
        Assert.Null(TrialPermits.WhyNot(permit, Targets, administrator: true, Now.AddMinutes(29)));
    }

    [Theory]
    [InlineData("other.example", 30, "kept")]
    [InlineData("staging.app.example", 0, "kept")]
    [InlineData("staging.app.example", 61, "kept")]
    [InlineData("staging.app.example", 30, "")]
    [InlineData("staging.app.example", 30, null)]
    public void A_request_for_another_host_too_long_or_with_no_authorisation_gives_no_permit(string host, int minutes, string? kept)
    {
        var (permit, error) = TrialPermits.Issue(Ask(host, minutes, kept), "code", Anna, "anna", Targets, Now);
        Assert.Null(permit);
        Assert.NotNull(error);
    }

    [Fact]
    public void Production_needs_a_window_that_holds_now_and_a_shorter_permit()
    {
        static TrialPermit? Try(int minutes, DateTimeOffset? from, DateTimeOffset? until) =>
            TrialPermits.Issue(Ask("app.example", minutes, from: from, until: until), "code", Anna, "anna", Targets, Now).Permit;

        Assert.Null(Try(30, null, null));
        Assert.Null(Try(31, Now.AddMinutes(-5), Now.AddHours(1)));
        Assert.Null(Try(30, Now.AddMinutes(5), Now.AddHours(1)));
        Assert.Null(Try(30, Now.AddHours(-2), Now.AddMinutes(-1)));
        Assert.Null(Try(30, Now.AddHours(-1), Now.AddHours(4)));
        Assert.Null(Try(30, Now.AddHours(1), Now));

        var permit = Try(30, Now.AddMinutes(-5), Now.AddMinutes(20))!;
        Assert.Equal(Now.AddMinutes(20), permit.ExpiresAt);
        Assert.True(permit.Production);
        Assert.Equal("prod", permit.Watch);
    }

    [Fact]
    public void A_permit_stops_holding_when_any_of_its_reasons_goes()
    {
        var permit = Permit();
        Assert.Equal(TrialPermits.Expired, TrialPermits.WhyNot(permit, Targets, true, Now.AddMinutes(30)));
        Assert.Equal(TrialPermits.Expired, TrialPermits.WhyNot(permit, Targets, true, Now.AddMinutes(-1)));
        Assert.Equal(TrialPermits.Revoked, TrialPermits.WhyNot(permit with { Revoked = true }, Targets, true, Now));
        Assert.Equal(TrialPermits.NotAdministrator, TrialPermits.WhyNot(permit, Targets, false, Now));
        Assert.Equal(TrialPermits.NotATarget, TrialPermits.WhyNot(permit, [], true, Now));
        // The host became production after the permit: the permit was for another kind of trial.
        Assert.Equal(TrialPermits.NotATarget, TrialPermits.WhyNot(permit, TrialPermits.Targets([new TrialTarget("staging.app.example", true, "")]), true, Now));

        var production = Permit(Ask("app.example", 30, from: Now.AddMinutes(-5), until: Now.AddMinutes(40)));
        Assert.Null(TrialPermits.WhyNot(production, Targets, true, Now.AddMinutes(10)));
        Assert.Equal(TrialPermits.OutsideWindow, TrialPermits.WhyNot(production with { ExpiresAt = Now.AddHours(2) }, Targets, true, Now.AddMinutes(40)));
    }

    [Fact]
    public void What_a_person_typed_is_one_plain_line()
    {
        var permit = Permit(Ask(kept: "folder <b>\"x\"</b>\nsecond line " + new string('a', 400)));
        Assert.Equal(TrialPermits.MaxAuthorisationLength, permit.AuthorisationKeptAt.Length);
        Assert.DoesNotContain(permit.AuthorisationKeptAt, c => c is '<' or '>' or '"' or '\n');
    }

    [Fact]
    public void Only_the_newest_fifty_are_kept_and_a_permit_is_found_by_its_code_alone()
    {
        IReadOnlyList<TrialPermit> kept = [];
        for (var n = 0; n < 60; n++)
            kept = TrialPermits.Keep(kept, TrialPermits.Issue(Ask(), $"code-{n}", Anna, "anna", Targets, Now.AddMinutes(n)).Permit!);
        Assert.Equal(TrialPermits.MaxKept, kept.Count);
        Assert.Null(TrialPermits.ByCode(kept, "code-9"));
        Assert.Equal(Now.AddMinutes(59), TrialPermits.ByCode(kept, "code-59")!.IssuedAt);
        Assert.Null(TrialPermits.ByCode(kept, null));
        Assert.Null(TrialPermits.ByCode(kept, kept[0].Id));
        Assert.Equal(32, TrialPermits.NewCode().Length);
        Assert.NotEqual(TrialPermits.NewCode(), TrialPermits.NewCode());
    }
}
