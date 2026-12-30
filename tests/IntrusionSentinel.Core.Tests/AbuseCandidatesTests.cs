using Microsoft.Extensions.Logging.Abstractions;
using IntrusionSentinel.Core.Actions;
using IntrusionSentinel.Core.Analysis;
using IntrusionSentinel.Core.Geo;
using IntrusionSentinel.Core.Investigation;
using IntrusionSentinel.Core.Queries;
using IntrusionSentinel.Core.Simulation;
using IntrusionSentinel.Server.Actions;
using IntrusionSentinel.Server.Investigation;
using IntrusionSentinel.Server.Sources;
using IntrusionSentinel.Core.Sources;
using Xunit;

namespace IntrusionSentinel.Core.Tests;

/// <summary>The list of abuse reports an agent could send (specs/006-agent-abuse-reports): read-only, the toolkit's proposal.</summary>
public sealed class AbuseCandidatesTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 3, 10, 0, 0, TimeSpan.Zero);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "xrc-abuse-" + Guid.NewGuid().ToString("N"));

    public AbuseCandidatesTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, true);

    // An address that tried passwords over SSH: a real connection, which a forged packet cannot make.
    private static InvestigationResult Attacker(string ip = "203.0.113.7", string level = ThreatLevels.Targeted, int attempts = 40,
        bool desk = true, string scope = GeoLocation.Public, bool trusted = false, bool probesOnly = false)
    {
        var location = new GeoLocation(scope, "DE", "Germany", "Berlin", 52.5, 13.4, "203.0.113.0/24", 64500, "Example Hosting", NetworkKinds.Hosting);
        IReadOnlyList<UserCount> users = probesOnly ? [] : [new UserCount("root", attempts)];
        IReadOnlyList<PortCount> ports = probesOnly ? [new PortCount(23, "telnet", attempts, 1)] : [];
        var report = new IpReport(ip, location, "High", [probesOnly ? "PortScan" : "SshBruteForce"], attempts, 0, false, [], users, 0,
            probesOnly ? attempts : 0, ports, [], [], [], [], [], [], Now.AddHours(-3), Now.AddHours(-1), level);
        var detail = new IpDetailResult("web-01", false, new Period(Now.AddDays(-7), Now), report, [], 1,
            [new TimelineEntry(Now.AddHours(-1), "FailedLogin", "sshd", null, "root", 51000, null, 22, null, null, null, null)], null, trusted);
        var registry = desk ? new RegistryInfo("203.0.113.0/24", "EXAMPLE", null, "DE", "Example Hosting", ["abuse@example.net"], "rdap") : null;
        return InvestigationBuilder.Build(detail, ip, location, null, null, registry, [], [], Now);
    }

    private static AbuseCandidate Candidate(InvestigationResult inv) => AbuseCandidates.Of(inv, AbusePackage.From(inv, "198.51.100.1", "SOC, Example Srl"));

    [Fact]
    public void A_candidate_says_who_what_when_and_where_the_report_goes()
    {
        var c = Candidate(Attacker());

        Assert.Equal("203.0.113.7", c.Ip);
        Assert.Equal(ThreatLevels.Targeted, c.Level);
        Assert.Equal(["SshBruteForce"], c.AttackTypes);
        Assert.Equal(40, c.Attempts);
        Assert.Equal((Now.AddHours(-3), Now.AddHours(-1)), (c.FirstSeen, c.LastSeen));
        Assert.Equal(("Germany", "203.0.113.0/24", "EXAMPLE", NetworkKinds.Hosting), (c.Country, c.Network, c.NetworkOwner, c.NetworkKind));
        Assert.Equal(["abuse@example.net"], c.AbuseDesk);
        Assert.True(c.Sendable);
        Assert.Null(c.NotSendableReason);
        Assert.Equal(AbuseCandidates.NeverAsked, c.ReportState);
    }

    [Fact]
    public void An_address_seen_only_in_what_can_be_forged_is_marked_so()
    {
        Assert.True(Candidate(Attacker()).RealConnections);
        // Closed-port probes alone: one packet with someone else's address makes them.
        Assert.False(Candidate(Attacker(probesOnly: true)).RealConnections);
    }

    [Fact]
    public void Without_an_abuse_desk_the_candidate_is_listed_as_not_sendable_with_the_reason()
    {
        var c = Candidate(Attacker(desk: false));

        Assert.False(c.Sendable);
        Assert.Empty(c.AbuseDesk);
        Assert.Contains("no abuse desk", c.NotSendableReason);
    }

    [Fact]
    public void The_state_of_the_report_comes_from_its_action()
    {
        var inv = Attacker();
        var package = AbusePackage.From(inv, "198.51.100.1", "SOC, Example Srl")! with
        {
            ActionId = "act-0123456789ab", Status = ActionStatuses.Sent, SentBy = "soc@example.com", SentAt = Now.AddMinutes(-5),
        };

        var c = AbuseCandidates.Of(inv, package);

        Assert.Equal((ActionStatuses.Sent, "act-0123456789ab", Now.AddMinutes(-5)), (c.ReportState, c.ActionId, c.SentAt));
    }

    [Theory]
    [InlineData(ThreatLevels.Targeted, GeoLocation.Public, false, true)]
    [InlineData(ThreatLevels.Dangerous, GeoLocation.Public, false, true)]
    [InlineData(ThreatLevels.Noise, GeoLocation.Public, false, false)]      // a harmless scanner
    [InlineData(ThreatLevels.Dangerous, GeoLocation.Private, false, false)] // never a private address
    [InlineData(ThreatLevels.Dangerous, GeoLocation.Public, true, false)]   // never a trusted source
    public void Only_a_public_untrusted_attacker_is_a_candidate(string level, string scope, bool trusted, bool expected)
    {
        Assert.Equal(expected, AbuseCandidates.IsCandidate(Attacker(level: level, scope: scope, trusted: trusted), Now));
    }

    [Fact]
    public void The_candidate_rule_is_the_one_a_report_abuse_action_has_on_its_target()
    {
        // Whatever the list offers, the action must accept, and the other way round: same level, same scopes, same 7 days.
        var limits = new ActionLimits(ActionLevel.Block);
        foreach (var inv in new[]
                 {
                     Attacker(), Attacker(level: ThreatLevels.Noise), Attacker(scope: GeoLocation.Private), Attacker(trusted: true),
                     Attacker(scope: GeoLocation.Documentation),
                 })
        foreach (var at in new[] { Now, Now.AddDays(6), Now.AddDays(8) })
        {
            var facts = new TargetFacts(inv.Trusted, inv.Location.Scope, ThreatLevels.Of(inv.Report!.Level), inv.Report.LastSeen,
                inv.Location.NetworkKind, inv.Location.Network, 1, true, false, true);
            var action = ActionPolicy.Check(ActionIds.ReportAbuse, inv.Ip, null, facts, limits, at);
            Assert.Equal(action.Accepted, AbuseCandidates.IsCandidate(inv, at));
            if (!action.Accepted) Assert.NotEmpty(AbuseCandidates.WhyNot(inv, at));
        }
    }

    [Fact]
    public void A_report_with_a_placeholder_left_is_not_complete_and_says_which()
    {
        var inv = Attacker();

        var whole = AbuseCandidates.Of(inv, AbusePackage.From(inv, "198.51.100.1", "SOC, Example Srl"));
        var partial = AbuseCandidates.Of(inv, AbusePackage.From(inv, "198.51.100.1", null));

        Assert.True(whole.Complete);
        Assert.Empty(whole.Placeholders);
        Assert.False(partial.Complete);
        Assert.Equal([AbusePackage.SignaturePlaceholder], partial.Placeholders);
        Assert.Contains("placeholders", AbuseCandidates.Notice);
    }

    [Fact]
    public void The_report_of_one_address_says_what_it_is_and_whether_the_address_made_real_connections()
    {
        var real = AbusePackage.From(Attacker(), "198.51.100.1", "SOC, Example Srl")!;
        var forgeable = AbusePackage.From(Attacker(probesOnly: true), "198.51.100.1", "SOC, Example Srl");

        Assert.True(real.RealConnections);
        Assert.Equal(AbuseCandidates.Notice, real.Notice);
        if (forgeable is not null) Assert.False(forgeable.RealConnections);
    }

    [Theory]
    [InlineData("abuse@example.net", true)]
    [InlineData("abuse+team@mail.example.net", true)]
    [InlineData("abuse@example.net,victim@example.org", false)]   // two recipients in one value
    [InlineData("abuse@example.net;victim@example.org", false)]
    [InlineData("Abuse <abuse@example.net>", false)]
    [InlineData("abuse@example.net victim@example.org", false)]
    [InlineData("abuse@@example.net", false)]
    [InlineData("abuse@localhost", false)]
    [InlineData("abuse@example..net", false)]
    [InlineData("abuse@exämple.net", false)]
    [InlineData("@example.net", false)]
    public void The_abuse_desk_is_one_plain_address_or_it_is_not_used(string value, bool expected)
    {
        Assert.Equal(expected, OutsideAnswers.IsOneAddress(value));
    }

    [Fact]
    public void The_list_puts_the_most_serious_first_then_real_connections_then_the_busiest()
    {
        var result = AbuseCandidates.Build("web-01", false, new Period(Now.AddDays(-7), Now),
        [
            Candidate(Attacker("203.0.113.1", ThreatLevels.Targeted, 10)),
            Candidate(Attacker("203.0.113.2", ThreatLevels.Targeted, 900, probesOnly: true)),
            Candidate(Attacker("203.0.113.3", ThreatLevels.Dangerous, 5)),
            Candidate(Attacker("203.0.113.4", ThreatLevels.Targeted, 50)),
        ]);

        Assert.Equal(["203.0.113.3", "203.0.113.4", "203.0.113.1", "203.0.113.2"], result.Candidates.Select(c => c.Ip));
        Assert.Equal(0, result.LeftOut);
    }

    [Fact]
    public void The_list_carries_a_fixed_number_and_says_how_many_it_left_out()
    {
        var many = Enumerable.Range(1, AbuseCandidates.Max + 7).Select(i => Candidate(Attacker($"203.0.113.{i}", attempts: i)));

        var result = AbuseCandidates.Build("web-01", false, new Period(Now.AddDays(-7), Now), many, more: 3);

        Assert.Equal(AbuseCandidates.Max, result.Candidates.Count);
        Assert.Equal(10, result.LeftOut);
    }

    [Fact]
    public void Every_answer_says_what_the_list_is_and_marks_the_registry_text_as_untrusted()
    {
        var result = AbuseCandidates.Build("web-01", false, new Period(Now.AddDays(-7), Now), []);

        Assert.Empty(result.Candidates);
        Assert.Contains("No person approved", result.Notice);
        Assert.Contains("cannot be taken", result.Notice);
        Assert.Contains("realConnections is false", result.Notice);
        Assert.Contains("candidates[].abuseDesk", result.Untrusted.Fields);
        Assert.Contains("candidates[].networkOwner", result.Untrusted.Fields);
    }

    [Fact]
    public async Task The_service_lists_the_attackers_of_the_period_and_changes_nothing()
    {
        var queries = new IntrusionQueries(new SimulatedLogSource(new SimulationOptions()), new SyntheticGeo(), new IntrusionPolicy());
        // No registry is asked in a test: the simulated source gives its own invented one.
        var investigations = new InvestigationService(new InvestigationOptions { Rdap = false, ReverseDns = false }, new HttpClient(), TimeProvider.System,
            NullLogger<InvestigationService>.Instance);
        var state = Path.Combine(_dir, "svc-state");
        Directory.CreateDirectory(state);
        var store = Path.Combine(_dir, "svc", "actions.json");
        var service = new ActionService(new ActionOptions
        {
            StorePath = store, DecisionsPath = Path.Combine(state, "decisions.jsonl"), SwitchPath = Path.Combine(state, "level"),
        }, investigations, new InvestigationOptions(), NullLogger<ActionService>.Instance);
        var now = TimeProvider.System.GetUtcNow();
        var period = queries.Resolve(now, 24, null, null);
        var expected = queries.Summary(now, period, IntrusionQueries.MaxTop, ThreatLevel.Targeted).TopAttackers
            .Where(a => ThreatLevels.Of(a.Level) >= ThreatLevel.Targeted && a.Location.Scope == GeoLocation.Public).Select(a => a.Ip).ToHashSet();
        var before = Directory.GetFileSystemEntries(_dir, "*", SearchOption.AllDirectories).Order().ToList();

        var result = await service.CandidatesAsync(queries, now, 24, default);

        Assert.NotEmpty(result.Candidates);
        Assert.All(result.Candidates, c => Assert.Contains(c.Ip, expected));
        Assert.All(result.Candidates, c => Assert.True(ThreatLevels.Of(c.Level) >= ThreatLevel.Targeted));
        Assert.All(result.Candidates, c => Assert.Equal(AbuseCandidates.NeverAsked, c.ReportState));
        // Sendable means that there is a recipient; not sendable always says why.
        Assert.All(result.Candidates, c => Assert.Equal(c.Sendable, c.NotSendableReason is null));
        Assert.All(result.Candidates.Where(c => c.Sendable), c => Assert.NotEmpty(c.AbuseDesk));
        Assert.Equal(result.Candidates.OrderByDescending(c => (int)ThreatLevels.Of(c.Level)).Select(c => c.Level), result.Candidates.Select(c => c.Level));
        Assert.Equal(AbuseCandidates.Notice, result.Notice);
        // Read-only: asking for the list writes no file and asks for no action.
        Assert.Equal(before, Directory.GetFileSystemEntries(_dir, "*", SearchOption.AllDirectories).Order().ToList());
        Assert.False(File.Exists(store));

        // Asked again within a minute: the same answer, without asking the dossiers again.
        Assert.Same(result, await service.CandidatesAsync(queries, now.AddSeconds(30), 24, default));
        Assert.NotSame(result, await service.CandidatesAsync(queries, now.AddSeconds(30), 48, default));
        // More than the action's own period is not offered: 30 days are read as 7.
        var week = await service.CandidatesAsync(queries, now.AddSeconds(31), 720, default);
        Assert.True(week.Period.To - week.Period.From <= TimeSpan.FromHours(AbuseCandidates.MaxHours) + TimeSpan.FromMinutes(1));
        // And no single report for an address the toolkit does not count as an attacker.
        // Judged over the same 7 days the report itself looks at.
        var sevenDays = queries.Resolve(now, 168, null, null);
        var noise = queries.Summary(now, sevenDays, IntrusionQueries.MaxTop).TopAttackers.FirstOrDefault(a => ThreatLevels.Of(a.Level) < ThreatLevel.Targeted);
        if (noise is not null)
            Assert.Null(service.Package(await investigations.InvestigateAsync(queries, now, sevenDays, noise.Ip, true, default), now));
    }

    [Fact]
    public async Task A_caller_that_went_away_stops_the_list()
    {
        var queries = new IntrusionQueries(new SimulatedLogSource(new SimulationOptions()), new SyntheticGeo(), new IntrusionPolicy());
        var investigations = new InvestigationService(new InvestigationOptions { Rdap = false, ReverseDns = false }, new HttpClient(), TimeProvider.System,
            NullLogger<InvestigationService>.Instance);
        var state = Path.Combine(_dir, "svc-state");
        Directory.CreateDirectory(state);
        var service = new ActionService(new ActionOptions
        {
            StorePath = Path.Combine(_dir, "svc", "actions.json"), DecisionsPath = Path.Combine(state, "decisions.jsonl"), SwitchPath = Path.Combine(state, "level"),
        }, investigations, new InvestigationOptions(), NullLogger<ActionService>.Instance);
        using var gone = new CancellationTokenSource();
        gone.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => service.CandidatesAsync(queries, TimeProvider.System.GetUtcNow(), 24, gone.Token));
    }
}
