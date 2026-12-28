using System.Globalization;
using System.Text.RegularExpressions;
using IntrusionSentinel.Core.Analysis;
using IntrusionSentinel.Core.Models;
using IntrusionSentinel.Core.Parsing;
using IntrusionSentinel.Core.Queries;

namespace IntrusionSentinel.Core.LabTests;

/// <summary>The five outcomes of a test.</summary>
public static class LabOutcomes
{
    public const string Blocked = "detected-and-blocked";
    public const string NotBlocked = "detected-not-blocked";
    public const string GuardianGap = "missed-guardian-gap";
    public const string RuleGap = "missed-rule-gap";
    public const string Inconclusive = "inconclusive";
}

/// <summary>Why a test is inconclusive.</summary>
public static class LabReasons
{
    public const string AlreadyBanned = "already-banned";
    public const string Overlapping = "overlapping-run";
    public const string RunFailed = "run-failed";
    public const string RunInterrupted = "run-interrupted";
    public const string GuardianUnknown = "guardian-state-unknown";
    public const string FindingAlreadyOpen = "finding-already-open";
    public const string DidNotTakePlace = "attack-did-not-take-place";
}

/// <summary>Who acts on a test.</summary>
public static class LabActors
{
    public const string Nobody = "nobody";
    public const string Administrator = "administrator";
    public const string Developer = "developer";
    public const string Repeat = "repeat-the-test";
}

/// <summary>The judgement of one test. Identifiers, times and counts only: no text from the logs or the record. <c>Blocked</c>: the
/// requests the web firewall refused, one by one; null when it only watches.</summary>
public sealed record TestResult(string Id, IReadOnlyList<string> Sources, string Expected, IReadOnlyList<string> Reported, string Outcome, string? Reason,
    bool BlockExpected, string? BlockedBy, DateTimeOffset? BlockedAt, DateTimeOffset? SucceededAt, bool BlockTooLate, string? GapGuardian, string? GapState,
    int Launched, int? Seen, bool CountComparable, bool Partial, bool Disagreement, string Actor, string? Finding = null, string? Fix = null, int? Blocked = null);

/// <summary>One step judged, once: a later change of the server does not change it. No tests when there was nothing to detect.
/// <c>Reason</c>: the run failed or was interrupted, so the absence of a signal proves nothing.</summary>
public sealed record StepResult(string RunId, int Step, string Scenario, DateTimeOffset From, DateTimeOffset To, DateTimeOffset JudgedAt, bool NothingToDetect,
    IReadOnlyList<string> UnexpectedSignals, IReadOnlyList<TestResult> Tests, string? Reason = null);

/// <summary>A VPN user's last connection: the address and when.</summary>
public sealed record VpnSeen(string Ip, DateTimeOffset Handshake);

/// <summary>
/// The server's own evidence. <c>Events</c>: the logs of the period and of the 24 hours before, host alerts tied to their
/// address. <c>Types</c>: the attack types the toolkit reports for each address in a period. <c>Findings</c>: the posture
/// findings open over a period.
/// </summary>
public sealed record LabEvidence(IReadOnlyList<LogEvent> Events, Func<Period, IReadOnlyDictionary<string, IReadOnlyList<string>>> Types,
    Func<Period, IReadOnlyList<string>> Findings, IReadOnlyList<VpnSeen> Vpn, GuardianHistory Guardians);

/// <summary>
/// Gives each test one of the five outcomes, by fixed rules (<c>specs/002-lab-test-report/data-model.md</c>). Detection and block come
/// from the server's evidence; what the attacker observed only raises <c>Disagreement</c>. Pure.
/// </summary>
public static partial class TestJudge
{
    /// <summary>The clocks and the logs are to the second: evidence this close to the step still counts.</summary>
    public static readonly TimeSpan Tolerance = TimeSpan.FromSeconds(5);

    /// <summary>A step with no end after this long was interrupted.</summary>
    public static readonly TimeSpan Interrupted = TimeSpan.FromMinutes(15);

    private const string Waf = "modsecurity";
    private const string VpnHandshake = "vpn-handshake";
    private const string VpnFinding = "vpn-unexpected-country";

    /// <summary>The period whose evidence counts for a step: it never reaches into another step from the same address.</summary>
    public static Period WindowOf(RunStep step, IReadOnlyList<RunStep> all, LabExpectations expectations)
    {
        var end = EndOf(step);
        var (from, to) = (step.StartedAt - Tolerance, end + Tolerance);
        foreach (var other in all.Where(o => !Same(o, step) && SharesSource(o, step, expectations)))
        {
            if (EndOf(other) <= step.StartedAt && EndOf(other) > from) from = EndOf(other);
            if (other.StartedAt >= end && other.StartedAt < to) to = other.StartedAt;
        }
        return new Period(from, to);
    }

    public static StepResult Judge(RunStep step, IReadOnlyList<RunStep> all, LabExpectations expectations, LabEvidence evidence, DateTimeOffset now)
    {
        var scenario = expectations.Find(step.Scenario) ?? throw new ArgumentException("unknown scenario", nameof(step));
        var window = WindowOf(step, all, expectations);
        var events = evidence.Events.Where(e => e.Time >= window.From && e.Time <= window.To).ToList();
        var types = evidence.Types(window);
        var unexpected = scenario.NothingToDetect ? Unexpected(step, scenario, all, expectations, evidence, window, types) : [];
        var tests = scenario.Tests.Select(t => Judge(t, step, all, expectations, evidence, window, events, types)).ToList();
        return new StepResult(step.RunId, step.Step, step.Scenario, step.StartedAt, EndOf(step), now, scenario.NothingToDetect, unexpected, tests,
            step.EndedAt is null ? LabReasons.RunInterrupted : step.Result != RunStep.Finished ? LabReasons.RunFailed : null);
    }

    private static TestResult Judge(TestExpectation test, RunStep step, IReadOnlyList<RunStep> all, LabExpectations expectations, LabEvidence evidence,
        Period window, List<LogEvent> events, IReadOnlyDictionary<string, IReadOnlyList<string>> types)
    {
        var guardians = evidence.Guardians;
        var (start, end) = (step.StartedAt, EndOf(step));
        var actors = test.Actors.ToHashSet(StringComparer.Ordinal);
        var own = events.Where(e => test.Sources.Contains(e.SourceIp)).ToList();
        var handshakes = evidence.Vpn.Where(v => test.Sources.Contains(v.Ip) && v.Handshake >= window.From && v.Handshake <= window.To).ToList();

        var reported = test.Sources.SelectMany(s => types.GetValueOrDefault(s) ?? []).Distinct().Order(StringComparer.Ordinal).ToList();
        var findingOpen = test.Finding is { } finding && evidence.Findings(window).Contains(finding);
        var detected = test.Finding is null ? reported.Contains(test.Type.ToString()!) : findingOpen && handshakes.Count > 0;
        if (test.Finding is not null && detected) reported.Add(test.Finding);

        var succeeded = events.Where(e => actors.Contains(e.SourceIp) && IsSuccess(e)).Select(e => (DateTimeOffset?)e.Time)
            .Concat(handshakes.Select(h => (DateTimeOffset?)h.Handshake)).Min();
        var seen = AttackCounter.Seen(test.Count, test.Type, own);
        int? refused = test.Blockers.Contains(Waf) && guardians.ModeDuring(Waf, start, end) == "blocking" ? own.Count(e => IsWafAlert(e, test)) : null;
        var block = test.Blockers.Select(b => (Guardian: b, At: BlockedAt(b, test, own, guardians, start, end, refused, seen))).Where(b => b.At is not null)
            .OrderBy(b => b.At).FirstOrDefault();
        // The web firewall refuses the request itself. A ban acts on what comes after it: once the attack is over, or in its last
        // second, it stopped nothing.
        var inTime = block.At is { } at && (succeeded is null || at < succeeded) && (block.Guardian is Waf or "ufw" || step.EndedAt is null || at < step.EndedAt);

        var comparable = AttackCounter.Comparable(seen, test.Launched,
            own.Any(e => IsBan(e, test) && e.Time < end) || block.Guardian == "crowdsec-bouncer" && block.At < end);
        var access = AccessOf(test, step, events, handshakes, guardians, start, end);

        string? reason = null, gapGuardian = null, gapState = null;
        string outcome;
        if (BannedAt(start, end, actors, evidence)) (outcome, reason) = (LabOutcomes.Inconclusive, LabReasons.AlreadyBanned);
        else if (all.Any(o => Overlaps(o, step, test, expectations))) (outcome, reason) = (LabOutcomes.Inconclusive, LabReasons.Overlapping);
        else if (detected) outcome = inTime ? LabOutcomes.Blocked : LabOutcomes.NotBlocked;
        else if (findingOpen) (outcome, reason) = (LabOutcomes.Inconclusive, LabReasons.FindingAlreadyOpen);
        else if (step.EndedAt is null) (outcome, reason) = (LabOutcomes.Inconclusive, LabReasons.RunInterrupted);
        else if (step.Result != RunStep.Finished) (outcome, reason) = (LabOutcomes.Inconclusive, LabReasons.RunFailed);
        else if (access == Access.Refused) (outcome, reason) = (LabOutcomes.Inconclusive, LabReasons.DidNotTakePlace);
        else if (access == Access.Unknown) (outcome, reason) = (LabOutcomes.Inconclusive, LabReasons.GuardianUnknown);
        else
        {
            var states = test.Needs.Select(n => (Name: n, State: guardians.StatusDuring(n, start, end))).ToList();
            var gap = states.FirstOrDefault(s => s.State is not (GuardianHistory.Ok or GuardianHistory.Unknown));
            if (gap.Name is not null) (outcome, gapGuardian, gapState) = (LabOutcomes.GuardianGap, gap.Name, gap.State);
            else if (states.Any(s => s.State == GuardianHistory.Unknown) || test.Requires == "ssh-password" && guardians.SshPasswordsDuring(start, end) is null)
                (outcome, reason) = (LabOutcomes.Inconclusive, LabReasons.GuardianUnknown);
            else outcome = LabOutcomes.RuleGap;
        }

        var isDetected = outcome is LabOutcomes.Blocked or LabOutcomes.NotBlocked;
        return new TestResult(test.Id, test.Sources, test.Signal, reported, outcome, reason, test.BlockExpected, block.Guardian, block.At, succeeded,
            block.At is not null && !inTime, gapGuardian, gapState, test.Launched, seen, comparable, isDetected && comparable && seen < test.Launched,
            step.Observed is { NoAnswer: > 0 } && block.At is null && !own.Any(e => e.Kind is LogEventKind.Ban or LogEventKind.FirewallBlock)
                || step.Observed is { Accepted: > 0 } && access == Access.Unknown,
            outcome switch
            {
                LabOutcomes.Blocked => LabActors.Nobody,
                LabOutcomes.NotBlocked => test.BlockExpected ? LabActors.Administrator : LabActors.Nobody,
                LabOutcomes.GuardianGap => LabActors.Administrator,
                LabOutcomes.RuleGap => LabActors.Developer,
                _ => LabActors.Repeat,
            }, Blocked: refused);
    }

    // The server's own proof that the attacker got what they wanted.
    private static bool IsSuccess(LogEvent e) => e.Kind is LogEventKind.AcceptedLogin or LogEventKind.HostAlert || e is { Kind: LogEventKind.IdsAlert, Outbound: true };

    private static DateTimeOffset? BlockedAt(string guardian, TestExpectation test, List<LogEvent> own, GuardianHistory guardians, DateTimeOffset start, DateTimeOffset end,
        int? refused, int? seen)
    {
        bool Blocking() => guardians.ModeDuring(guardian, start, end) == "blocking";
        return guardian switch
        {
            "fail2ban" => First(e => IsBan(e, test)),
            "ufw" => First(e => e.Kind == LogEventKind.FirewallBlock),
            // One request refused does not stop the others: it is a block when every attack seen was refused.
            Waf when refused > 0 && refused >= (seen ?? 0) => First(e => IsWafAlert(e, test)),
            "crowdsec-bouncer" when Blocking() => First(e => e.Kind == LogEventKind.CrowdsecDecision),
            _ => null,
        };
        DateTimeOffset? First(Func<LogEvent, bool> is_) => own.Where(is_).Select(e => (DateTimeOffset?)e.Time).Min();
    }

    private static bool BannedAt(DateTimeOffset start, DateTimeOffset end, HashSet<string> actors, LabEvidence evidence)
    {
        var before = evidence.Events.Where(e => e.Time < start && actors.Contains(e.SourceIp)).ToList();
        return ThreatAnalyzer.CurrentBans(before).Count > 0
            || before.Any(e => e.Kind == LogEventKind.CrowdsecDecision && e.Time + DurationOf(e.Detail) > start)
               && evidence.Guardians.ModeDuring("crowdsec-bouncer", start, end) == "blocking";
    }

    // "4h ban": how long CrowdSec's decision lasts.
    private static TimeSpan DurationOf(string? detail)
    {
        if (Duration().Match(detail ?? "") is not { Success: true } m || !double.TryParse(m.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var n)) return TimeSpan.Zero;
        n = Math.Min(n, 100_000);
        return m.Groups[2].Value switch { "h" => TimeSpan.FromHours(n), "m" => TimeSpan.FromMinutes(n), _ => TimeSpan.FromSeconds(n) };
    }

    private static bool IsWafAlert(LogEvent e, TestExpectation test) => e.Kind == LogEventKind.WafAlert && ModSecurityParser.TypeOf(e) == test.Type;

    // A jail closes its own ports: a ban for SSH does not stop a web attack, nor the other way round. "recidive" closes them all.
    private static bool IsBan(LogEvent e, TestExpectation test)
    {
        if (e.Kind != LogEventKind.Ban) return false;
        var ssh = test.Type is AttackType.SshBruteForce or AttackType.DistributedSshBruteForce or AttackType.LoginAfterFailures;
        return AttackCatalog.FromJail(e.Jail ?? "") switch
        {
            AttackType.RepeatOffender => true,
            AttackType.SshBruteForce => ssh,
            AttackType.WebLoginBruteForce or AttackType.WebVulnerabilityScan or AttackType.RequestFlood => !ssh,
            _ => false,
        };
    }

    // Whether the attack got the login or the VPN it needs. Refused: the server's own evidence says so, and the attacker does not say the
    // opposite. Unknown: no sign of either, which is not good news (a log no longer written looks the same).
    private enum Access { NotNeeded, Unseen, Got, Refused, Unknown }

    private static Access AccessOf(TestExpectation test, RunStep step, List<LogEvent> events, List<VpnSeen> handshakes, GuardianHistory guardians,
        DateTimeOffset start, DateTimeOffset end)
    {
        bool Working(string g) => guardians.StatusDuring(g, start, end) == GuardianHistory.Ok;
        var accepted = step.Observed is { Accepted: > 0 };
        switch (test.Requires)
        {
            case "ssh-password":
                return Working("sshd") && guardians.SshPasswordsDuring(start, end) == false ? Access.Refused : Access.NotNeeded;
            case "login":
                var from = events.Where(e => test.LoginFrom is { } ip ? e.SourceIp == ip : test.Sources.Contains(e.SourceIp)).ToList();
                if (from.Any(e => e.Kind == LogEventKind.AcceptedLogin)) return Access.Got;
                if (!Working("sshd")) return Access.Unseen;
                if (guardians.SshPasswordsDuring(start, end) == false) return Access.Refused;
                return !accepted && from.Any(e => e.Kind is LogEventKind.FailedLogin or LogEventKind.Ban) ? Access.Refused : Access.Unknown;
            case "vpn":
                if (handshakes.Count > 0) return Access.Got;
                if (!Working("wireguard")) return Access.Unseen;
                // WireGuard says nothing of a key it refuses: the attacker's failure is all there is.
                return accepted ? Access.Unknown : Access.Refused;
            default:
                return Access.NotNeeded;
        }
    }

    private static List<string> Unexpected(RunStep step, ScenarioExpectation scenario, IReadOnlyList<RunStep> all, LabExpectations expectations,
        LabEvidence evidence, Period window, IReadOnlyDictionary<string, IReadOnlyList<string>> types)
    {
        var sources = scenario.Sources ?? [];
        // What another step from the same address was launched to cause is not a surprise.
        var explained = all.Where(o => !Same(o, step) && o.StartedAt <= window.To && EndOf(o) >= window.From)
            .SelectMany(o => expectations.Find(o.Scenario)?.Tests ?? []).Where(t => t.Actors.Any(sources.Contains)).Select(t => t.Signal).ToHashSet(StringComparer.Ordinal);
        var signals = sources.SelectMany(s => types.GetValueOrDefault(s) ?? []).Select(t => TestExpectation.TypePrefix + t).ToList();
        // These scenarios never open the VPN: a handshake is news, whatever the posture says of its country.
        if (evidence.Vpn.Any(v => sources.Contains(v.Ip) && v.Handshake >= window.From && v.Handshake <= window.To))
            signals.Add(evidence.Findings(window).Contains(VpnFinding) ? TestExpectation.FindingPrefix + VpnFinding : VpnHandshake);
        return signals.Where(s => !explained.Contains(s)).Distinct().Order(StringComparer.Ordinal).ToList();
    }

    private static bool Overlaps(RunStep other, RunStep step, TestExpectation test, LabExpectations expectations) =>
        // The steps of one run follow each other.
        other.RunId != step.RunId && other.StartedAt <= EndOf(step) && step.StartedAt <= EndOf(other)
        && (expectations.Find(other.Scenario)?.Tests ?? []).Any(t => t.Signal == test.Signal && t.Sources.Intersect(test.Sources).Any());

    private static bool SharesSource(RunStep a, RunStep b, LabExpectations expectations) =>
        (expectations.Find(a.Scenario)?.AllSources ?? []).Intersect(expectations.Find(b.Scenario)?.AllSources ?? []).Any();

    private static bool Same(RunStep a, RunStep b) => a.RunId == b.RunId && a.Step == b.Step;

    private static DateTimeOffset EndOf(RunStep step) => step.EndedAt ?? step.StartedAt + Interrupted;

    [GeneratedRegex(@"\A(\d{1,6})(h|m|s)")]
    private static partial Regex Duration();
}
