using IntrusionSentinel.Core.Analysis;
using IntrusionSentinel.Core.Geo;
using IntrusionSentinel.Core.LabTests;
using IntrusionSentinel.Core.Models;
using IntrusionSentinel.Core.Queries;
using IntrusionSentinel.Core.Sources;

namespace IntrusionSentinel.Core.Tests.LabTests;

/// <summary>The real expectations, a made-up server whose logs the real analyzer reads, and its guardians.</summary>
internal sealed class LabTestKit
{
    public static readonly DateTimeOffset T0 = new(2026, 12, 27, 10, 0, 0, TimeSpan.Zero);
    public static readonly string ExpectationsPath = Path.Combine(RepoRoot(), "lab/attacker/expectations.json");
    public static readonly LabExpectations Expectations = LabExpectations.Parse(File.ReadAllBytes(ExpectationsPath))!;
    public static readonly string[] AllGuardians = [.. LabExpectations.Guardians];

    public List<LogEvent> Events { get; } = [];
    public List<VpnSeen> Vpn { get; } = [];
    public List<string> OpenFindings { get; } = [];
    public GuardianHistory Guardians { get; private set; } = new();

    public LabTestKit() => Watch();

    public static DateTimeOffset At(double seconds) => T0.AddSeconds(seconds);

    /// <summary>Samples every 10 seconds from two minutes before to five minutes after T0.</summary>
    public LabTestKit Watch(Func<double, GuardianSample, GuardianSample>? change = null)
    {
        Guardians = new GuardianHistory();
        for (var s = -120; s <= 300; s += 10)
        {
            var sample = Sample(s);
            Guardians.Add(change?.Invoke(s, sample) ?? sample);
        }
        return this;
    }

    public static GuardianSample Sample(double seconds, bool? ssh = true) => new(At(seconds),
        AllGuardians.Select(g => new GuardianState(g, "ok", g switch { "modsecurity" => "detection", "crowdsec-bouncer" => "off", "fail2ban" or "ufw" => "blocking", _ => null })).ToList(), ssh);

    public static GuardianSample With(GuardianSample sample, string guardian, string status = "ok", string? mode = null) =>
        sample with { Guardians = sample.Guardians.Select(g => g.Name == guardian ? new GuardianState(guardian, status, mode) : g).ToList() };

    public static RunStep Step(string scenario, double from = 0, double? to = 20, string result = RunStep.Finished, string run = "run-000000000001", int step = 1, int noAnswer = 0) =>
        new(run, step, scenario, At(from), to is { } t ? At(t) : null, to is null ? null : result, to is null ? null : new ObservedCounts(0, 0, noAnswer));

    public StepResult Judge(RunStep step, params RunStep[] others)
    {
        var evidence = new LabEvidence(Events.OrderBy(e => e.Time).ToList(), TypesIn,
            _ => OpenFindings, Vpn, Guardians);
        return TestJudge.Judge(step, [step, .. others], Expectations, evidence, At(300));
    }

    /// <summary>What the real analyzer reports for each address.</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<string>> TypesIn(Period p) =>
        new IntrusionQueries(new Source(Events), new NoGeoLocator(), new IntrusionPolicy())
            .Attempts(At(300), p, null, null, null, 100).Top.ToDictionary(r => r.Ip, r => r.AttackTypes);

    public LabTestKit Wrong(string ip, params double[] at) => Add(at, s => new LogEvent(At(s), LogEventKind.FailedLogin, LogOrigin.Auth, ip, User: "root", Method: "password"));
    public LabTestKit Login(string ip, double at) => Add([at], s => new LogEvent(At(s), LogEventKind.AcceptedLogin, LogOrigin.Auth, ip, User: "operatore", Method: "password"));
    public LabTestKit Ban(string ip, double at, string jail = "sshd") => Add([at], s => new LogEvent(At(s), LogEventKind.Ban, LogOrigin.Fail2ban, ip, Jail: jail));
    public LabTestKit Dropped(string ip, double at, params int[] ports) => Add(ports.Select(_ => at).ToArray(), (s, i) => new LogEvent(At(s), LogEventKind.FirewallBlock, LogOrigin.Firewall, ip, TargetPort: ports[i], Protocol: "TCP"));
    public LabTestKit Decision(string ip, double at) => Add([at], s => new LogEvent(At(s), LogEventKind.CrowdsecDecision, LogOrigin.Crowdsec, ip, Rule: "crowdsecurity/ssh-bf", Detail: "4h ban"));
    public LabTestKit Waf(string ip, double at, string path = "/index.php", string family = "sqli", string method = "GET") =>
        Add([at], s => new LogEvent(At(s), LogEventKind.WafAlert, LogOrigin.ModSecurity, ip, Method: method, Path: path, Rule: "SQL Injection Attack Detected via libinjection", Detail: family, Score: 5));
    public LabTestKit Web(string ip, double at, string path = "/index.php", string rule = "sql-injection") =>
        Add([at], s => new LogEvent(At(s), LogEventKind.WebRequest, LogOrigin.WebAccess, ip, Method: "GET", Path: path, Status: 404, Rule: rule));

    private LabTestKit Add(double[] at, Func<double, LogEvent> make) => Add(at, (s, _) => make(s));

    private LabTestKit Add(double[] at, Func<double, int, LogEvent> make)
    {
        Events.AddRange(at.Select(make));
        return this;
    }

    public static string RepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (Directory.Exists(Path.Combine(dir.FullName, "lab", "server", "files"))) return dir.FullName;
        throw new DirectoryNotFoundException("repository root not found");
    }

    internal sealed class Source(IReadOnlyList<LogEvent> events) : ILogSource
    {
        public string Hostname => "lab-01";
        public bool Simulated => false;
        public int MaxDays => 30;
        public IReadOnlyList<string> Describe() => [];
        public IReadOnlyList<LogEvent> Read(DateTimeOffset since, DateTimeOffset now) => events.Where(e => e.Time >= since && e.Time <= now).OrderBy(e => e.Time).ToList();
    }
}
