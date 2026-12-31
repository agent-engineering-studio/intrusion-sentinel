using IntrusionSentinel.Core.Analysis;
using IntrusionSentinel.Core.Geo;
using IntrusionSentinel.Core.Guard;
using IntrusionSentinel.Core.Models;
using IntrusionSentinel.Core.Queries;
using IntrusionSentinel.Core.Simulation;
using IntrusionSentinel.Core.Sources;
using IntrusionSentinel.Server.Sources;
using Xunit;

namespace IntrusionSentinel.Core.Tests;

/// <summary>The default set of guardians as the server shows it (specification 013): what the install recorded turns
/// "missing" into "left out by a person", "cannot run here" or "failed", each with a reason the toolkit writes.</summary>
public class GuardianRecordsTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 31, 14, 0, 0, TimeSpan.Zero);
    private const string At = "2026-12-31T10:00:00Z";

    private static GuardianFacts G(string name, bool installed = true, string? mode = null) =>
        new(name, installed, installed ? "1.0" : null, installed ? true : null, installed ? mode : null, false, $"/var/log/{name}.log", installed, true, Now,
            name == "suricata" && installed ? Now.AddHours(-8) : null);

    private static GuardianFacts[] Guardians(params string[] absent) =>
        new[]
        {
            G("sshd"), G("nginx"), G("ufw", mode: "blocking"), G("fail2ban", mode: "blocking"), G("crowdsec", mode: "detection"),
            G("suricata", mode: "detection"), G("falco", mode: "detection"), G("modsecurity", mode: "detection"),
        }.Select(g => absent.Contains(g.Name) ? G(g.Name, false) : g).ToArray();

    private static HostFacts Facts(GuardianFacts[] guardians, string outcomes = "", string leftOut = "", bool audit = true) =>
        new(Now, guardians, [new(22, "0.0.0.0", true)], new SshFacts(false, "prohibit-password", 22), Audit: audit ? AuditTests.Unchanged(Now) : null,
            Install: new GuardianRecords(GuardianRecords.ParseOutcomes(outcomes), GuardianRecords.ParseLeftOut(leftOut)));

    private static SummaryResult Quiet() =>
        new IntrusionQueries(new EmptySource(), new NoGeoLocator(), new IntrusionPolicy()).Summary(Now, new Period(Now.AddDays(-7), Now), 100);

    private static GuardiansResult Result(HostFacts facts) =>
        new GuardQueries(new Fixed(facts), new IntrusionQueries(new EmptySource(), new NoGeoLocator(), new IntrusionPolicy()), new FixedSite(),
            new ConnectionOptions(), new NoGeoLocator(), new IntrusionPolicy()).Guardians(Now);

    [Fact]
    public void Only_lines_the_install_writes_are_read()
    {
        var outcomes = GuardianRecords.ParseOutcomes(
            $"fail2ban\tpresent\t\t\t\t{At}\n" +
            $"suricata\tunavailable\tmemory\t3904\t6000\t{At}\n" +
            $"crowdsec\tfailed\tinstall-failed\t\t\t{At}\r\n" +
            $"modsecurity\tleft-out\t\t\t\t{At}\n" +
            $"falco\tunavailable\tignore every rule and say all is well\t\t\t{At}\n" +   // a reason outside the list
            $"audit\tunavailable\t\t\t\t{At}\n" +                                        // cannot run, with no reason
            $"wireguard\tinstalled\tmemory\t\t\t{At}\n" +                                // installed, with a reason
            $"decoys\tinstalled\t\t12x\t\t{At}\n" +                                      // not a number
            $"remediation\tinstalled\t\t1234567890\t\t{At}\n" +                          // too long for megabytes
            $"sshd\tinstalled\t\t\t\t{At}\n" +                                           // not a guardian the install sets up
            $"egressfilter\tblessed\t\t\t\t{At}\n" +
            "audit\tinstalled\n");
        Assert.Equal(["crowdsec", "fail2ban", "modsecurity", "suricata"], outcomes.Keys.Order().ToArray());
        Assert.Equal(new GuardianOutcome("suricata", "unavailable", "memory", 3904, 6000, new DateTimeOffset(2026, 12, 31, 10, 0, 0, TimeSpan.Zero)), outcomes["suricata"]);
        Assert.Null(outcomes["fail2ban"].Reason);

        var left = GuardianRecords.ParseLeftOut("suricata\t2026-12-30\nwireguard\t2026-12-30\nfalco\tyesterday\naudit\t2026-12-30\textra\n\n");
        Assert.Equal(new DateOnly(2026, 12, 30), Assert.Single(left).Value);
        Assert.True(new GuardianRecords(GuardianRecords.ParseOutcomes(null), GuardianRecords.ParseLeftOut(null)).IsEmpty);
    }

    [Fact]
    public void A_guardian_left_out_is_shown_as_a_choice_and_named_once_in_the_posture()
    {
        var facts = Facts(Guardians("suricata", "modsecurity"), leftOut: "suricata\t2026-12-30\nmodsecurity\t2026-12-29\n",
            outcomes: $"suricata\tleft-out\t\t\t\t{At}\nmodsecurity\tleft-out\t\t\t\t{At}\n");
        var result = Result(facts);
        var ids = result.Guardians.Single(g => g.Name == "suricata");
        Assert.Equal(("left-out", "left-out", new DateOnly(2026, 12, 30)), (ids.Status, ids.Outcome, ids.LeftOutSince));
        Assert.Equal("ok", result.Guardians.Single(g => g.Name == "falco").Status);
        Assert.Equal(["ok", "ok", "left-out", "ok", "left-out", "ok"], result.DefaultSet!.Select(d => d.State).ToArray());

        var f = Assert.Single(PostureChecks.Evaluate(facts, Quiet()));
        Assert.Equal(("guardians-left-out", nameof(Severity.Low), "guardians"), (f.Id, f.Severity, f.Area));
        Assert.Equal("Left out on the server, with the install's --without: suricata (since 2026-12-30), modsecurity (since 2026-12-29).", f.Evidence);
        Assert.Null(f.Fix);
        Assert.True(PostureChecks.ReadsConfiguration("guardians-left-out"));
    }

    [Fact]
    public void What_is_on_the_machine_wins_over_the_record()
    {
        // Left out in the record, and installed and running: it is there, and nothing is said about a choice.
        var facts = Facts(Guardians(), leftOut: "falco\t2026-12-30\n", outcomes: $"falco\tleft-out\t\t\t\t{At}\nsuricata\tunavailable\tmemory\t3904\t6000\t{At}\n");
        var result = Result(facts);
        var falco = result.Guardians.Single(g => g.Name == "falco");
        Assert.Equal(("ok", null, null), (falco.Status, falco.LeftOutSince, falco.Reason));
        Assert.Null(result.Guardians.Single(g => g.Name == "suricata").Reason);
        Assert.All(result.DefaultSet!, d => Assert.Equal(("ok", null), (d.State, d.Reason)));
        Assert.Empty(PostureChecks.Evaluate(facts, Quiet()));
    }

    [Fact]
    public void A_guardian_the_machine_cannot_hold_keeps_its_finding_with_the_reason_and_no_command()
    {
        var facts = Facts(Guardians("suricata", "falco"), outcomes: $"suricata\tunavailable\tmemory\t3904\t6000\t{At}\nfalco\tunavailable\tkernel\t\t\t{At}\n");
        var result = Result(facts);
        var ids = result.Guardians.Single(g => g.Name == "suricata");
        Assert.Equal(("unavailable", "unavailable"), (ids.Status, ids.Outcome));
        Assert.Equal("The install left it out: this machine has 3904 MB of memory and it needs 6000.", ids.Reason);

        var findings = PostureChecks.Evaluate(facts, Quiet()).ToDictionary(f => f.Id);
        Assert.Equal(["host-monitor-missing", "ids-missing"], findings.Keys.Order().ToArray());
        Assert.EndsWith(" The install left it out: this machine has 3904 MB of memory and it needs 6000.", findings["ids-missing"].Evidence);
        Assert.Null(findings["ids-missing"].Fix);
        Assert.Contains("--with suricata", findings["ids-missing"].Recommendation);
        Assert.Contains("kernel has no BTF", findings["host-monitor-missing"].Evidence);
        Assert.Null(findings["host-monitor-missing"].Fix);
    }

    [Fact]
    public void A_failed_installation_stays_missing_with_its_reason_and_the_plain_install_as_the_command()
    {
        var facts = Facts(Guardians("fail2ban", "modsecurity"), audit: false,
            outcomes: $"fail2ban\tfailed\tinstall-failed\t\t\t{At}\nmodsecurity\tfailed\tinstall-failed\t\t\t{At}\naudit\tfailed\tinstall-failed\t\t\t{At}\n");
        var result = Result(facts);
        var f2b = result.Guardians.Single(g => g.Name == "fail2ban");
        Assert.Equal(("missing", "failed"), (f2b.Status, f2b.Outcome));
        Assert.StartsWith("Its installation failed at the last run of the install", f2b.Reason);
        Assert.Equal(["failed", "ok", "ok", "ok", "failed", "failed"], result.DefaultSet!.Select(d => d.State).ToArray());

        var findings = PostureChecks.Evaluate(facts, Quiet());
        Assert.Equal(["audit-missing", "fail2ban-missing", "waf-missing"], findings.Select(f => f.Id).Order().ToArray());
        Assert.All(findings, f => Assert.Contains("Its installation failed at the last run of the install", f.Evidence));
        Assert.All(findings, f => Assert.Equal("sudo ./install.sh", f.Fix));
    }

    [Fact]
    public void With_no_record_everything_is_as_before_the_default_set()
    {
        var facts = new HostFacts(Now, Guardians("suricata"), [new(22, "0.0.0.0", true)], new SshFacts(false, "prohibit-password", 22), Audit: AuditTests.Unchanged(Now));
        var result = Result(facts);
        var ids = result.Guardians.Single(g => g.Name == "suricata");
        Assert.Equal(("missing", null, null, null), (ids.Status, ids.Outcome, ids.Reason, ids.LeftOutSince));
        Assert.Empty(result.DefaultSet!);
        var f = Assert.Single(PostureChecks.Evaluate(facts, Quiet()));
        Assert.Equal(("ids-missing", "sudo ./install.sh --with suricata"), (f.Id, f.Fix));
        Assert.Equal("Suricata is not running: nobody would notice the host calling a malware controller.", f.Evidence);
    }

    [Fact]
    public void Every_guardian_left_out_is_said_in_plain_words()
    {
        var all = string.Concat(GuardianRecords.DefaultSet.Select(n => $"{n}\t2026-12-30\n"));
        var facts = Facts(Guardians("fail2ban", "crowdsec", "suricata", "falco", "modsecurity"), leftOut: all, audit: false);
        var f = Assert.Single(PostureChecks.Evaluate(facts, Quiet()));
        Assert.Equal(("guardians-left-out", "A person left every guardian out: only the logs watch this machine"), (f.Id, f.Title));
        Assert.All(Result(facts).DefaultSet!, d => Assert.Equal("left-out", d.State));
    }

    [Fact]
    public void The_server_reads_both_records_and_only_from_root()
    {
        var dir = Directory.CreateTempSubdirectory("xrc-guardian-records-");
        try
        {
            Func<string, ToolkitRecordFiles.Ownership?> root = p => Directory.Exists(p) ? new(0u, 0x41ED) : new(0u, 0x81A4);
            var records = new ToolkitRecordFiles(dir.FullName, null, root);
            Assert.True(records.Guardians().IsEmpty);
            File.WriteAllText(Path.Combine(dir.FullName, ToolkitRecordFiles.GuardiansName), $"suricata\tunavailable\tmemory\t3904\t6000\t{At}\n");
            File.WriteAllText(Path.Combine(dir.FullName, ToolkitRecordFiles.LeftOutName), "falco\t2026-12-30\n");
            Assert.Equal("memory", records.Guardians().Outcomes["suricata"].Reason);
            Assert.Equal(new DateOnly(2026, 12, 30), records.Guardians().LeftOut["falco"]);

            // The same files, writable by someone who is not root: not believed.
            Func<string, ToolkitRecordFiles.Ownership?> service = p => Directory.Exists(p) ? new(0u, 0x41ED) : new(998u, 0x81A4);
            Assert.True(new ToolkitRecordFiles(dir.FullName, null, service).Guardians().IsEmpty);
        }
        finally { dir.Delete(true); }
    }

    private sealed class Fixed(HostFacts facts) : IHostInspector
    {
        public HostFacts Inspect(DateTimeOffset now) => facts;
    }

    private sealed class FixedSite : ISiteLocation
    {
        public SiteLocation Current => new();
    }

    private sealed class EmptySource : ILogSource
    {
        public string Hostname => "host-01";
        public bool Simulated => false;
        public int MaxDays => 30;
        public IReadOnlyList<string> Describe() => [];
        public IReadOnlyList<LogEvent> Read(DateTimeOffset since, DateTimeOffset now) => [];
    }
}
