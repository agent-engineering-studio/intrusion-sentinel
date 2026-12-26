using Microsoft.Extensions.Logging.Abstractions;
using IntrusionSentinel.Core.Alerts;
using IntrusionSentinel.Core.Analysis;
using IntrusionSentinel.Core.Geo;
using IntrusionSentinel.Core.Models;
using IntrusionSentinel.Core.Parsing;
using IntrusionSentinel.Core.Queries;
using IntrusionSentinel.Server.Sources;
using Xunit;

namespace IntrusionSentinel.Core.Tests;

/// <summary>The decoys (<c>install.sh --with decoys</c>): a file nobody has a reason to read, a web path nobody links.
/// The log lines are lab-01's own, as Falco 0.45.2 and nginx wrote them.</summary>
public sealed class DecoyTests
{
    // cat, by the intruder's SSH session.
    private const string BySsh = """{"hostname":"lab-01","output":"12:42:09.345743563: Critical Decoy file read | file=/srv/.env.production user=<NA> login=<NA> command=cat /srv/.env.production exe=/usr/bin/cat parent=bash container_id=0fc9aa79ca77 container_name=<NA> container_image_repository=<NA> container_image_tag=<NA> k8s_pod_name=<NA> k8s_ns_name=<NA>","output_fields":{"container.id":"0fc9aa79ca77","container.image.repository":null,"container.image.tag":null,"container.name":null,"evt.time":1798285329345743563,"fd.name":"/srv/.env.production","k8s.ns.name":null,"k8s.pod.name":null,"proc.aname[2]":"sshd","proc.aname[3]":"sshd","proc.aname[4]":null,"proc.cmdline":"cat /srv/.env.production","proc.env[SSH_CLIENT]":"198.51.100.213 46621 22","proc.env[SUDO_USER]":"","proc.exepath":"/usr/bin/cat","proc.pname":"bash","user.loginname":"<NA>","user.name":"<NA>"},"priority":"Critical","rule":"XRC Decoy file read","source":"syscall","tags":["T1552.001","filesystem","host","mitre_credential_access"],"time":"2026-12-26T11:42:09.345743563Z"}""";

    // A copy of cat named crowdsec, run by root with no SSH session: no address.
    private const string FakeGuardian = """{"hostname":"lab-01","output":"12:41:45.953713803: Critical Decoy file read | file=/srv/.env.production user=root login=<NA> command=crowdsec /srv/.env.production exe=/tmp/crowdsec parent=bash container_id=0fc9aa79ca77 container_name=<NA> container_image_repository=<NA> container_image_tag=<NA> k8s_pod_name=<NA> k8s_ns_name=<NA>","output_fields":{"container.id":"0fc9aa79ca77","container.image.repository":null,"container.image.tag":null,"container.name":null,"evt.time":1798285305953713803,"fd.name":"/srv/.env.production","k8s.ns.name":null,"k8s.pod.name":null,"proc.aname[2]":"systemd","proc.aname[3]":null,"proc.aname[4]":null,"proc.cmdline":"crowdsec /srv/.env.production","proc.env[SSH_CLIENT]":"","proc.env[SUDO_USER]":"","proc.exepath":"/tmp/crowdsec","proc.pname":"bash","user.loginname":"<NA>","user.name":"root"},"priority":"Critical","rule":"XRC Decoy file read","source":"syscall","tags":["T1552.001","filesystem","host","mitre_credential_access"],"time":"2026-12-26T11:41:45.953713803Z"}""";

    private const string WebDecoy = """203.0.113.14 - - [26/Dec/2026:12:42:09 +0100] "GET /administrator-old/ HTTP/1.1" 404 162 "-" "Mozilla/5.0" """;
    private const string WebDecoyQuery = """203.0.113.14 - - [26/Dec/2026:12:42:09 +0100] "GET /private/db-export.json?x=1 HTTP/1.1" 404 162 "-" "Mozilla/5.0" """;
    private const string WebHome = """203.0.113.14 - - [26/Dec/2026:12:42:09 +0100] "GET / HTTP/1.1" 200 713 "-" "Mozilla/5.0" """;

    private static readonly DateTimeOffset Now = new(2026, 12, 26, 12, 0, 0, TimeSpan.Zero);
    private static readonly Period Day = new(Now.AddHours(-24), Now);
    private static readonly DecoyPaths Paths = DecoyPaths.Parse(["/administrator-old/", "/private/db-export.json"]);

    private static LogEvent Host(string line) => FalcoParser.TryParse(line, out var e) ? e! : throw new InvalidOperationException("not parsed");

    private static LogEvent Web(string line, DecoyPaths? decoys = null) =>
        NginxAccessLogParser.TryParse(line, out var e, decoys ?? Paths) ? e! : throw new InvalidOperationException("not parsed");

    private static IntrusionQueries Queries(IReadOnlyList<LogEvent> events, TrustedNetworks? trusted = null) =>
        new(new Sources.EventListSource(new Sources.HostInfo("web-01", false), 30, [], events), new NoGeoLocator(), new IntrusionPolicy(), trusted);

    // ---- The file ----

    [Fact]
    public void A_decoy_file_read_is_its_own_type_and_critical()
    {
        var e = Host(BySsh);
        Assert.Equal(AttackType.DecoyAccess, AttackCatalog.FromHostAlert(e));
        Assert.True(AttackCatalog.IsHostActivity(AttackType.DecoyAccess));
        Assert.Equal(("198.51.100.213", "/srv/.env.production"), (e.SourceIp, e.Path));
        // Whatever priority a later rule file gives it.
        Assert.Equal(Severity.Critical, ThreatAnalyzer.HostAlertSeverity(e with { Priority = 2 }));
    }

    [Fact]
    public void A_command_line_that_looks_like_something_else_does_not_change_the_type() =>
        Assert.Equal(AttackType.DecoyAccess, AttackCatalog.FromHostAlert(Host(BySsh) with { Command = "xmrig stratum+tcp://x" }));

    [Fact]
    public void A_program_that_takes_a_guardians_name_is_still_an_alert()
    {
        // proc.name is there when the customer's Falco appends it to every alert.
        var named = FakeGuardian.Replace("\"proc.pname\":\"bash\"", "\"proc.name\":\"crowdsec\",\"proc.pname\":\"bash\"", StringComparison.Ordinal);
        Assert.Equal(AttackType.DecoyAccess, AttackCatalog.FromHostAlert(Host(named)));
    }

    [Fact]
    public void The_toolkit_itself_is_not_an_alert() =>
        Assert.False(FalcoParser.TryParse(BySsh.Replace("\"proc.exepath\":\"/usr/bin/cat\"", "\"proc.exepath\":\"/opt/intrusion-sentinel/IntrusionSentinel.Server\"", StringComparison.Ordinal), out _));

    // ---- Said on the phone ----

    private static AlertSnapshot Plan(IntrusionQueries q, AlertState state, DateTimeOffset? at = null) =>
        AlertPlanner.Plan(q.Summary(Now, Day, IntrusionQueries.MaxTop, ThreatLevel.Dangerous), [], state, at ?? Now, "it", null, q.CriticalHostAlerts(Now, Day));

    private static readonly TrustedNetworks Office = TrustedNetworks.Parse(["198.51.100.213"]);

    public static TheoryData<string, bool> Readers => new() { { BySsh, false }, { BySsh, true }, { FakeGuardian, false } };

    [Theory]
    [MemberData(nameof(Readers))]
    public void A_decoy_read_is_said_urgently_with_or_without_an_address_and_from_an_administrators_too(string line, bool trusted)
    {
        var plan = Plan(Queries([Host(line)], trusted ? Office : null), new AlertState());

        var sign = Assert.Single(plan.Messages, m => m.Kind == AlertKind.Host);
        Assert.True(sign.Urgent); // urgent messages never wait for the hourly cap
        Assert.Contains("file esca", sign.Text);
        Assert.All(plan.Messages, m =>
        {
            Assert.DoesNotContain(".env", m.Text);
            Assert.DoesNotContain("cat ", m.Text);
            Assert.DoesNotContain("crowdsec", m.Text);
        });
    }

    [Fact]
    public void An_address_already_said_does_not_silence_the_decoy_and_the_decoy_is_said_once_a_day()
    {
        var q = Queries([Host(BySsh)]);
        var state = new AlertState { Compromised = true, Dangerous = { ["198.51.100.213"] = Now.AddMinutes(-5) } };

        var sign = Assert.Single(Plan(q, state).Messages);
        Assert.Equal(AlertKind.Host, sign.Kind);
        AlertPlanner.Sent(state, sign, Now);
        Assert.Empty(state.Sent); // it does not use up the hour either

        Assert.Empty(Plan(q, state, Now.AddHours(3)).Messages);
    }

    // ---- The web path ----

    [Theory]
    [InlineData(WebDecoy)]
    [InlineData(WebDecoyQuery)]
    public void A_decoy_path_is_a_scan(string line)
    {
        var e = Web(line);
        Assert.Equal(WebProbeRules.DecoyPathRule, e.Rule);
        Assert.Equal(AttackType.WebVulnerabilityScan, WebProbeRules.TypeOf(e.Rule!));
    }

    [Fact]
    public void Ordinary_pages_stay_ordinary_and_without_decoys_nothing_changes()
    {
        Assert.False(NginxAccessLogParser.TryParse(WebHome, out _, Paths));
        Assert.False(NginxAccessLogParser.TryParse(WebDecoy, out _));
        Assert.False(NginxAccessLogParser.TryParse(WebDecoyQuery, out _, DecoyPaths.None));
        Assert.False(NginxAccessLogParser.TryParse(WebDecoy.Replace("/administrator-old/", "/administrator-old/logo.png", StringComparison.Ordinal), out _, Paths));
    }

    [Fact]
    public void An_exploit_on_a_decoy_path_is_an_exploit()
    {
        var e = Web(WebDecoyQuery.Replace("?x=1", "?x=1%20UNION%20SELECT%20a,b", StringComparison.Ordinal));
        Assert.Equal("sql-injection", e.Rule);
    }

    [Theory]
    [InlineData(404)]
    [InlineData(200)]
    public void One_request_makes_the_address_targeted_never_dangerous(int status)
    {
        // Also when the path looks like a file whose 200 would be dangerous.
        var decoys = DecoyPaths.Parse(["/administrator-old/", "/old/site.sql"]);
        var lines = new[] { WebDecoy, WebDecoy.Replace("/administrator-old/", "/old/site.sql", StringComparison.Ordinal) }
            .Select(l => l.Replace(" 404 ", $" {status} ", StringComparison.Ordinal));
        var q = Queries(lines.Select(l => Web(l, decoys)).ToList());

        var report = Assert.Single(q.Summary(Now, Day, 10).TopAttackers);
        Assert.Equal(ThreatLevels.Targeted, report.Level);
        var fact = Assert.Single(report.Explanation!);
        Assert.Equal(("decoy-path", 2, null), (fact.Code, fact.Count, fact.Path));
        Assert.Empty(Plan(q, new AlertState()).Messages);
    }

    [Theory]
    [InlineData("/")]
    [InlineData("//")]
    [InlineData("")]
    [InlineData("admin")]
    [InlineData("/a?b")]
    [InlineData("/a b")]
    public void A_path_that_would_match_visitors_or_nothing_is_refused(string path) =>
        Assert.True(DecoyPaths.Parse([path]).IsEmpty);

    [Fact]
    public void The_paths_come_from_the_settings_and_are_off_by_default()
    {
        var dir = Directory.CreateTempSubdirectory("xrc-decoys-");
        try
        {
            var access = Path.Combine(dir.FullName, "access.log");
            File.WriteAllLines(access, [WebDecoy, WebHome]);
            LogFileOptions Options() => new()
            {
                Fail2banFiles = [], AuthFiles = [], FirewallFiles = [], CrowdsecFiles = [], SuricataFiles = [], FalcoFiles = [],
                ModSecurityFiles = [], EgressFiles = [], WebAccessFiles = [access],
            };
            var on = Options();
            on.DecoyPaths = ["/administrator-old/"];

            Assert.Empty(new FileLogSource(Options(), NullLogger<FileLogSource>.Instance).Read(Day.From, Now));
            Assert.Equal(WebProbeRules.DecoyPathRule, Assert.Single(new FileLogSource(on, NullLogger<FileLogSource>.Instance).Read(Day.From, Now)).Rule);
        }
        finally { dir.Delete(true); }
    }

    // ---- The public map ----

    [Fact]
    public void The_public_map_never_says_where_the_decoys_are()
    {
        var summary = Queries([Host(BySsh), Host(FakeGuardian), Web(WebDecoy)]).Summary(Now, Day, 10);
        static string Json(SummaryResult s) => System.Text.Json.JsonSerializer.Serialize(s);

        var open = Json(Server.RestApi.ForRest(summary, publicView: true));
        Assert.DoesNotContain(".env.production", open, StringComparison.Ordinal);
        Assert.DoesNotContain("administrator-old", open, StringComparison.Ordinal);
        Assert.Contains("DecoyAccess", open, StringComparison.Ordinal);

        var protectedView = Json(Server.RestApi.ForRest(summary, publicView: false));
        Assert.Contains(".env.production", protectedView, StringComparison.Ordinal);
        Assert.Contains("administrator-old", protectedView, StringComparison.Ordinal);
    }
}
