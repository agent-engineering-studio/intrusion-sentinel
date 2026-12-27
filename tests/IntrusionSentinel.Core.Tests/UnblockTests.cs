using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using IntrusionSentinel.Core.Actions;
using IntrusionSentinel.Core.Investigation;
using IntrusionSentinel.Core.Geo;
using IntrusionSentinel.Core.Analysis;
using IntrusionSentinel.Core.Queries;
using IntrusionSentinel.Core.Remediation;
using IntrusionSentinel.Core.Simulation;
using IntrusionSentinel.Core.Sources;
using IntrusionSentinel.Server.Actions;
using IntrusionSentinel.Server.Authentication;
using IntrusionSentinel.Server.Investigation;
using Xunit;

namespace IntrusionSentinel.Core.Tests;

/// <summary>
/// A person's ban is lifted only by a person (specs/001-protect-person-bans): the web service, the root executor and the
/// commands of xrc-actions, against a small CrowdSec that keeps its bans in memory.
/// </summary>
public sealed class UnblockTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 26, 19, 0, 0, TimeSpan.Zero);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private const string Ip = "203.0.113.7", Net = "203.0.113.0/24";
    private const string AgentBan = "act-0000000000a1", NetBan = "act-0000000000b1", PacketBan = "act-0000000000c1", Ask = "act-0000000000e1";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "xrc-unblock-" + Guid.NewGuid().ToString("N"));
    private readonly FakeCrowdsec _cs = new();
    private readonly List<AgentAction> _actions = [];

    public UnblockTests() => Directory.CreateDirectory(State);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (Exception) { }
    }

    private string State => Path.Combine(_dir, "state");
    private string ActionsPath => Path.Combine(_dir, "actions.json");
    private string DecisionsPath => Path.Combine(State, "decisions.jsonl");

    private static AgentAction Action(string id, string action, string decidedBy, DateTimeOffset at, string? network = null, string target = Ip) =>
        new(id, action, target, network, ActionIds.IsBlock(action) ? 24 : null, decidedBy, "block", "act", "mcp", id, "sentinel AS64500 SshBruteForce", null, at);

    /// <summary>As xrc-actions does: approve shows the entry first, and passes on the code of what was shown.</summary>
    private int Exec(DateTimeOffset now, out string said, params string[] args)
    {
        if (args is ["approve", var id])
        {
            Raw(now, out var shown, "show", id);
            args = ["approve", id, "--seen", Code(shown)];
        }
        return Raw(now, out said, args);
    }

    private static string Code(string shown) => shown.TrimEnd().Split("codice: ")[^1];

    private int Raw(DateTimeOffset now, out string said, params string[] args)
    {
        File.WriteAllText(ActionsPath, JsonSerializer.Serialize(new ActionFile(_actions, []), Json));
        _cs.Now = now;
        var output = new StringWriter();
        var code = ActionsCommand.Run([.. args, "--actions", ActionsPath, "--state", State, "--site-env", Path.Combine(_dir, "site.env"), "--by", "tester"],
            output, _cs, new Clock(now), []);
        said = output.ToString();
        return code;
    }

    private int Exec(DateTimeOffset now, params string[] args) => Exec(now, out _, args);

    private IReadOnlyList<ActionEvent> Record => ActionsCommand.ReadDecisions(DecisionsPath);
    private IReadOnlyList<string> Steps(string id) => [.. Record.Where(e => e.Id == id).Select(e => e.Status)];
    private ActionView View(string id, DateTimeOffset? now = null) => ActionView.Of(_actions.Single(a => a.Id == id), Record, now ?? Now.AddMinutes(10));

    private void AgentBans()
    {
        _actions.Add(Action(AgentBan, ActionIds.BlockAddress, ActionDeciders.Agent, Now));
        Assert.Equal(0, Exec(Now, "run"));
    }

    private void PersonBansTheNetwork()
    {
        _actions.Add(Action(NetBan, ActionIds.BlockNetwork, ActionDeciders.Person, Now, Net));
        Assert.Equal(0, Exec(Now, "approve", NetBan));
    }

    private void PersonBansFromPackets()
    {
        _actions.Add(Action(PacketBan, ActionIds.BlockAddress, ActionDeciders.Person, Now));
        Assert.Equal(0, Exec(Now, "approve", PacketBan));
    }

    private int AgentAsks(string decidedBy = ActionDeciders.Agent, string id = Ask, int minute = 1, string target = Ip)
    {
        _actions.Add(Action(id, ActionIds.Unblock, decidedBy, Now.AddMinutes(minute), target: target));
        return Exec(Now.AddMinutes(minute), "run");
    }

    // ---- 1: an agent cannot lift a person's ban ----

    [Theory]
    [InlineData(ActionDeciders.Agent)]  // a web service taken over, or one that did not know
    [InlineData(ActionDeciders.Person)]
    public void An_unblock_of_an_address_in_a_network_a_person_banned_waits(string saidByTheService)
    {
        PersonBansTheNetwork();
        Assert.Equal(0, AgentAsks(saidByTheService));
        Assert.Equal([Net], _cs.Active);
        Assert.Equal((ActionStatuses.AwaitingApproval, ActionDeciders.Person), (View(Ask).Status, View(Ask).DecidedBy));

        // Later runs add nothing, and it does not expire.
        var before = Record.Count;
        Assert.Equal(0, Exec(Now.AddHours(5), "run"));
        Assert.Equal(before, Record.Count);
        Assert.Equal(ActionStatuses.AwaitingApproval, View(Ask, Now.AddHours(5)).Status);
    }

    [Fact]
    public void An_unblock_of_an_address_banned_from_packets_alone_waits()
    {
        PersonBansFromPackets();
        AgentAsks();
        Assert.Equal([Ip], _cs.Active);
        Assert.Equal(ActionStatuses.AwaitingApproval, View(Ask).Status);
        Assert.Contains("person", View(Ask).Detail);
    }

    [Fact]
    public void What_the_web_service_writes_about_the_ban_changes_nothing()
    {
        PersonBansTheNetwork();
        // It now says that an agent decided the ban, on a single address elsewhere.
        _actions[0] = Action(NetBan, ActionIds.BlockAddress, ActionDeciders.Agent, Now, target: "198.51.100.9");
        AgentAsks();
        Assert.Equal([Net], _cs.Active);
        Assert.Equal(ActionStatuses.AwaitingApproval, View(Ask).Status);

        // Not even off --undo-all, which removes the agents' bans, takes it away.
        Assert.Equal(0, Exec(Now.AddMinutes(2), "off", "--undo-all"));
        Assert.Equal([Net], _cs.Active);
    }

    [Fact]
    public void When_the_bans_cannot_be_read_the_request_waits_and_crowdsec_is_asked_once()
    {
        AgentBans();
        _cs.Down = true;
        _actions.Add(Action("act-0000000000e2", ActionIds.Unblock, ActionDeciders.Agent, Now.AddMinutes(1), target: "198.51.100.9"));
        _cs.Ran.Clear();
        AgentAsks();
        Assert.Single(_cs.Ran);
        foreach (var id in new[] { Ask, "act-0000000000e2" }) Assert.Equal([ActionStatuses.AwaitingApproval], Steps(id));
        Assert.Contains("could not be read", View(Ask).Detail);
    }

    [Fact]
    public void An_old_xrc_crowdsec_without_the_new_verbs_makes_the_request_wait()
    {
        AgentBans();
        _cs.OldTool = true;
        AgentAsks();
        Assert.Equal([Ip], _cs.Active);
        Assert.Equal(ActionStatuses.AwaitingApproval, View(Ask).Status);
    }

    [Theory]
    [InlineData(ActionDeciders.Agent)]
    [InlineData(ActionDeciders.Person)]
    public void A_person_approves_also_with_the_agents_switched_off(string saidByTheService)
    {
        PersonBansTheNetwork();
        AgentAsks(saidByTheService);
        Assert.Equal(0, Exec(Now.AddMinutes(2), "off"));
        Assert.Equal(0, Exec(Now.AddMinutes(3), "approve", Ask));
        Assert.Empty(_cs.Active);
        Assert.Equal(ActionStatuses.Undone, View(NetBan).Status);
        Assert.Equal((ActionStatuses.Applied, "tester"), (View(Ask).Status, View(Ask).ApprovedBy));
        Assert.Contains(Net, View(Ask).Detail);
        Assert.Contains(NetBan, View(Ask).Detail);
        Assert.Equal(1, Exec(Now.AddMinutes(4), "approve", Ask)); // already decided
    }

    [Fact]
    public void A_person_rejects_and_the_ban_stays()
    {
        PersonBansTheNetwork();
        AgentAsks();
        Assert.Equal(0, Exec(Now.AddMinutes(2), "reject", Ask));
        Assert.Equal([Net], _cs.Active);
        Assert.Equal(ActionStatuses.Rejected, View(Ask).Status);
        Assert.Equal(1, Exec(Now.AddMinutes(3), "approve", Ask));
        Assert.Equal([Net], _cs.Active);
    }

    [Fact]
    public void An_approval_when_the_bans_cannot_be_read_changes_nothing_and_can_be_repeated()
    {
        PersonBansTheNetwork();
        AgentAsks();
        _cs.Down = true;
        Assert.Equal(1, Exec(Now.AddMinutes(2), "approve", Ask));
        Assert.Equal([ActionStatuses.AwaitingApproval], Steps(Ask));
        _cs.Down = false;
        Assert.Equal(0, Exec(Now.AddMinutes(3), "approve", Ask));
        Assert.Empty(_cs.Active);
    }

    [Fact]
    public void An_approval_after_the_ban_has_ended_closes_the_request()
    {
        PersonBansTheNetwork();
        AgentAsks();
        Assert.Equal(1, Exec(Now.AddHours(25), "approve", Ask));
        Assert.Equal(ActionStatuses.Refused, View(Ask, Now.AddHours(25)).Status);
        Assert.Contains("no ban", View(Ask, Now.AddHours(25)).Detail);
    }

    [Fact]
    public void An_action_an_agent_decides_is_still_not_approved_by_hand()
    {
        AgentBans();
        _actions.Add(Action(Ask, ActionIds.Unblock, ActionDeciders.Agent, Now.AddMinutes(1)));
        Assert.Equal(1, Exec(Now.AddMinutes(1), "approve", Ask));
        Assert.Empty(Steps(Ask));
    }

    [Fact]
    public void An_approval_covers_only_what_the_person_was_shown()
    {
        PersonBansTheNetwork();
        AgentAsks(id: Ask, target: "203.0.113.9");
        Raw(Now.AddMinutes(2), out var shown, "show", Ask);

        // No code, or the code of something else.
        Assert.Equal(1, Raw(Now.AddMinutes(2), out _, "approve", Ask));
        Assert.Equal(1, Raw(Now.AddMinutes(2), out _, "approve", Ask, "--seen", "0000000000000000"));
        // While the person reads, the web service changes the target, then the action.
        var real = _actions[^1];
        _actions[^1] = real with { Target = Ip };
        Assert.Equal(1, Raw(Now.AddMinutes(2), out _, "approve", Ask, "--seen", Code(shown)));
        _actions[^1] = real with { Action = ActionIds.BlockNetwork, Network = "198.51.100.0/24" };
        Assert.Equal(1, Raw(Now.AddMinutes(2), out _, "approve", Ask, "--seen", Code(shown)));
        _actions[^1] = real;
        // A ban added since then was not shown either.
        _cs.Add("203.0.113.9", 5, "sentinel: by hand");
        Assert.Equal(1, Raw(Now.AddMinutes(2), out var said, "approve", Ask, "--seen", Code(shown)));
        Assert.Contains("è cambiata", said);
        Assert.Equal(2, _cs.Active.Count);
        Assert.Equal([ActionStatuses.AwaitingApproval], Steps(Ask));

        Assert.Equal(0, Exec(Now.AddMinutes(3), "approve", Ask));
        Assert.Empty(_cs.Active);
    }

    [Fact]
    public void An_id_that_appears_twice_is_nobodys()
    {
        PersonBansTheNetwork();
        AgentAsks();
        _actions.Add(_actions[^1] with { Target = "198.51.100.9" });
        Assert.Equal(1, Exec(Now.AddMinutes(2), "approve", Ask));
        Assert.Equal([Net], _cs.Active);
        // A person can still undo a ban whose entry was doubled: the executor's record is enough.
        _actions.Add(_actions[0]);
        Assert.Equal(0, Exec(Now.AddMinutes(2), "undo", NetBan));
        Assert.Empty(_cs.Active);
    }

    [Fact]
    public void Text_of_the_web_service_cannot_add_lines_or_control_the_terminal()
    {
        PersonBansTheNetwork();
        const string bad = "x\nact-0000000000ff  fake\r\u001b[2J\u009b1A\u202e\u2028y";
        AgentAsks();
        _actions[^1] = _actions[^1] with { AgentNote = bad, RequestedBy = bad };
        _actions.Add(Action("act-0000000000d1", bad, ActionDeciders.Person, Now));
        _actions.Add(Action("act-0000000000d2", ActionIds.Unblock, ActionDeciders.Person, Now, target: "2001:db8::7%" + bad));
        _actions.Add(Action("act-0000000000d3", ActionIds.BlockNetwork, ActionDeciders.Person, Now, network: bad));
        foreach (var verb in new[] { new[] { "status" }, ["show", Ask] })
        {
            Raw(Now.AddMinutes(2), out var said, verb);
            Assert.DoesNotContain(said, c => c is '\r' or '\u001b' or '\u009b' or '\u202e' or '\u2028');
            Assert.DoesNotContain("\nact-0000000000ff", said);
            Assert.DoesNotContain("act-0000000000d", said);
            Assert.Contains("se approvi, togli: " + Net, said);
        }
    }

    [Fact]
    public void An_approval_leaves_the_other_addresses_of_an_imported_list()
    {
        AgentBans();
        _cs.Add(Ip, 24, "my list", "cscli-import");
        _cs.Add("198.51.100.9", 24, "my list", "cscli-import");
        _cs.SameAlert = true; // CrowdSec answers with the whole alert, the other addresses included
        AgentAsks();
        Assert.Equal(ActionStatuses.AwaitingApproval, View(Ask).Status);
        Assert.Equal(0, Exec(Now.AddMinutes(2), "approve", Ask));
        Assert.Equal(["198.51.100.9"], _cs.Active);
    }

    // ---- 2: an agent still corrects its own ban ----

    [Fact]
    public void An_agent_lifts_its_own_ban_alone_every_time()
    {
        AgentBans();
        Assert.Equal(0, AgentAsks());
        Assert.Empty(_cs.Active);
        Assert.Equal((ActionStatuses.Applied, ActionDeciders.Agent), (View(Ask).Status, View(Ask).DecidedBy));
        Assert.Equal(ActionStatuses.Undone, View(AgentBan).Status);

        _actions.Add(Action("act-0000000000a2", ActionIds.BlockAddress, ActionDeciders.Agent, Now.AddMinutes(2)));
        Exec(Now.AddMinutes(2), "run");
        Assert.Equal([Ip], _cs.Active);
        AgentAsks(id: "act-0000000000e2", minute: 3);
        Assert.Empty(_cs.Active);
    }

    [Fact]
    public void A_ban_crowdsec_made_itself_does_not_make_a_person_decide_and_goes_too()
    {
        AgentBans();
        _cs.Add(Ip, 4, "crowdsecurity/ssh-bf", "crowdsec");
        AgentAsks();
        Assert.Empty(_cs.Active);
        Assert.Equal(ActionStatuses.Applied, View(Ask).Status);
    }

    [Fact]
    public void Without_a_ban_an_action_put_the_request_is_refused()
    {
        Assert.Equal(1, AgentAsks());
        Assert.Equal(ActionStatuses.Refused, View(Ask).Status);
        _cs.Add(Ip, 48, "sentinel: by hand");
        AgentAsks(id: "act-0000000000e2", minute: 2);
        Assert.Equal([Ip], _cs.Active);
        Assert.Equal(ActionStatuses.Refused, View("act-0000000000e2").Status);
        Assert.Contains("by hand", View("act-0000000000e2").Detail);
    }

    [Fact]
    public void A_finished_unblock_is_not_the_answer_to_a_new_one()
    {
        var ledger = new ActionLedger();
        var first = Action(Ask, ActionIds.Unblock, ActionDeciders.Agent, Now);
        Assert.True(ledger.Accept(first, 20, [], Now).Created);
        var again = Action("act-0000000000e2", ActionIds.Unblock, ActionDeciders.Agent, Now);
        Assert.Equal((Ask, false), (ledger.Accept(again, 20, [], Now).Action.Id, false)); // still queued

        ActionEvent waiting = new(Ask, ActionStatuses.AwaitingApproval, "executor", Now), done = new(Ask, ActionStatuses.Applied, "agent act", Now.AddMinutes(1));
        Assert.Equal(Ask, ledger.Accept(again, 20, [waiting], Now).Action.Id);
        Assert.True(ledger.Accept(again, 20, [waiting, done], Now).Created);
        // The same request id is the same request, whatever happened since.
        Assert.Equal(Ask, ledger.Accept(first with { Id = "act-0000000000e3" }, 20, [waiting, done], Now).Action.Id);
        // A ban in force is still the answer to a second request for the same ban.
        var ban = new ActionLedger();
        ban.Accept(Action(AgentBan, ActionIds.BlockAddress, ActionDeciders.Agent, Now), 20, [], Now);
        Assert.False(ban.Accept(Action("act-0000000000a2", ActionIds.BlockAddress, ActionDeciders.Agent, Now), 20, [done with { Id = AgentBan }], Now).Created);
    }

    // ---- 3: two bans on the same address ----

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void With_an_agents_and_a_persons_ban_a_person_decides_for_both(bool byHand)
    {
        AgentBans();
        if (byHand) _cs.Add(Ip, 48, "sentinel: by hand"); else PersonBansTheNetwork();
        AgentAsks();
        Assert.Equal(2, _cs.Active.Count);
        Assert.Equal(ActionStatuses.AwaitingApproval, View(Ask).Status);
        Assert.Equal(0, Exec(Now.AddMinutes(2), "approve", Ask));
        Assert.Empty(_cs.Active);
        Assert.Contains(AgentBan, View(Ask).Detail);
        Assert.Contains(byHand ? "by hand" : NetBan, View(Ask).Detail);
        Assert.Equal(ActionStatuses.Undone, View(AgentBan).Status);
    }

    [Theory]
    [InlineData("undo")]
    [InlineData("off")]
    public void Removing_an_agents_ban_leaves_the_persons_bans_in_force(string how)
    {
        AgentBans();
        PersonBansTheNetwork();
        _cs.Add(Ip, 48, "sentinel: by hand");
        Assert.Equal(0, how == "undo" ? Exec(Now.AddMinutes(2), "undo", AgentBan) : Exec(Now.AddMinutes(2), "off", "--undo-all"));
        Assert.Equal([Net, Ip], _cs.Active);
        Assert.Contains(_cs.Bans, b => b.Reason == "sentinel: by hand");
        Assert.Equal((ActionStatuses.Undone, ActionStatuses.Applied), (View(AgentBan).Status, View(NetBan).Status));
    }

    [Theory]
    [InlineData("undo")]
    [InlineData("off")]
    public void A_hand_made_ban_that_quotes_the_agents_id_stays(string how)
    {
        AgentBans();
        _cs.Add(Ip, 300, "sentinel: longer " + AgentBan);
        Assert.Equal(0, how == "undo" ? Exec(Now.AddMinutes(2), "undo", AgentBan) : Exec(Now.AddMinutes(2), "off", "--undo-all"));
        Assert.Equal("sentinel: longer " + AgentBan, Assert.Single(_cs.Bans).Reason);
        Assert.Equal(ActionStatuses.Undone, View(AgentBan).Status);
    }

    [Fact]
    public void A_person_undoes_a_persons_ban_without_an_approval()
    {
        AgentBans();
        PersonBansTheNetwork();
        Assert.Equal(0, Exec(Now.AddMinutes(2), "undo", NetBan));
        Assert.Equal([Ip], _cs.Active);
        Assert.Equal(ActionStatuses.Undone, View(NetBan).Status);
    }

    [Fact]
    public void Undo_follows_the_executors_record_not_what_the_service_says_was_banned()
    {
        PersonBansTheNetwork();
        _actions[0] = _actions[0] with { Network = "198.51.100.0/24" };
        Assert.Equal(0, Exec(Now.AddMinutes(2), "undo", NetBan));
        Assert.Empty(_cs.Active);
    }

    [Fact]
    public void Undo_of_a_ban_already_gone_is_recorded_and_undo_with_crowdsec_down_is_not()
    {
        AgentBans();
        _cs.Down = true;
        Assert.Equal(1, Exec(Now.AddMinutes(1), "undo", AgentBan));
        Assert.Equal(ActionStatuses.Applied, View(AgentBan).Status);
        _cs.Down = false;
        _cs.Bans.Clear();
        Assert.Equal(0, Exec(Now.AddMinutes(2), "undo", AgentBan));
        Assert.Equal(ActionStatuses.Undone, View(AgentBan).Status);
    }

    [Fact]
    public void An_approval_that_fails_midway_says_what_is_left()
    {
        AgentBans();
        PersonBansTheNetwork();
        AgentAsks();
        _cs.FailLiftOf = Ip;
        Assert.Equal(1, Exec(Now.AddMinutes(2), "approve", Ask));
        Assert.Equal([Ip], _cs.Active);
        Assert.Equal((ActionStatuses.Undone, ActionStatuses.Applied, ActionStatuses.Failed), (View(NetBan).Status, View(AgentBan).Status, View(Ask).Status));
        Assert.Contains("still in force: " + Ip, View(Ask).Detail);
    }

    // ---- 4: everyone sees who decides, and why ----

    [Fact]
    public void Status_says_why_a_person_decides_and_what_an_approval_removes()
    {
        AgentBans();
        PersonBansTheNetwork();
        _cs.Add(Ip, 48, "sentinel: by hand");
        AgentAsks();
        Exec(Now.AddMinutes(2), out var said, "status");
        var entry = said[said.IndexOf(Ask, StringComparison.Ordinal)..].Split("\nact-")[0];
        Assert.Contains("decide: persona", entry);
        Assert.Contains("perché: ", entry);
        Assert.Contains($"se approvi, togli: {Net} (tutta la rete, {NetBan}, deciso da una persona", entry);
        Assert.Contains($"se approvi, togli: {Ip} ({AgentBan}, deciso dall'agente", entry);
        Assert.Contains($"se approvi, togli: {Ip} (messo a mano sul server", entry);
        Assert.Contains($"sudo xrc-actions approve {Ask}", entry);

        _cs.Down = true;
        Exec(Now.AddMinutes(3), out said, "status");
        Assert.Contains("non si possono leggere", said);
    }

    [Fact]
    public void A_request_a_person_approved_is_not_told_as_an_agent_acting_alone()
    {
        PersonBansTheNetwork();
        AgentAsks();
        Exec(Now.AddMinutes(2), "approve", Ask);
        Assert.Equal(ActionDeciders.Person, View(Ask).DecidedBy); // ActionWatcher says only what an agent decided
    }

    // ---- the web service ----

    private ActionService Service(out IntrusionQueries queries)
    {
        queries = new IntrusionQueries(new SimulatedLogSource(new SimulationOptions()), new SyntheticGeo(), new IntrusionPolicy());
        var investigations = new InvestigationService(new InvestigationOptions { Rdap = false, ReverseDns = false }, new HttpClient(), TimeProvider.System,
            NullLogger<InvestigationService>.Instance);
        File.WriteAllText(ActionsPath, JsonSerializer.Serialize(new ActionFile(_actions, []), Json));
        return new ActionService(new ActionOptions { StorePath = ActionsPath, DecisionsPath = DecisionsPath, SwitchPath = Path.Combine(State, "level") },
            investigations, new InvestigationOptions(), NullLogger<ActionService>.Instance);
    }

    private static readonly ClaimsPrincipal MainKey = new(new ClaimsIdentity([new Claim(KeyClaims.AgentId, "act"), new Claim(KeyClaims.Role, KeyRoles.Act)], "ApiKey"));

    private async Task<ActionView> RequestUnblock(ActionService service, IntrusionQueries queries, string target = Ip) =>
        (await service.RequestAsync(MainKey, queries, new ActionRequest(ActionIds.Unblock, target), "mcp", Now.AddMinutes(1), default)).View;

    [Theory]
    [InlineData("agent", ActionStatuses.Queued, ActionDeciders.Agent)]
    [InlineData("network", ActionStatuses.AwaitingApproval, ActionDeciders.Person)]
    [InlineData("packets", ActionStatuses.AwaitingApproval, ActionDeciders.Person)]
    [InlineData("agent+network", ActionStatuses.AwaitingApproval, ActionDeciders.Person)]
    public async Task The_service_says_who_decides_from_the_bans_the_actions_put(string bans, string status, string decidedBy)
    {
        if (bans.Contains("agent")) AgentBans();
        if (bans.Contains("network")) PersonBansTheNetwork();
        if (bans.Contains("packets")) PersonBansFromPackets();
        var view = await RequestUnblock(Service(out var q), q);
        Assert.Equal((status, decidedBy), (view.Status, view.DecidedBy));
        if (decidedBy == ActionDeciders.Person) Assert.Contains("person", view.Detail);
    }

    [Fact]
    public async Task An_address_in_a_banned_network_that_was_never_a_target_waits_too()
    {
        PersonBansTheNetwork();
        Assert.Equal(ActionStatuses.AwaitingApproval, (await RequestUnblock(Service(out var q), q, "203.0.113.200")).Status);
        var refused = await Assert.ThrowsAsync<ActionRefusedException>(() => RequestUnblock(Service(out var q2), q2, "198.51.100.200"));
        Assert.Equal((409, ActionRefusals.Target), (refused.Status, refused.Code));
        Assert.Contains("no ban put by an action is active on this address", refused.Message);
        Assert.Contains("by hand", refused.Message);
    }

    [Fact]
    public async Task A_target_is_kept_in_one_spelling_and_never_with_free_text()
    {
        _actions.Add(Action(AgentBan, ActionIds.BlockAddress, ActionDeciders.Agent, Now, target: "2001:db8::7"));
        Assert.Equal(0, Exec(Now, "run"));
        var service = Service(out var q);
        Assert.Equal("2001:db8::7", (await RequestUnblock(service, q, "2001:0DB8:0::7")).Target);
        foreach (var zone in new[] { "2001:db8::7%\u001b[2J", "2001:db8::7%1" })
            Assert.Equal(409, (await Assert.ThrowsAsync<ActionRefusedException>(() => RequestUnblock(service, q, zone))).Status);
        var facts = new TargetFacts(false, "public", ThreatLevel.Dangerous, Now, null, null, 0, false, true);
        Assert.False(ActionPolicy.Check(ActionIds.KeepEvidence, "2001:db8::7%\u001b[2J", null, facts, new ActionLimits(ActionLevel.Block, 20, 168), Now).Accepted);
    }

    [Fact]
    public async Task The_investigation_says_who_decides_the_unblock_and_why()
    {
        var investigations = new InvestigationService(new InvestigationOptions { Rdap = false, ReverseDns = false }, new HttpClient(), TimeProvider.System,
            NullLogger<InvestigationService>.Instance);
        async Task<ActionOption?> Unblock()
        {
            var service = Service(out var q);
            var inv = await investigations.InvestigateAsync(q, Now, q.Resolve(Now, 168, null, null), Ip, false, default);
            return service.OptionsFor(inv, Now.AddMinutes(10)).SingleOrDefault(o => o.Id == ActionIds.Unblock);
        }

        Assert.Null(await Unblock());
        AgentBans();
        var agents = (await Unblock())!;
        Assert.Equal((true, ActionDeciders.Agent, null), (agents.Possible, agents.DecidedBy, agents.Why));
        PersonBansTheNetwork();
        var persons = (await Unblock())!;
        Assert.Equal((true, ActionDeciders.Person), (persons.Possible, persons.DecidedBy));
        Assert.Contains("person", persons.Why);

        // An open request is linked, a finished one is not.
        AgentAsks();
        Assert.Equal((Ask, ActionStatuses.AwaitingApproval), ((await Unblock())!.ExistingId, (await Unblock())!.Status));
        Exec(Now.AddMinutes(2), "approve", Ask);
        _actions.Add(Action("act-0000000000a2", ActionIds.BlockAddress, ActionDeciders.Agent, Now.AddMinutes(3)));
        Exec(Now.AddMinutes(3), "run");
        Assert.Null((await Unblock())!.ExistingId);
    }

    [Fact]
    public void Over_a2a_the_request_asks_for_input_also_when_the_executor_found_the_persons_ban()
    {
        AgentBans();
        _cs.Add(Ip, 48, "sentinel: by hand");
        _actions.Add(Action(Ask, ActionIds.Unblock, ActionDeciders.Agent, Now.AddMinutes(1)));
        var before = IntrusionSentinel.Server.A2a.A2aHandler.ActionTask(View(Ask), null, Now);
        Assert.Equal(("working", "agent"), ((string)before["status"]!["state"]!, (string)before["metadata"]!["decidedBy"]!));
        Exec(Now.AddMinutes(1), "run");
        var after = IntrusionSentinel.Server.A2a.A2aHandler.ActionTask(View(Ask), null, Now);
        Assert.Equal(("input-required", "person"), ((string)after["status"]!["state"]!, (string)after["metadata"]!["decidedBy"]!));
    }

    // ---- upgrade ----

    [Fact]
    public void Bans_and_requests_of_version_0_9_5_follow_the_new_rule()
    {
        // As 0.9.5 wrote them: the record of an agent's ban and of a network a person approved, an unblock not applied yet.
        File.WriteAllText(DecisionsPath,
            """{"id":"act-0000000000a1","status":"applied","by":"agent act","at":"2026-12-26T18:00:00+00:00","detail":"203.0.113.7 blocked for 24h","expiresAt":"2026-12-27T18:00:00+00:00"}""" + "\n" +
            """{"id":"act-0000000000b1","status":"approved","by":"mario via xrc-actions","at":"2026-12-26T18:10:00+00:00"}""" + "\n" +
            """{"id":"act-0000000000b1","status":"applied","by":"mario via xrc-actions","at":"2026-12-26T18:10:00+00:00","detail":"198.51.100.0/24 blocked for 24h","expiresAt":"2026-12-27T18:10:00+00:00"}""" + "\n");
        _actions.Add(Action(AgentBan, ActionIds.BlockAddress, ActionDeciders.Agent, Now.AddHours(-1)));
        _actions.Add(Action(NetBan, ActionIds.BlockNetwork, ActionDeciders.Person, Now.AddHours(-1), "198.51.100.0/24", "198.51.100.9"));
        _cs.Now = Now;
        _cs.Add(Ip, 23, "sentinel: sentinel AS64500 SshBruteForce " + AgentBan);
        _cs.Add("198.51.100.0/24", 23 + 10 / 60.0, "sentinel: sentinel AS64500 SshBruteForce " + NetBan);

        _actions.Add(Action("act-0000000000e2", ActionIds.Unblock, ActionDeciders.Agent, Now, target: "198.51.100.9"));
        AgentAsks();
        Assert.Equal(["198.51.100.0/24"], _cs.Active);
        Assert.Equal((ActionStatuses.Applied, ActionStatuses.AwaitingApproval), (View(Ask).Status, View("act-0000000000e2").Status));
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    /// <summary>What xrc-crowdsec does, with the bans in memory: block, covering, lift. Nothing else may be run.</summary>
    private sealed class FakeCrowdsec : IHostSystem
    {
        public sealed record Entry(long Id, string Value, string Origin, string Reason, DateTimeOffset Ends);

        private long _next = 1;
        public List<Entry> Bans { get; } = [];
        public List<string> Ran { get; } = [];
        public DateTimeOffset Now { get; set; } = UnblockTests.Now;
        public bool Down { get; set; }
        public bool OldTool { get; set; }
        public string? FailLiftOf { get; set; }
        public bool SameAlert { get; set; }

        /// <summary>Networks first, then addresses.</summary>
        public IReadOnlyList<string> Active => [.. Bans.Where(b => b.Ends > Now).Select(b => b.Value).OrderByDescending(v => v.Contains('/'))];

        public void Add(string value, double hours, string reason, string origin = "cscli") => Bans.Add(new(_next++, value, origin, reason, Now.AddHours(hours)));

        public CommandResult Run(string program, params string[] args)
        {
            Assert.Equal(ActionsCommand.CrowdsecTool, program);
            Ran.Add(string.Join(' ', args));
            if (Down) return new CommandResult(1, "xrc-crowdsec: CrowdSec does not answer");
            if (OldTool && args[0] is "covering" or "lift" && OldTool) return new CommandResult(2, "usage");
            switch (args[0])
            {
                case "block":
                    Add(args[1], int.Parse(args[3], CultureInfo.InvariantCulture), "sentinel: " + args[5]);
                    return new CommandResult(0, "");
                case "covering":
                    var at = System.Net.IPAddress.Parse(args[1].Split('/')[0]);
                    return new CommandResult(0, JsonSerializer.Serialize(Bans.Where(b => SameAlert || Covers(b.Value, at)).Select(b => new
                    {
                        decisions = new[] { new { duration = $"{(b.Ends - Now).TotalSeconds.ToString(CultureInfo.InvariantCulture)}s", id = b.Id, origin = b.Origin, scenario = b.Reason, value = b.Value } },
                    })));
                case "lift":
                    if (args[1] == FailLiftOf) return new CommandResult(1, "failed");
                    Bans.RemoveAll(b => args[2..].Contains(b.Id.ToString(CultureInfo.InvariantCulture)) || (b.Value == args[1] && b.Origin == "crowdsec"));
                    return new CommandResult(0, "");
                default:
                    throw new InvalidOperationException("not expected: " + string.Join(' ', args));
            }
        }

        private static bool Covers(string value, System.Net.IPAddress at) =>
            System.Net.IPNetwork.Parse(value.Contains('/') ? value : value + (value.Contains(':') ? "/128" : "/32")).Contains(at);

        public string? ReadFile(string path) => throw new NotSupportedException();
        public void WriteFile(string path, string content) => throw new NotSupportedException();
        public bool DeleteFile(string path) => throw new NotSupportedException();
        public bool Exists(string path) => throw new NotSupportedException();
        public void CreateDirectory(string path) => throw new NotSupportedException();
        public IReadOnlyList<string> ListFiles(string directory) => throw new NotSupportedException();
    }
}
