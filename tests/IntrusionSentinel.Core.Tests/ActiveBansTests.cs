using IntrusionSentinel.Core.Actions;
using Xunit;

namespace IntrusionSentinel.Core.Tests;

/// <summary>Who decided the bans that cover an address. The JSON is what CrowdSec 1.8.3 answered in the lab image.</summary>
public sealed class ActiveBansTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 26, 19, 5, 0, TimeSpan.Zero);
    private const string AgentAct = "act-0000000000a1";
    private const string NetworkAct = "act-0000000000b1";

    private static string Recorded(string name) =>
        File.ReadAllText(RepoFile("tests", "IntrusionSentinel.Core.Tests", "Crowdsec", "Data", name));

    private static string RepoFile(params string[] parts)
    {
        for (var dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            var file = Path.Combine([dir, .. parts]);
            if (File.Exists(file)) return file;
        }
        throw new FileNotFoundException($"{Path.Combine(parts)} not found in any parent of {AppContext.BaseDirectory}");
    }

    private static ActionEvent Applied(string id, string by, DateTimeOffset ends) => new(id, ActionStatuses.Applied, by, Now.AddHours(-1), "x", ends);

    private static ActiveBan Ban(string? action, double hours = 24, string origin = "cscli", string value = "203.0.113.7", long id = 1) =>
        new(id, value, origin, action, Now.AddHours(hours));

    [Fact]
    public void Every_active_ban_is_read_the_duplicates_too_and_an_ended_one_is_left_out()
    {
        var bans = ActiveBans.Parse(Recorded("address-and-network.json"), Now)!;
        Assert.Equal([(4L, "203.0.113.0/24", true, NetworkAct), (3L, "203.0.113.7", false, null), (2L, "203.0.113.7", false, AgentAct)],
            bans.Select(b => (b.Id, b.Value, b.IsNetwork, b.ActionId)));
        Assert.All(bans, b => Assert.Equal("cscli", b.Origin));
        Assert.Equal(Now.AddHours(168), bans[0].EndsAt);
        Assert.Equal(Now.AddHours(24).AddSeconds(-1), bans[2].EndsAt);
    }

    [Fact]
    public void Ipv6_no_ban_and_the_bans_of_crowdsec_itself_are_read()
    {
        Assert.Equal(["2001:db8::/32", "2001:db8::7"], ActiveBans.Parse(Recorded("ipv6.json"), Now)!.Select(b => b.Value));
        Assert.Empty(ActiveBans.Parse(Recorded("none.json"), Now)!);
        var automatic = ActiveBans.Parse(Recorded("automatic.json"), Now)!;
        Assert.Equal(4, automatic.Count);
        Assert.All(automatic, b => Assert.Equal(BanOwner.Automatic, ActiveBans.Owner(b, [])));
    }

    [Fact]
    public void Of_an_imported_list_only_the_ban_that_covers_the_address_counts()
    {
        var bans = ActiveBans.Parse(Recorded("imported-list.json"), Now)!;
        Assert.Equal(3, bans.Count);
        Assert.Equal(["203.0.113.7"], ActiveBans.Covering(bans, "203.0.113.7").Select(b => b.Value));
    }

    [Theory]
    [InlineData("203.0.113.0/24", "203.0.113.7", true)]
    [InlineData("203.0.113.9/24", "203.0.113.7", true)] // typed by hand with the host's part
    [InlineData("203.0.113.0/8", "203.0.113.7", true)]  // wider than the toolkit would ever ban
    [InlineData("203.0.113.0/27", "203.0.113.40", false)]
    [InlineData("203.0.113.0/24", "203.0.113.0/24", true)]
    [InlineData("2001:db8::/33", "2001:db8:7fff::1", true)]
    [InlineData("2001:db8::/33", "2001:db8:8000::1", false)]
    [InlineData("2001:DB8:0::7", "2001:db8::7", true)]
    [InlineData("0.0.0.0/0", "2001:db8::7", false)]
    public void A_ban_covers_an_address_by_its_bits(string value, string target, bool covers) =>
        Assert.Equal(covers, ActiveBans.Covering([Ban(null, value: value)], target).Count == 1);

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("Error: cscli alerts list: no such file")]
    [InlineData("""[{"id":1}]""")]
    [InlineData("""[{"decisions":[{"id":1,"origin":"cscli","value":"203.0.113.7"}]}]""")]
    [InlineData("""[{"decisions":[{"id":1,"origin":"cscli","value":"203.0.113.7","scenario":"x","duration":"soon"}]}]""")]
    [InlineData("""[{"decisions":[{"id":"1","origin":"cscli","value":"203.0.113.7","scenario":"x","duration":"1h0m0s"}]}]""")]
    [InlineData("""[{"decisions":[{"id":1,"origin":"cscli","value":"-x","scenario":"x","duration":"1h0m0s"}]}]""")]
    public void Anything_unexpected_means_the_bans_cannot_be_read(string text) => Assert.Null(ActiveBans.Parse(text, Now));

    [Theory]
    [InlineData("168h0m0s", 168 * 3600)]
    [InlineData("4m59.5s", 299.5)]
    [InlineData("0s", 0)]
    [InlineData("-1h2m3s", -3723)]
    [InlineData("250ms", 0.25)]
    public void Durations_are_read_as_crowdsec_writes_them(string text, double seconds) =>
        Assert.Equal(seconds, ActiveBans.Duration(text)!.Value.TotalSeconds, 3);

    [Fact]
    public void An_alert_without_bans_is_not_an_error() =>
        Assert.Empty(ActiveBans.Parse("""[{"decisions":null},{"decisions":[]}]""", Now)!);

    [Fact]
    public void Only_a_ban_the_record_says_an_agent_decided_alone_is_an_agents()
    {
        var ends = Now.AddHours(24);
        ActionEvent[] agent = [Applied(AgentAct, "agent act", ends)];
        Assert.Equal(BanOwner.Agent, ActiveBans.Owner(Ban(AgentAct), agent));

        // No id, an id the record does not know, a network, another origin: a person's.
        Assert.Equal(BanOwner.Person, ActiveBans.Owner(Ban(null), agent));
        Assert.Equal(BanOwner.Person, ActiveBans.Owner(Ban("act-0000000000ff"), agent));
        Assert.Equal(BanOwner.Person, ActiveBans.Owner(Ban(AgentAct, value: "203.0.113.0/24"), agent));
        foreach (var origin in new[] { "console", "cscli-import", "remediation_sync", "", "something-new" })
            Assert.Equal(BanOwner.Person, ActiveBans.Owner(Ban(AgentAct, origin: origin), agent));
        foreach (var origin in new[] { "crowdsec", "CAPI", "lists" })
            Assert.Equal(BanOwner.Automatic, ActiveBans.Owner(Ban(null, origin: origin), agent));
    }

    [Fact]
    public void A_ban_a_person_approved_is_a_persons_even_if_the_persons_name_starts_like_an_agent()
    {
        ActionEvent[] record = [new(AgentAct, ActionStatuses.Approved, "agent smith via xrc-actions", Now.AddHours(-1)), Applied(AgentAct, "agent smith via xrc-actions", Now.AddHours(24))];
        Assert.Equal(BanOwner.Person, ActiveBans.Owner(Ban(AgentAct), record));
        Assert.Equal(BanOwner.Person, ActiveBans.Owner(Ban(AgentAct), [Applied(AgentAct, "mario via xrc-actions", Now.AddHours(24))]));
    }

    [Fact]
    public void A_hand_made_ban_that_quotes_an_agents_id_is_still_a_persons()
    {
        // Someone extended the ban by hand and copied the id in the reason: the end is not the one the executor recorded.
        ActionEvent[] record = [Applied(AgentAct, "agent act", Now.AddHours(24))];
        Assert.Equal(BanOwner.Person, ActiveBans.Owner(Ban(AgentAct, hours: 300), record));
        // The action was undone: a ban that still carries its id is not the one the agent put.
        Assert.Equal(BanOwner.Person, ActiveBans.Owner(Ban(AgentAct), [.. record, new(AgentAct, ActionStatuses.Undone, "root", Now)]));
    }

    [Theory]
    [InlineData("sentinel: x act-0000000000a1", "act-0000000000a1")]
    [InlineData("sentinel: act-0000000000a1 x", null)]
    [InlineData("sentinel: act-0000000000a1 act-0000000000b1", "act-0000000000b1")]
    [InlineData("sentinel: xact-0000000000a1", null)]
    [InlineData("sentinel: act-0000000000A1", null)]
    [InlineData("act-0000000000a1\n", null)]
    public void The_actions_id_counts_only_at_the_end_of_the_reason(string reason, string? id) => Assert.Equal(id, ActiveBans.ActionIdOf(reason));

    [Fact]
    public void Who_decides_an_unblock()
    {
        ActionEvent[] record = [Applied(AgentAct, "agent act", Now.AddHours(24)), new(NetworkAct, ActionStatuses.Approved, "root", Now), Applied(NetworkAct, "root", Now.AddHours(168))];
        var agents = Ban(AgentAct);
        var network = Ban(NetworkAct, 168, value: "203.0.113.0/24");
        var byHand = Ban(null, 48);
        var automatic = Ban(null, 4, "crowdsec");

        Assert.Equal(UnblockOutcome.Apply, ActiveBans.Decide([agents], record).Outcome);
        Assert.Equal(UnblockOutcome.Apply, ActiveBans.Decide([agents, automatic], record).Outcome);
        Assert.Equal(UnblockOutcome.Wait, ActiveBans.Decide([network], record).Outcome);
        Assert.Equal(UnblockOutcome.Wait, ActiveBans.Decide([agents, network], record).Outcome);
        Assert.Equal(UnblockOutcome.Wait, ActiveBans.Decide([agents, byHand], record).Outcome);
        // Put by an action the record does not confirm (a damaged record): a person decides, it is not refused.
        Assert.Equal(UnblockOutcome.Wait, ActiveBans.Decide([agents], []).Outcome);
        var unreadable = ActiveBans.Decide(null, record);
        Assert.Equal(UnblockOutcome.Wait, unreadable.Outcome);
        Assert.Contains("could not be read", unreadable.Reason);

        Assert.Equal(UnblockOutcome.Refuse, ActiveBans.Decide([], record).Outcome);
        Assert.Equal(UnblockOutcome.Refuse, ActiveBans.Decide([automatic], record).Outcome);
        var onlyByHand = ActiveBans.Decide([byHand], record);
        Assert.Equal(UnblockOutcome.Refuse, onlyByHand.Outcome);
        Assert.Contains("by hand", onlyByHand.Reason);
    }
}
