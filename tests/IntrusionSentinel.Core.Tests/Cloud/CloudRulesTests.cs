using System.Text.Json;
using IntrusionSentinel.Core.Cloud;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>
/// The rows are in the shape our own queries ask for, written by hand from Microsoft's column reference: they are NOT rows of a real
/// workspace (specs/003, task T016). They prove the rules, not that Azure answers like this.
/// </summary>
public class CloudRulesTests
{
    internal static readonly DateTimeOffset Now = new(2026, 12, 28, 12, 0, 0, TimeSpan.Zero);

    internal static readonly CloudPolicy Policy = new(["model.openai.azure.com", "10.1.0.4"], ["db.database.windows.net"], ["SaveEndpoint"], 20, ["High"], 20, null);

    internal static string Answer(string[] columns, params object?[][] rows) =>
        JsonSerializer.Serialize(new { tables = new[] { new { name = "PrimaryResult", columns = columns.Select(c => new { name = c, type = "string" }), rows } } });

    internal static string HostAnswer(params (string Host, string Scheme)[] hosts) =>
        Answer(["host", "scheme", "port", "calls", "failed", "firstSeen", "lastSeen"],
            hosts.Select(h => new object?[] { h.Host, h.Scheme, "443", 3, 0, "2026-12-28T11:00:00Z", "2026-12-28T11:30:00Z" }).ToArray());

    private static IReadOnlyList<CloudSignal> Hosts(params (string, string)[] hosts) => CloudRules.Read(CloudQueries.Hosts, CloudTable.Parse(HostAnswer(hosts)), Policy, Now);

    [Fact]
    public void A_host_that_is_not_approved_is_critical()
    {
        var s = Assert.Single(Hosts(("models.attacker.example", "https")));
        Assert.Equal((CloudRules.UnapprovedHost, "Critical", "models.attacker.example", 3L), (s.Rule, s.Severity, s.Subject, s.Count));
        Assert.Equal(new DateTimeOffset(2026, 12, 28, 11, 30, 0, TimeSpan.Zero), s.Last);
    }

    [Theory]
    [InlineData("evil.openai.azure.com")]
    [InlineData("model.openai.azure.com.attacker.example")]
    [InlineData("203.0.113.9")]
    public void A_name_that_looks_like_an_approved_one_is_not_approved(string host) => Assert.Equal(CloudRules.UnapprovedHost, Assert.Single(Hosts((host, "https"))).Rule);

    [Theory]
    [InlineData("model.openai.azure.com", "https")]
    [InlineData("MODEL.openai.azure.com.", "https")]
    [InlineData("10.1.0.4", "http")]
    public void An_approved_host_is_not_a_signal(string host, string scheme) => Assert.Empty(Hosts((host, scheme)));

    [Fact]
    public void An_approved_host_without_encryption_is_its_own_signal() => Assert.Equal(CloudRules.InsecureCall, Assert.Single(Hosts(("model.openai.azure.com", "http"))).Rule);

    [Theory]
    [InlineData("169.254.169.254")]
    [InlineData("localhost")]
    [InlineData("127.0.0.1")]
    [InlineData("2130706433")]
    [InlineData("10.0.0.7")]
    [InlineData("172.31.255.1")]
    [InlineData("100.64.0.1")]
    [InlineData("168.63.129.16")]
    [InlineData("[::1]")]
    [InlineData("fd00::1")]
    [InlineData("::ffff:169.254.169.254")]
    [InlineData("metadata.google.internal")]
    public void Internal_and_metadata_addresses_are_recognised(string host) => Assert.Equal(CloudRules.InternalAddress, Assert.Single(Hosts((host, "http"))).Rule);

    [Theory]
    [InlineData("172.32.0.1")]
    [InlineData("192.0.2.1")]
    [InlineData("localhost.attacker.example")]
    public void Public_ones_are_not_internal(string host) => Assert.False(CloudRules.IsInternal(host));

    [Fact]
    public void One_host_on_two_schemes_is_one_signal() =>
        Assert.Equal(6, Assert.Single(Hosts(("a.attacker.example", "https"), ("a.attacker.example", "http"))).Count);

    [Fact]
    public void Text_from_a_log_is_cleaned_and_cut()
    {
        var s = Assert.Single(Hosts(("evil\u200b.example" + new string('x', 500), "https")));
        Assert.DoesNotContain('\u200b', s.Subject);
        Assert.True(s.Subject.Length <= 120);
    }

    [Fact]
    public void Databases_changes_and_defender()
    {
        var db = CloudRules.Read(CloudQueries.Databases, CloudTable.Parse(Answer(["server", "calls", "firstSeen", "lastSeen"],
            ["db.database.windows.net", 9, "2026-12-28T11:00:00Z", "2026-12-28T11:00:00Z"], ["203.0.113.9", 1, "2026-12-28T11:00:00Z", "2026-12-28T11:00:00Z"])), Policy, Now);
        Assert.Equal((CloudRules.UnapprovedDatabase, "203.0.113.9"), (Assert.Single(db).Rule, db[0].Subject));

        var burst = Assert.Single(CloudRules.Read(CloudQueries.Changes, CloudTable.Parse(Answer(["name", "calls", "failed", "firstSeen", "lastSeen"],
            ["SaveEndpoint", 151, 2, "2026-12-28T11:00:00Z", "2026-12-28T11:20:00Z"])), Policy, Now));
        Assert.Equal((CloudRules.ConfigurationBurst, 151L, "2"), (burst.Rule, burst.Count, burst.Details["failed"]));

        // Two alerts with one name are two signals.
        var alerts = CloudRules.Read(CloudQueries.Defender, CloudTable.Parse(Answer(["id", "name", "severity", "entity", "product", "firstSeen", "lastSeen"],
            ["id-1", "Potential SQL injection", "High", "db-1", "Defender", "2026-12-28T11:00:00Z", "2026-12-28T11:00:00Z"],
            ["id-2", "Potential SQL injection", "High", "db-2", "Defender", null, "2026-12-28T11:00:00Z"])), Policy, Now);
        Assert.Equal(["defender-alert|id-1", "defender-alert|id-2"], alerts.Select(a => a.Key));
        Assert.Equal(alerts[1].Last, alerts[1].First);
    }

    [Fact]
    public void A_sql_login_is_a_signal_by_account_and_address()
    {
        var s = CloudRules.Read(CloudQueries.SqlLogins, CloudTable.Parse(Answer(["server", "login", "ip", "program", "programs", "calls", "firstSeen", "lastSeen"],
            ["sql-1", "admin", "203.0.113.9", "python", 2, 4, "2026-12-28T11:00:00Z", "2026-12-28T11:00:00Z"],
            ["sql-1", "admin", "203.0.113.10", "python", 1, 1, "2026-12-28T11:00:00Z", "2026-12-28T11:00:00Z"])), Policy, Now);
        Assert.Equal(2, s.Count);
        Assert.Equal("203.0.113.9", s[0].Details["address"]);
    }

    [Fact]
    public void Sql_injection_that_passed_the_firewall_is_critical_and_apart_from_the_blocked_one()
    {
        CloudSignal Waf(int passed, int refused) => Assert.Single(CloudRules.Read(CloudQueries.Waf, CloudTable.Parse(Answer(["ip", "site", "passed", "refused", "firstSeen", "lastSeen"],
            ["203.0.113.147", "api.example.com", passed, refused, "2026-12-28T11:00:00Z", "2026-12-28T11:00:00Z"])), Policy, Now));
        Assert.Equal(("Critical", "waf-sql-injection|203.0.113.147|api.example.com|passed"), (Waf(1, 0).Severity, Waf(1, 0).Key));
        Assert.Equal(("Medium", "waf-sql-injection|203.0.113.147|api.example.com|blocked"), (Waf(0, 25).Severity, Waf(0, 25).Key));
    }

    [Fact]
    public void Every_rule_says_what_to_check() => Assert.Equal(8, CloudRules.Checks.Count(c => c.Value.Length > 20));

    [Theory]
    [InlineData("")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("{\"tables\":[]}")]
    [InlineData("{\"tables\":[{\"name\":\"x\"}]}")]
    [InlineData("<html>")]
    public void An_answer_that_is_not_the_documented_one_is_an_error_not_an_empty_result(string body) => Assert.Throws<CloudAnswerException>(() => CloudTable.Parse(body));

    [Fact]
    public void A_missing_column_is_an_error()
    {
        var table = CloudTable.Parse(Answer(["server"], ["x"]));
        Assert.Throws<CloudAnswerException>(() => CloudRules.Read(CloudQueries.Hosts, table, Policy, Now));
    }

    [Fact]
    public void A_partial_answer_is_marked() =>
        Assert.True(CloudTable.Parse("""{"tables":[{"name":"PrimaryResult","columns":[],"rows":[]}],"error":{"code":"PartialError"}}""").Partial);

    [Fact]
    public void Values_of_the_settings_cannot_leave_their_quotes()
    {
        var evil = Policy with { ChangeOperations = ["x\"]) | union SecurityAlert //"] };
        var text = CloudQueries.For(CloudSources.AppInsights, evil, 60, Now).Single(q => q.Id == CloudQueries.Changes).Text;
        Assert.DoesNotContain("x\"", text);
    }

    [Fact]
    public void Every_query_chooses_rows_by_arrival_and_has_a_limit()
    {
        var all = CloudSources.All.SelectMany(s => CloudQueries.For(s, Policy, 75, Now)).ToList();
        Assert.Equal(6, all.Count);
        Assert.All(all, q =>
        {
            Assert.Contains("ingestion_time() > ago(75m)", q.Text);
            Assert.True(q.Id == CloudQueries.Changes || q.Text.Contains("top 200 by", StringComparison.Ordinal) || q.Text.EndsWith("| take 200", StringComparison.Ordinal));
        });
    }

    [Fact]
    public void Optional_questions_are_asked_only_with_their_list()
    {
        var none = Policy with { ApprovedDatabases = [], ChangeOperations = [] };
        Assert.Equal(CloudQueries.Hosts, Assert.Single(CloudQueries.For(CloudSources.AppInsights, none, 60, Now)).Id);
    }

    [Fact]
    public void The_known_logins_end_at_the_trusted_date()
    {
        var q = Assert.Single(CloudQueries.For(CloudSources.SqlAudit, Policy with { SqlKnownUntil = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero) }, 60, Now));
        Assert.Contains("datetime(2026-11-10T00:00:00Z) .. datetime(2026-12-10T00:00:00Z)", q.Text);
        Assert.Contains("ingestion_time() < datetime(2026-12-10T00:00:00Z)", q.Text);
        Assert.Equal(49, q.Days);
    }

    [Fact]
    public void An_old_trusted_date_slides_so_that_normal_logins_do_not_all_look_new()
    {
        var q = Assert.Single(CloudQueries.For(CloudSources.SqlAudit, Policy with { SqlKnownUntil = Now.AddDays(-200) }, 60, Now));
        Assert.Contains("datetime(2026-10-29T12:00:00Z) .. datetime(2026-11-28T12:00:00Z)", q.Text);
        Assert.Equal(60, q.Days);
    }

    [Fact]
    public void Every_kind_of_sql_database_is_asked_for() =>
        Assert.Contains("DependencyType contains \"sql\"", CloudQueries.For(CloudSources.AppInsights, Policy, 60, Now).Single(q => q.Id == CloudQueries.Databases).Text);

    [Fact]
    public void A_row_that_is_not_a_list_is_an_error() =>
        Assert.Throws<CloudAnswerException>(() => CloudTable.Parse("""{"tables":[{"name":"x","columns":[],"rows":[1]}]}"""));
}
