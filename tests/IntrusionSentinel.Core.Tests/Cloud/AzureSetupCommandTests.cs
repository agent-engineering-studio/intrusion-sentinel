using IntrusionSentinel.Core.Cloud;
using IntrusionSentinel.Server.Cloud;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>The commands a setup uses on the machine (specs/007-azure-guided-setup): nobody numbers a settings file by hand.</summary>
public sealed class AzureSetupCommandTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 28, 12, 0, 0, TimeSpan.Zero);
    private const string Workspace = "01234567-89ab-cdef-0123-456789abcdef";
    private const string Client = "89abcdef-0123-4567-89ab-cdef01234567";
    private static readonly string Hash = new('a', 64);

    private readonly string _etc = Path.Combine(Path.GetTempPath(), "xrc-azure-setup-" + Guid.NewGuid().ToString("N"));

    public AzureSetupCommandTests() => Directory.CreateDirectory(_etc);

    public void Dispose() => Directory.Delete(_etc, true);

    private string Env => Path.Combine(_etc, "azure.env");

    private (int Code, string Output) Init(params string[] args)
    {
        var output = new StringWriter();
        return (AzureSetupCommand.Init(args, output, _etc), output.ToString());
    }

    private (int Code, string Output) Hosts(string input, params string[] args)
    {
        var output = new StringWriter();
        return (AzureSetupCommand.Hosts(args, new StringReader(input), output, directory: _etc), output.ToString());
    }

    // ---- the settings file ----

    [Fact]
    public void The_approved_hosts_are_always_written_numbered_from_zero_with_no_gap()
    {
        string[] file =
        [
            "# Written by hand", "ApiKeys__Hash=abc", "Azure__ApprovedHosts__0=a.example.org", "Azure__ApprovedHosts__7=b.example.org",
            "Azure__Name=Shop", "Azure__ApprovedHosts__3=c.example.org", "",
        ];

        // Read in the order of their numbers, whatever the order of the lines and the gaps.
        Assert.Equal(["a.example.org", "c.example.org", "b.example.org"], AzureEnvFile.Hosts(file));

        var written = AzureEnvFile.WithHosts(file, ["a.example.org", "NEW.Example.org", "a.example.org"]);

        Assert.Equal(["# Written by hand", "ApiKeys__Hash=abc", "Azure__Name=Shop", "Azure__ApprovedHosts__0=a.example.org", "Azure__ApprovedHosts__1=new.example.org"], written);
    }

    [Theory]
    [InlineData("*.example.org")]
    [InlineData("https://a.example.org")]
    [InlineData("a.example.org:443")]
    [InlineData("a.example.org/path")]
    [InlineData("203.0.113.7:8080")]
    [InlineData("a.example.org\nAzure__WorkspaceId=evil")]
    public void A_host_that_is_not_an_exact_name_is_refused_and_nothing_is_written(string host)
    {
        Init("--workspace", Workspace, "--name", "Shop", "--key-hash", Hash);
        var before = File.ReadAllText(Env);

        var (code, output) = Hosts("", "add", "good.example.org", host);

        Assert.Equal(1, code);
        Assert.Contains("not an exact host name", output);
        Assert.Equal(before, File.ReadAllText(Env));
    }

    [Fact]
    public void A_setting_is_replaced_where_it_is_and_written_once()
    {
        string[] file = ["Azure__Name=Old", "# a comment", "Azure__ApprovedHosts__0=a.example.org", "Azure__Name=Older"];

        var written = AzureEnvFile.WithSettings(file, [("Azure__Name", "New"), ("Azure__WorkspaceId", Workspace)]);

        Assert.Equal(["Azure__Name=New", "# a comment", $"Azure__WorkspaceId={Workspace}", "Azure__ApprovedHosts__0=a.example.org"], written);
        Assert.Equal("New", AzureEnvFile.Setting(written, "Azure__Name"));
        Assert.Throws<InvalidOperationException>(() => AzureEnvFile.WithSettings(file, [("Azure__Name", "a\nUrls=evil")]));
    }

    // ---- azure init ----

    [Fact]
    public void Init_writes_the_settings_of_the_first_watch_and_never_a_key()
    {
        var (code, output) = Init("--workspace", Workspace.ToUpperInvariant(), "--name", "Shop production", "--key-hash", Hash.ToUpperInvariant(), "--client-id", Client);

        Assert.Equal(0, code);
        Assert.StartsWith("written\t", output);
        Assert.Equal(
            [$"ApiKeys__Hash={Hash}", $"Azure__WorkspaceId={Workspace}", "Azure__Name=Shop production", $"Azure__ManagedIdentityClientId={Client}"],
            File.ReadAllLines(Env));
        // The service's own reader takes it.
        var options = AzureCommand.Read(File.ReadAllLines(Env));
        Assert.Equal((Workspace, "Shop production", Client), (options.WorkspaceId, options.Name, options.ManagedIdentityClientId));
    }

    [Fact]
    public void Init_run_again_keeps_the_approved_hosts_and_changes_only_what_is_given()
    {
        Init("--workspace", Workspace, "--name", "Shop", "--key-hash", Hash);
        Hosts("", "add", "a.example.org", "b.example.org");

        var (code, output) = Init("--workspace", Workspace, "--name", "Shop production", "--key-hash", new string('b', 64));

        Assert.Equal(0, code);
        Assert.Contains("updated", output);
        Assert.Contains("hosts=2", output);
        Assert.Equal(["a.example.org", "b.example.org"], AzureEnvFile.Hosts(File.ReadAllLines(Env)));
        Assert.Equal("Shop production", AzureEnvFile.Setting(File.ReadAllLines(Env), "Azure__Name"));
        Assert.Single(File.ReadAllLines(Env), l => l.StartsWith("ApiKeys__Hash=", StringComparison.Ordinal));
    }

    [Fact]
    public void A_named_watch_gets_its_own_file_and_a_port_no_other_watch_has()
    {
        Assert.Equal(0, Init("--workspace", Workspace, "--name", "Staging", "--key-hash", Hash, "--instance", "staging").Code);
        Assert.Equal(0, Init("--workspace", Workspace, "--name", "Test", "--key-hash", Hash, "--instance", "test").Code);
        // Run again: its own port is kept, not a new one each time.
        Assert.Equal(0, Init("--workspace", Workspace, "--name", "Staging 2", "--key-hash", Hash, "--instance", "staging").Code);

        var staging = File.ReadAllLines(Path.Combine(_etc, "azure.d", "staging.env"));
        var test = File.ReadAllLines(Path.Combine(_etc, "azure.d", "test.env"));
        Assert.Equal("http://127.0.0.1:8473", AzureEnvFile.Setting(staging, "Urls"));
        Assert.Equal("http://127.0.0.1:8474", AzureEnvFile.Setting(test, "Urls"));
        Assert.Single(staging, l => l.StartsWith("Urls=", StringComparison.Ordinal));
        Assert.False(File.Exists(Env));
    }

    [Theory]
    [InlineData("--workspace", "not-a-guid", "--name", "Shop", "--key-hash", "aaaa")]
    [InlineData("--workspace", Workspace, "--name", "Shop\"; rm -rf /", "--key-hash", "a")]
    [InlineData("--workspace", Workspace, "--name", "Shop", "--key-hash", "the-key-itself-not-its-fingerprint")]
    [InlineData("--workspace", Workspace, "--name", "Shop", "--key-hash", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "--instance", "../evil")]
    [InlineData("--workspace", Workspace, "--name", "Shop", "--key-hash", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "--client-id", "x")]
    public void Init_refuses_what_is_wrong_says_why_and_writes_nothing(params string[] args)
    {
        var (code, output) = Init(args);

        Assert.Equal(1, code);
        Assert.NotEmpty(output);
        Assert.Empty(Directory.GetFileSystemEntries(_etc));
    }

    [Fact]
    public void Init_and_hosts_say_their_usage_for_an_option_they_do_not_know()
    {
        Assert.Equal(2, Init("--workspace", Workspace, "--surprise", "x").Code);
        Assert.Equal(2, Hosts("", "explode").Code);
        Assert.Equal(2, Hosts("").Code);
    }

    // ---- azure hosts ----

    [Fact]
    public void Hosts_are_added_removed_set_and_listed_without_a_number_typed()
    {
        Init("--workspace", Workspace, "--name", "Shop", "--key-hash", Hash);

        Assert.Equal((0, "approved\t2\twas\t0\n"), Hosts("", "add", "a.example.org", "B.example.org"));
        Assert.Equal((0, "approved\t3\twas\t2\n"), Hosts("", "add", "c.example.org", "a.example.org"));
        Assert.Equal((0, "approved\t2\twas\t3\n"), Hosts("", "remove", "B.EXAMPLE.org"));
        Assert.Equal((0, "a.example.org\nc.example.org\n"), Hosts("", "list"));
        // The whole list from the input, one a line: what the setup does after the person's yes.
        Assert.Equal((0, "approved\t2\twas\t2\n"), Hosts("x.example.org\n\ny.example.org\n", "set"));
        Assert.Equal((0, "x.example.org\ny.example.org\n"), Hosts("", "list"));
        // And the service reads exactly these.
        Assert.Equal(["x.example.org", "y.example.org"], AzureCommand.Read(File.ReadAllLines(Env)).ApprovedHosts);
    }

    [Fact]
    public void Hosts_of_a_watch_that_is_not_set_up_say_so()
    {
        var (code, output) = Hosts("", "list", "--instance", "staging");

        Assert.Equal(1, code);
        Assert.Contains("not set up yet", output);
    }

    [Fact]
    public async Task The_proposal_places_every_called_host_approves_nothing_and_fits_in_pages()
    {
        var options = AzureCommand.Read([$"Azure__WorkspaceId={Workspace}", "Azure__ApprovedHosts__0=app-shop-prod-01.azurewebsites.net"]);
        var logs = new FakeLogs
        {
            Hosts = CloudRulesTests.HostAnswer(
                ("app-shop-prod-01.azurewebsites.net", "https"), ("login.microsoftonline.com", "https"),
                ("models.attacker.example", "https"), ("169.254.169.254", "http")),
        };
        ResourceHost[] inventory = [new("app-shop-prod-01.azurewebsites.net", "app-shop-prod-01", "Microsoft.Web/sites", "rg-shop-prod", "Production", Now.AddDays(-3))];
        var output = new StringWriter();

        var code = await AzureSetupCommand.ProposeAsync(options, logs, inventory, 1, output, new FixedClock(Now));

        Assert.Equal(0, code);
        var lines = output.ToString().TrimEnd('\n').Split('\n');
        Assert.Equal("page 1/1 total 4", lines[0]);
        Assert.Equal("yours\tyes\tnew\tapproved\t3\tapp-shop-prod-01.azurewebsites.net\tapp-shop-prod-01\tMicrosoft.Web/sites\trg-shop-prod\tProduction\t2026-12-25", lines[1]);
        Assert.StartsWith("platform\tyes\t-\t-\t3\tlogin.microsoftonline.com\t", lines[2]);
        Assert.StartsWith("not-placed\tno\t-\t-\t3\tmodels.attacker.example\t", lines[3]);
        Assert.StartsWith("internal\tno\t-\t-\t3\t169.254.169.254\t", lines[4]);
        // Asked with nothing approved, so that the approved host comes back too; and the question changed no setting.
        Assert.Equal(["app-shop-prod-01.azurewebsites.net"], options.ApprovedHosts);
    }

    [Fact]
    public async Task A_long_proposal_comes_in_pages_that_say_how_many_there_are()
    {
        var options = AzureCommand.Read([$"Azure__WorkspaceId={Workspace}"]);
        var logs = new FakeLogs { Hosts = CloudRulesTests.HostAnswer([.. Enumerable.Range(1, 45).Select(i => ($"host-{i:00}.example.org", "https"))]) };
        var first = new StringWriter();
        var last = new StringWriter();

        var pages = (45 + AzureSetupCommand.PageSize - 1) / AzureSetupCommand.PageSize;
        await AzureSetupCommand.ProposeAsync(options, logs, [], 1, first, new FixedClock(Now));
        await AzureSetupCommand.ProposeAsync(options, logs, [], pages, last, new FixedClock(Now));

        Assert.StartsWith($"page 1/{pages} total 45\n", first.ToString());
        Assert.Equal(1 + AzureSetupCommand.PageSize, first.ToString().TrimEnd('\n').Split('\n').Length);
        Assert.StartsWith($"page {pages}/{pages} total 45\n", last.ToString());
        Assert.Equal(1 + 45 - (pages - 1) * AzureSetupCommand.PageSize, last.ToString().TrimEnd('\n').Split('\n').Length);
    }

    [Fact]
    public async Task A_page_fits_what_azure_returns_also_with_the_longest_names()
    {
        // What Azure returns of a command on a machine is cut to its last 4 KB: a page cut at its start loses its first
        // line, and with it the count of the pages.
        var options = AzureCommand.Read([$"Azure__WorkspaceId={Workspace}"]);
        var longest = new string('a', 60) + "." + new string('b', 60) + "." + new string('c', 60) + ".azurewebsites.net";
        var hosts = Enumerable.Range(1, AzureSetupCommand.PageSize).Select(i => ($"h{i:00}-{longest}", "https")).ToArray();
        var logs = new FakeLogs { Hosts = CloudRulesTests.HostAnswer(hosts) };
        var inventory = hosts.Select(h => new ResourceHost(h.Item1, new string('r', 200), new string('t', 200), new string('g', 200), new string('s', 200), Now)).ToArray();
        var page = new StringWriter();

        await AzureSetupCommand.ProposeAsync(options, logs, inventory, 1, page, new FixedClock(Now));

        Assert.True(System.Text.Encoding.UTF8.GetByteCount(page.ToString()) < 4096, $"{System.Text.Encoding.UTF8.GetByteCount(page.ToString())} bytes");
    }

    [Fact]
    public void An_address_in_numbers_can_be_approved_exactly_as_the_service_itself_allows()
    {
        Init("--workspace", Workspace, "--name", "Shop", "--key-hash", Hash);

        Assert.Equal(0, Hosts("", "add", "a.example.org", "203.0.113.7").Code);
        Assert.Equal((0, "a.example.org\n203.0.113.7\n"), Hosts("", "list"));
        // And a later change still works with it in the list.
        Assert.Equal(0, Hosts("b.example.org\n", "add").Code);
        Assert.Equal((0, "a.example.org\n203.0.113.7\nb.example.org\n"), Hosts("", "list"));
    }

    [Fact]
    public void A_line_of_an_approved_host_written_by_hand_in_another_way_is_seen_and_replaced()
    {
        Init("--workspace", Workspace, "--name", "Shop", "--key-hash", Hash);
        File.AppendAllLines(Env, ["azure__approvedhosts__5=lower.example.org", "Azure__ApprovedHosts__9 = spaced.example.org"]);

        // The service reads both lines: so the list shows both, and a new list leaves neither behind.
        Assert.Equal((0, "lower.example.org\nspaced.example.org\n"), Hosts("", "list"));
        Assert.Equal(0, Hosts("only.example.org\n", "set").Code);
        Assert.Equal(["only.example.org"], AzureCommand.Read(File.ReadAllLines(Env)).ApprovedHosts);
        Assert.DoesNotContain(File.ReadAllLines(Env), l => l.Contains("lower.example.org", StringComparison.Ordinal) || l.Contains("spaced.example.org", StringComparison.Ordinal));
    }

    private sealed class FakeLogs : ILogAnalytics
    {
        public string Hosts { get; set; } = CloudRulesTests.HostAnswer();

        public Task<CloudTable> QueryAsync(CloudQuery query, CancellationToken ct) =>
            Task.FromResult(CloudTable.Parse(query.Id == CloudQueries.Hosts ? Hosts : CloudRulesTests.Answer(["none"])));
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
