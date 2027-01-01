using IntrusionSentinel.Core.Cloud;
using IntrusionSentinel.Server.Cloud;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>
/// The regions of the application (specs/017-azure-map-lines): set, listed, removed and proposed by a command on the
/// machine, and said by the check. A component's name in the log is text an attacker may have written.
/// </summary>
public sealed class AzureRegionsCommandTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 28, 12, 0, 0, TimeSpan.Zero);
    private const string Workspace = "01234567-89ab-cdef-0123-456789abcdef";

    private static readonly string[] Others =
    [
        "# Written by hand", "ApiKeys__Hash=abc", $"Azure__WorkspaceId={Workspace}", "Azure__ApprovedHosts__0=a.example.org",
        "# the office", "Azure__KnownSqlOrigins__0=198.51.100.7",
    ];

    private readonly string _etc = Path.Combine(Path.GetTempPath(), "xrc-azure-regions-" + Guid.NewGuid().ToString("N"));

    public AzureRegionsCommandTests() => Directory.CreateDirectory(_etc);

    public void Dispose() => Directory.Delete(_etc, true);

    private string Env => Path.Combine(_etc, "azure.env");

    private void WriteEnv(params string[] regions) =>
        File.WriteAllLines(Env, Others.Concat(regions.Select((r, i) => $"Azure__Regions__{i}={r}")));

    private (int Code, string Output) Regions(string input, params string[] args)
    {
        var output = new StringWriter();
        return (AzureSetupCommand.Regions(args, new StringReader(input), output, directory: _etc), output.ToString());
    }

    private static string[] LinesOf(string output) => output.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.TrimEnd('\r')).ToArray();

    // ---- the settings file ----

    [Fact]
    public void The_regions_of_the_file_are_read_in_the_order_of_their_numbers()
    {
        string[] file = ["Azure__Regions__7=westeurope:sql-shop", "Azure__Name=Shop", "# Azure__Regions__0=northeurope", "Azure__Regions__3=italynorth:web-shop"];

        Assert.Equal("Azure__Regions__", AzureEnvFile.RegionsPrefix);
        Assert.Equal(["italynorth:web-shop", "westeurope:sql-shop"], AzureEnvFile.Regions(file));
    }

    [Fact]
    public void The_regions_are_always_written_numbered_from_zero_with_no_gap_and_every_other_line_stays()
    {
        string[] file = ["# first", "Azure__Regions__4=northeurope", "Azure__Name=Shop", "# last"];

        var written = AzureEnvFile.WithRegions(file, [new CloudRegion("italynorth", ["web-shop", "sql-shop"]), new CloudRegion("westeurope", ["worker-shop"])]);

        Assert.Equal(["# first", "Azure__Name=Shop", "# last"], written.Where(l => !l.StartsWith("Azure__Regions__", StringComparison.Ordinal)));
        Assert.Equal(["Azure__Regions__0=italynorth:web-shop,sql-shop", "Azure__Regions__1=westeurope:worker-shop"],
            written.Where(l => l.StartsWith("Azure__Regions__", StringComparison.Ordinal)));
    }

    // ---- set, list, remove ----

    [Fact]
    public void Set_replaces_every_region_says_how_many_and_how_to_restart_the_watch()
    {
        File.WriteAllLines(Env, Others.Concat(["Azure__Regions__5=northeurope", "Azure__Regions__9=uksouth"]));

        var (code, output) = Regions("", "set", "italynorth:web-shop,worker-shop", "westeurope:sql-shop");

        Assert.Equal(0, code);
        Assert.Equal("regions\t2\twas\t2", LinesOf(output)[0]);
        Assert.Contains("sudo systemctl restart intrusion-sentinel-azure", output);
        Assert.DoesNotContain("intrusion-sentinel-azure@", output);
        var file = File.ReadAllLines(Env);
        Assert.Equal(Others, file.Where(l => !l.StartsWith("Azure__Regions__", StringComparison.Ordinal)));
        Assert.Equal(["Azure__Regions__0=italynorth:web-shop,worker-shop", "Azure__Regions__1=westeurope:sql-shop"],
            file.Where(l => l.StartsWith("Azure__Regions__", StringComparison.Ordinal)));
        // And the service reads exactly these.
        var options = AzureCommand.Read(file);
        Assert.Equal(["italynorth:web-shop,worker-shop", "westeurope:sql-shop"], options.Regions);
        Assert.Equal(["italynorth", "westeurope"], options.AppRegions.Select(r => r.Name));
        Assert.Equal(["web-shop", "worker-shop"], options.AppRegions[0].Components);
    }

    [Fact]
    public void Set_without_an_entry_reads_them_on_the_input_and_list_prints_one_a_line()
    {
        WriteEnv();

        var (code, output) = Regions("italynorth:web-shop\n\nwesteurope:sql-shop\n", "set");

        Assert.Equal(0, code);
        Assert.Equal("regions\t2\twas\t0", LinesOf(output)[0]);
        var (listed, list) = Regions("", "list");
        Assert.Equal(0, listed);
        Assert.Equal(["italynorth:web-shop", "westeurope:sql-shop"], LinesOf(list));
    }

    [Fact]
    public void Set_with_nothing_on_the_input_is_refused_and_the_file_stays_as_it_was()
    {
        WriteEnv("italynorth:web-shop", "westeurope:sql-shop");
        var before = File.ReadAllBytes(Env);

        var (code, output) = Regions("", "set");

        Assert.Equal(1, code);
        Assert.Contains("no region was given", output);
        Assert.DoesNotContain("systemctl restart", output);
        Assert.Equal(before, File.ReadAllBytes(Env));
    }

    [Fact]
    public void One_region_needs_no_component_and_ten_regions_are_accepted()
    {
        WriteEnv();

        Assert.Equal(0, Regions("", "set", "italynorth").Code);
        Assert.Equal(["italynorth"], AzureEnvFile.Regions(File.ReadAllLines(Env)));

        Assert.Equal(0, Regions("", ["set", .. Numbered(10)]).Code);
        Assert.Equal(10, AzureEnvFile.Regions(File.ReadAllLines(Env)).Count);
    }

    private static string[] Numbered(int count)
    {
        string[] names =
        [
            "italynorth", "westeurope", "northeurope", "francecentral", "francesouth", "germanywestcentral",
            "germanynorth", "swedencentral", "switzerlandnorth", "switzerlandwest", "norwayeast",
        ];
        return [.. names.Take(count).Select((n, i) => $"{n}:app-{i}")];
    }

    public static TheoryData<string[]> Refused() => new()
    {
        new[] { "atlantisnorth" },
        new[] { "italynorth:web-shop", "atlantisnorth:sql-shop" },
        new[] { "45.46,9.19" },
        new[] { "italynorth:web-shop", "westeurope" },
        new[] { "italynorth", "westeurope:sql-shop" },
        new[] { "italynorth:web-shop", "westeurope:web-shop" },
        Numbered(11),
        new[] { "italynorth:web\"shop" },
        new[] { "italynorth:web'shop" },
        new[] { "italynorth\nAzure__WorkspaceId=evil" },
        new[] { "italynorth:web-shop\nAzure__WorkspaceId=evil" },
        new[] { "italynorth:$(id)" },
        new[] { "$(id)" },
    };

    [Theory]
    [MemberData(nameof(Refused))]
    public void A_set_of_regions_that_is_not_right_is_refused_and_the_file_stays_byte_for_byte(string[] entries)
    {
        WriteEnv("uksouth:web-old", "ukwest:sql-old");
        var before = File.ReadAllBytes(Env);

        var (code, output) = Regions("", ["set", .. entries]);

        Assert.Equal(1, code);
        Assert.NotEmpty(output.Trim());
        Assert.DoesNotContain("usage:", output);
        Assert.DoesNotContain("\nAzure__WorkspaceId=evil", output);
        Assert.DoesNotContain("systemctl restart", output);
        Assert.Equal(before, File.ReadAllBytes(Env));
    }

    [Fact]
    public void A_hostile_entry_on_the_input_is_refused_and_nothing_is_written()
    {
        WriteEnv("italynorth");
        var before = File.ReadAllBytes(Env);

        var (code, _) = Regions("westeurope:sql-shop\nitalynorth:$(id)\"\n", "set");

        Assert.Equal(1, code);
        Assert.Equal(before, File.ReadAllBytes(Env));
    }

    [Fact]
    public void Remove_takes_away_one_region_and_keeps_the_others_numbered_from_zero()
    {
        WriteEnv("italynorth:web-shop", "westeurope:sql-shop", "northeurope:worker-shop");

        var (code, output) = Regions("", "remove", "italynorth");

        Assert.Equal(0, code);
        Assert.Equal("regions\t2\twas\t3", LinesOf(output)[0]);
        Assert.Contains("sudo systemctl restart intrusion-sentinel-azure", output);
        Assert.Equal(Others.Concat(["Azure__Regions__0=westeurope:sql-shop", "Azure__Regions__1=northeurope:worker-shop"]), File.ReadAllLines(Env));
    }

    [Fact]
    public void Removing_a_region_that_is_not_set_changes_no_region()
    {
        WriteEnv("italynorth:web-shop", "westeurope:sql-shop");

        var (code, output) = Regions("", "remove", "northeurope");

        Assert.Equal(0, code);
        Assert.Equal("regions\t2\twas\t2", LinesOf(output)[0]);
        Assert.Equal(["italynorth:web-shop", "westeurope:sql-shop"], AzureEnvFile.Regions(File.ReadAllLines(Env)));
    }

    [Fact]
    public void Removing_a_name_that_is_not_a_region_is_refused_and_nothing_is_written()
    {
        WriteEnv("italynorth:web-shop", "westeurope:sql-shop");
        var before = File.ReadAllBytes(Env);

        var (code, output) = Regions("", "remove", "atlantisnorth");

        Assert.Equal(1, code);
        Assert.NotEmpty(output.Trim());
        Assert.Equal(before, File.ReadAllBytes(Env));
    }

    [Fact]
    public void List_writes_the_region_as_the_program_does_and_an_unreadable_line_without_control_characters()
    {
        WriteEnv("ItalyNorth:web-shop", "atlantisnorth:web\u001b[31mshop\u0007");

        var (code, output) = Regions("", "list");

        Assert.Equal(0, code);
        Assert.Equal(["italynorth:web-shop", "atlantisnorth:web[31mshop"], LinesOf(output));
    }

    [Fact]
    public void Remove_also_takes_away_the_lines_written_by_hand_that_cannot_be_read_and_says_how_many()
    {
        WriteEnv("italynorth:web-shop", "atlantisnorth:web-old", "westeurope:sql-shop", "northeurope:$(id)\u001b[31m");

        var (code, output) = Regions("", "remove", "italynorth");

        Assert.Equal(0, code);
        Assert.StartsWith("regions\t1\twas\t", LinesOf(output)[0]);
        Assert.Single(LinesOf(output), l => l.StartsWith("taken away: 2 line(s)", StringComparison.Ordinal));
        Assert.DoesNotContain('\u001b', output);
        Assert.Equal(Others.Concat(["Azure__Regions__0=westeurope:sql-shop"]), File.ReadAllLines(Env));
    }

    [Fact]
    public void Remove_says_nothing_was_taken_away_by_itself_when_every_line_can_be_read()
    {
        WriteEnv("italynorth:web-shop", "westeurope:sql-shop");

        var (code, output) = Regions("", "remove", "italynorth");

        Assert.Equal(0, code);
        Assert.DoesNotContain("taken away:", output);
    }

    private const string EveryAttempt = "every attempt has a line to it";

    [Theory]
    [InlineData(true, "set", "italynorth")]
    [InlineData(true, "set", "italynorth:web-shop")]
    [InlineData(false, "set", "italynorth:web-shop", "westeurope:sql-shop")]
    [InlineData(true, "remove", "italynorth", "westeurope")]
    [InlineData(false, "remove", "italynorth")]
    [InlineData(false, "remove", "italynorth", "westeurope", "northeurope")]
    public void With_exactly_one_region_left_set_and_remove_say_that_every_attempt_has_a_line(bool said, params string[] args)
    {
        WriteEnv("italynorth:web-shop", "westeurope:sql-shop", "northeurope:worker-shop");

        var (code, output) = Regions("", args);

        Assert.Equal(0, code);
        Assert.Equal(said, LinesOf(output).Any(l => l.Contains(EveryAttempt, StringComparison.Ordinal)));
    }

    [Fact]
    public void A_named_watch_has_its_own_regions_and_its_own_restart_line()
    {
        WriteEnv("uksouth");
        Directory.CreateDirectory(Path.Combine(_etc, "azure.d"));
        var staging = Path.Combine(_etc, "azure.d", "staging.env");
        File.WriteAllLines(staging, Others);
        var first = File.ReadAllBytes(Env);

        var (code, output) = Regions("", "set", "italynorth", "--instance", "staging");

        Assert.Equal(0, code);
        Assert.Contains("sudo systemctl restart intrusion-sentinel-azure@staging", output);
        Assert.Equal(["italynorth"], AzureEnvFile.Regions(File.ReadAllLines(staging)));
        Assert.Equal(first, File.ReadAllBytes(Env));
        Assert.Equal(["italynorth"], LinesOf(Regions("", "list", "--env-file", staging).Output));
    }

    [Theory]
    [InlineData("list")]
    [InlineData("set", "italynorth")]
    [InlineData("remove", "italynorth")]
    [InlineData("propose", "--inventory", "nowhere")]
    public void A_watch_that_is_not_set_up_says_so_and_nothing_is_made(params string[] args)
    {
        var (code, output) = Regions("", args);

        Assert.Equal(1, code);
        Assert.Contains("not set up yet", output);
        Assert.Empty(Directory.GetFileSystemEntries(_etc));
    }

    [Theory]
    [InlineData]
    [InlineData("explode")]
    [InlineData("list", "italynorth")]
    [InlineData("remove")]
    [InlineData("propose")]
    [InlineData("set", "italynorth", "--surprise", "x")]
    [InlineData("set", "italynorth", "--instance")]
    public void A_wrong_usage_says_the_usage_and_writes_nothing(params string[] args)
    {
        WriteEnv("westeurope");
        var before = File.ReadAllBytes(Env);

        var (code, output) = Regions("", args);

        Assert.Equal(2, code);
        Assert.Contains("usage:", output);
        Assert.Contains("azure regions", output);
        Assert.Equal(before, File.ReadAllBytes(Env));
    }

    // ---- azure regions propose ----

    private (int Code, string Output) Propose(FakeLogs logs, params string[] inventory)
    {
        var file = Path.Combine(_etc, "inventory");
        File.WriteAllLines(file, inventory);
        var output = new StringWriter();
        var code = AzureSetupCommand.Regions(["propose", "--inventory", file], new StringReader(""), output, _ => logs, _etc);
        return (code, output.ToString());
    }

    private static string[] Said(string output, string keyword) =>
        [.. LinesOf(output).Where(l => l.StartsWith(keyword + "\t", StringComparison.Ordinal)).Select(l => l[(keyword.Length + 1)..])];

    // The entries proposed, by region, their components in one order: the proposal promises none.
    private static string[] Entries(string output) =>
        [.. Said(output, "region").Select(e => e.Split(':', 2))
            .Select(p => p.Length == 1 ? p[0] : p[0] + ":" + string.Join(',', p[1].Split(',').Order(StringComparer.Ordinal)))
            .Order(StringComparer.Ordinal)];

    [Fact]
    public void The_proposal_places_the_components_of_the_log_says_those_it_cannot_and_writes_nothing()
    {
        WriteEnv("uksouth");
        var before = File.ReadAllBytes(Env);
        var logs = new FakeLogs { App = ["web-shop", "worker-shop", "odd-app", "both-app", "legacy-api"], Sql = ["sql-shop"] };

        var (code, output) = Propose(logs,
            "italynorth\tweb-shop", "italynorth\tworker-shop", "westeurope\tsql-shop",
            // A resource the log does not name: not of this application.
            "northeurope\tanother-application",
            // A location that is not a region the program knows: its component is in none.
            "atlantisnorth\todd-app",
            // One name in two regions: the log cannot tell which was tried.
            "italynorth\tboth-app", "westeurope\tboth-app");

        Assert.Equal(0, code);
        Assert.Equal(["italynorth:web-shop,worker-shop", "westeurope:sql-shop"], Entries(output));
        Assert.Equal(["legacy-api", "odd-app"], Said(output, "unplaced").Order(StringComparer.Ordinal));
        Assert.Equal(["both-app"], Said(output, "twice"));
        Assert.All(LinesOf(output), l => Assert.Matches("^(region|unplaced|twice)\t[^\t]+$", l));
        Assert.DoesNotContain("another-application", output);
        Assert.DoesNotContain("northeurope", output);
        Assert.DoesNotContain("atlantisnorth", output);
        Assert.Equal(before, File.ReadAllBytes(Env));
    }

    [Fact]
    public void The_names_of_the_log_and_of_the_resources_are_compared_without_case()
    {
        WriteEnv();
        var logs = new FakeLogs { App = ["WEB-Shop"], Sql = ["sql-shop"] };

        var (code, output) = Propose(logs, "italynorth\tweb-shop", "westeurope\tSQL-SHOP");

        Assert.Equal(0, code);
        Assert.Equal(["italynorth:web-shop", "westeurope:sql-shop"], Entries(output).Select(e => e.ToLowerInvariant()));
        Assert.Empty(Said(output, "unplaced"));
    }

    [Fact]
    public void With_one_region_the_proposed_entry_has_no_component()
    {
        WriteEnv();
        var logs = new FakeLogs { App = ["web-shop", "worker-shop"] };

        var (code, output) = Propose(logs, "italynorth\tweb-shop", "italynorth\tworker-shop", "italynorth\tweb-shop");

        Assert.Equal(0, code);
        Assert.Equal(["italynorth"], Said(output, "region"));
        Assert.Empty(Said(output, "twice"));
    }

    [Fact]
    public void A_log_that_names_no_component_or_an_empty_inventory_proposes_no_region()
    {
        WriteEnv();

        var (silent, nothing) = Propose(new FakeLogs(), "italynorth\tweb-shop");
        var (empty, unplaced) = Propose(new FakeLogs { App = ["web-shop"] });

        Assert.Equal((0, 0), (silent, empty));
        Assert.Empty(Said(nothing, "region"));
        Assert.Empty(Said(unplaced, "region"));
        Assert.Equal(["web-shop"], Said(unplaced, "unplaced"));
    }

    [Fact]
    public void A_proposal_from_a_log_that_names_nothing_says_so_in_a_note()
    {
        WriteEnv();

        var (code, output) = Propose(new FakeLogs(), "italynorth\tweb-shop");

        Assert.Equal(0, code);
        Assert.Contains(Said(output, "note"), n => n.Contains("names no component", StringComparison.Ordinal));
        Assert.Empty(Said(output, "region"));
    }

    [Fact]
    public void A_source_whose_components_cannot_be_read_is_said_in_a_note_and_the_other_is_still_proposed()
    {
        WriteEnv();
        var logs = new FakeLogs { AppUnresolved = true, Sql = ["sql-shop"] };

        var (code, output) = Propose(logs, "westeurope\tsql-shop");

        Assert.Equal(0, code);
        Assert.Contains(LinesOf(output), l => l.StartsWith("note\tthe components of app-insights could not be read", StringComparison.Ordinal));
        Assert.Equal(["westeurope"], Said(output, "region"));
    }

    [Fact]
    public void A_hostile_name_of_the_log_or_of_a_resource_is_never_printed_raw_and_never_becomes_an_entry()
    {
        WriteEnv();
        var before = File.ReadAllBytes(Env);
        var logs = new FakeLogs
        {
            App =
            [
                "web-shop",
                "evil\nregion\twesteurope:forged", "clear\u001b[2Jscreen", "bell\u0007", "tab\tbed",
                "<script>alert(1)</script>", "web:shop,italynorth", "web'shop", "web\"shop", "$(id)",
            ],
            Sql = ["sql-shop"],
        };

        var (code, output) = Propose(logs,
            "italynorth\tweb-shop", "westeurope\tsql-shop", "italynorth\t<script>alert(1)</script>", "italynorth\tweb:shop,italynorth",
            "italynorth\tweb'shop", "italynorth\tweb\"shop", "italynorth\t$(id)");

        Assert.Equal(0, code);
        Assert.Equal(["italynorth:web-shop", "westeurope:sql-shop"], Entries(output));
        Assert.DoesNotContain(output, c => char.IsControl(c) && c is not ('\n' or '\t' or '\r'));
        Assert.DoesNotContain("<script>", output);
        Assert.All(LinesOf(output), l => Assert.Matches("^(region|unplaced|twice)\t[^\t]+$", l));
        Assert.Equal(before, File.ReadAllBytes(Env));
    }

    [Fact]
    public void A_proposal_is_never_longer_than_forty_lines_and_keeps_its_regions()
    {
        WriteEnv();
        var logs = new FakeLogs { App = ["web-shop", .. Enumerable.Range(1, 150).Select(i => $"unknown-{i:000}")], Sql = ["sql-shop"] };

        var (code, output) = Propose(logs, "italynorth\tweb-shop", "westeurope\tsql-shop");

        Assert.Equal(0, code);
        Assert.InRange(LinesOf(output).Length, 3, 40);
        Assert.Equal(["italynorth:web-shop", "westeurope:sql-shop"], Entries(output));
    }

    [Fact]
    public void A_proposal_that_drops_lines_says_how_many_more_in_its_last_unplaced_line()
    {
        WriteEnv();
        var logs = new FakeLogs { App = ["web-shop", .. Enumerable.Range(1, 150).Select(i => $"unknown-{i:000}")], Sql = ["sql-shop"] };

        var (code, output) = Propose(logs, "italynorth\tweb-shop", "westeurope\tsql-shop");

        Assert.Equal(0, code);
        Assert.InRange(LinesOf(output).Length, 3, 40);
        var unplaced = Said(output, "unplaced");
        Assert.NotEmpty(unplaced);
        var named = unplaced.Count(u => u.StartsWith("unknown-", StringComparison.Ordinal));
        Assert.Equal($"and {150 - named} more", unplaced[^1]);
        Assert.Equal(named + 1, unplaced.Length);
    }

    [Theory]
    [InlineData(CloudQueries.MaxRows, true)]
    [InlineData(CloudQueries.MaxRows - 1, false)]
    public void A_log_that_names_as_many_components_as_one_answer_holds_is_said_to_name_too_many(int count, bool said)
    {
        WriteEnv();
        // Every one is placed, so that no line is dropped for the limit of the proposal.
        var names = Enumerable.Range(1, count).Select(i => $"web-{i:000}").ToArray();

        var (code, output) = Propose(new FakeLogs { App = names }, [.. names.Select(n => $"italynorth\t{n}")]);

        Assert.Equal(0, code);
        Assert.Equal(["italynorth"], Said(output, "region"));
        Assert.Equal(said, Said(output, "unplaced").Any(u => u.Contains("too many", StringComparison.Ordinal)));
    }

    [Fact]
    public void A_workspace_that_does_not_answer_or_an_inventory_that_is_not_there_is_a_failure()
    {
        WriteEnv();

        var (code, output) = Propose(new FakeLogs { Fails = true }, "italynorth\tweb-shop");
        var missing = new StringWriter();
        var gone = AzureSetupCommand.Regions(["propose", "--inventory", Path.Combine(_etc, "not-there")], new StringReader(""), missing,
            _ => new FakeLogs(), _etc);

        Assert.Equal(1, code);
        Assert.NotEmpty(output.Trim());
        Assert.Equal(1, gone);
        Assert.NotEmpty(missing.ToString().Trim());
    }

    // ---- the settings ----

    [Fact]
    public void No_region_is_a_right_setting()
    {
        var options = AzureCommand.Read([$"Azure__WorkspaceId={Workspace}"]);

        options.Validate(forCheck: true);

        Assert.Empty(options.Regions);
        Assert.Empty(options.AppRegions);
    }

    [Theory]
    [InlineData("atlantisnorth:sql-shop")]
    [InlineData("westeurope:$(id)")]
    public void A_region_written_wrong_by_hand_stops_the_start_with_its_number_and_without_its_value(string wrong)
    {
        var options = AzureCommand.Read([$"Azure__WorkspaceId={Workspace}", "Azure__Regions__0=italynorth:web-shop", $"Azure__Regions__1={wrong}"]);

        var error = Assert.Throws<InvalidOperationException>(() => options.Validate(forCheck: true));

        Assert.Contains("Azure:Regions:1", error.Message);
        Assert.DoesNotContain(wrong, error.Message);
        Assert.DoesNotContain("atlantisnorth", error.Message);
        Assert.DoesNotContain("$(id)", error.Message);
    }

    [Fact]
    public void Two_regions_of_which_one_has_no_component_stop_the_start()
    {
        var options = AzureCommand.Read([$"Azure__WorkspaceId={Workspace}", "Azure__Regions__0=italynorth:web-shop", "Azure__Regions__1=westeurope"]);

        var error = Assert.Throws<InvalidOperationException>(() => options.Validate(forCheck: true));

        Assert.Contains("Azure:Regions", error.Message);
    }

    // ---- the check ----

    private static async Task<(int Code, string Output)> Check(FakeLogs logs, params string[] regions)
    {
        var options = AzureCommand.Read(
        [
            $"Azure__WorkspaceId={Workspace}", "Azure__Sources__0=app-insights", "Azure__Sources__1=sql-audit",
            .. regions.Select((r, i) => $"Azure__Regions__{i}={r}"),
        ]);
        var output = new StringWriter();
        return (await AzureCommand.CheckAsync(options, logs, output, new FixedClock(Now)), output.ToString());
    }

    [Fact]
    public async Task The_check_names_each_component_that_is_in_no_region_and_keeps_its_exit_code()
    {
        var logs = new FakeLogs { App = ["web-shop", "legacy-api"], Sql = ["sql-shop", "sql-forgotten"] };

        var (without, _) = await Check(logs);
        var (code, output) = await Check(logs, "italynorth:web-shop", "westeurope:sql-shop");

        Assert.Equal(0, without);
        Assert.Equal(without, code);
        var said = LinesOf(output).Where(l => l.StartsWith("NO LINE ", StringComparison.Ordinal)).Order(StringComparer.Ordinal).ToList();
        Assert.Equal(2, said.Count);
        Assert.StartsWith("NO LINE legacy-api: in no region", said[0]);
        Assert.StartsWith("NO LINE sql-forgotten: in no region", said[1]);
    }

    [Theory]
    [InlineData(13)]
    [InlineData(10)]
    public async Task The_check_names_ten_components_in_no_region_and_counts_the_others(int count)
    {
        var lost = Enumerable.Range(10, count).Select(i => $"lost-{i}").ToArray();
        var logs = new FakeLogs { App = ["web-shop", .. lost], Sql = ["sql-shop"] };

        var (_, output) = await Check(logs, "italynorth:web-shop", "westeurope:sql-shop");

        var said = LinesOf(output).Where(l => l.StartsWith("NO LINE ", StringComparison.Ordinal)).ToList();
        var named = said.Where(l => !l.StartsWith("NO LINE ?:", StringComparison.Ordinal)).ToList();
        Assert.Equal(10, named.Count);
        Assert.All(named, l => Assert.Single(lost, c => l.StartsWith($"NO LINE {c}: in no region", StringComparison.Ordinal)));
        Assert.Equal(10, named.Distinct().Count());
        var rest = said.Except(named).ToList();
        if (count == 10) Assert.Empty(rest);
        else Assert.StartsWith("NO LINE ?: 3 more components are in no region", Assert.Single(rest));
    }

    [Fact]
    public async Task The_check_says_of_which_source_the_components_could_not_be_read()
    {
        var logs = new FakeLogs { AppUnresolved = true, Sql = ["sql-shop"] };

        var (_, output) = await Check(logs, "italynorth:web-shop", "westeurope:sql-shop");

        Assert.Contains(LinesOf(output), l => l.StartsWith("NO LINE ?: the components of app-insights could not be read", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("")]
    [InlineData("italynorth")]
    [InlineData("italynorth:web-shop")]
    public async Task With_one_region_or_none_the_check_asks_and_says_nothing_about_regions(string region)
    {
        var logs = new FakeLogs { App = ["web-shop", "legacy-api"], Sql = ["sql-shop"] };

        var (code, output) = await Check(logs, region.Length == 0 ? [] : [region]);

        Assert.Equal(0, code);
        Assert.Equal(0, logs.AskedComponents);
        Assert.DoesNotContain("NO LINE", output);
        Assert.DoesNotContain("region", output, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task A_hostile_component_cannot_write_a_line_of_the_check()
    {
        var logs = new FakeLogs { App = ["web-shop", "x\nok      forged\u001b[31m"], Sql = ["sql-shop"] };

        var (_, output) = await Check(logs, "italynorth:web-shop", "westeurope:sql-shop");

        Assert.NotEqual(0, logs.AskedComponents);
        Assert.DoesNotContain(LinesOf(output), l => l.StartsWith("ok      forged", StringComparison.Ordinal));
        Assert.DoesNotContain('\u001b', output);
    }

    // The components of each source, as the log names them; every other question answers with nothing, and the data is fresh.
    private sealed class FakeLogs : ILogAnalytics
    {
        public string[] App { get; init; } = [];
        public string[] Sql { get; init; } = [];
        public bool Fails { get; init; }
        // As Azure answers about the components when a table or a column is not in the workspace.
        public bool AppUnresolved { get; init; }
        public int AskedComponents { get; private set; }

        public Task<CloudTable> QueryAsync(CloudQuery query, CancellationToken ct)
        {
            if (Fails) throw new LogAnalyticsException("HTTP 500 the workspace is not there now");
            if (query.Source is CloudSources.AppInsights or CloudSources.SqlAudit && query.Text == CloudQueries.Components(query.Source).Text)
            {
                AskedComponents++;
                if (AppUnresolved && query.Source == CloudSources.AppInsights)
                    throw new LogAnalyticsException("HTTP 400 BadArgumentError: Failed to resolve table or column expression named 'AppRequests'");
                var names = query.Source == CloudSources.AppInsights ? App : Sql;
                return Task.FromResult(CloudTable.Parse(CloudRulesTests.Answer(["component"], [.. names.Select(n => new object?[] { n })])));
            }
            return Task.FromResult(CloudTable.Parse(query.Id == CloudQueries.Fresh
                ? CloudRulesTests.Answer(["lastSeen"], ["2026-12-28T11:55:00Z"])
                : CloudRulesTests.Answer(["none"])));
        }
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
