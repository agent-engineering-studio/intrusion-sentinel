using System.Text.RegularExpressions;
using IntrusionSentinel.Core.Cloud;
using Kusto.Language;
using Kusto.Language.Symbols;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>Microsoft's own KQL parser reads every query against the documented tables: syntax, functions, columns and their types.
/// It runs nothing; <see cref="KqlEngineTests"/> does.</summary>
public partial class KqlAnalysisTests
{
    private static readonly GlobalState Globals = GlobalState.Default.WithDatabase(new DatabaseSymbol("workspace",
        KqlTables.Workspace.Concat(KqlTables.ApplicationInsights).Select(t => new TableSymbol(t.Key, $"({t.Value})"))));

    private static readonly DateTimeOffset Now = CloudRulesTests.Now;

    // What CloudRules reads from each answer: a missing one is an error at run time.
    private static readonly Dictionary<string, string[]> Needed = new(StringComparer.Ordinal)
    {
        [CloudQueries.Hosts] = ["host", "scheme", "port", "calls", "failed", "firstSeen", "lastSeen"],
        [CloudQueries.Databases] = ["server", "calls", "firstSeen", "lastSeen"],
        [CloudQueries.Changes] = ["name", "calls", "failed", "firstSeen", "lastSeen"],
        [CloudQueries.Defender] = ["id", "name", "severity", "entity", "product", "firstSeen", "lastSeen"],
        [CloudQueries.SqlLogins] = ["login", "ip", "program", "programs", "server", "calls", "firstSeen", "lastSeen", "sameNetwork", "serverFirst"],
        [CloudQueries.SqlServers] = ["server", "serverFirst"],
        [CloudQueries.Waf] = ["ip", "site", "passed", "refused", "firstSeen", "lastSeen"],
        [CloudQueries.SqlRefused] = ["server", "attempts", "addresses", "entered", "enteredIps", "ips", "positions", "logins", "programs", "firstSeen", "lastSeen"],
        [CloudQueries.Exploring] = ["place", "hidden", "refused", "paths", "answered", "functions", "firstSeen", "lastSeen", "lat", "lon", "states", "apps"],
        [CloudQueries.Injection] = ["place", "hidden", "calls", "answered", "slow", "errors", "functions", "sample", "firstSeen", "lastSeen", "lat", "lon", "states", "apps"],
        [CloudQueries.Fresh] = ["lastSeen"],
    };

    private static List<string> Problems(string kql) =>
        KustoCode.ParseAndAnalyze(kql, Globals).GetDiagnostics().Select(d => $"{d.Severity} {d.Code} at {d.Start}: {d.Message}").ToList();

    public static TheoryData<string, int> SourcesAndWindows()
    {
        var data = new TheoryData<string, int>();
        foreach (var source in CloudSources.All)
            foreach (var window in new[] { 60, 1440 }) data.Add(source, window);   // the everyday window, and the one after a stop
        return data;
    }

    [Theory]
    [MemberData(nameof(SourcesAndWindows))]
    public void Every_query_is_valid_and_answers_with_the_columns_the_rules_read(string source, int window)
    {
        foreach (var query in CloudQueries.For(source, CloudRulesTests.Policy, window, Now).Append(CloudQueries.Freshness(source)))
        {
            Assert.Empty(Problems(query.Text));
            var answer = Assert.IsType<TableSymbol>(KustoCode.ParseAndAnalyze(query.Text, Globals).ResultType);
            Assert.Empty(Needed[query.Id].Except(answer.Columns.Select(c => c.Name), StringComparer.Ordinal));
        }
    }

    [Theory]
    [InlineData(CloudQueries.Exploring, 60)]
    [InlineData(CloudQueries.Exploring, 1440)]
    [InlineData(CloudQueries.Injection, 60)]
    [InlineData(CloudQueries.Injection, 1440)]
    public void The_questions_about_the_requests_are_valid_also_on_an_older_workspace(string id, int window)
    {
        // An AppRequests table made before the state and the name of the component were columns.
        var older = GlobalState.Default.WithDatabase(new DatabaseSymbol("workspace", KqlTables.Workspace.Concat(KqlTables.ApplicationInsights).Select(t =>
            new TableSymbol(t.Key, t.Key != "AppRequests" ? $"({t.Value})"
                : $"({string.Join(", ", t.Value.Split(", ").Where(c => c.Split(':')[0] is not ("ClientStateOrProvince" or "AppRoleName")))})"))));
        Assert.NotEmpty(KustoCode.ParseAndAnalyze("AppRequests | project AppRoleName", older).GetDiagnostics());
        Assert.NotEmpty(KustoCode.ParseAndAnalyze("AppRequests | project ClientStateOrProvince", older).GetDiagnostics());
        var query = Assert.Single(CloudQueries.For(CloudSources.AppInsights, CloudRulesTests.Policy, window, Now), q => q.Id == id);

        Assert.Empty(KustoCode.ParseAndAnalyze(query.Text, older).GetDiagnostics().Select(d => $"{d.Severity} {d.Code} at {d.Start}: {d.Message}"));
    }

    [Theory]
    [InlineData(CloudSources.AppInsights)]
    [InlineData(CloudSources.SqlAudit)]
    public void The_question_about_the_components_is_valid_and_answers_with_one_column(string source)
    {
        var query = CloudQueries.Components(source);

        Assert.Equal(source, query.Source);
        Assert.Empty(Problems(query.Text));
        var answer = Assert.IsType<TableSymbol>(KustoCode.ParseAndAnalyze(query.Text, Globals).ResultType);
        Assert.Equal(["component"], answer.Columns.Select(c => c.Name));
    }

    [Fact]
    public void The_question_about_the_places_is_valid_and_answers_with_the_columns_that_are_read()
    {
        var query = IntrusionSentinel.Core.Perimeter.PlaceQuery.For(["8.8.8.8", "2606:4700:4700::1111"])!;

        Assert.Empty(Problems(query.Text));
        var answer = Assert.IsType<TableSymbol>(KustoCode.ParseAndAnalyze(query.Text, Globals).ResultType);
        Assert.Equal(["ip", "country", "state", "city", "latitude", "longitude"], answer.Columns.Select(c => c.Name));
    }

    [Fact]
    public void A_value_from_the_settings_stays_text()
    {
        var text = CloudQueries.Literal(["a\"]) | take 1 //", "b\\", "c'\n| take 1"]);
        Assert.Empty(Problems($"print x = {text}"));
        Assert.Empty(Problems($"AppRequests | where Name has_any ({text}) | count"));
    }

    [Fact]
    public void The_rows_of_the_engine_tests_can_be_written() => Assert.All(KqlTables.Workspace.Keys, t =>
        Assert.Empty(Problems(KqlTables.Rows(t, [new Dictionary<string, object> { ["TimeGenerated"] = Now }, new Dictionary<string, object>()]))));

    [Theory]
    [InlineData("AppRequests | summarize first = min(TimeGenerated) | top 1 by first desc")]   // a reserved name
    [InlineData("AppRequests | top 1 by Name desc, Url desc")]   // top takes one column
    [InlineData("AppDependencies | where Hostname == 'a'")]
    [InlineData("AppDependencies | where ingestion_tme() > ago(1h)")]
    [InlineData("AppDependencies | summarise count()")]
    [InlineData("NoSuchTable | count")]
    public void The_check_itself_sees_a_mistake(string kql) => Assert.NotEmpty(Problems(kql));

    [Fact]
    public void The_queries_of_the_guide_are_valid()
    {
        var guide = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Cloud", "cloud-ai-attacks.md"));
        var queries = Fence().Matches(guide).Select(m => m.Groups[1].Value).ToList();
        Assert.True(queries.Count >= 11, $"only {queries.Count} queries found in the guide");
        Assert.All(queries, q => Assert.Empty(Problems(q)));
    }

    [GeneratedRegex("```kusto\r?\n(.*?)```", RegexOptions.Singleline)]
    private static partial Regex Fence();
}
