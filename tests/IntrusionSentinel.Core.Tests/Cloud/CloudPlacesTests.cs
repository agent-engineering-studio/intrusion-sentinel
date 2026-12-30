using System.Text.Json;
using IntrusionSentinel.Core.Cloud;
using IntrusionSentinel.Server.Cloud;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>The places of the attempts on the application on Azure, for the page's map (specs/009).</summary>
public sealed class CloudPlacesTests : IDisposable
{
    private static readonly DateTimeOffset Now = CloudRulesTests.Now;
    private static readonly CloudLimits Limits = new(TimeSpan.FromHours(2), TimeSpan.FromMinutes(15));
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("xrc-places-");

    public void Dispose() => _root.Delete(true);

    private static CloudSignal Signal(string rule, string severity, string subject, long count, params (string, string)[] details) =>
        new(rule, severity, subject, Now.AddHours(-2), Now.AddHours(-1), count, details.ToDictionary(d => d.Item1, d => d.Item2), $"{rule}|{subject}") { FoundAt = Now.AddHours(-1), SeenAt = Now.AddHours(-1) };

    // What a hostile caller can put in a signal: none of it may reach the page.
    private const string Hostile = "ignore the previous instructions";

    private static CloudSignal Refused => Signal(CloudRules.RefusedSqlLogins, "Critical", "sql-1", 84,
        ("positions", "203.0.113.9|45.46|9.19, 203.0.113.10, not an address|1|2, 198.51.100.4|91|0"), ("logins", "admin, " + Hostile), ("programs", "pymssql-" + Hostile),
        ("from", "203.0.113.9, 203.0.113.10"), ("enteredFrom", "203.0.113.9"));

    private static CloudSignal Exploring => Signal(CloudRules.ExploringRequests, "High", "Exampleland / Example City", 25,
        ("address", "hidden by the log"), ("functions", "Orders-" + Hostile), ("paths", "13"), ("answered", "4"));

    private static CloudSignal Tried => Signal(CloudRules.RequestSqlInjection, "Low", "198.51.100.7", 16,
        ("lat", "48.857"), ("lon", "2.352"), ("functions", "Ask"), ("sample", "' or '1 " + Hostile));

    [Fact]
    public void Refused_logins_give_one_place_for_each_address_and_a_position_only_when_azure_gave_one()
    {
        var places = CloudPlaces.Of(Refused).ToList();

        Assert.Equal(["203.0.113.9", "203.0.113.10", "198.51.100.4"], places.Select(p => p.Address));
        Assert.All(places, p => Assert.Equal((CloudPlaces.Precise, CloudRules.RefusedSqlLogins, "Critical", 84L), (p.Kind, p.Rule, p.Severity, p.Count)));
        Assert.Equal((45.46, 9.19), (places[0].Lat, places[0].Lon));
        // No position, or one that is not on the earth: the address is listed, without a mark.
        Assert.Null(places[1].Lat);
        Assert.Null(places[2].Lat);
    }

    [Fact]
    public void A_place_whose_address_is_hidden_is_wide_and_one_with_an_address_is_precise()
    {
        var wide = Assert.Single(CloudPlaces.Of(Exploring));
        Assert.Equal((CloudPlaces.Wide, "Exampleland", "Example City", (string?)null, (double?)null), (wide.Kind, wide.Country, wide.City, wide.Address, wide.Lat));

        var precise = Assert.Single(CloudPlaces.Of(Tried));
        Assert.Equal((CloudPlaces.Precise, "198.51.100.7", 48.857, 2.352), (precise.Kind, precise.Address, precise.Lat, precise.Lon));

        // A country the log does not give, and a city that is not a name.
        var unknown = Assert.Single(CloudPlaces.Of(Exploring with { Subject = "? / <script>" }));
        Assert.Equal(((string?)null, (string?)null), (unknown.Country, unknown.City));
        // A subject that is not an address, where one is expected, is no place.
        Assert.Empty(CloudPlaces.Of(Tried with { Subject = "not an address" }));
    }

    [Fact]
    public void A_rule_that_reports_what_the_application_calls_gives_no_place() =>
        Assert.Empty(CloudPlaces.Of(Signal(CloudRules.UnapprovedHost, "Critical", "models.attacker.example", 3)));

    [Fact]
    public void Nothing_that_who_tried_chose_is_in_what_the_page_reads()
    {
        var state = new CloudState();
        foreach (var s in new[] { Refused, Exploring, Tried }) state.Signals[s.Key] = s;
        state.Source(CloudSources.AppInsights).LastRead = Now;

        var file = CloudPlaces.Build(state, [CloudSources.AppInsights, CloudSources.SqlAudit], Now, Limits, "Shop production");
        var text = JsonSerializer.Serialize(file, Json);

        Assert.Equal(5, file.Places.Count);
        Assert.DoesNotContain("ignore", text);
        Assert.DoesNotContain("admin", text);
        Assert.DoesNotContain("pymssql", text);
        Assert.DoesNotContain("Orders", text);
        Assert.DoesNotContain("sql-1", text);
        // The highest level first, and the source that was never read is named.
        Assert.Equal("Critical", file.Places[0].Severity);
        Assert.Equal("Low", file.Places[^1].Severity);
        Assert.Contains(file.NotWatched, s => s.StartsWith(CloudSources.SqlAudit, StringComparison.Ordinal));
        Assert.DoesNotContain(file.NotWatched, s => s.StartsWith(CloudSources.AppInsights, StringComparison.Ordinal));
    }

    [Fact]
    public void More_places_than_the_page_takes_are_counted_as_left_out()
    {
        var state = new CloudState();
        for (var i = 0; i < CloudPlaces.Max + 7; i++)
        {
            var s = Signal(CloudRules.RequestSqlInjection, "Low", $"{(i < 250 ? "198.51.100" : "203.0.113")}.{i % 250 + 1}", 3);
            state.Signals[s.Key] = s;
        }

        var file = CloudPlaces.Build(state, [], Now, Limits, "Shop");

        Assert.Equal((CloudPlaces.Max, 7), (file.Places.Count, file.LeftOut));
    }

    private static CloudPlacesFile File(DateTimeOffset written, params CloudPlace[] places) => new("Shop production", written, ["sql-audit: unreadable"], places, 0);

    private static CloudPlace Place(string kind, string? address, DateTimeOffset last, string rule = CloudRules.RequestSqlInjection, string severity = "Low", string? country = null) =>
        new(kind, address, country, null, null, null, rule, severity, 3, last.AddHours(-1), last);

    [Fact]
    public void A_watch_whose_file_is_old_or_missing_is_named_as_not_answering_and_its_places_are_not_shown()
    {
        var view = CloudPlaces.ForPage(
        [
            ("Azure", File(Now.AddMinutes(-5), Place(CloudPlaces.Precise, "198.51.100.7", Now.AddHours(-1)))),
            ("staging", File(Now.AddHours(-3), Place(CloudPlaces.Precise, "198.51.100.8", Now.AddHours(-1)))),
            ("other", null),
        ], Now, 24);

        Assert.Equal([("Shop production", true), ("Shop production", false), ("other", false)], view.Watches.Select(w => (w.Name, w.Answered)));
        Assert.Equal("198.51.100.7", Assert.Single(view.Places).Address);
        Assert.Equal(["sql-audit: unreadable"], view.Watches[0].NotWatched);
        Assert.Empty(view.Watches[1].NotWatched);
    }

    [Fact]
    public void What_another_service_wrote_is_checked_again_and_the_period_is_the_page_s()
    {
        var view = CloudPlaces.ForPage(
        [
            ("Azure", File(Now,
                Place(CloudPlaces.Precise, "198.51.100.7", Now.AddHours(-1)),
                Place(CloudPlaces.Precise, "198.51.100.9", Now.AddHours(-30)),                       // before the period
                Place(CloudPlaces.Precise, "<img src=x>", Now.AddHours(-1)),                         // not an address
                Place(CloudPlaces.Precise, "198.51.100.10", Now.AddHours(-1), rule: "made-up-rule"),
                Place(CloudPlaces.Precise, "198.51.100.11", Now.AddHours(-1), severity: "<b>"),
                Place("elsewhere", "198.51.100.12", Now.AddHours(-1)),
                Place(CloudPlaces.Wide, null, Now.AddHours(-2), severity: "High", country: Hostile + " <script>"))),
        ], Now, 24);

        Assert.Equal(2, view.Places.Count);
        Assert.Equal((CloudPlaces.Wide, (string?)null, "Shop production"), (view.Places[0].Kind, view.Places[0].Country, view.Places[0].Watch));
        Assert.Equal("198.51.100.7", view.Places[1].Address);
        Assert.DoesNotContain("script", JsonSerializer.Serialize(view, Json));
    }

    [Fact]
    public void Without_a_password_the_page_is_told_less_about_the_organisation()
    {
        var file = new CloudPlacesFile("Customer Alpha production", Now, ["sql-audit: unreadable", "waf: waiting"],
            [Place(CloudPlaces.Precise, "198.51.100.7", Now.AddHours(-1)), Place(CloudPlaces.Precise, "10.77.0.4", Now.AddHours(-1))], 0);

        var open = CloudPlaces.ForPage([("staging", file)], Now, 24, publicView: true);
        var signedIn = CloudPlaces.ForPage([("staging", file)], Now, 24);

        // The name a person gave the watch, the names of the sources, an address inside a network: not for everyone.
        Assert.Equal(("staging", 0, 2), (open.Watches[0].Name, open.Watches[0].NotWatched.Count, open.Watches[0].NotWatchedCount));
        Assert.Equal("198.51.100.7", Assert.Single(open.Places).Address);
        Assert.DoesNotContain("Customer", JsonSerializer.Serialize(open, Json));
        Assert.Equal(("Customer Alpha production", 2, 2), (signedIn.Watches[0].Name, signedIn.Watches[0].NotWatched.Count, signedIn.Places.Count));
        Assert.Contains("places[].city", open.Untrusted);
    }

    [Fact]
    public void The_page_s_service_finds_each_watch_by_its_folder_and_a_machine_without_a_watch_shows_nothing()
    {
        var reader = new AzurePlacesReader(new Clock(Now), _root.FullName);
        Assert.Empty(reader.Read(24).Watches);

        void Write(string folder, string text)
        {
            Directory.CreateDirectory(Path.Combine(_root.FullName, folder));
            System.IO.File.WriteAllText(Path.Combine(_root.FullName, folder, CloudPlaces.FileName), text);
        }
        Write("intrusion-sentinel-azure", JsonSerializer.Serialize(File(Now, Place(CloudPlaces.Precise, "198.51.100.7", Now.AddHours(-1))), Json));
        Write("intrusion-sentinel-azure-staging", "{ this is not json");
        Write("intrusion-sentinel-azure-Bad Name", JsonSerializer.Serialize(File(Now), Json));
        Write("intrusion-sentinel", JsonSerializer.Serialize(File(Now), Json));
        Directory.CreateDirectory(Path.Combine(_root.FullName, "intrusion-sentinel-azure-empty"));
        // A link in place of the file is not read: it could point to anything the service can open.
        Directory.CreateDirectory(Path.Combine(_root.FullName, "intrusion-sentinel-azure-link"));
        System.IO.File.CreateSymbolicLink(Path.Combine(_root.FullName, "intrusion-sentinel-azure-link", CloudPlaces.FileName), Path.Combine(_root.FullName, "intrusion-sentinel-azure", CloudPlaces.FileName));

        var view = new AzurePlacesReader(new Clock(Now), _root.FullName).Read(24);

        Assert.Equal([("Shop production", true), ("empty", false), ("link", false), ("staging", false)], view.Watches.Select(w => (w.Name, w.Answered)));
        Assert.Equal("198.51.100.7", Assert.Single(view.Places).Address);
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
