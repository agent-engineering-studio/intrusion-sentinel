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

    private static readonly CloudCities Cities = CloudCities.Parse(
    [
        "United States\tOregon\tPortland\t45.52\t-122.68",
        "United States\tMaine\tPortland\t43.66\t-70.26",
    ]);

    private static readonly CloudRegion[] TwoRegions = [new("italynorth", ["web-one"]), new("westeurope", ["web-two", "SQL-1"])];

    private static readonly CloudRegionView Milan = new("italynorth", "Milan", "Italy", 45.46, 9.19);

    // Every component from every state; an empty side where the log gives none.
    private static CloudSignal From(string[]? states, params string[] components) => Pairs(
        [.. from state in states is { Length: > 0 } ? states : [""]
            from component in components.Length > 0 ? components : [""]
            where state.Length > 0 || component.Length > 0
            select (state, component)]);

    private static CloudSignal Pairs(params (string State, string Component)[] pairs) =>
        Exploring with { Subject = "United States / Portland", Origins = [.. pairs.Select(p => new CloudOrigin(p.State, p.Component, Now.AddHours(-1)))] };

    private static CloudPlacesFile Built(IReadOnlyList<CloudRegion>? regions, params CloudSignal[] signals)
    {
        var state = new CloudState();
        foreach (var s in signals) state.Signals[s.Key] = s;
        return CloudPlaces.Build(state, [], Now, Limits, "Shop", regions);
    }

    private static CloudPlace WidePlace(string? state, params string[] regions) =>
        new(CloudPlaces.Wide, null, "United States", "Portland", null, null, CloudRules.ExploringRequests, "High", 25, Now.AddHours(-2), Now.AddHours(-1), state, regions);

    [Fact]
    public void A_wide_place_carries_its_state_when_the_log_gives_one_and_there_is_one_for_each_of_two()
    {
        var one = Assert.Single(CloudPlaces.Of(From(["Oregon"])));
        Assert.Equal(("Oregon", false, false), (one.State, one.Together, one.CityUnsure));
        var two = CloudPlaces.Of(From(["Oregon", "Maine"])).ToList();
        Assert.Equal(["Maine", "Oregon"], two.Select(p => p.State).Order(StringComparer.Ordinal));
        Assert.All(two, p => Assert.Equal((true, false, 25L), (p.Together, p.CityUnsure, p.Count)));
        Assert.Null(Assert.Single(CloudPlaces.Of(From([]))).State);
        Assert.Null(Assert.Single(CloudPlaces.Of(From(null))).State);
    }

    [Fact]
    public void Each_of_two_states_has_the_regions_of_what_was_tried_from_it_and_its_own_last_time()
    {
        var signal = Exploring with
        {
            Subject = "United States / Portland",
            Origins = [new("Oregon", "web-one", Now.AddHours(-1)), new("Maine", "web-two", Now.AddMinutes(-90)), new("maine", "web-unplaced", Now.AddMinutes(-100))],
        };

        var places = CloudPlaces.Of(signal, TwoRegions).ToList();

        Assert.Equal(2, places.Count);
        var oregon = Assert.Single(places, p => p.State == "Oregon");
        var maine = Assert.Single(places, p => string.Equals(p.State, "Maine", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(["italynorth"], oregon.Regions);
        Assert.Equal(["westeurope"], maine.Regions);
        Assert.Equal((Now.AddHours(-1), Now.AddMinutes(-90)), (oregon.Last, maine.Last));
        Assert.All(places, p => Assert.Equal((true, 25L, Now.AddHours(-2)), (p.Together, p.Count, p.First)));
    }

    [Fact]
    public void Attempts_without_a_state_beside_two_states_are_a_third_place_that_is_never_on_a_city()
    {
        var cities = CloudCities.Parse(["United States\tVirginia\tAshburn\t39.04\t-77.49", "United States\tTexas\tAustin\t30.27\t-97.74"]);
        var signal = Pairs(("Virginia", "web-one"), ("Texas", "web-one"), ("", "web-two")) with { Subject = "United States / Ashburn" };

        var places = CloudPlaces.Of(signal, TwoRegions).ToList();

        Assert.Equal(3, places.Count);
        var unknown = Assert.Single(places, p => p.State is null);
        Assert.Equal((true, true, 25L), (unknown.CityUnsure, unknown.Together, unknown.Count));
        Assert.Equal(["westeurope"], unknown.Regions);

        // The name is in the table once: with its state the city is found, without a state it is not used.
        var views = Read(Built(TwoRegions, signal), cities).Places;
        Assert.Equal(39.04, Assert.Single(views, p => p.State == "Virginia").Lat);
        Assert.Null(Assert.Single(views, p => p.State == "Texas").Lat);
        var view = Assert.Single(views, p => p.State is null);
        Assert.Equal(("Ashburn", (double?)null, (double?)null, true), (view.City, view.Lat, view.Lon, view.Together));
    }

    [Fact]
    public void One_state_and_attempts_without_one_are_one_place_with_the_regions_of_all()
    {
        var place = Assert.Single(CloudPlaces.Of(Pairs(("Oregon", "web-one"), ("", "web-two")), TwoRegions));

        Assert.Equal(("Oregon", false, false), (place.State, place.Together, place.CityUnsure));
        Assert.Equal(["italynorth", "westeurope"], place.Regions);
    }

    [Theory]
    [InlineData(3)]
    [InlineData(1)]
    public void Without_a_city_there_is_one_place_whatever_the_states_and_only_a_single_one_is_shown(int count)
    {
        (string State, string Component)[] all = [("Oregon", "web-one"), ("Maine", "web-two"), ("Texas", "SQL-1")];
        var signal = Pairs(all[..count]) with { Subject = "United States / ?" };
        // Earlier than the signal's own last event: the one place has the signal's.
        signal = signal with { Origins = [.. signal.Origins!.Select(o => o with { Last = Now.AddMinutes(-90) })] };

        var place = Assert.Single(CloudPlaces.Of(signal, TwoRegions));

        Assert.Equal((count == 1 ? "Oregon" : null, false, false, (string?)null), (place.State, place.Together, place.CityUnsure, place.City));
        Assert.Equal(count == 1 ? ["italynorth"] : ["italynorth", "westeurope"], place.Regions!.Order(StringComparer.Ordinal));
        Assert.Equal(signal.Last, place.Last);
    }

    private static CloudSignal ReadFromLog(string origins, string last) => Assert.Single(CloudRules.Read(CloudQueries.Exploring, CloudTable.Parse(CloudRulesTests.Answer(
        ["place", "hidden", "refused", "paths", "answered", "functions", "firstSeen", "lastSeen", "lat", "lon", "origins"],
        ["United States / Portland", true, 25, 13, 0, "", "2026-12-28T09:00:00Z", last, null, null, origins])), CloudRulesTests.Policy, Now));

    [Fact]
    public void A_pair_with_neither_state_nor_component_beside_two_states_is_a_third_place_without_a_city()
    {
        var places = CloudPlaces.Of(ReadFromLog("Oregon~web-one|Maine~web-two|~", "2026-12-28T11:00:00Z"), TwoRegions).ToList();

        Assert.Equal(3, places.Count);
        var unknown = Assert.Single(places, p => p.State is null);
        Assert.Equal((true, true), (unknown.CityUnsure, unknown.Together));
        Assert.Empty(unknown.Regions!);
    }

    [Fact]
    public void A_later_reading_of_only_empty_pairs_is_still_shown_in_the_last_hour()
    {
        var state = new CloudState();
        state.Add([ReadFromLog("Oregon~web-one|Maine~web-two", "2026-12-28T09:30:00Z")], Now.AddHours(-2));
        state.Add([ReadFromLog("~", "2026-12-28T11:30:00Z")], Now);
        var file = CloudPlaces.Build(state, [], Now, Limits, "Shop", TwoRegions);

        var view = CloudPlaces.ForPage([("Azure", file)], Now, 1, cities: Cities);

        var place = Assert.Single(view.Places);
        Assert.Equal(((string?)null, (double?)null, true, new DateTimeOffset(2026, 12, 28, 11, 30, 0, TimeSpan.Zero)), (place.State, place.Lat, place.Together, place.Last));
    }

    [Fact]
    public void Of_two_states_the_one_the_table_has_no_city_of_has_no_position()
    {
        var cities = CloudCities.Parse(["United States\tVirginia\tAshburn\t39.04\t-77.49"]);
        var signal = Pairs(("Virginia", "web-one"), ("Texas", "web-two")) with { Subject = "United States / Ashburn" };

        var views = Read(Built(TwoRegions, signal), cities).Places;

        Assert.Equal(2, views.Count);
        var virginia = Assert.Single(views, p => p.State == "Virginia");
        Assert.Equal((39.04, -77.49), (virginia.Lat, virginia.Lon));
        var texas = Assert.Single(views, p => p.State == "Texas");
        Assert.Equal(((double?)null, (double?)null), (texas.Lat, texas.Lon));
        // Alone, a state the table does not know counts as not given: the city is found.
        var alone = Assert.Single(Read(Built(TwoRegions, Pairs(("Texas", "web-two")) with { Subject = "United States / Ashburn" }), cities).Places);
        Assert.Equal((39.04, -77.49), (alone.Lat, alone.Lon));
    }

    [Fact]
    public void A_state_that_cannot_be_shown_beside_a_valid_one_is_a_place_of_its_own_without_a_city()
    {
        var views = Read(Built(TwoRegions, Pairs(("Oregon", "web-one"), ("Region 9", "web-two"))), Cities).Places;

        Assert.Equal(2, views.Count);
        var oregon = Assert.Single(views, p => p.State == "Oregon");
        Assert.Equal((45.52, -122.68, true), (oregon.Lat, oregon.Lon, oregon.Together));
        Assert.Equal(["italynorth"], oregon.Regions!.Select(r => r.Region));
        var other = Assert.Single(views, p => p.State is null);
        Assert.Equal(((double?)null, (double?)null, true), (other.Lat, other.Lon, other.Together));
        Assert.Equal(["westeurope"], other.Regions!.Select(r => r.Region));
        var written = CloudPlaces.Of(Pairs(("Oregon", "web-one"), ("Region 9", "web-two")), TwoRegions).ToList();
        Assert.True(Assert.Single(written, p => p.State is null).CityUnsure);
    }

    [Fact]
    public void A_precise_place_stays_one_whatever_the_states()
    {
        var signal = Tried with { Origins = [new("Oregon", "web-one", Now.AddHours(-1)), new("Maine", "web-two", Now.AddHours(-1)), new("", "web-one", Now.AddHours(-1))] };

        var place = Assert.Single(CloudPlaces.Of(signal, TwoRegions));

        Assert.Equal((CloudPlaces.Precise, "198.51.100.7", false, false, (string?)null), (place.Kind, place.Address, place.Together, place.CityUnsure, place.State));
        Assert.Equal(["italynorth", "westeurope"], place.Regions);
    }

    [Fact]
    public void Two_portlands_read_from_the_log_are_two_positions_and_what_is_reported_does_not_change()
    {
        static CloudSignal Read_(string origins, string last) => Assert.Single(CloudRules.Read(CloudQueries.Exploring, CloudTable.Parse(CloudRulesTests.Answer(
            ["place", "hidden", "refused", "paths", "answered", "functions", "firstSeen", "lastSeen", "lat", "lon", "origins"],
            ["United States / Portland", true, 25, 13, 0, "", "2026-12-28T11:00:00Z", last, null, null, origins])), CloudRulesTests.Policy, Now));
        var bare = Read_("", "2026-12-28T11:30:00Z");
        var state = new CloudState();
        state.Add([Read_("Oregon~web-one", "2026-12-28T11:10:00Z")], Now);
        state.Add([Read_("Maine~web-two", "2026-12-28T11:30:00Z")], Now);

        var kept = Assert.Single(state.Signals.Values);
        Assert.Equal((bare.Key, bare.Severity, bare.Count), (kept.Key, kept.Severity, kept.Count));

        var view = Read(CloudPlaces.Build(state, [], Now, Limits, "Shop", TwoRegions), AzurePlacesReader.ReadCities());

        Assert.Equal(2, view.Places.Count);
        var oregon = Assert.Single(view.Places, p => p.State == "Oregon");
        var maine = Assert.Single(view.Places, p => p.State == "Maine");
        Assert.InRange(oregon.Lon!.Value, -123.0, -122.4);
        Assert.InRange(oregon.Lat!.Value, 45.2, 45.8);
        Assert.InRange(maine.Lon!.Value, -70.6, -70.0);
        Assert.InRange(maine.Lat!.Value, 43.4, 44.0);
        Assert.Equal(["italynorth"], oregon.Regions!.Select(r => r.Region));
        Assert.Equal(["westeurope"], maine.Regions!.Select(r => r.Region));
        Assert.Equal((new DateTimeOffset(2026, 12, 28, 11, 10, 0, TimeSpan.Zero), new DateTimeOffset(2026, 12, 28, 11, 30, 0, TimeSpan.Zero)), (oregon.Last, maine.Last));
        Assert.All(view.Places, p => Assert.Equal((true, bare.Count, bare.Severity), (p.Together, p.Count, p.Severity)));
    }

    [Theory]
    [InlineData(Hostile)]
    [InlineData("<img src=x onerror=alert(1)>")]
    [InlineData("?")]
    public void A_state_that_is_not_a_name_is_dropped_from_the_place_and_from_what_the_page_reads(string state)
    {
        Assert.Null(Assert.Single(CloudPlaces.Of(From([state]))).State);

        // The same, written in the file by another service.
        var view = CloudPlaces.ForPage([("Azure", File(Now, WidePlace(state)))], Now, 24, cities: Cities);

        var place = Assert.Single(view.Places);
        Assert.Equal(((string?)null, (double?)null, (double?)null), (place.State, place.Lat, place.Lon));
    }

    [Fact]
    public void A_very_long_state_is_never_shown_whole_and_gives_no_position()
    {
        var view = CloudPlaces.ForPage([("Azure", Built(null, From([new string('a', 5000)])))], Now, 24, cities: Cities);

        var place = Assert.Single(view.Places);
        Assert.True((place.State?.Length ?? 0) <= 61);
        Assert.Null(place.Lat);
    }

    [Fact]
    public void The_page_is_given_a_position_for_a_wide_place_only_when_its_city_is_found()
    {
        var file = File(Now, WidePlace("Maine"), WidePlace(null) with { Severity = "Low", Lat = 1, Lon = 2 });

        var view = CloudPlaces.ForPage([("Azure", file)], Now, 24, cities: Cities);

        Assert.Equal(("Maine", 43.66, -70.26), (view.Places[0].State, view.Places[0].Lat, view.Places[0].Lon));
        // The name repeats and there is no state: the page places it in the middle of the country.
        Assert.Equal(((double?)null, (double?)null), (view.Places[1].Lat, view.Places[1].Lon));
        Assert.Null(CloudPlaces.ForPage([("Azure", file)], Now, 24).Places[0].Lat);
        Assert.Contains("places[].state", view.Untrusted);
    }

    [Fact]
    public void The_file_of_a_watch_holds_the_state_and_the_regions_and_never_the_name_of_a_component()
    {
        var file = Built(TwoRegions, From(["Oregon"], "web-one"), Refused, Tried with { Origins = [new("", "web-three", Now.AddHours(-1))] });

        Assert.Equal(["italynorth", "westeurope"], file.Regions);
        var wide = Assert.Single(file.Places, p => p.Kind == CloudPlaces.Wide);
        Assert.Equal("Oregon", wide.State);
        Assert.Equal(["italynorth"], wide.Regions);
        // A refused login has no component in the log of requests: the server it was tried on is the component.
        Assert.All(file.Places.Where(p => p.Rule == CloudRules.RefusedSqlLogins), p => Assert.Equal(["westeurope"], p.Regions));
        Assert.Empty(Assert.Single(file.Places, p => p.Address == "198.51.100.7").Regions ?? []);

        var view = CloudPlaces.ForPage([("Azure", file)], Now, 24, cities: Cities);
        foreach (var text in new[] { JsonSerializer.Serialize(file, Json), JsonSerializer.Serialize(view, Json) })
            foreach (var component in new[] { "web-one", "web-two", "web-three", "sql-1" })
                Assert.DoesNotContain(component, text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_place_that_tried_components_of_two_regions_is_one_place_with_both()
    {
        var file = Built(TwoRegions, From(null, "WEB-TWO", "web-one"));

        Assert.Equal(["italynorth", "westeurope"], Assert.Single(file.Places).Regions);
        var view = CloudPlaces.ForPage([("Azure", file)], Now, 24);
        CloudRegionView[] both = [Milan, new("westeurope", "Amsterdam", "Netherlands", 52.37, 4.90)];
        Assert.Equal(both, Assert.Single(view.Places).Regions);
        Assert.Equal(both, view.Watches[0].Regions);
    }

    [Theory]
    [InlineData("westeurope")]
    [InlineData("italynorth <script>")]
    [InlineData(Hostile)]
    public void A_component_named_like_a_region_or_to_give_orders_adds_no_region_and_does_not_reach_the_page(string component)
    {
        CloudRegion[] regions = [new("italynorth", ["web-one"]), new("francecentral", ["web-two"])];

        var file = Built(regions, From(null, component));
        var view = CloudPlaces.ForPage([("Azure", file)], Now, 24);

        Assert.Equal(["italynorth", "francecentral"], file.Regions);
        Assert.Empty(Assert.Single(view.Places).Regions!);
        var text = JsonSerializer.Serialize(view, Json);
        Assert.DoesNotContain("westeurope", text);
        Assert.DoesNotContain("script", text);
        Assert.DoesNotContain("ignore", text);
    }

    [Fact]
    public void A_region_in_the_file_that_is_unknown_or_not_the_watch_s_gives_no_line()
    {
        var file = File(Now, WidePlace(null, "italynorth", "westeurope", "atlantis", "45.46,9.19", "<script>"))
            with { Regions = ["italynorth", "atlantis", "45.46,9.19", "<script>"] };

        var view = CloudPlaces.ForPage([("Azure", file)], Now, 24);

        Assert.Equal([Milan], view.Watches[0].Regions);
        Assert.Equal([Milan], Assert.Single(view.Places).Regions);
        Assert.DoesNotContain("script", JsonSerializer.Serialize(view, Json));
    }

    [Fact]
    public void A_watch_that_does_not_answer_shows_no_region_and_one_without_attempts_shows_its_own()
    {
        var quiet = File(Now) with { Regions = ["italynorth"] };

        var view = CloudPlaces.ForPage([("Azure", quiet), ("old", quiet with { WrittenAt = Now.AddHours(-3) }), ("missing", null)], Now, 24);

        Assert.Equal([Milan], view.Watches[0].Regions);
        Assert.Empty(view.Watches[1].Regions!);
        Assert.Empty(view.Watches[2].Regions!);
        Assert.Empty(view.Places);
    }

    [Fact]
    public void A_watch_without_a_region_has_no_marker_and_no_line()
    {
        var file = Built(null, From(["Oregon"], "web-one"));

        var view = CloudPlaces.ForPage([("Azure", file)], Now, 24);

        Assert.Empty(view.Watches[0].Regions!);
        Assert.Empty(Assert.Single(view.Places).Regions!);
    }

    [Fact]
    public void Without_a_password_the_page_still_shows_the_regions()
    {
        var file = File(Now, WidePlace(null, "italynorth")) with { Regions = ["italynorth"] };

        var view = CloudPlaces.ForPage([("staging", file)], Now, 24, publicView: true);

        Assert.Equal("staging", view.Watches[0].Name);
        Assert.Equal([Milan], view.Watches[0].Regions);
        Assert.Equal([Milan], Assert.Single(view.Places).Regions);
    }

    [Fact]
    public void A_file_written_by_an_older_version_still_reads()
    {
        var file = JsonSerializer.Deserialize<CloudPlacesFile>("""
            {"name":"Shop","writtenAt":"2026-12-28T12:00:00+00:00","notWatched":[],"leftOut":0,"places":[{"kind":"wide","country":"United States","city":"Portland",
            "rule":"exploring-requests","severity":"High","count":25,"first":"2026-12-28T10:00:00+00:00","last":"2026-12-28T11:00:00+00:00"}]}
            """, Json);

        var view = CloudPlaces.ForPage([("Azure", file)], Now, 24, cities: Cities);

        Assert.True(Assert.Single(view.Watches).Answered);
        Assert.Empty(view.Watches[0].Regions!);
        var place = Assert.Single(view.Places);
        Assert.Equal(("Portland", (string?)null, (double?)null), (place.City, place.State, place.Lat));
        Assert.Empty(place.Regions!);
    }

    // The page reads what the watch wrote: what is not in the file is lost on the way.
    private static CloudPlacesView Read(CloudPlacesFile file, CloudCities? cities = null) =>
        CloudPlaces.ForPage([("Azure", JsonSerializer.Deserialize<CloudPlacesFile>(JsonSerializer.Serialize(file, Json), Json))], Now, 24, cities: cities);

    [Theory]
    [InlineData("web-one", false)]
    [InlineData("web-three", true)]
    public void A_watch_with_regions_says_that_a_place_has_none_of_them(string component, bool unknown)
    {
        var view = Read(Built(TwoRegions, From(null, component), Tried with { Origins = [new("", component, Now.AddHours(-1))] }));

        Assert.Equal(2, view.Places.Count);
        Assert.All(view.Places, p => Assert.Equal(unknown, p.RegionUnknown));
        Assert.DoesNotContain(component, JsonSerializer.Serialize(view, Json), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_watch_without_a_region_never_says_that_a_region_is_not_known()
    {
        Assert.False(Assert.Single(Read(Built(null, From(null, "web-three"))).Places).RegionUnknown);
        // Nor when the only names in its file are not regions.
        var file = File(Now, WidePlace(null, "italynorth")) with { Regions = ["atlantis"] };
        Assert.False(Assert.Single(Read(file).Places).RegionUnknown);
    }

    [Fact]
    public void A_place_whose_only_region_is_not_the_watch_s_has_a_region_that_is_not_known()
    {
        var file = File(Now, WidePlace(null, "westeurope")) with { Regions = ["italynorth"] };

        Assert.True(Assert.Single(Read(file).Places).RegionUnknown);
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
