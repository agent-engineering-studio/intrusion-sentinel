using System.Globalization;
using IntrusionSentinel.Core.Cloud;
using IntrusionSentinel.Server.Cloud;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>
/// The table of the cities that ships with the program (specs/017-azure-map-lines, FR-002, FR-003, SC-001, SC-002). The
/// positions here are known apart from the table, to a few tenths of a degree: they are not copied from it.
/// </summary>
public sealed class CloudCitiesTableTests
{
    private const double Tolerance = 0.3;

    private static readonly DateTimeOffset Now = CloudRulesTests.Now;
    private static readonly CloudCities Table = AzurePlacesReader.ReadCities();

    private static void AssertAt(double lat, double lon, (double Lat, double Lon)? found)
    {
        Assert.NotNull(found);
        Assert.InRange(found.Value.Lat, lat - Tolerance, lat + Tolerance);
        Assert.InRange(found.Value.Lon, lon - Tolerance, lon + Tolerance);
    }

    [Theory]
    [InlineData("United States", "Oregon", "Boardman", 45.84, -119.70)]
    [InlineData("United States", "Iowa", "Des Moines", 41.59, -93.62)]
    [InlineData("United States", "Illinois", "Northlake", 41.91, -87.90)]
    [InlineData("United States", "Virginia", "Ashburn", 39.04, -77.49)]
    [InlineData("United States", "Oregon", "Portland", 45.52, -122.68)]
    [InlineData("United States", "Maine", "Portland", 43.66, -70.26)]
    [InlineData("United States", "District of Columbia", "Washington", 38.90, -77.04)]
    [InlineData("United States", "New York", "New York", 40.71, -74.01)]
    public void A_city_with_its_country_and_state_is_where_it_is(string country, string state, string city, double lat, double lon) =>
        AssertAt(lat, lon, Table.Find(country, state, city));

    [Theory]
    [InlineData("Italy", "Milan", 45.46, 9.19)]
    [InlineData("Sweden", "Gävle", 60.67, 17.14)]
    [InlineData("Sweden", "Gavle", 60.67, 17.14)]
    [InlineData("Germany", "Frankfurt am Main", 50.11, 8.68)]
    [InlineData("Germany", "Cologne", 50.94, 6.96)]
    [InlineData("Ireland", "Dublin", 53.35, -6.26)]
    [InlineData("Netherlands", "Amsterdam", 52.37, 4.90)]
    [InlineData("Singapore", "Singapore", 1.30, 103.85)]
    [InlineData("Japan", "Tokyo", 35.68, 139.70)]
    public void A_city_whose_name_does_not_repeat_needs_no_state_the_table_knows(string country, string city, double lat, double lon)
    {
        AssertAt(lat, lon, Table.Find(country, null, city));
        AssertAt(lat, lon, Table.Find(country, "", city));
        AssertAt(lat, lon, Table.Find(country, "Nowhere Province", city));
    }

    [Theory]
    [InlineData("United States", null, "Portland")]
    [InlineData("United States", null, "Boardman")]
    [InlineData("United States", null, "Ashburn")]
    [InlineData("United States", null, "Des Moines")]
    [InlineData("United States", "Nowhere Province", "Portland")]
    [InlineData("United States", "Texas", "Ashburn")]
    [InlineData("United States", "Oregon", "Xyzzyville Springs")]
    [InlineData("Italy", null, "Ashburn")]
    [InlineData("Canada", "Oregon", "Boardman")]
    [InlineData("Norway", null, "Gävle")]
    [InlineData("Japan", null, "Milan")]
    [InlineData("United Kingdom", null, "Newport")]
    [InlineData("United Kingdom", "England", "Newport")]
    // Several places of one name in one province, and their population is not known.
    [InlineData("Indonesia", "West Java", "Banjar")]
    [InlineData("Indonesia", "Central Java", "Batang")]
    public void A_city_that_does_not_point_to_one_position_has_none(string country, string? state, string city)
    {
        // A table that did not load would also answer null.
        Assert.NotNull(Table.Find("Italy", null, "Milan"));

        Assert.Null(Table.Find(country, state, city));
    }

    [Theory]
    [InlineData("Vietnam", "Hanoi", "Hanoi", 21.03, 105.85)]
    [InlineData("Vietnam", null, "Hanoi", 21.03, 105.85)]
    [InlineData("China", "Guangdong", "Shenzhen", 22.54, 114.06)]
    [InlineData("United Kingdom", "Wales", "Newport", 51.59, -3.00)]
    [InlineData("United Kingdom", "England", "Preston", 53.76, -2.70)]
    [InlineData("United States", "California", "Mountain View", 37.39, -122.08)]
    [InlineData("Malta", null, "Valletta", 35.90, 14.51)]
    [InlineData("Gambia", null, "Banjul", 13.45, -16.58)]
    public void A_large_city_or_a_capital_is_found_also_beside_small_places_of_its_name(string country, string? state, string city, double lat, double lon) =>
        AssertAt(lat, lon, Table.Find(country, state, city));

    [Theory]
    [InlineData("Poland", "Wroclaw", 51.11, 17.03)]
    [InlineData("Poland", "Lodz", 51.76, 19.46)]
    [InlineData("Turkey", "Diyarbakir", 37.91, 40.23)]
    public void A_city_a_log_writes_in_ascii_is_found(string country, string city, double lat, double lon) =>
        AssertAt(lat, lon, Table.Find(country, null, city));

    [Theory]
    [InlineData("Turkey", "Kütahya", "Tavşanlı", 39.54, 29.50)]
    [InlineData("Sweden", "Gävleborg", "Gävle", 60.67, 17.14)]
    public void A_state_written_with_its_accents_is_the_state_of_the_city(string country, string state, string city, double lat, double lon) =>
        AssertAt(lat, lon, Table.Find(country, state, city));

    [Fact]
    public void A_name_that_repeats_in_a_country_is_not_found_without_the_state() =>
        Assert.Null(Table.Find("Turkey", null, "Tavşanlı"));

    // The table as the program holds it: the resource that ships, not a file of the source tree.
    private static List<string> Lines()
    {
        using var stream = typeof(AzurePlacesReader).Assembly.GetManifestResourceStream("cities.tsv");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream);
        var lines = new List<string>();
        while (reader.ReadLine() is { } line) lines.Add(line);
        return lines;
    }

    private static List<string> Data() => [.. Lines().Where(l => !l.StartsWith('#'))];

    [Fact]
    public void The_table_names_its_source_and_its_licence_first()
    {
        var header = Lines()[0];

        Assert.StartsWith("#", header);
        Assert.Contains("GeoNames", header);
        Assert.Contains("CC BY 4.0", header);
    }

    [Fact]
    public void Every_data_line_has_a_country_a_city_and_a_position_on_the_earth()
    {
        static bool Within(string text, double limit) =>
            double.TryParse(text, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var value) && Math.Abs(value) <= limit;

        var data = Data();

        Assert.NotEmpty(data);
        Assert.DoesNotContain(data, line => line.Split('\t') is not [var country, _, var city, var lat, var lon]
            || string.IsNullOrWhiteSpace(country) || string.IsNullOrWhiteSpace(city) || !Within(lat, 90) || !Within(lon, 180));
    }

    [Fact]
    public void No_line_is_there_twice() =>
        Assert.Empty(Data().GroupBy(l => l, StringComparer.Ordinal).Where(g => g.Count() > 1).Select(g => g.Key));

    [Fact]
    public void No_line_has_a_control_character_but_the_tab() =>
        Assert.DoesNotContain(Lines(), l => l.Any(c => c != '\t' && (char.IsControl(c) || CharUnicodeInfo.GetUnicodeCategory(c) is UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)));

    // A wide place as the watch writes it, from the signal to the view of the page, with the table that ships.
    private static CloudPlacesView Page(params (string City, string State, long Count)[] attempts)
    {
        var state = new CloudState();
        var n = 0;
        foreach (var (city, region, count) in attempts)
        {
            var signal = new CloudSignal(CloudRules.ExploringRequests, "High", $"United States / {city}", Now.AddHours(-2), Now.AddHours(-1), count,
                new Dictionary<string, string> { ["address"] = "hidden by the log" }, $"attempt-{n++}")
            { FoundAt = Now.AddHours(-1), SeenAt = Now.AddHours(-1), Origins = [new(region, "", Now.AddHours(-1))] };
            state.Signals[signal.Key] = signal;
        }
        var file = CloudPlaces.Build(state, [], Now, new CloudLimits(TimeSpan.FromHours(2), TimeSpan.FromMinutes(15)), "Shop");
        return CloudPlaces.ForPage([("Azure", file)], Now, 24, cities: Table);
    }

    [Fact]
    public void A_wide_place_of_a_small_town_has_its_position_on_the_page()
    {
        var place = Assert.Single(Page(("Boardman", "Oregon", 25)).Places);

        Assert.Equal((CloudPlaces.Wide, "Boardman", "Oregon"), (place.Kind, place.City, place.State));
        Assert.NotNull(place.Lat);
        Assert.NotNull(place.Lon);
        AssertAt(45.84, -119.70, (place.Lat.Value, place.Lon.Value));
    }

    [Fact]
    public void Attempts_from_six_cities_of_one_country_are_in_six_places_of_the_map()
    {
        (string City, string State, double Lat, double Lon)[] cities =
        [
            ("Boardman", "Oregon", 45.84, -119.70), ("Des Moines", "Iowa", 41.59, -93.62), ("Northlake", "Illinois", 41.91, -87.90),
            ("Ashburn", "Virginia", 39.04, -77.49), ("Portland", "Oregon", 45.52, -122.68), ("Portland", "Maine", 43.66, -70.26),
        ];
        // Ten attempts: some cities more than once.
        var attempts = Enumerable.Range(0, 10).Select(i => (cities[i % cities.Length].City, cities[i % cities.Length].State, 1L)).ToArray();

        var places = Page(attempts).Places;

        Assert.All(places, p =>
        {
            var expected = Assert.Single(cities, c => c.City == p.City && c.State == p.State);
            Assert.NotNull(p.Lat);
            Assert.NotNull(p.Lon);
            AssertAt(expected.Lat, expected.Lon, (p.Lat.Value, p.Lon.Value));
        });
        Assert.Equal(6, places.Select(p => (p.Lat, p.Lon)).Distinct().Count());
    }
}
