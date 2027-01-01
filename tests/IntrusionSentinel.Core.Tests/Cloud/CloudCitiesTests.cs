using IntrusionSentinel.Core.Cloud;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>The positions of the cities for the wide places of the page's map (specs/017).</summary>
public class CloudCitiesTests
{
    // country, state, city, latitude, longitude
    private static readonly string[] Table =
    [
        "United States\tOregon\tPortland\t45.52\t-122.68",
        "United States\tMaine\tPortland\t43.66\t-70.26",
        "United States\tVirginia\tAshburn\t39.04\t-77.49",
        "United States\tOhio\tDublin\t40.1\t-83.11",
        "United States\tMissouri\tSaint Louis\t38.63\t-90.2",
        "United States\tWisconsin\tFranklin\t42.89\t-88.04",
        "United States\tWisconsin\tFranklin\t43.98\t-87.93",
        "Ireland\tLeinster\tDublin\t53.33\t-6.25",
        "Canada\tQuébec\tMontréal\t45.51\t-73.59",
        "Canada\tNewfoundland and Labrador\tSt. John's\t47.56\t-52.71",
    ];

    private static readonly CloudCities Cities = CloudCities.Parse(Table);

    [Fact]
    public void A_city_is_found_by_its_country_state_and_name() =>
        Assert.Equal((39.04, -77.49), Cities.Find("United States", "Virginia", "Ashburn"));

    [Fact]
    public void Two_cities_of_one_name_are_each_in_their_own_state()
    {
        Assert.Equal((45.52, -122.68), Cities.Find("United States", "Oregon", "Portland"));
        Assert.Equal((43.66, -70.26), Cities.Find("United States", "Maine", "Portland"));
        Assert.Equal((40.1, -83.11), Cities.Find("United States", "Ohio", "Dublin"));
        Assert.Equal((53.33, -6.25), Cities.Find("Ireland", "Leinster", "Dublin"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Atlantis")]   // a state the table does not know counts as not given
    public void Without_a_known_state_a_name_that_repeats_has_no_position_and_a_unique_one_has(string? state)
    {
        Assert.Null(Cities.Find("United States", state, "Portland"));
        Assert.Equal((39.04, -77.49), Cities.Find("United States", state, "Ashburn"));
    }

    [Fact]
    public void A_state_known_in_the_country_that_is_not_the_city_s_gives_no_position() =>
        Assert.Null(Cities.Find("United States", "Oregon", "Ashburn"));

    [Fact]
    public void A_state_known_only_in_another_country_counts_as_not_given() =>
        Assert.Equal((53.33, -6.25), Cities.Find("Ireland", "Oregon", "Dublin"));

    [Fact]
    public void Two_positions_for_one_name_in_one_state_are_no_position() =>
        Assert.Null(Cities.Find("United States", "Wisconsin", "Franklin"));

    [Theory]
    [InlineData("Canada", "Ashburn")]
    [InlineData("Ireland", "Portland")]
    [InlineData("Exampleland", "Dublin")]
    [InlineData(null, "Ashburn")]
    [InlineData("?", "Ashburn")]
    public void A_city_of_the_same_name_in_another_country_is_never_used(string? country, string city) =>
        Assert.Null(Cities.Find(country, null, city));

    [Fact]
    public void A_city_the_table_does_not_hold_or_the_log_does_not_give_has_no_position()
    {
        Assert.Null(Cities.Find("United States", "Oregon", "Example City"));
        Assert.Null(Cities.Find("United States", "Oregon", null));
        Assert.Null(Cities.Find("United States", "Oregon", ""));
    }

    [Theory]
    [InlineData("united states", "VIRGINIA", "ashburn", 39.04, -77.49)]
    [InlineData("Canada", "Quebec", "Montreal", 45.51, -73.59)]
    [InlineData("CANADA", "QUÉBEC", "MONTRÉAL", 45.51, -73.59)]
    [InlineData("United States", "Missouri", "St. Louis", 38.63, -90.2)]
    [InlineData("Canada", null, "Saint John's", 47.56, -52.71)]
    public void Case_accents_and_saint_written_short_do_not_matter(string country, string? state, string city, double lat, double lon) =>
        Assert.Equal((lat, lon), Cities.Find(country, state, city));

    [Theory]
    [InlineData("Łódź", "Lodz")]
    [InlineData("Diyarbakır", "Diyarbakir")]
    [InlineData("Tromsø", "Tromso")]
    [InlineData("Đakovo", "Dakovo")]
    [InlineData("Gießen", "Giessen")]
    [InlineData("Næstved", "Naestved")]
    public void A_letter_with_no_accent_to_take_off_compares_as_its_ascii_writing(string written, string ascii)
    {
        Assert.Equal((10.5, 20.5), CloudCities.Parse([$"Exampleland\tState\t{written}\t10.5\t20.5"]).Find("Exampleland", null, ascii));
        Assert.Equal((10.5, 20.5), CloudCities.Parse([$"Exampleland\tState\t{ascii}\t10.5\t20.5"]).Find("Exampleland", null, written));
    }

    [Theory]
    [InlineData("Turkey", "Türkiye")]
    [InlineData("Türkiye", "Turkey")]
    [InlineData("Czechia", "Czech Republic")]
    [InlineData("Czech Republic", "Czechia")]
    [InlineData("Netherlands", "The Netherlands")]
    [InlineData("The Netherlands", "Netherlands")]
    [InlineData("Russia", "Russian Federation")]
    [InlineData("South Korea", "Korea, Republic of")]
    public void A_country_is_found_by_its_other_common_names(string inTable, string inLog) =>
        Assert.Equal((10.5, 20.5), CloudCities.Parse([$"{inTable}\tState\tExample City\t10.5\t20.5"]).Find(inLog, null, "Example City"));

    [Theory]
    [InlineData("")]
    [InlineData("not a line of the table")]
    [InlineData("Ireland\tLeinster\tCork\t51.9")]
    [InlineData("Ireland\tLeinster\tCork\tnorth\t-8.47")]
    [InlineData("Ireland\tLeinster\tCork\t91\t-8.47")]
    [InlineData("Ireland\tLeinster\tCork\t51.9\t181")]
    [InlineData("Ireland\tLeinster\tCork\tNaN\t-8.47")]
    public void A_line_that_is_not_a_city_with_a_position_is_skipped(string line)
    {
        var cities = CloudCities.Parse([line, "Ireland\tLeinster\tDublin\t53.33\t-6.25"]);

        Assert.Null(cities.Find("Ireland", null, "Cork"));
        Assert.Equal((53.33, -6.25), cities.Find("Ireland", null, "Dublin"));
    }

    [Theory]
    [InlineData("United States", "Virginia", true)]
    [InlineData("UNITED STATES", "virginia", true)]
    [InlineData("Canada", "Quebec", true)]
    [InlineData("canada", "QUÉBEC", true)]
    [InlineData("United States", "Atlantis", false)]
    [InlineData("United States", null, false)]
    [InlineData("Ireland", "Virginia", false)]
    [InlineData(null, "Virginia", false)]
    public void A_state_is_known_only_where_the_table_has_a_city_of_it(string? country, string? state, bool known) =>
        Assert.Equal(known, Cities.Knows(country, state));

    [Fact]
    public void An_empty_table_finds_nothing()
    {
        Assert.Null(CloudCities.None.Find("Ireland", "Leinster", "Dublin"));
        Assert.Null(CloudCities.Parse([]).Find("Ireland", null, "Dublin"));
    }
}
