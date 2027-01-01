using System.Globalization;
using System.Text;

namespace IntrusionSentinel.Core.Cloud;

/// <summary>
/// The positions of the cities, for a place whose address the log hides (specification 017). A city is found only when its
/// country, its name and, where the name repeats, its state point to one position: a wrong place is worse than the middle of
/// the country. Pure: the lines come from the caller.
/// </summary>
public sealed class CloudCities
{
    public static readonly CloudCities None = new();

    private sealed record City(string State, double Lat, double Lon);

    private readonly Dictionary<(string Country, string City), List<City>> _cities = [];
    private readonly HashSet<(string Country, string State)> _states = [];

    // Names of one country, compared as Key writes them: the log's geography and the table do not always choose the same.
    private static readonly Dictionary<string, string> SameCountry = new(StringComparer.Ordinal)
    {
        ["united states of america"] = "united states", ["usa"] = "united states", ["uk"] = "united kingdom", ["great britain"] = "united kingdom",
        ["the netherlands"] = "netherlands", ["turkiye"] = "turkey", ["czech republic"] = "czechia", ["russian federation"] = "russia",
        ["korea, republic of"] = "south korea", ["republic of korea"] = "south korea", ["korea"] = "south korea", ["viet nam"] = "vietnam",
        ["hong kong sar"] = "hong kong", ["hong kong sar china"] = "hong kong", ["taiwan, province of china"] = "taiwan",
        ["iran, islamic republic of"] = "iran", ["moldova, republic of"] = "moldova", ["republic of moldova"] = "moldova", ["macedonia"] = "north macedonia",
        ["the bahamas"] = "bahamas", ["the gambia"] = "gambia", ["swaziland"] = "eswatini", ["cape verde"] = "cabo verde",
    };

    /// <summary>Lines of country, state, city, latitude and longitude, with a tab between them. One that is not so is skipped.</summary>
    public static CloudCities Parse(IEnumerable<string> lines)
    {
        var table = new CloudCities();
        foreach (var line in lines)
        {
            var cells = line.Split('\t');
            if (cells.Length != 5 || line.StartsWith('#')) continue;
            var (country, state, city) = (Country(cells[0]), Key(cells[1]), Key(cells[2]));
            if (country.Length == 0 || city.Length == 0 || CloudPlaces.Coordinate(cells[3], 90) is not { } lat || CloudPlaces.Coordinate(cells[4], 180) is not { } lon) continue;
            if (!table._cities.TryGetValue((country, city), out var same)) table._cities[(country, city)] = same = [];
            same.Add(new City(state, lat, lon));
            if (state.Length > 0) table._states.Add((country, state));
        }
        return table;
    }

    /// <summary>The position of the city, or null. A state the table does not know in that country counts as not given; one it
    /// knows must be the city's, also when the name is there once: the table does not hold every village.</summary>
    public (double Lat, double Lon)? Find(string? country, string? state, string? city)
    {
        var (where, region) = (Country(country), Key(state));
        if (!_cities.TryGetValue((where, Key(city)), out var same)) return null;
        var found = _states.Contains((where, region)) ? same.Where(c => c.State == region).ToList() : same;
        return found.Count == 1 ? (found[0].Lat, found[0].Lon) : null;
    }

    /// <summary>True when the table has a city of this state.</summary>
    public bool Knows(string? country, string? state) => _states.Contains((Country(country), Key(state)));

    private static string Country(string? text) => Key(text) is var key && SameCountry.TryGetValue(key, out var usual) ? usual : key;

    // Without case, accents and the two ways to write a saint; one space between the words. Data/make-cities.py does the same.
    private static string Key(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return "";
        var plain = new StringBuilder();
        foreach (var c in text.Normalize(NormalizationForm.FormD))
            if (CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.NonSpacingMark) plain.Append(char.ToLowerInvariant(c) switch
            {
                '-' => " ", '’' => "'", 'ł' => "l", 'ı' => "i", 'ø' => "o", 'đ' or 'ð' => "d", 'ß' => "ss", 'æ' => "ae", 'œ' => "oe", var other => other.ToString(),
            });
        return string.Join(' ', plain.ToString().Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(w => w is "st." or "st" ? "saint" : w));
    }
}
