using System.Globalization;
using System.Net;
using System.Text;
using IntrusionSentinel.Core.Cloud;
using IntrusionSentinel.Core.Geo;
using IntrusionSentinel.Core.Parsing;

namespace IntrusionSentinel.Core.Perimeter;

/// <summary>
/// The place of an address in the Azure-only mode: asked to the customer's own Log Analytics workspace with Azure
/// Monitor's function <c>geo_info_from_ip_address</c>, so no address goes to a service outside Microsoft. Here is only
/// the question for a batch of addresses and the reading of its answer. Only addresses that parse as addresses, and are
/// public, enter the question: they are written by the server, never text taken from a log as it is.
/// </summary>
public static class PlaceQuery
{
    public const string Id = "places";
    public const int MaxBatch = 200;

    /// <summary>Shown next to the results, so that nobody takes the places for another source's.</summary>
    public const string Attribution = "Places from Azure Monitor (geo_info_from_ip_address), asked to this installation's own Log Analytics workspace.";

    /// <summary>Whether a place is asked for this address: never for a private, reserved or documentation one, or for text that is not an address.</summary>
    public static bool Asks(string? ip) => Normal(ip) is not null;

    /// <summary>The address as the server writes it, or null when no place is asked for it.</summary>
    public static string? Normal(string? ip) =>
        ip is not null && IPAddress.TryParse(ip.Trim(), out var address) && !Scoped(address) && IpScope.Classify(address) == GeoLocation.Public
            ? address.ToString() : null;

    // "address%zone": a link-local form, never a public address, and the only thing that would add other characters.
    private static bool Scoped(IPAddress address) =>
        address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && address.ScopeId != 0;

    /// <summary>The question for these addresses (the first <see cref="MaxBatch"/> that qualify), or null when none does.</summary>
    public static CloudQuery? For(IEnumerable<string> addresses)
    {
        var asked = addresses.Select(Normal).OfType<string>().Distinct(StringComparer.Ordinal).Take(MaxBatch).ToList();
        if (asked.Count == 0) return null;
        // An address is digits, letters a to f, dots and colons: nothing in it can end the string it is written in.
        var list = new StringBuilder();
        foreach (var ip in asked) list.Append(list.Length == 0 ? "" : ", ").Append('"').Append(ip).Append('"');
        var text = $"""
            datatable(ip: string) [{list}]
            | extend g = geo_info_from_ip_address(ip)
            | project ip, country = tostring(g.country), state = tostring(g.state), city = tostring(g.city),
                latitude = toreal(g.latitude), longitude = toreal(g.longitude)
            """;
        return new CloudQuery(Id, Id, text, 1);
    }

    /// <summary>
    /// The places of an answer, by address. Only for addresses that were asked: a row about another one is left out. An
    /// address Azure knows nothing about is there too, as public with no place, so that it is not asked again at once.
    /// The names are Azure's text: cleaned, and never read as anything but names.
    /// </summary>
    public static IReadOnlyDictionary<string, GeoLocation> Read(CloudTable table, IReadOnlyCollection<string> asked)
    {
        var wanted = asked.Select(Normal).OfType<string>().ToHashSet(StringComparer.Ordinal);
        var places = new Dictionary<string, GeoLocation>(StringComparer.Ordinal);
        foreach (var row in table.Rows)
        {
            if (Normal(row.Text("ip")) is not { } ip || !wanted.Contains(ip)) continue;
            var country = UntrustedText.Clean(row.Text("country"), 80);
            var city = UntrustedText.Clean(row.Text("city"), 80);
            var latitude = Coordinate(row.Text("latitude"), 90);
            var longitude = Coordinate(row.Text("longitude"), 180);
            if (latitude is null || longitude is null || (latitude == 0 && longitude == 0)) latitude = longitude = null;
            places[ip] = new GeoLocation(GeoLocation.Public, CountryCode(country), Blank(country), Blank(city), latitude, longitude);
        }
        foreach (var ip in wanted) places.TryAdd(ip, GeoLocation.Of(GeoLocation.Public));
        return places;
    }

    // The names Azure writes that .NET's list of regions writes another way.
    private static readonly Dictionary<string, string> Aliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["The Netherlands"] = "NL", ["Hong Kong"] = "HK", ["Macao"] = "MO", ["Turkey"] = "TR", ["Türkiye"] = "TR", ["Czechia"] = "CZ",
        ["Russia"] = "RU", ["South Korea"] = "KR", ["North Korea"] = "KP", ["Vietnam"] = "VN", ["Iran"] = "IR", ["Syria"] = "SY",
        ["Palestine"] = "PS", ["DR Congo"] = "CD", ["Ivory Coast"] = "CI", ["Moldova"] = "MD", ["Laos"] = "LA", ["Bolivia"] = "BO",
        ["Venezuela"] = "VE", ["Tanzania"] = "TZ", ["Taiwan"] = "TW", ["United States"] = "US", ["United Kingdom"] = "GB",
    };

    private static readonly Lazy<Dictionary<string, string>> Regions = new(() =>
    {
        var regions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var culture in CultureInfo.GetCultures(CultureTypes.SpecificCultures))
        {
            try
            {
                var region = new RegionInfo(culture.Name);
                if (region.TwoLetterISORegionName.Length == 2 && region.TwoLetterISORegionName.All(char.IsAsciiLetterUpper))
                    regions.TryAdd(region.EnglishName, region.TwoLetterISORegionName);
            }
            catch (ArgumentException) { }
        }
        return regions;
    });

    /// <summary>The two-letter code of a country written in English, or null when the name is not known: the name is then kept alone.</summary>
    public static string? CountryCode(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        name = name.Trim();
        return Aliases.TryGetValue(name, out var alias) ? alias : Regions.Value.TryGetValue(name, out var code) ? code : null;
    }

    private static double? Coordinate(string text, double limit) =>
        double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var value) && double.IsFinite(value) && Math.Abs(value) <= limit ? value : null;

    private static string? Blank(string? text) => string.IsNullOrWhiteSpace(text) ? null : text;
}
