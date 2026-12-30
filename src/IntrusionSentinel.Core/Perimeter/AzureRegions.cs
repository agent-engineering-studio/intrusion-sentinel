namespace IntrusionSentinel.Core.Perimeter;

/// <summary>Where an Azure region is: the city Microsoft names for it, and that city's coordinates.</summary>
public sealed record AzureRegion(string City, string Country, double Latitude, double Longitude);

/// <summary>
/// The server's own place on the map in the Azure-only mode: the region the machine's metadata names, looked up in this
/// fixed table. Nothing is asked to anyone. It is the place of the region's city, not of the building, and a region that
/// is not here gives no marker: a wrong place is worse than none.
/// </summary>
public static class AzureRegions
{
    private static readonly Dictionary<string, AzureRegion> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        ["italynorth"] = new("Milan", "Italy", 45.46, 9.19),
        ["westeurope"] = new("Amsterdam", "Netherlands", 52.37, 4.90),
        ["northeurope"] = new("Dublin", "Ireland", 53.35, -6.26),
        ["francecentral"] = new("Paris", "France", 48.86, 2.35),
        ["francesouth"] = new("Marseille", "France", 43.30, 5.37),
        ["germanywestcentral"] = new("Frankfurt", "Germany", 50.11, 8.68),
        ["germanynorth"] = new("Berlin", "Germany", 52.52, 13.40),
        ["swedencentral"] = new("Gävle", "Sweden", 60.67, 17.14),
        ["switzerlandnorth"] = new("Zurich", "Switzerland", 47.38, 8.54),
        ["switzerlandwest"] = new("Geneva", "Switzerland", 46.20, 6.14),
        ["norwayeast"] = new("Oslo", "Norway", 59.91, 10.75),
        ["norwaywest"] = new("Stavanger", "Norway", 58.97, 5.73),
        ["polandcentral"] = new("Warsaw", "Poland", 52.23, 21.01),
        ["spaincentral"] = new("Madrid", "Spain", 40.42, -3.70),
        ["austriaeast"] = new("Vienna", "Austria", 48.21, 16.37),
        ["uksouth"] = new("London", "United Kingdom", 51.51, -0.13),
        ["ukwest"] = new("Cardiff", "United Kingdom", 51.48, -3.18),
        ["eastus"] = new("Virginia", "United States", 37.37, -79.82),
        ["eastus2"] = new("Virginia", "United States", 36.67, -78.39),
        ["centralus"] = new("Iowa", "United States", 41.59, -93.62),
        ["northcentralus"] = new("Illinois", "United States", 41.88, -87.63),
        ["southcentralus"] = new("Texas", "United States", 29.42, -98.49),
        ["westcentralus"] = new("Wyoming", "United States", 40.89, -110.23),
        ["westus"] = new("California", "United States", 37.78, -122.42),
        ["westus2"] = new("Washington", "United States", 47.23, -119.85),
        ["westus3"] = new("Phoenix", "United States", 33.45, -112.07),
        ["canadacentral"] = new("Toronto", "Canada", 43.65, -79.38),
        ["canadaeast"] = new("Quebec City", "Canada", 46.81, -71.21),
        ["mexicocentral"] = new("Querétaro", "Mexico", 20.59, -100.39),
        ["brazilsouth"] = new("São Paulo", "Brazil", -23.55, -46.63),
        ["chilecentral"] = new("Santiago", "Chile", -33.45, -70.67),
        ["southafricanorth"] = new("Johannesburg", "South Africa", -26.20, 28.05),
        ["southafricawest"] = new("Cape Town", "South Africa", -33.92, 18.42),
        ["uaenorth"] = new("Dubai", "United Arab Emirates", 25.27, 55.30),
        ["uaecentral"] = new("Abu Dhabi", "United Arab Emirates", 24.47, 54.37),
        ["qatarcentral"] = new("Doha", "Qatar", 25.29, 51.53),
        ["israelcentral"] = new("Tel Aviv", "Israel", 32.09, 34.78),
        ["centralindia"] = new("Pune", "India", 18.52, 73.86),
        ["southindia"] = new("Chennai", "India", 13.08, 80.27),
        ["westindia"] = new("Mumbai", "India", 19.08, 72.88),
        ["eastasia"] = new("Hong Kong", "Hong Kong", 22.32, 114.17),
        ["southeastasia"] = new("Singapore", "Singapore", 1.35, 103.82),
        ["japaneast"] = new("Tokyo", "Japan", 35.68, 139.69),
        ["japanwest"] = new("Osaka", "Japan", 34.69, 135.50),
        ["koreacentral"] = new("Seoul", "South Korea", 37.57, 126.98),
        ["koreasouth"] = new("Busan", "South Korea", 35.18, 129.08),
        ["indonesiacentral"] = new("Jakarta", "Indonesia", -6.21, 106.85),
        ["malaysiawest"] = new("Kuala Lumpur", "Malaysia", 3.14, 101.69),
        ["australiaeast"] = new("Sydney", "Australia", -33.87, 151.21),
        ["australiasoutheast"] = new("Melbourne", "Australia", -37.81, 144.96),
        ["australiacentral"] = new("Canberra", "Australia", -35.28, 149.13),
        ["newzealandnorth"] = new("Auckland", "New Zealand", -36.85, 174.76),
    };

    /// <summary>The region's place, or null for a name that is not a region this table knows. What the metadata says is
    /// only looked up here: never shown, never used as an address.</summary>
    public static AzureRegion? Find(string? name) =>
        name is { Length: > 0 and <= 40 } && Known.TryGetValue(name.Trim().Replace(" ", "", StringComparison.Ordinal), out var region) ? region : null;
}
