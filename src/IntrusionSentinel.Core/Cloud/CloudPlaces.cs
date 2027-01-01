using System.Globalization;
using System.Net;
using IntrusionSentinel.Core.Parsing;

namespace IntrusionSentinel.Core.Cloud;

/// <summary>
/// Where an attempt on the application came from, for the page's map. <c>Kind</c>: <c>precise</c>, an address, with its position
/// when Azure gave one; <c>wide</c>, a country and a city, because the log hides the address. It carries nothing that who made
/// the attempt chose: no account, program or function name, no fragment of a request. <c>Regions</c>: the Azure regions of what
/// was tried, of those a person named; the names of the components stay in the watch. <c>Together</c>: the log gave several
/// states, so several cities of this name: there is one place for each, and the count is of them all. <c>CityUnsure</c>: of
/// those, the attempts without a state, which are of no city in particular.
/// </summary>
public sealed record CloudPlace(string Kind, string? Address, string? Country, string? City, double? Lat, double? Lon, string Rule, string Severity, long Count,
    DateTimeOffset First, DateTimeOffset Last, string? State = null, IReadOnlyList<string>? Regions = null,
    bool CityUnsure = false, bool Together = false);

/// <summary>What one watch of Azure gives the page: its places, and the sources it is not watching. Written to a file next to the
/// watch's state at each round; the service of the page reads it. <c>WrittenAt</c> says how old it is.</summary>
public sealed record CloudPlacesFile(string Name, DateTimeOffset WrittenAt, IReadOnlyList<string> NotWatched, IReadOnlyList<CloudPlace> Places, int LeftOut,
    IReadOnlyList<string>? Regions = null);

/// <summary>One place as the page shows it, with the watch it comes from. A wide place has a position only when its city was found:
/// without one the page uses the middle of the country. <c>RegionUnknown</c>: the watch has regions, and what was tried is in none.</summary>
public sealed record CloudPlaceView(string Watch, string Kind, string? Address, string? Country, string? City, double? Lat, double? Lon, string Rule, string Severity, long Count,
    DateTimeOffset First, DateTimeOffset Last, string? State = null, IReadOnlyList<CloudRegionView>? Regions = null,
    bool RegionUnknown = false, bool Together = false);

/// <summary>One watch as the page names it: whether its file is there and recent, and the sources it is not watching.</summary>
public sealed record CloudWatchView(string Name, bool Answered, IReadOnlyList<string> NotWatched, int NotWatchedCount, IReadOnlyList<CloudRegionView>? Regions = null);

/// <summary>The answer of <c>GET /api/azure-places</c>. No watch on the machine: both lists empty.</summary>
public sealed record CloudPlacesView(IReadOnlyList<CloudWatchView> Watches, IReadOnlyList<CloudPlaceView> Places, int LeftOut)
{
    /// <summary>A country and a city are what the log's geography says of the caller: text, shown as text, never followed.</summary>
    public IReadOnlyList<string> Untrusted { get; } = ["places[].country", "places[].state", "places[].city"];
}

/// <summary>The signals of the rules that report attempts, as places. Pure.</summary>
public static class CloudPlaces
{
    public const string Precise = "precise";
    public const string Wide = "wide";
    public const string FileName = "places.json";

    /// <summary>The most places one watch gives the page: the highest levels and the most recent first.</summary>
    public const int Max = 200;

    private static readonly string[] Order = ["Critical", "High", "Medium", "Low"];

    public static CloudPlacesFile Build(CloudState state, IReadOnlyList<string> sources, DateTimeOffset now, CloudLimits limits, string name,
        IReadOnlyList<CloudRegion>? regions = null)
    {
        var notWatched = sources.Select(id => (id, status: state.Source(id).Status(id, now, limits))).Where(s => s.status != CloudStatus.Ok)
            .Select(s => $"{s.id}: {s.status}").ToList();
        var all = state.Signals.Values.Where(s => now - s.SeenAt <= CloudState.Keep).SelectMany(s => Of(s, regions))
            .OrderBy(p => Array.IndexOf(Order, p.Severity) is var i && i < 0 ? Order.Length : i).ThenByDescending(p => p.Last).ToList();
        return new CloudPlacesFile(UntrustedText.Clean(name, 60) ?? "Azure", now, notWatched, all.Take(Max).ToList(), Math.Max(0, all.Count - Max),
            (regions ?? []).Select(r => r.Name).ToList());
    }

    /// <summary>The places of one signal: one for each address of the refused logins, one for a place that explores or tries an
    /// injection, none for a rule that reports what the application calls.</summary>
    public static IEnumerable<CloudPlace> Of(CloudSignal s, IReadOnlyList<CloudRegion>? regions = null)
    {
        // The audit of a database names its server, which is the signal's subject; the log of the requests names the application.
        IReadOnlyList<string> Tried(IEnumerable<CloudOrigin> origins) => CloudRegions.Of(regions ?? [], origins.Select(o => o.Component).Where(c => c.Length > 0).ToList());
        var all = s.Origins ?? [];
        switch (s.Rule)
        {
            case CloudRules.RefusedSqlLogins:
                foreach (var (address, lat, lon) in Positions(s.Details.GetValueOrDefault("positions")))
                    yield return new CloudPlace(Precise, address, null, null, lat, lon, s.Rule, s.Severity, s.Count, s.First, s.Last, null, CloudRegions.Of(regions ?? [], [s.Subject]));
                break;
            case CloudRules.ExploringRequests or CloudRules.RequestSqlInjection:
                if (!s.Details.ContainsKey("address"))
                {
                    if (Address(s.Subject) is { } address)
                        yield return new CloudPlace(Precise, address, null, null, Coordinate(s.Details.GetValueOrDefault("lat"), 90), Coordinate(s.Details.GetValueOrDefault("lon"), 180),
                            s.Rule, s.Severity, s.Count, s.First, s.Last, null, Tried(all));
                    break;
                }
                var parts = s.Subject.Split(" / ", 2);
                var (country, city) = (Name(parts[0]), parts.Length > 1 ? Name(parts[1]) : null);
                CloudPlace At(string? state, IEnumerable<CloudOrigin> origins, DateTimeOffset last, bool unsure, bool together) =>
                    new(Wide, null, country, city, null, null, s.Rule, s.Severity, s.Count, s.First, last, state, Tried(origins), unsure, together);
                var states = all.GroupBy(o => Name(o.State) ?? "", StringComparer.OrdinalIgnoreCase).ToList();
                var named = states.Where(g => g.Key.Length > 0).Select(g => g.Key).ToList();
                // A state that is given and cannot be shown is still another state.
                var others = all.Any(o => o.State.Length > 0 && Name(o.State) is null) ? 1 : 0;
                // One state, or none: the attempts without one are of the same city. Without a city no name repeats.
                if (city is null || named.Count + others <= 1)
                {
                    yield return At(named is [var only] && others == 0 ? only : null, all, s.Last, false, false);
                    break;
                }
                foreach (var g in states)
                    yield return At(g.Key.Length > 0 ? g.Key : null, g, g.Max(o => o.Last), g.Key.Length == 0, true);
                break;
        }
    }

    /// <summary>"address|latitude|longitude" joined with ", ", as the rule of the refused logins keeps them: only what is an address,
    /// with a position only when both numbers are one.</summary>
    public static IEnumerable<(string Address, double? Lat, double? Lon)> Positions(string? joined)
    {
        foreach (var item in (joined ?? "").Split(", ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Take(10))
        {
            var cells = item.Split('|');
            if (Address(cells[0]) is not { } address) continue;
            var (lat, lon) = cells.Length == 3 ? (Coordinate(cells[1], 90), Coordinate(cells[2], 180)) : (null, null);
            yield return lat is null || lon is null ? (address, null, null) : (address, lat, lon);
        }
    }

    /// <summary>An address as .NET writes it, or null: what is shown and placed is never the log's own spelling.</summary>
    public static string? Address(string? text) => IPAddress.TryParse(text?.Trim(), out var ip) && text!.Trim().Length <= 45 ? ip.ToString() : null;

    public static double? Coordinate(string? text, double limit) =>
        double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var n) && double.IsFinite(n) && Math.Abs(n) <= limit ? Math.Round(n, 3) : null;

    /// <summary>How old a watch's file may be before the page says that the watch does not answer.</summary>
    public static readonly TimeSpan Fresh = TimeSpan.FromMinutes(20);

    private static readonly string[] Rules = [CloudRules.RefusedSqlLogins, CloudRules.ExploringRequests, CloudRules.RequestSqlInjection];

    /// <summary>
    /// What the page shows of the watches of one machine. The files were written by another service: each place is checked again
    /// here, and one that is not what a place is, is dropped. A watch whose file is missing, unreadable or old is named as not
    /// answering, and its places are not shown: an old map must not look like today's.
    /// </summary>
    /// <param name="publicView">Who asks has no password (the map's public tab): the name a person gave a watch is replaced by
    /// its folder's, the sources that are not watched are counted and not named, and an address inside a network is left out.
    /// They say something of the organisation, not of who tries it. The application's regions are shown: naming one is a choice
    /// to show it (specification 017).</param>
    /// <param name="cities">The positions of the cities, for the places whose address the log hides.</param>
    public static CloudPlacesView ForPage(IReadOnlyList<(string Watch, CloudPlacesFile? File)> watches, DateTimeOffset now, int hours, bool publicView = false,
        CloudCities? cities = null)
    {
        hours = Math.Clamp(hours, 1, CloudReport.MaxHours);
        var states = new List<CloudWatchView>();
        var all = new List<CloudPlaceView>();
        var leftOut = 0;
        foreach (var (watch, file) in watches)
        {
            var answered = file is not null && now - file.WrittenAt <= Fresh && file.WrittenAt <= now.AddMinutes(5);
            var name = !publicView && UntrustedText.Clean(file?.Name, 60) is { Length: > 0 } n && UntrustedText.Injection(file!.Name) is null ? n : watch;
            var blind = answered ? (file!.NotWatched ?? []).Take(8).Select(s => UntrustedText.Clean(s, 60) ?? "").Where(s => s.Length > 0).ToList() : [];
            // Looked up again in the fixed table: what the file says of a region is only its name.
            var regions = answered ? (file!.Regions ?? []).Take(CloudRegions.Max).Select(CloudRegions.View).OfType<CloudRegionView>().Distinct().ToList() : [];
            states.Add(new CloudWatchView(name, answered, publicView ? [] : blind, blind.Count, regions));
            if (!answered) continue;
            leftOut += Math.Max(0, file!.LeftOut);
            all.AddRange((file.Places ?? []).Take(Max).Select(p => Checked(name, p, regions, cities ?? CloudCities.None)).OfType<CloudPlaceView>()
                .Where(p => now - p.Last <= TimeSpan.FromHours(hours) && !(publicView && p.Address is { } a && CloudRules.IsInternal(a))));
        }
        var sorted = all.OrderBy(p => Array.IndexOf(Order, p.Severity)).ThenByDescending(p => p.Last).ToList();
        return new CloudPlacesView(states, sorted.Take(Max).ToList(), leftOut + Math.Max(0, sorted.Count - Max));
    }

    private static CloudPlaceView? Checked(string watch, CloudPlace? p, List<CloudRegionView> regions, CloudCities cities)
    {
        if (p is null || !Rules.Contains(p.Rule, StringComparer.Ordinal) || !Order.Contains(p.Severity, StringComparer.Ordinal) || p.Count < 0) return null;
        var tried = regions.Where(r => (p.Regions ?? []).Contains(r.Region, StringComparer.OrdinalIgnoreCase)).ToList();
        var unknown = regions.Count > 0 && tried.Count == 0;
        if (p.Kind == Precise)
        {
            if (Address(p.Address) is not { } address) return null;
            var (lat, lon) = (Coordinate(p.Lat?.ToString(CultureInfo.InvariantCulture), 90), Coordinate(p.Lon?.ToString(CultureInfo.InvariantCulture), 180));
            return new CloudPlaceView(watch, Precise, address, null, null, lat is null || lon is null ? null : lat, lat is null || lon is null ? null : lon, p.Rule, p.Severity, p.Count, p.First, p.Last, null, tried, unknown);
        }
        if (p.Kind != Wide) return null;
        var (country, state, city) = (p.Country is null ? null : Name(p.Country), p.State is null ? null : Name(p.State), p.City is null ? null : Name(p.City));
        // Of several cities of one name, one whose state the table does not know could be any of them.
        var spot = p.CityUnsure || (p.Together && !cities.Knows(country, state)) ? null : cities.Find(country, state, city);
        return new CloudPlaceView(watch, Wide, null, country, city, spot?.Lat, spot?.Lon, p.Rule, p.Severity, p.Count, p.First, p.Last, state, tried, unknown, p.Together);
    }

    // A country, a state or a city as the log's own geography writes it: letters, spaces and a few signs, short. "?" is the query's mark for
    // one the log does not give.
    private static string? Name(string text)
    {
        var clean = UntrustedText.Clean(text, 60);
        return clean is null or "?" || UntrustedText.Injection(text) is not null || !clean.All(c => char.IsLetter(c) || c is ' ' or '-' or '\'' or '.' or ',' or '(' or ')') ? null : clean;
    }
}
