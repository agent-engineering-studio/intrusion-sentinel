using IntrusionSentinel.Core.Parsing;
using IntrusionSentinel.Core.Perimeter;

namespace IntrusionSentinel.Core.Cloud;

/// <summary>One Azure region of the application, as a person named it for a watch, and the components in it: the names the log
/// gives to what answered (a web application, a database server). <c>Text</c>: how the setting writes it.</summary>
public sealed record CloudRegion(string Name, IReadOnlyList<string> Components)
{
    public string Text => Components.Count == 0 ? Name : $"{Name}:{string.Join(',', Components)}";
}

/// <summary>A region on the page's map: the position is the region's city's, from the fixed table, never from a file or a log.</summary>
public sealed record CloudRegionView(string Region, string City, string Country, double Lat, double Lon);

/// <summary>
/// Where the application is, for the lines on the page's map (specification 017). A region comes only from a person's setting. The
/// name of a component in the log is compared with the names in the setting and nothing else: it can choose among the regions
/// a person named, never add one. Pure.
/// </summary>
public static class CloudRegions
{
    public const int Max = 10;
    public const int MaxComponents = 50;
    private const int MaxName = 100;

    /// <summary>Reads <c>region</c> or <c>region:component,component</c>. The problem never repeats the text.</summary>
    public static bool TryParse(string? text, out CloudRegion region, out string problem)
    {
        region = new CloudRegion("", []);
        var parts = (text ?? "").Split(':', 2);
        var name = parts[0].Trim().ToLowerInvariant();
        if (AzureRegions.Find(name) is null || !name.All(char.IsAsciiLetterOrDigit))
        {
            problem = "not an Azure region this program knows: its short name, such as italynorth";
            return false;
        }
        var components = new List<string>();
        foreach (var raw in parts.Length < 2 ? [] : parts[1].Split(','))
        {
            if (!IsComponent(raw))
            {
                problem = $"the name of a component is 1 to {MaxName} letters, digits, spaces and . _ - / [ ] ( )";
                return false;
            }
            if (!components.Contains(Fold(raw), StringComparer.OrdinalIgnoreCase)) components.Add(Fold(raw));
        }
        if (components.Count > MaxComponents)
        {
            problem = $"more than {MaxComponents} components in one region";
            return false;
        }
        region = new CloudRegion(name, components);
        problem = "";
        return true;
    }

    /// <summary>Why these regions cannot stand together, or null.</summary>
    public static string? Problem(IReadOnlyList<CloudRegion> regions)
    {
        if (regions.Count > Max) return $"more than {Max} regions";
        if (regions.GroupBy(r => r.Name, StringComparer.OrdinalIgnoreCase).FirstOrDefault(g => g.Count() > 1) is { } twice) return $"the region {twice.Key} is there twice";
        if (regions.Count > 1 && regions.FirstOrDefault(r => r.Components.Count == 0) is { } empty)
            return $"with more than one region each needs the names of its components: {empty.Name} has none";
        return regions.SelectMany(r => r.Components).GroupBy(c => c, StringComparer.OrdinalIgnoreCase).FirstOrDefault(g => g.Count() > 1) is { } both
            ? $"the component {both.Key} is in two regions: the log cannot tell which one was tried" : null;
    }

    /// <summary>The regions of what was tried, in the order of the setting. One region takes everything; of more than one, only
    /// those a component is named in. None is guessed.</summary>
    public static IReadOnlyList<string> Of(IReadOnlyList<CloudRegion> regions, IEnumerable<string> components)
    {
        if (regions.Count <= 1) return regions.Select(r => r.Name).ToList();
        var tried = components.Select(Fold).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return regions.Where(r => r.Components.Any(tried.Contains)).Select(r => r.Name).ToList();
    }

    // One space between the words: the cleaned name of a signal and the name in a setting are then the same.
    private static string Fold(string text) => string.Join(' ', text.Split(' ', StringSplitOptions.RemoveEmptyEntries));

    public static bool IsComponent(string? text) => text?.Trim() is { Length: >= 1 and <= MaxName } && !text.Any(char.IsControl)
        && text.All(c => char.IsAsciiLetterOrDigit(c) || c is ' ' or '.' or '_' or '-' or '/' or '[' or ']' or '(' or ')');

    /// <summary>The name of a component as the log gives it, to show to a person on the machine: what is not a character of one is
    /// a question mark, and text written for an AI is left out.</summary>
    public static string Show(string component) => UntrustedText.Injection(component) is not null ? CloudRules.LeftOut
        : UntrustedText.Clean(component, MaxName) is { Length: > 0 } clean ? new string(clean.Select(c => IsComponent($"x{c}") ? c : '?').ToArray()) : "?";

    /// <summary>The region as the map shows it, or null for a name the fixed table does not hold.</summary>
    public static CloudRegionView? View(string? name) =>
        name?.Trim().ToLowerInvariant() is { } n && n.All(char.IsAsciiLetterOrDigit) && AzureRegions.Find(n) is { } r ? new CloudRegionView(n, r.City, r.Country, r.Latitude, r.Longitude) : null;
}
