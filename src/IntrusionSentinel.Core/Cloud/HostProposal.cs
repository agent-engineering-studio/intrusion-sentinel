using System.Globalization;

namespace IntrusionSentinel.Core.Cloud;

/// <summary>A host name that Azure itself gives for a resource of the organisation, and where that resource is.</summary>
public sealed record ResourceHost(string Host, string Resource, string Type, string Group, string Subscription, DateTimeOffset? Created = null);

/// <summary>A host the watched application called: how often, and whether it is an internal or metadata address.</summary>
public sealed record CalledHost(string Host, long Calls, bool Internal = false);

/// <summary>
/// Where a called host was placed. <c>Group</c>: <c>yours</c> (exactly the host name Azure itself gave to one of the
/// organisation's resources), <c>named</c> (exactly a name that someone chose on one of those resources, such as a custom
/// domain of a web app: whoever may write the resource may write the name, so it is shown and never proposed),
/// <c>platform</c> (one of Microsoft's sign-in and platform hosts, or a host shared by every organisation that one of the
/// resources names, such as where its telemetry is sent), <c>not-placed</c> (none of these: perhaps in a
/// subscription the person cannot read, perhaps not theirs), <c>internal</c> (an internal or metadata address, never
/// proposed). <c>Proposed</c>: the setup offers it for approval; nothing is approved before a person says yes.
/// <c>New</c>: its resource was created in the last 30 days, so it deserves a second look.
/// </summary>
public sealed record HostPlacement(string Host, long Calls, string Group, bool Proposed, bool New, bool Approved,
    string? Resource = null, string? Type = null, string? ResourceGroup = null, string? Subscription = null, DateTimeOffset? Created = null);

/// <summary>
/// Pure: places the hosts an application called against the host names of the organisation's resources. The match is
/// exact, without case: a name that resembles one, ends like one or fits a pattern is not the organisation's. Being found
/// is not being approved: an attacker inside the subscription can create a resource too, which is why a new one is marked.
/// </summary>
public static class HostProposal
{
    public const string Yours = "yours";
    public const string Named = "named";
    public const string Platform = "platform";
    public const string NotPlaced = "not-placed";
    public const string Internal = "internal";

    /// <summary>How recent a resource must be to be marked as new.</summary>
    public static readonly TimeSpan NewWithin = TimeSpan.FromDays(30);

    /// <summary>
    /// Microsoft's own hosts that an application in Azure calls to sign in and to manage itself. Exact names, few, fixed:
    /// a pattern such as "*.microsoft.com" would also cover hosts that anyone can register under Microsoft's services.
    /// </summary>
    public static readonly IReadOnlyList<string> PlatformHosts = ["login.microsoftonline.com", "graph.microsoft.com", "management.azure.com"];

    /// <summary>
    /// The endings of the host names Azure itself gives to a resource. A resource's host that ends otherwise is a name a
    /// person chose (a custom domain): it is the organisation's only as far as whoever wrote it is. Each starts with a dot.
    /// </summary>
    public static readonly IReadOnlyList<string> AzureEndings =
    [
        ".azurewebsites.net", ".vault.azure.net", ".documents.azure.com", ".cosmos.azure.com", ".cosmosdb.azure.com", ".core.windows.net", ".search.windows.net",
        ".cognitiveservices.azure.com", ".openai.azure.com", ".services.ai.azure.com", ".azurecontainerapps.io", ".azure-api.net",
        ".service.signalr.net", ".azconfig.io", ".servicebus.windows.net", ".database.windows.net", ".redis.cache.windows.net",
    ];

    /// <summary>
    /// The endings of hosts that a resource of the organisation names and that are not its own: where an Application
    /// Insights resource sends its telemetry is one host for every organisation of a region. Such a host is the platform's,
    /// shown with the resource that names it: an attacker's resource of the same kind sends to the same host.
    /// </summary>
    public static readonly IReadOnlyList<string> SharedEndings = [".applicationinsights.azure.com"];

    public static IReadOnlyList<HostPlacement> Place(IEnumerable<CalledHost> called, IEnumerable<ResourceHost> inventory, IEnumerable<string> approved,
        DateTimeOffset now)
    {
        // The first resource that has the name: a name is given to one resource only, apart from slots of the same site.
        var mine = new Dictionary<string, ResourceHost>(StringComparer.Ordinal);
        foreach (var r in inventory)
            if (Normalize(r.Host) is { } host) mine.TryAdd(host, r);
        var done = approved.Select(Normalize).OfType<string>().ToHashSet(StringComparer.Ordinal);
        var platform = PlatformHosts.ToHashSet(StringComparer.Ordinal);

        var placed = new Dictionary<string, HostPlacement>(StringComparer.Ordinal);
        foreach (var c in called)
        {
            // An internal address is a number, not a name: it is kept as it is, to be shown apart and never proposed. What is
            // neither a name nor an internal address (a public address, a name with odd characters) is among the most
            // suspicious calls: it is shown too, cleaned, and can never be placed.
            var name = Normalize(c.Host);
            var host = name ?? Address(c.Host) ?? Shown(c.Host);
            if (host is null) continue;
            var calls = c.Calls + (placed.TryGetValue(host, out var seen) ? seen.Calls : 0);
            var isApproved = done.Contains(host);
            placed[host] =
                c.Internal || seen is { Group: Internal } ? new HostPlacement(host, calls, Internal, false, false, isApproved)
                : name is not null && mine.TryGetValue(host, out var r)
                    ? SharedEndings.Any(e => host.EndsWith(e, StringComparison.Ordinal))
                        ? new HostPlacement(host, calls, Platform, true, r.Created is { } made && now - made < NewWithin && made <= now,
                            isApproved, r.Resource, r.Type, r.Group, r.Subscription, r.Created)
                    : AzureEndings.Any(e => host.EndsWith(e, StringComparison.Ordinal))
                        ? new HostPlacement(host, calls, Yours, true, r.Created is { } at && now - at < NewWithin && at <= now,
                            isApproved, r.Resource, r.Type, r.Group, r.Subscription, r.Created)
                        // A name someone chose on the resource: when it was added is not known, so it is never "old enough".
                        : new HostPlacement(host, calls, Named, false, false, isApproved, r.Resource, r.Type, r.Group, r.Subscription, r.Created)
                : name is not null && platform.Contains(host) ? new HostPlacement(host, calls, Platform, true, false, isApproved)
                : new HostPlacement(host, calls, NotPlaced, false, false, isApproved);
        }
        return [.. placed.Values
            .OrderBy(p => p.Group switch { Yours => 0, Platform => 1, Named => 2, NotPlaced => 3, _ => 4 })
            .ThenByDescending(p => p.Calls).ThenBy(p => p.Host, StringComparer.Ordinal)];
    }

    /// <summary>
    /// The host of a value Azure gives: a bare name, or an address such as a key vault's or a storage account's endpoint.
    /// Lower case, no port, no path, no trailing dot. Null when it is not a host name: a pattern, an address in numbers,
    /// anything with a character a DNS name cannot have.
    /// </summary>
    public static string? Normalize(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var text = value.Trim();
        var scheme = text.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0) text = text[(scheme + 3)..];
        var end = text.IndexOfAny(['/', '?', '#']);
        if (end >= 0) text = text[..end];
        if (text.Contains('@')) return null;
        var colon = text.LastIndexOf(':');
        if (colon >= 0)
        {
            if (text.IndexOf(':') != colon || !text[(colon + 1)..].All(char.IsAsciiDigit)) return null;   // an IPv6 address, or not a port
            text = text[..colon];
        }
        text = text.TrimEnd('.').ToLowerInvariant();
        if (text.Length is 0 or > 253 || !text.Contains('.')) return null;
        if (!text.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-')) return null;
        var labels = text.Split('.');
        if (labels.Any(l => l.Length is 0 or > 63 || l[0] == '-' || l[^1] == '-')) return null;
        // Numbers only: an address, not a name. A resource of Azure never has one as its host name.
        if (labels[^1].All(char.IsAsciiDigit)) return null;
        return text;
    }

    private static string? Address(string? value) =>
        System.Net.IPAddress.TryParse(value?.Trim(), out var ip) ? ip.ToString() : null;

    // A called host that is no host name: shown so that a person sees it, with every odd character replaced.
    private static string? Shown(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var text = new string(value.Trim().Select(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_' or ':' ? c : '?').ToArray());
        return text.Length > 100 ? text[..100] : text;
    }

    /// <summary>
    /// The list the setup sends: one resource host a line, tab-separated: host, resource, type, group, subscription,
    /// created (ISO 8601, may be empty). A line that is not such a list is skipped: the file comes from another computer.
    /// </summary>
    public static IReadOnlyList<ResourceHost> ReadInventory(IEnumerable<string> lines)
    {
        var list = new List<ResourceHost>();
        foreach (var line in lines)
        {
            var f = line.Split('\t');
            if (f.Length < 5 || Normalize(f[0]) is not { } host) continue;
            DateTimeOffset? created = f.Length > 5 && DateTimeOffset.TryParse(f[5], CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at) ? at : null;
            list.Add(new ResourceHost(host, Short(f[1]), Short(f[2]), Short(f[3]), Short(f[4]), created));
        }
        return list;
    }

    // Names written by people in Azure: shown, never used. No control characters, not long.
    private static string Short(string text)
    {
        var clean = new string(text.Select(c => char.IsControl(c) ? ' ' : c).ToArray()).Trim();
        return clean.Length > 120 ? clean[..120] : clean;
    }
}
