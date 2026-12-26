namespace IntrusionSentinel.Core.Parsing;

/// <summary>
/// The customer's decoy web paths (<c>Logs:DecoyPaths</c>): paths no page links and no visitor knows, so a request for
/// one is someone looking for a way in. Matched whole, never as a prefix, without the query and the final slash. A path
/// that would match ordinary visitors (<c>/</c>) or nothing at all is refused.
/// </summary>
public sealed class DecoyPaths
{
    public static readonly DecoyPaths None = new([]);

    private readonly HashSet<string> _paths;

    private DecoyPaths(HashSet<string> paths) => _paths = paths;

    public bool IsEmpty => _paths.Count == 0;

    public static DecoyPaths Parse(IEnumerable<string> paths) =>
        new(paths.Select(p => p.Trim()).Where(IsValid).Select(Normal).ToHashSet(StringComparer.Ordinal));

    /// <summary>An absolute path with something in it, and neither a query nor a space.</summary>
    public static bool IsValid(string path) =>
        path.StartsWith('/') && path.Any(char.IsAsciiLetterOrDigit) && !path.Any(c => c is '?' or '#' || char.IsWhiteSpace(c) || char.IsControl(c));

    /// <summary>Whether the request target (as nginx logged it) asks for one of them.</summary>
    public bool Contains(string target)
    {
        if (IsEmpty) return false;
        var end = target.IndexOfAny(['?', '#']);
        return _paths.Contains(Normal(UntrustedText.Decode(end < 0 ? target : target[..end])));
    }

    private static string Normal(string path) => path.TrimEnd('/');
}
