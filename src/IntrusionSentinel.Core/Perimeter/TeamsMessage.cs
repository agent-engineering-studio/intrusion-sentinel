using System.Text.Json.Nodes;

namespace IntrusionSentinel.Core.Perimeter;

/// <summary>
/// An alert as a Microsoft Teams message, for a workflow made with the Teams Workflows app ("Send webhook alerts to a
/// channel"). The text is carried as runs of plain text, one block a line: a text block would read Markdown, so a host
/// name or a path taken from a log could become a link, an image or bold text. A run is shown as it is. The card has no
/// action and no mention. Pure: it builds the JSON and checks an address, it sends nothing.
/// </summary>
public static class TeamsMessage
{
    /// <summary>The most characters of an alert that are sent. Past it the text is cut and ends with "…".</summary>
    public const int MaxCharacters = 6000;

    /// <summary>The most lines that are sent.</summary>
    public const int MaxLines = 80;

    /// <summary>
    /// The endings of the hosts of a Teams workflow address. Each starts with a dot, so "evillogic.azure.com" does not
    /// match. The second was seen on a real workflow; the first is not confirmed: see specs/004-azure-only-mode/research.md.
    /// </summary>
    public static readonly IReadOnlyList<string> HostEndings = [".logic.azure.com", ".api.powerplatform.com"];

    /// <summary>
    /// Whether <paramref name="value"/> is the address of a Teams workflow: https, a name that ends as Microsoft's
    /// workflow hosts do, the default port, no credentials. The reason never repeats the address, which is a secret.
    /// </summary>
    public static bool IsWorkflowAddress(string? value, out string reason)
    {
        reason = "";
        if (string.IsNullOrWhiteSpace(value)) { reason = "no address"; return false; }
        if (!Uri.TryCreate(value.Trim(), UriKind.Absolute, out var uri)) { reason = "not an address"; return false; }
        if (uri.Scheme != Uri.UriSchemeHttps) { reason = "the address must start with https://"; return false; }
        if (uri.UserInfo.Length > 0) { reason = "the address must not hold a user name or a password"; return false; }
        if (!uri.IsDefaultPort) { reason = "the address must use the default port"; return false; }
        if (uri.HostNameType != UriHostNameType.Dns || !HostEndings.Any(e => uri.Host.EndsWith(e, StringComparison.OrdinalIgnoreCase)))
        {
            reason = "the address is not one of a Microsoft Teams workflow (its host must end with " + string.Join(" or ", HostEndings) + ")";
            return false;
        }
        if (uri.AbsolutePath.Length <= 1) { reason = "the address has no path: copy the whole address the workflow gives"; return false; }
        return true;
    }

    /// <summary>The JSON to post: one message with one Adaptive Card of text runs.</summary>
    public static string Card(string text)
    {
        var body = new JsonArray();
        foreach (var line in Lines(text))
            body.Add(new JsonObject
            {
                ["type"] = "RichTextBlock",
                ["inlines"] = new JsonArray(new JsonObject { ["type"] = "TextRun", ["text"] = line }),
            });
        return new JsonObject
        {
            ["type"] = "message",
            ["attachments"] = new JsonArray(new JsonObject
            {
                ["contentType"] = "application/vnd.microsoft.card.adaptive",
                ["content"] = new JsonObject
                {
                    ["$schema"] = "http://adaptivecards.io/schemas/adaptive-card.json",
                    ["type"] = "AdaptiveCard",
                    ["version"] = "1.4",
                    ["body"] = body,
                },
            }),
        }.ToJsonString();
    }

    // The first lines within both limits. An empty line becomes a space: a run cannot be empty.
    private static List<string> Lines(string text)
    {
        var lines = new List<string>();
        var left = MaxCharacters;
        var cut = false;
        foreach (var raw in (text ?? "").Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
        {
            if (lines.Count >= MaxLines || left <= 0) { cut = true; break; }
            var line = raw;
            if (line.Length > left) { line = line[..left]; cut = true; }
            // Never half of a character made of two (an emoji): the JSON would not be valid text.
            if (cut && line.Length > 0 && char.IsHighSurrogate(line[^1])) line = line[..^1];
            left -= line.Length;
            lines.Add(line.Length == 0 ? " " : line);
            if (cut) break;
        }
        if (cut) lines.Add("…");
        if (lines.Count == 0) lines.Add(" ");
        return lines;
    }

    /// <summary>
    /// The text without the workflow's address: the whole address, its host, its path and the value of its signature
    /// become ***. An error message of the HTTP stack may hold any of them.
    /// </summary>
    public static string Scrub(string text, string? address)
    {
        if (string.IsNullOrWhiteSpace(address) || string.IsNullOrEmpty(text)) return text;
        var scrubbed = text.Replace(address.Trim(), "***", StringComparison.Ordinal);
        if (!Uri.TryCreate(address.Trim(), UriKind.Absolute, out var uri)) return scrubbed;
        foreach (var part in new[] { uri.PathAndQuery, uri.AbsolutePath, uri.Query.TrimStart('?'), uri.Authority, uri.Host })
            if (part.Length > 1) scrubbed = scrubbed.Replace(part, "***", StringComparison.OrdinalIgnoreCase);
        foreach (var pair in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=');
            if (eq <= 0 || eq == pair.Length - 1) continue;
            var value = pair[(eq + 1)..];
            if (value.Length < 8) continue;
            scrubbed = scrubbed.Replace(value, "***", StringComparison.Ordinal)
                               .Replace(Uri.UnescapeDataString(value), "***", StringComparison.Ordinal);
        }
        return scrubbed;
    }
}
