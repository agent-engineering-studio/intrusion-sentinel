using System.Text.Json;
using IntrusionSentinel.Core.Investigation;

namespace IntrusionSentinel.Core.Perimeter;

/// <summary>
/// What Microsoft's threat intelligence (Microsoft Graph, <c>security/threatIntelligence/hosts/{address}</c>) says of an
/// address, turned into the dossier's own parts: its reputation and who registered its network. Used only in the
/// Azure-only mode, where no other service is asked. Every text read here was written by someone else (a registrant
/// writes their own name): it is cleaned, cut, and the dossier marks it as untrusted like every outside answer.
/// </summary>
public static class MicrosoftIntelligence
{
    public const string Provider = "microsoft-ti";
    public const string Host = "graph.microsoft.com";
    public const string Scope = "https://graph.microsoft.com/.default";
    public const string Permission = "ThreatIntelligence.Read.All";
    public const string RegistrySource = "Microsoft Threat Intelligence (whois)";
    private const int MaxRules = 6;

    public static Uri ReputationAddress(string ip) => new($"https://{Host}/v1.0/security/threatIntelligence/hosts/{Uri.EscapeDataString(ip)}/reputation");

    public static Uri WhoisAddress(string ip) => new($"https://{Host}/v1.0/security/threatIntelligence/hosts/{Uri.EscapeDataString(ip)}/whois");

    /// <summary>Where a person reads more, in Microsoft's own portal. Built here: an address the service sends is never used as a link.</summary>
    public static string Link(string ip) => $"https://ti.defender.microsoft.com/search?query={Uri.EscapeDataString(ip)}";

    /// <summary>
    /// The reputation: Microsoft's class (<c>malicious</c>, <c>suspicious</c>, <c>neutral</c>, <c>unknown</c>) as the
    /// dossier's verdict, its score from 0 to 100, and the names of the rules that matched. "Neutral" is "seen, nothing
    /// against it": it is not "known to be good", so it stays unknown.
    /// </summary>
    public static ReputationEntry Reputation(JsonElement root, string ip)
    {
        if (root.ValueKind != JsonValueKind.Object) return new(Provider, ReputationVerdicts.Error, null, "an answer that is not the documented one", [], null, Link(ip));
        var classification = (Str(root, "classification") ?? "").Trim().ToLowerInvariant();
        var verdict = classification switch
        {
            "malicious" => ReputationVerdicts.Malicious,
            "suspicious" => ReputationVerdicts.Suspicious,
            _ => ReputationVerdicts.Unknown,
        };
        int? score = root.TryGetProperty("score", out var s) && s.ValueKind == JsonValueKind.Number && s.TryGetDouble(out var value) && double.IsFinite(value)
            ? (int)Math.Clamp(Math.Round(value), 0, 100) : null;
        var rules = new List<string>();
        if (root.TryGetProperty("rules", out var list) && list.ValueKind == JsonValueKind.Array)
        {
            foreach (var rule in list.EnumerateArray())
            {
                if (rules.Count >= MaxRules) break;
                if (rule.ValueKind == JsonValueKind.Object && Clean(Str(rule, "name")) is { Length: > 0 } name) rules.Add(name);
            }
        }
        var summary = classification is "malicious" or "suspicious" or "neutral" or "unknown" ? classification : "no class given";
        return new ReputationEntry(Provider, verdict, score, summary, rules.Distinct(StringComparer.OrdinalIgnoreCase).ToList(), null, Link(ip));
    }

    /// <summary>
    /// Who registered the network, and where abuse is reported. Null when the record names neither: the dossier then says
    /// that there is no registration, rather than showing an empty one.
    /// </summary>
    public static RegistryInfo? Whois(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object) return null;
        var registrant = Contact(root, "registrant");
        var registrar = Contact(root, "registrar");
        var abuse = Contact(root, "abuse");
        var name = Clean(registrant.Organization ?? registrant.Name);
        // Only the address the record gives for abuse: the registrant's own would let who registered a network choose
        // where a report about it is sent.
        var emails = new[] { abuse.Email }.Select(Clean).OfType<string>()
            .Where(OutsideAnswers.IsOneAddress).Distinct(StringComparer.OrdinalIgnoreCase).Take(3).ToList();
        if (name is null && emails.Count == 0) return null;
        return new RegistryInfo(null, name, null, Country(registrant.Country ?? abuse.Country),
            Clean(registrar.Organization is { } r ? $"registered through {r}" : null), emails, RegistrySource);
    }

    // A country is kept only as its two-letter code: anything longer is text that the registrant wrote.
    private static string? Country(string? text) =>
        text?.Trim() is { Length: 2 } code && code.All(char.IsAsciiLetter) ? code.ToUpperInvariant() : null;

    // Invisible characters out (a name can hide text that reads the other way), then the dossier's own cleaning.
    private static string? Clean(string? text) => OutsideAnswers.Clean(Parsing.UntrustedText.Clean(text, 200));

    private static (string? Organization, string? Name, string? Email, string? Country) Contact(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var contact) || contact.ValueKind != JsonValueKind.Object) return default;
        var country = contact.TryGetProperty("address", out var address) && address.ValueKind == JsonValueKind.Object ? Str(address, "countryOrRegion") : null;
        return (Str(contact, "organization"), Str(contact, "name"), Str(contact, "email"), country);
    }

    private static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { Length: > 0 } text ? text : null;
}
