using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using IntrusionSentinel.Core.Analysis;

namespace IntrusionSentinel.Core.Actions;

/// <summary>Who decided a ban: CrowdSec by itself, an agent alone, or a person (also when it is not certain).</summary>
public enum BanOwner { Automatic, Agent, Person }

/// <summary>
/// A ban in force in CrowdSec. <c>Id</c> is CrowdSec's own; <c>Value</c> the address or the network; <c>ActionId</c> the
/// action's id the executor writes at the end of the reason, null when there is none (a ban put by hand).
/// </summary>
public sealed record ActiveBan(long Id, string Value, string Origin, string? ActionId, DateTimeOffset EndsAt)
{
    public bool IsNetwork => Value.Contains('/');
}

public enum UnblockOutcome { Apply, Wait, Refuse }

public sealed record UnblockVerdict(UnblockOutcome Outcome, string Reason);

/// <summary>
/// Who decides an unblock, pure: a ban a person decided is lifted only by a person. The root executor judges on the bans
/// CrowdSec has now and on its own record; the web service, which cannot ask CrowdSec, on the bans the actions put.
/// </summary>
public static class ActiveBans
{
    public const string PersonDecides = "a ban a person decided covers this address: a person decides";
    public const string Unreadable = "the active bans could not be read: a person decides";
    public const string None = "no ban put by an action is active on this address";
    public const string OnlyByHand = None + ": the one in force was put by hand, only a person lifts it on the server";

    /// <summary>The executor records the end of a ban just before CrowdSec counts it: how far apart the two may be.</summary>
    private static readonly TimeSpan SameEnd = TimeSpan.FromMinutes(2);
    private static readonly Regex TrailingId = new(@"(?:^|\s)(act-[0-9a-f]{12})\z", RegexOptions.CultureInvariant);
    private static readonly Regex GoDuration = new(@"\A-?(?:(\d{1,9})h)?(?:(\d{1,9})m(?!s))?(?:(\d{1,9}(?:\.\d+)?)s)?(?:(\d{1,9}(?:\.\d+)?)ms)?\z", RegexOptions.CultureInvariant);

    /// <summary>
    /// The bans still in force in the JSON of <c>cscli alerts list</c>, or null when it is not what is expected: then
    /// nobody knows which bans there are, and a person decides.
    /// </summary>
    public static IReadOnlyList<ActiveBan>? Parse(string json, DateTimeOffset now)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return null;
            var bans = new List<ActiveBan>();
            foreach (var alert in doc.RootElement.EnumerateArray())
            {
                if (alert.ValueKind != JsonValueKind.Object || !alert.TryGetProperty("decisions", out var decisions)) return null;
                if (decisions.ValueKind == JsonValueKind.Null) continue;
                foreach (var d in decisions.EnumerateArray())
                {
                    var value = d.GetProperty("value").GetString();
                    if (!IsAddressOrNetwork(value) || Duration(d.GetProperty("duration").GetString()) is not { } left) return null;
                    if (left <= TimeSpan.Zero) continue;
                    bans.Add(new ActiveBan(d.GetProperty("id").GetInt64(), value!, d.GetProperty("origin").GetString() ?? "",
                        ActionIdOf(d.GetProperty("scenario").GetString() ?? ""), now + left));
                }
            }
            return bans;
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or FormatException or OverflowException)
        {
            return null;
        }
    }

    /// <summary>
    /// The bans that cover this address (for a network, its first address). CrowdSec answers with whole alerts, and the
    /// alert of an imported list holds the bans of every address in it.
    /// </summary>
    public static IReadOnlyList<ActiveBan> Covering(IReadOnlyList<ActiveBan> bans, string target) =>
        IPAddress.TryParse(target.Split('/')[0], out var at) ? [.. bans.Where(b => Holds(b.Value, at.GetAddressBytes()))] : [];

    /// <summary>By the bits, not with IPNetwork: a person may ban 203.0.113.9/24, which IPNetwork refuses.</summary>
    private static bool Holds(string value, byte[] at)
    {
        if (!TryBits(value, out var banned, out var prefix) || banned.Length != at.Length) return false;
        for (var i = 0; i < prefix; i++)
            if (((banned[i / 8] ^ at[i / 8]) & (0x80 >> (i % 8))) != 0) return false;
        return true;
    }

    private static bool TryBits(string value, out byte[] address, out int prefix)
    {
        (address, prefix) = ([], 0);
        var parts = value.Split('/');
        if (parts.Length > 2 || !IPAddress.TryParse(parts[0], out var ip)) return false;
        address = ip.GetAddressBytes();
        prefix = address.Length * 8;
        return parts.Length == 1
            || (int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var p) && p <= prefix && (prefix = p) >= 0);
    }

    /// <summary>A duration as CrowdSec writes it (<c>167h59m59s</c>, <c>-2s</c>), or null.</summary>
    public static TimeSpan? Duration(string? text)
    {
        if (string.IsNullOrEmpty(text) || GoDuration.Match(text) is not { Success: true } m || m.Groups.Values.Skip(1).All(g => !g.Success)) return null;
        double Part(int i) => m.Groups[i].Success ? double.Parse(m.Groups[i].Value, CultureInfo.InvariantCulture) : 0;
        var seconds = Part(1) * 3600 + Part(2) * 60 + Part(3) + Part(4) / 1000;
        return seconds > TimeSpan.FromDays(36500).TotalSeconds ? null : TimeSpan.FromSeconds(text[0] == '-' ? -seconds : seconds);
    }

    public static string? ActionIdOf(string reason) => TrailingId.Match(reason) is { Success: true } m ? m.Groups[1].Value : null;

    /// <summary>
    /// True when the executor's record says an agent put this ban alone and it is still in force: applied by an agent,
    /// never approved by a person, nothing after.
    /// </summary>
    public static bool AgentPutIt(string actionId, IReadOnlyList<ActionEvent> record)
    {
        var events = record.Where(e => e.Id == actionId).ToList();
        return events.Count > 0 && events[^1] is { Status: ActionStatuses.Applied, ExpiresAt: not null } applied
            && applied.By.StartsWith("agent ", StringComparison.Ordinal) && events.All(e => e.Status != ActionStatuses.Approved);
    }

    /// <summary>
    /// Who decided a ban. The id in its reason is free text, so it counts only when the record confirms it and the ban
    /// ends when the record says; every doubt makes it a person's.
    /// </summary>
    public static BanOwner Owner(ActiveBan ban, IReadOnlyList<ActionEvent> record)
    {
        if (ban.Origin is "crowdsec" or "CAPI" or "lists") return BanOwner.Automatic;
        if (ban.Origin != "cscli" || ban.IsNetwork || ban.ActionId is not { } id || !AgentPutIt(id, record)) return BanOwner.Person;
        return PutBy(ban, id, record) ? BanOwner.Agent : BanOwner.Person;
    }

    /// <summary>True for the ban this action put: its id in the reason, and the end the executor recorded.</summary>
    public static bool PutBy(ActiveBan ban, string actionId, IReadOnlyList<ActionEvent> record) =>
        ban.ActionId == actionId && ban.Origin == "cscli"
        && record.LastOrDefault(e => e.Id == actionId && e.Status == ActionStatuses.Applied)?.ExpiresAt is { } end
        && (end - ban.EndsAt).Duration() <= SameEnd;

    /// <summary>What the executor does with an agent's unblock. <paramref name="bans"/> null: they could not be read.</summary>
    public static UnblockVerdict Decide(IReadOnlyList<ActiveBan>? bans, IReadOnlyList<ActionEvent> record)
    {
        if (bans is null) return new(UnblockOutcome.Wait, Unreadable);
        var decided = bans.Where(b => Owner(b, record) != BanOwner.Automatic).ToList();
        if (decided.All(b => b.ActionId is null)) return new(UnblockOutcome.Refuse, decided.Count > 0 ? OnlyByHand : None);
        return decided.Any(b => Owner(b, record) == BanOwner.Person)
            ? new(UnblockOutcome.Wait, PersonDecides)
            : new(UnblockOutcome.Apply, "");
    }

    /// <summary>
    /// Who decided the bans that actions put on this address or on a network that holds it: a person if at least one is a
    /// person's, null when there is none. For the web service: a ban put by hand is found by the executor.
    /// </summary>
    public static BanOwner? OwnerByActions(IEnumerable<ActionView> actions, string address)
    {
        if (!TrustedNetworks.TryParseEntry(address, out var at)) return null;
        BanOwner? owner = null;
        foreach (var v in actions)
        {
            if (!ActionIds.IsBlock(v.Action) || v.Status != ActionStatuses.Applied) continue;
            var value = v.Action == ActionIds.BlockNetwork ? v.Network ?? v.Target : v.Target;
            if (!TrustedNetworks.TryParseEntry(value, out var banned) || banned.BaseAddress.AddressFamily != at.BaseAddress.AddressFamily
                || !banned.Contains(at.BaseAddress)) continue;
            if (v.Action == ActionIds.BlockNetwork || v.DecidedBy != ActionDeciders.Agent || v.ApprovedBy is not null) return BanOwner.Person;
            owner = BanOwner.Agent;
        }
        return owner;
    }

    private static bool IsAddressOrNetwork(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Any(c => !char.IsAsciiHexDigit(c) && c is not ('.' or ':' or '/'))) return false;
        return TryBits(value, out _, out _);
    }
}
