using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace IntrusionSentinel.Core.Trials;

/// <summary>An application that may be tested from the lab (<c>Trials:Targets</c>): its exact host name, whether it is the
/// production one, and the name of the watch of Azure that reads its workspace (empty: the default one).</summary>
public sealed record TrialTarget(string Host, bool Production, string Watch);

/// <summary>What an administrator asks on the page.</summary>
public sealed record TrialPermitRequest(string? Host, int Minutes, string? AuthorisationKeptAt, DateTimeOffset? WindowFrom, DateTimeOffset? WindowUntil);

/// <summary>
/// A permit for trials against one application, for a limited time. <see cref="Id"/> is the SHA-256 of the code the person
/// was shown once: the code itself is kept nowhere. <see cref="ObjectId"/> and <see cref="Name"/> are the operator as
/// Microsoft Entra ID gave them.
/// </summary>
public sealed record TrialPermit(string Id, string ObjectId, string Name, string Host, bool Production, string Watch,
    DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt, string AuthorisationKeptAt, DateTimeOffset? WindowFrom, DateTimeOffset? WindowUntil,
    bool Revoked = false, DateTimeOffset? LastCheckAt = null, string? LastCheckFrom = null);

/// <summary>
/// The rules of a permit (specification 010): who may have one is decided by the caller, which asks Azure; here are which
/// host, how long, and when a permit holds. Pure: no file, no clock of its own, no call.
/// </summary>
public static partial class TrialPermits
{
    public const int MaxMinutes = 60;
    public const int MaxMinutesProduction = 30;
    /// <summary>The longest window a person may declare for production.</summary>
    public static readonly TimeSpan MaxWindow = TimeSpan.FromHours(4);
    public const int MaxKept = 50;
    public const int MaxTargets = 20;
    public const int MaxAuthorisationLength = 200;

    public const string Expired = "expired";
    public const string Revoked = "revoked";
    public const string NotAdministrator = "not-administrator";
    public const string NotATarget = "not-a-target";
    public const string OutsideWindow = "outside-window";
    public const string Unknown = "unknown";

    [GeneratedRegex(@"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?){1,8}$")]
    private static partial Regex HostRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]
    private static partial Regex WatchRegex();

    /// <summary>The configured targets that are usable: an exact host name with a dot (never an address, a wildcard or a
    /// name with a port), in lower case, each once. A wrong entry is left out: it never becomes a wider one.</summary>
    public static IReadOnlyList<TrialTarget> Targets(IEnumerable<TrialTarget?>? configured)
    {
        var kept = new List<TrialTarget>();
        foreach (var target in configured ?? [])
        {
            if (target?.Host is not { } raw) continue;
            var host = raw.Trim().ToLowerInvariant();
            var watch = (target.Watch ?? "").Trim();
            if (host.Length > 253 || !HostRegex().IsMatch(host) || char.IsDigit(host[^1])) continue;
            if (watch.Length > 0 && !WatchRegex().IsMatch(watch)) continue;
            if (kept.Any(t => t.Host == host)) continue;
            kept.Add(new TrialTarget(host, target.Production, watch));
            if (kept.Count == MaxTargets) break;
        }
        return kept;
    }

    public static TrialTarget? Find(IReadOnlyList<TrialTarget> targets, string? host) =>
        host is null ? null : targets.FirstOrDefault(t => string.Equals(t.Host, host.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>A new code: 128 random bits. Shown once to the person, never written.</summary>
    public static string NewCode() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));

    /// <summary>What is kept of a code.</summary>
    public static string IdOf(string code) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(code)));

    /// <summary>A text a person typed, for a file and a log: one line of printable characters, cut.</summary>
    public static string Clean(string? text, int most = MaxAuthorisationLength)
    {
        var plain = new string([.. (text ?? "").Trim().Select(c => char.IsControl(c) || c is '<' or '>' or '"' or '\'' or '`' or '\\' ? ' ' : c)]);
        return plain.Length > most ? plain[..most] : plain;
    }

    /// <summary>The permit a request gives, or why it gives none. The caller has already asked Azure whether the person
    /// is an administrator.</summary>
    public static (TrialPermit? Permit, string? Error) Issue(TrialPermitRequest request, string code, string objectId, string name,
        IReadOnlyList<TrialTarget> targets, DateTimeOffset now)
    {
        if (Find(targets, request.Host) is not { } target) return (null, "this host is not one of the applications that may be tested");
        var most = target.Production ? MaxMinutesProduction : MaxMinutes;
        if (request.Minutes < 1 || request.Minutes > most) return (null, $"a permit lasts from 1 to {most} minutes here");
        var kept = Clean(request.AuthorisationKeptAt);
        if (kept.Length < 3) return (null, "say where the written authorisation is kept");
        var expires = now.AddMinutes(request.Minutes);
        DateTimeOffset? from = null, until = null;
        if (target.Production)
        {
            if (request.WindowFrom is not { } f || request.WindowUntil is not { } u) return (null, "production needs the window that was agreed: from and until");
            if (u <= f || u - f > MaxWindow) return (null, $"a window lasts at most {MaxWindow.TotalHours:0} hours");
            if (now < f || now >= u) return (null, "now is outside the window");
            (from, until) = (f, u);
            if (u < expires) expires = u;
        }
        return (new TrialPermit(IdOf(code), objectId, Clean(name, 120), target.Host, target.Production, target.Watch, now, expires, kept, from, until), null);
    }

    /// <summary>Why a permit does not hold now, or null when it holds: not revoked, not expired, inside its window, its
    /// host still a target of the same kind, and its operator an administrator now.</summary>
    public static string? WhyNot(TrialPermit permit, IReadOnlyList<TrialTarget> targets, bool administrator, DateTimeOffset now)
    {
        if (permit.Revoked) return Revoked;
        if (now >= permit.ExpiresAt || now < permit.IssuedAt) return Expired;
        if (permit.Production && (permit.WindowFrom is not { } from || permit.WindowUntil is not { } until || now < from || now >= until)) return OutsideWindow;
        if (Find(targets, permit.Host) is not { } target || target.Production != permit.Production) return NotATarget;
        return administrator ? null : NotAdministrator;
    }

    /// <summary>The permit that is live for a host now, if one is: not withdrawn and not expired. One at a time for an
    /// application, so that two people do not send to it together, each inside their own limit.</summary>
    public static TrialPermit? Live(IEnumerable<TrialPermit> permits, string host, DateTimeOffset now) =>
        permits.FirstOrDefault(p => !p.Revoked && now < p.ExpiresAt && string.Equals(p.Host, host, StringComparison.OrdinalIgnoreCase));

    /// <summary>The permits to keep after one more: the newest <see cref="MaxKept"/>.</summary>
    public static IReadOnlyList<TrialPermit> Keep(IEnumerable<TrialPermit> permits, TrialPermit added) =>
        [.. permits.Where(p => p.Id != added.Id).Append(added).OrderByDescending(p => p.IssuedAt).Take(MaxKept).OrderBy(p => p.IssuedAt)];

    /// <summary>The permit of a code, compared in a time that does not depend on how much of the code is right.</summary>
    public static TrialPermit? ByCode(IEnumerable<TrialPermit> permits, string? code)
    {
        var id = Encoding.ASCII.GetBytes(IdOf(code ?? ""));
        TrialPermit? found = null;
        foreach (var permit in permits)
        {
            var kept = Encoding.ASCII.GetBytes(permit.Id);
            if (kept.Length == id.Length && CryptographicOperations.FixedTimeEquals(id, kept)) found = permit;
        }
        return found;
    }
}
