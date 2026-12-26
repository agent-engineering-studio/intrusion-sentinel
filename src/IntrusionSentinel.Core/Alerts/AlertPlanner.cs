using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using IntrusionSentinel.Core.Analysis;
using IntrusionSentinel.Core.Guard;
using IntrusionSentinel.Core.Models;
using IntrusionSentinel.Core.Parsing;
using IntrusionSentinel.Core.Queries;

namespace IntrusionSentinel.Core.Alerts;

/// <summary>
/// What has already been said, kept between runs (and restarts): when each dangerous address was last announced, whether
/// the COMPROMISED badge was on, which incident findings were announced, when each sign on the host was
/// (<see cref="Host"/>) or was first seen while it must last a little to count (<see cref="Waiting"/>), when the last
/// messages under the hourly cap left and how many were held back by it. Plain data, serialised as JSON.
/// </summary>
public sealed class AlertState
{
    public Dictionary<string, DateTimeOffset> Dangerous { get; set; } = new(StringComparer.Ordinal);
    public bool Compromised { get; set; }
    public List<string> Incidents { get; set; } = [];
    public Dictionary<string, DateTimeOffset> Host { get; set; } = new(StringComparer.Ordinal);
    public Dictionary<string, DateTimeOffset> Waiting { get; set; } = new(StringComparer.Ordinal);
    public List<DateTimeOffset> Sent { get; set; } = [];
    public int Suppressed { get; set; }
}

public enum AlertKind { Compromised, Incident, Host, Dangerous, More, Test }

/// <summary>
/// One message to send: <c>Key</c> is the address or the finding id it is about (<c>Keys</c>: all the signs one
/// <see cref="AlertKind.Host"/> message lists). <c>Urgent</c>: someone is inside, or the host shows it. It never waits for
/// the hourly cap, so nobody can hide a break-in by filling the hour with attacks.
/// </summary>
public sealed record AlertMessage(AlertKind Kind, string Key, string Text, bool Urgent = false, IReadOnlyList<string>? Keys = null);

/// <summary>What the picture of the period says now, besides the messages: used to forget what is over.</summary>
public sealed record AlertSnapshot(IReadOnlyList<AlertMessage> Messages, bool Compromised, IReadOnlySet<string> Incidents,
    IReadOnlySet<string> Host);

/// <summary>
/// Decides which alerts the last 24 hours call for, given what was already said: a dangerous address not announced in
/// the last 24 hours, the COMPROMISED badge turning on (a dangerous address active inside the host, or the host calling
/// a malware controller: the page's own rule), an <c>incident-*</c> posture finding not announced yet, a sign on the host
/// itself that no address explains (<see cref="HostFindings"/>, a guardian that stopped, a critical Falco alert with no
/// known origin, a decoy file read by anyone). The urgent ones come first. Messages are
/// short plain text in Italian or English, with nothing taken from the logs but the address, its place and the host's
/// name, cleaned (<see cref="UntrustedText.Clean"/>): never a path, an account or a command an attacker wrote. Pure.
/// </summary>
public static class AlertPlanner
{
    public static readonly TimeSpan DedupeWindow = TimeSpan.FromHours(24);
    public static readonly TimeSpan CapWindow = TimeSpan.FromHours(1);

    /// <summary>How long a guardian must stay stopped before it is said: an update restarts it in seconds.</summary>
    public static readonly TimeSpan StoppedFor = TimeSpan.FromMinutes(3);

    /// <summary>The least time between two messages on the same finding whose evidence changed (another key, another
    /// job): the second one waits, it is not lost.</summary>
    public static readonly TimeSpan SameFindingWindow = TimeSpan.FromHours(1);

    public const string GuardianStopped = "guardian-stopped-";
    private const string HostAlertKey = "host-alert-";

    /// <summary>The posture findings that are said as signs on the host: what an intruder leaves, and the audit going
    /// quiet. True: the evidence names what changed, so other evidence is another message (a second key added while the
    /// first is still to be looked at). False: it carries a time or a process id, and only the finding counts.</summary>
    public static readonly IReadOnlyDictionary<string, bool> HostFindings = new Dictionary<string, bool>(StringComparer.Ordinal)
    {
        ["audit-uid0-account"] = true, ["audit-empty-password"] = true, ["audit-new-account"] = true, ["audit-new-sudo"] = true,
        ["audit-new-ssh-key"] = true, ["audit-ld-preload"] = true, ["audit-persistence-new"] = true,
        ["audit-persistence-changed"] = true, ["audit-suspicious-process"] = false, ["audit-stale"] = false,
    };

    // Someone got in, or the host is already theirs: these addresses are said one by one, whatever the cap.
    private static readonly HashSet<string> GotIn = ["c2", "host-activity", "login-after-failures", "login-unexpected-country"];

    public static AlertSnapshot Plan(SummaryResult summary, IReadOnlyList<PostureFinding> findings, AlertState state, DateTimeOffset now,
        string language, string? pageUrl, IReadOnlyList<HostAlert>? hostAlerts = null)
    {
        var t = AlertTexts.For(language);
        var host = Clean(summary.Host, 60);
        var messages = new List<AlertMessage>();
        var dangerous = summary.TopAttackers.Where(r => r.Level == ThreatLevels.Dangerous).OrderByDescending(r => r.LastSeen).ToList();

        // COMPROMISED: the same rule as the page's badge.
        var inside = dangerous.Where(IsInside).ToList();
        if (inside.Count > 0 && !state.Compromised)
        {
            var c2 = inside.Any(r => Codes(r).Contains("c2") || r.AttackTypes.Contains(nameof(AttackType.CommandAndControl)));
            var activity = inside.Any(r => Codes(r).Contains("host-activity"));
            var what = string.Join(", ", new[] { c2 ? t.WhatC2 : null, activity ? t.WhatHost : null }.OfType<string>());
            var who = string.Join(", ", inside.Take(3).Select(r => Address(r, t)));
            messages.Add(new(AlertKind.Compromised, "compromised",
                Compose(t.CompromisedTitle, host, [string.Format(CultureInfo.InvariantCulture, t.CompromisedBody, what, who), Time(inside[0].LastSeen, t)], t, pageUrl), Urgent: true));
        }

        // Incidents: someone is or was inside, one message per way in.
        var incidents = findings.Where(f => f.Id.StartsWith("incident-", StringComparison.Ordinal)).ToList();
        foreach (var f in incidents.Where(f => !state.Incidents.Contains(f.Id)))
        {
            var title = t.Incidents.GetValueOrDefault(f.Id) ?? string.Format(CultureInfo.InvariantCulture, t.IncidentOther, Clean(f.Id, 60));
            // The finding's evidence is in English and names places from the logs: left out, the page has it.
            messages.Add(new(AlertKind.Incident, f.Id, Compose(t.IncidentTitle, host, [title], t, pageUrl), Urgent: true));
        }

        // Signs on the host itself, with no address to put in the attackers' list: one message for all the new ones.
        var signs = HostSigns(findings, hostAlerts ?? summary.HostAlerts, state, now, t);
        var fresh = signs.Where(s => s.New).ToList();
        if (fresh.Count > 0)
            messages.Add(new(AlertKind.Host, "host", Compose(t.HostTitle, host, fresh.Select(s => "- " + s.Text).Distinct(), t, pageUrl),
                Urgent: true, Keys: fresh.Select(s => s.Key).ToList()));

        // Dangerous addresses not announced in the last 24 hours.
        foreach (var r in dangerous)
        {
            if (state.Dangerous.TryGetValue(r.Ip, out var at) && now - at < DedupeWindow) continue;
            var why = string.Join("; ", Codes(r).Select(c => t.Explanations.GetValueOrDefault(c, t.Explanations["other"])).Distinct());
            messages.Add(new(AlertKind.Dangerous, r.Ip, Compose(t.DangerousTitle, host,
                [string.Format(CultureInfo.InvariantCulture, t.DangerousBody, Address(r, t)), $"{t.Why}: {why}", Time(r.LastSeen, t)], t, pageUrl), Urgent: Codes(r).Any(GotIn.Contains)));
        }

        // Urgent first (OrderBy keeps the order within each half): a run that stops at the cap has said them.
        return new AlertSnapshot(messages.OrderBy(m => !m.Urgent).ToList(), inside.Count > 0,
            incidents.Select(f => f.Id).ToHashSet(StringComparer.Ordinal), signs.Select(s => s.Key).ToHashSet(StringComparer.Ordinal));
    }

    private sealed record HostSign(string Key, string Text, bool New);

    // What the host shows now. New: never said, and (a finding) not said with other evidence within the hour, or
    // (a guardian) stopped for long enough, or (a Falco alert) of a kind not said in the last 24 hours.
    private static List<HostSign> HostSigns(IReadOnlyList<PostureFinding> findings, IReadOnlyList<HostAlert> alerts, AlertState state,
        DateTimeOffset now, AlertTexts t)
    {
        var signs = new List<HostSign>();
        foreach (var f in findings)
        {
            if (f.Id.StartsWith(GuardianStopped, StringComparison.Ordinal))
            {
                var lasted = state.Waiting.TryGetValue(f.Id, out var since) && now - since >= StoppedFor;
                signs.Add(new(f.Id, string.Format(CultureInfo.InvariantCulture, t.GuardianStopped, Clean(f.Id[GuardianStopped.Length..], 40)),
                    lasted && !state.Host.ContainsKey(f.Id)));
            }
            else if (HostFindings.TryGetValue(f.Id, out var byEvidence))
            {
                var key = byEvidence ? $"{f.Id}#{Fingerprint(f.Evidence)}" : f.Id;
                var justSaid = state.Host.Any(kv => kv.Key.Split('#')[0] == f.Id && now - kv.Value < SameFindingWindow);
                signs.Add(new(key, t.HostFindings[f.Id], !justSaid && !state.Host.ContainsKey(key)));
            }
        }
        // A decoy read is said also when its address is known: an administrator's (a stolen account) is in no attacker's row, and
        // one already announced would hide it.
        foreach (var kind in alerts.Where(a => (a.Ip is null || a.AttackType == nameof(AttackType.DecoyAccess)) && a.Severity == nameof(Severity.Critical) && !a.Maintenance).GroupBy(a => a.AttackType))
        {
            var key = HostAlertKey + kind.Key;
            var last = kind.Max(a => a.Time);
            var said = state.Host.TryGetValue(key, out var at) && (now - at < DedupeWindow || last <= at);
            signs.Add(new(key, $"{t.HostAlerts.GetValueOrDefault(kind.Key, t.HostAlertOther)} ({Time(last, t)})", !said));
        }
        return signs;
    }

    // The evidence can quote names an intruder chose: only its hash is kept, and never sent.
    private static string Fingerprint(string evidence) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(evidence)))[..16];

    /// <summary>Records a message that left.</summary>
    public static void Sent(AlertState state, AlertMessage message, DateTimeOffset now)
    {
        Held(state, message, now);
        if (!message.Urgent) state.Sent.Add(now); // the cap counts only what it limits
    }

    /// <summary>Records a message held back by the hourly cap (never an urgent one) as said: it is counted in the next "… and N more".</summary>
    public static void Held(AlertState state, AlertMessage message, DateTimeOffset now)
    {
        switch (message.Kind)
        {
            case AlertKind.Compromised: state.Compromised = true; break;
            case AlertKind.Incident: if (!state.Incidents.Contains(message.Key)) state.Incidents.Add(message.Key); break;
            case AlertKind.Host: foreach (var key in message.Keys ?? [message.Key]) state.Host[key] = now; break;
            case AlertKind.Dangerous: state.Dangerous[message.Key] = now; break;
        }
    }

    /// <summary>After a run: forgets what is over, so it is announced again if it comes back, and what is too old to matter.</summary>
    public static void Settle(AlertState state, AlertSnapshot snapshot, DateTimeOffset now)
    {
        if (!snapshot.Compromised) state.Compromised = false;
        state.Incidents.RemoveAll(id => !snapshot.Incidents.Contains(id));
        foreach (var ip in state.Dangerous.Where(kv => now - kv.Value > 2 * DedupeWindow).Select(kv => kv.Key).ToList()) state.Dangerous.Remove(ip);
        // A sign that is over is kept for a day: one that comes and goes is not said each time.
        foreach (var key in state.Host.Where(kv => !snapshot.Host.Contains(kv.Key) && now - kv.Value >= DedupeWindow).Select(kv => kv.Key).ToList())
            state.Host.Remove(key);
        foreach (var key in state.Waiting.Keys.Where(k => !snapshot.Host.Contains(k)).ToList()) state.Waiting.Remove(key);
        foreach (var key in snapshot.Host.Where(k => k.StartsWith(GuardianStopped, StringComparison.Ordinal))) state.Waiting.TryAdd(key, now);
        state.Sent.RemoveAll(at => now - at >= CapWindow || at > now);
    }

    /// <summary>The "… and N more" message for the messages the hourly cap held back.</summary>
    public static AlertMessage More(int count, string language, string? host, string? pageUrl)
    {
        var t = AlertTexts.For(language);
        return new(AlertKind.More, "more", Compose(t.MoreTitle, Clean(host, 60), [string.Format(CultureInfo.InvariantCulture, t.MoreBody, count)], t, pageUrl));
    }

    /// <summary>The test message of <c>xrc-alerts test</c>.</summary>
    public static AlertMessage Test(string language, string? host, string? pageUrl)
    {
        var t = AlertTexts.For(language);
        return new(AlertKind.Test, "test", Compose(t.TestTitle, Clean(host, 60), [t.TestBody], t, pageUrl));
    }

    private static bool IsInside(IpReport r) =>
        Codes(r).Any(c => c is "c2" or "host-activity") || r.AttackTypes.Contains(nameof(AttackType.CommandAndControl));

    private static IEnumerable<string> Codes(IpReport r) => (r.Explanation ?? []).Select(e => e.Code);

    private static string Address(IpReport r, AlertTexts t)
    {
        var place = string.Join(", ", new[] { Clean(r.Location.City, 40), Clean(r.Location.Country, 40) }.Where(s => !string.IsNullOrEmpty(s)));
        return $"{Clean(r.Ip, 45)} ({(place.Length > 0 ? place : t.Unknown)})";
    }

    private static string Time(DateTimeOffset at, AlertTexts t) => $"{t.At}: {at.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)} UTC";

    private static string Compose(string title, string host, IEnumerable<string> lines, AlertTexts t, string? pageUrl)
    {
        var text = $"{title} · {host}\n" + string.Join("\n", lines.Where(l => l.Length > 0));
        if (Url(pageUrl) is { } url) text += $"\n{t.Page}: {url}";
        return text.Length <= 3500 ? text : text[..3499] + "…";
    }

    // Only an http(s) address with no spaces or control characters: it is configuration, but it ends up in a message.
    private static string? Url(string? pageUrl) =>
        Uri.TryCreate(pageUrl?.Trim(), UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttps || u.Scheme == Uri.UriSchemeHttp)
            && !pageUrl!.Trim().Any(c => char.IsControl(c) || char.IsWhiteSpace(c))
            ? pageUrl.Trim()
            : null;

    private static string Clean(string? text, int max) => UntrustedText.Clean(text, max) ?? "";
}
