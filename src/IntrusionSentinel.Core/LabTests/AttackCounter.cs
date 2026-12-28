using IntrusionSentinel.Core.Analysis;
using IntrusionSentinel.Core.Models;
using IntrusionSentinel.Core.Parsing;

namespace IntrusionSentinel.Core.LabTests;

/// <summary>
/// How many of the launched attacks the logs show, each counted once. <c>web</c>: requests, where nginx and ModSecurity see
/// the same one; <c>ssh</c>: passwords refused; <c>none</c>: no fixed number (a port scan, a flood).
/// </summary>
public static class AttackCounter
{
    public const string Web = "web";
    public const string Ssh = "ssh";
    public const string None = "none";
    public static readonly TimeSpan SameRequest = TimeSpan.FromSeconds(2);

    /// <summary>The attacks seen, or null when they cannot be counted.</summary>
    public static int? Seen(string count, AttackType? type, IReadOnlyList<LogEvent> events) => count switch
    {
        Web when type is { } t => Requests(t, events),
        Ssh => events.Count(e => e.Kind == LogEventKind.FailedLogin),
        _ => null,
    };

    /// <summary>False when a ban stopped the rest, or when the logs show more than was launched.</summary>
    public static bool Comparable(int? seen, int launched, bool bannedMeanwhile) =>
        seen is { } n && n <= launched && !(n < launched && bannedMeanwhile);

    private static int Requests(AttackType type, IReadOnlyList<LogEvent> events)
    {
        var access = events.Where(e => e.Kind == LogEventKind.WebRequest && Is(e, type)).ToList();
        var waf = events.Where(e => e.Kind == LogEventKind.WafAlert && ModSecurityParser.TypeOf(e) == type).ToList();
        var seen = waf.Count;
        foreach (var request in access)
        {
            var twin = waf.FindIndex(w => w.SourceIp == request.SourceIp && w.Method == request.Method && PathOf(w) == PathOf(request)
                && (w.Time - request.Time).Duration() <= SameRequest);
            if (twin >= 0) waf.RemoveAt(twin);
            else seen++;
        }
        return seen;
    }

    private static bool Is(LogEvent request, AttackType type) => type switch
    {
        AttackType.AiAgentAttack => request.AgentFramework is not null,
        AttackType.AiPromptInjection => request.Injection is not null,
        _ => request.Rule is not null && WebProbeRules.TypeOf(request.Rule) == type,
    };

    // The two logs may cut or write the query differently.
    private static string PathOf(LogEvent e) => (e.Path ?? "").Split('?')[0];
}
