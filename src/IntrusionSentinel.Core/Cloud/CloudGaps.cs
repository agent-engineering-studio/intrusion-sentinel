using System.Globalization;
using System.Text;
using IntrusionSentinel.Core.Parsing;

namespace IntrusionSentinel.Core.Cloud;

/// <summary>Something a watch cannot read. <c>Kind</c>: <see cref="CloudGaps.Role"/>, <see cref="CloudGaps.Absent"/> or
/// <see cref="CloudGaps.Other"/>. <c>Source</c> is empty for a role: the workspace refuses every source alike.
/// <c>Watch</c> is the watch's id, <c>Name</c> what a person called it, <c>Identity</c> who reads for the machine.</summary>
public sealed record CloudGap(string Kind, string Source, string Watch, string Name, string Workspace, string Identity, string Detail = "");

/// <summary>
/// What the watches of a machine cannot read, written for the person who can close each gap (specification 016). Two gaps
/// look alike and are not: a workspace that refuses the machine needs a role; logs that are not in the workspace need a
/// setting, and no role. They are asked of different people. Pure: it writes text and changes nothing.
/// </summary>
public static class CloudGaps
{
    /// <summary>The workspace refuses the machine's identity.</summary>
    public const string Role = "role";

    /// <summary>The machine reads the workspace, and the source's logs are not there.</summary>
    public const string Absent = "absent";
    public const string Other = "other";

    /// <summary>Only what was asked: a source whose table is there and empty is not a gap here, and the check says it.</summary>
    public const string NothingMissing = "Nothing to ask for: no workspace refuses the machine, and the logs of every source a watch expects have reached its workspace at least once. "
        + "A source that is there and silent is said by: sudo xrc-check";

    /// <summary>The kind of gap an error of the query API says.</summary>
    public static string KindOf(string error) =>
        error.StartsWith("HTTP 403", StringComparison.Ordinal) ? Role
        : error.Contains("Failed to resolve", StringComparison.OrdinalIgnoreCase) ? Absent
        : Other;

    /// <summary>The source, who can send its logs to a workspace, and what to switch on.</summary>
    private static readonly IReadOnlyDictionary<string, (string Title, string Who, string What)> Settings = new Dictionary<string, (string, string, string)>(StringComparer.Ordinal)
    {
        [CloudSources.Defender] = ("THE ALERTS OF DEFENDER FOR CLOUD ARE NOT SENT TO THE WORKSPACE",
            "a Security Admin or an Owner of the subscription",
            "in Microsoft Defender for Cloud, Environment settings, the subscription, Continuous export, Log Analytics workspace: export \"Security alerts\" to the workspace. "
            + "Defender for Cloud must be on for the subscription. The table SecurityAlert appears with the first alert."),
        [CloudSources.SqlAudit] = ("THE AUDIT LOGS OF THE DATABASE SERVERS ARE NOT SENT TO THE WORKSPACE",
            "whoever runs the database servers (SQL Security Manager or Contributor on the server)",
            "on each SQL server, Auditing: switch it on with Log Analytics as the destination and choose the workspace (the category SQLSecurityAuditEvents)."),
        [CloudSources.Waf] = ("THE LOGS OF THE WEB FIREWALL ARE NOT SENT TO THE WORKSPACE",
            "whoever runs the Application Gateway (Contributor on it)",
            "on the Application Gateway, Diagnostic settings: send the firewall log to the workspace, with resource-specific tables (the table AGWFirewallLogs)."),
        [CloudSources.AppInsights] = ("THE APPLICATION'S TELEMETRY IS NOT IN THE WORKSPACE",
            "whoever runs the application (Contributor on its Application Insights resource)",
            "the Application Insights resource must be workspace-based and use this workspace (the table AppDependencies)."),
    };

    /// <summary>The request, ready to send. <paramref name="command"/>: how a person on the machine says that a source is not
    /// expected, with <c>{source}</c> and <c>{instance}</c> to fill in.</summary>
    public static string Request(IReadOnlyList<CloudGap> gaps, string command = "sudo /opt/intrusion-sentinel/IntrusionSentinel.Server azure sources off {source}{instance}")
    {
        // The same gap of the same watch once, whatever found it twice.
        var all = gaps.GroupBy(g => (g.Kind, Source: g.Kind == Role ? "" : g.Source, g.Watch, g.Workspace)).Select(g => g.First()).ToList();
        if (all.Count == 0) return NothingMissing + "\n";
        var entries = new List<string>();

        var roles = all.Where(g => g.Kind == Role).OrderBy(g => g.Watch, StringComparer.Ordinal).ToList();
        if (roles.Count > 0)
            entries.Add("A ROLE IS MISSING\n"
                + "   These workspaces refuse the machine:\n"
                + string.Concat(roles.Select(g => $"     - {Watch(g)}, read by {Text(g.Identity, 120)}\n"))
                + "   Ask: whoever may assign roles on the workspace (Owner, or User Access Administrator).\n"
                + "   To do: give that identity the role \"Log Analytics Data Reader\" on each workspace, and nothing more. A new role takes some minutes.\n");

        foreach (var source in CloudSources.All)
        {
            var absent = all.Where(g => g.Kind == Absent && g.Source == source).OrderBy(g => g.Watch, StringComparer.Ordinal).ToList();
            if (absent.Count == 0) continue;
            var (title, who, what) = Settings[source];
            entries.Add($"{title} (no role is missing)\n"
                + "   The machine reads these workspaces, and these logs are not in them:\n"
                + string.Concat(absent.Select(g => $"     - {Watch(g)}\n"))
                + $"   Ask: {who}.\n"
                + $"   To do: {what}\n"
                + "   Or, if these logs are not expected there, a person says so on the machine:\n"
                + string.Concat(absent.Select(g => "     " + command.Replace("{source}", source, StringComparison.Ordinal)
                    .Replace("{instance}", g.Watch == CloudWatches.DefaultId ? "" : " --instance " + Id(g.Watch), StringComparison.Ordinal) + "\n")));
        }

        var other = all.Where(g => g.Kind == Other).OrderBy(g => g.Watch, StringComparer.Ordinal).ThenBy(g => g.Source, StringComparer.Ordinal).ToList();
        if (other.Count > 0)
            entries.Add("COULD NOT BE CHECKED\n"
                + string.Concat(other.Select(g => $"     - {Watch(g)}{(g.Source.Length > 0 ? ", " + g.Source : "")}: {Text(g.Detail, 200)}\n"))
                + "   Look on the machine: sudo xrc-check\n");

        var text = new StringBuilder($"What the watches of this machine cannot read ({entries.Count.ToString(CultureInfo.InvariantCulture)}):\n");
        for (var i = 0; i < entries.Count; i++) text.Append('\n').Append((i + 1).ToString(CultureInfo.InvariantCulture)).Append(". ").Append(entries[i]);
        return text.ToString();
    }

    private static string Watch(CloudGap g) => $"{Text(g.Name, 60)} (watch {Id(g.Watch)}, workspace id {Workspace(g.Workspace)})";

    // A watch's id is lower-case letters and digits; a workspace's is a GUID. Anything else is not written.
    private static string Id(string id) => id.Length is > 0 and <= 20 && id.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9') ? id : "?";

    private static string Workspace(string id) => Guid.TryParse(id, out var guid) ? guid.ToString("D") : "?";

    // A name a person wrote in a settings file, or what Azure answered: one line, short, and never text written for an AI.
    private static string Text(string? text, int most)
    {
        var clean = UntrustedText.Clean(text, most) ?? "";
        return clean.Length == 0 ? "?" : UntrustedText.Injection(clean) is not null ? "[…]" : clean;
    }
}
