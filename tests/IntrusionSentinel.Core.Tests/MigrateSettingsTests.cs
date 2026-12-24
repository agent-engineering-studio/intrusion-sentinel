using System.Diagnostics;
using Xunit;

namespace IntrusionSentinel.Core.Tests;

/// <summary>
/// An upgrade from 0.8.0 moves /opt/xrcopilotlab-intrusion-mcp but install.sh keeps the customer's settings file: while
/// its Geo paths named the old folder, no address had a city or coordinates. migrate-names.sh rewrites those paths.
/// </summary>
public sealed class MigrateSettingsTests
{
    private const string Old = """
        {
          "Logs": { "Hostname": "web.xrcopilotlab.example", "EgressFiles": [ "/var/log/xrcopilotlab-egress.log*" ] },
          "Geo": {
            "DbIpCityLiteCsv": "/opt/xrcopilotlab-intrusion-mcp/geo/dbip-city-lite.csv.gz",
            "DbIpAsnLiteCsv": "/opt/xrcopilotlab-intrusion-mcp/geo/dbip-asn-lite.csv.gz"
          },
          "Policy": { "AllowedCountries": [ "IT", "FR" ] }
        }
        """;

    private static readonly string Script = File.ReadAllText(RepoFile("deploy", "linux", "migrate-names.sh"));

    [Fact]
    public void Old_paths_in_the_kept_settings_are_updated_and_nothing_else_changes()
    {
        if (OperatingSystem.IsWindows()) return;
        var file = Path.GetTempFileName();
        try
        {
            File.WriteAllText(file, Old);
            Migrate(file);
            var expected = Old.Replace("/opt/xrcopilotlab-intrusion-mcp/", "/opt/intrusion-sentinel/")
                .Replace("/var/log/xrcopilotlab-", "/var/log/sentinel-");
            Assert.Equal(expected, File.ReadAllText(file));
            Migrate(file);
            Assert.Equal(expected, File.ReadAllText(file));
        }
        finally { File.Delete(file); }
    }

    [Fact]
    public void A_host_without_a_settings_file_is_left_alone() => Migrate("/nonexistent/appsettings.Production.json");

    [Fact]
    public void A_host_already_migrated_by_an_earlier_version_is_repaired_too() =>
        Assert.Contains("then migrate_settings; exit 0; fi", Script);

    private static void Migrate(string file)
    {
        var start = Script.IndexOf("migrate_settings() {", StringComparison.Ordinal);
        Assert.True(start >= 0, "migrate_settings not found");
        var function = Script[start..(Script.IndexOf("\n}\n", start, StringComparison.Ordinal) + 3)];
        var info = new ProcessStartInfo("bash") { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in new[] { "-c", $"set -euo pipefail\n{function}\nmigrate_settings \"$1\"", "bash", file }) info.ArgumentList.Add(a);
        using var p = Process.Start(info)!;
        var error = p.StandardError.ReadToEnd();
        p.WaitForExit();
        Assert.True(p.ExitCode == 0, error);
    }

    private static string RepoFile(params string[] parts)
    {
        for (var dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            var candidate = Path.Combine([dir, .. parts]);
            if (File.Exists(candidate)) return candidate;
        }
        throw new FileNotFoundException($"{Path.Combine(parts)} not found in any parent of {AppContext.BaseDirectory}");
    }
}
