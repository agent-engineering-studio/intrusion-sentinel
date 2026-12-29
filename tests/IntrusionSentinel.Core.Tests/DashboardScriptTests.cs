using Xunit;

namespace IntrusionSentinel.Core.Tests;

/// <summary>dashboard.sh (bash), the monitoring page's nginx site: read as text, and one function run with a stub.</summary>
public sealed class DashboardScriptTests
{
    private static readonly string ScriptPath = RepoFile("deploy", "linux", "dashboard.sh");
    private static readonly string Script = File.ReadAllText(ScriptPath);

    [Fact]
    public void The_site_names_the_WAF_only_when_nginx_has_its_module()
    {
        // Found on a real install with --with fail2ban only: "modsecurity off;" is a directive of the ModSecurity module,
        // and an nginx without the module refuses the whole configuration ("unknown directive"), so install.sh stopped.
        var site = Script[Script.IndexOf("<<SITE", StringComparison.Ordinal)..Script.IndexOf("\nSITE\n", StringComparison.Ordinal)];

        Assert.DoesNotContain("modsecurity off;", site);
        Assert.Contains("\n$waf\n", site);
        Assert.Contains("if nginx_has_modsecurity; then waf=\"    modsecurity off;\"; fi", Script);
    }

    [Fact]
    public void The_reason_nginx_gives_is_read_before_the_site_is_removed()
    {
        // After the removal nginx -t passes: printing it then said "test is successful" under a failed install.
        var read = Script.IndexOf("if ! why=\"$(nginx -t 2>&1)\"; then", StringComparison.Ordinal);
        var removed = Script.IndexOf("rm -f \"$site\" /etc/nginx/sites-enabled/$DASHBOARD_SITE", StringComparison.Ordinal);
        var shown = Script.IndexOf("printf '%s\\n' \"$why\" | tail -3 >&2", StringComparison.Ordinal);

        Assert.True(read > 0 && removed > read && shown > removed, "read, then removed, then shown");
        Assert.DoesNotContain("nginx -t 2>&1 | tail -3", Script);
    }

    [Theory]
    [InlineData("nginx version: nginx/1.24.0 (Ubuntu)\nconfigure arguments: --with-http_ssl_module", 1)]
    [InlineData("nginx version: nginx/1.24.0\nconfigure arguments: --add-dynamic-module=/build/ModSecurity-nginx", 0)]
    public void The_module_is_looked_for_in_what_nginx_says_of_itself(string version, int expected)
    {
        if (OperatingSystem.IsWindows() || !File.Exists("/bin/bash")) return;
        var dir = Directory.CreateTempSubdirectory("xrc-dashboard-");
        try
        {
            var run = Path.Combine(dir.FullName, "run.sh");
            // The real functions, with nginx replaced by one that prints a version text. No module file on this machine's
            // /etc/nginx is assumed: where there is one, the function is right to say yes, and the first row is skipped.
            File.WriteAllText(run, "nginx() { printf '%s\\n' \"$NGINX_SAYS\" >&2; }\n" + $". '{ScriptPath}'\n" +
                                   "if compgen -G '/etc/nginx/modules-enabled/*modsecurity*' >/dev/null; then exit 9; fi\nnginx_has_modsecurity\n");
            var psi = new System.Diagnostics.ProcessStartInfo("/bin/bash", [run]) { RedirectStandardError = true, RedirectStandardOutput = true };
            psi.Environment["NGINX_SAYS"] = version;
            using var p = System.Diagnostics.Process.Start(psi)!;
            p.StandardOutput.ReadToEnd();
            p.StandardError.ReadToEnd();
            p.WaitForExit();
            if (p.ExitCode == 9) return;
            Assert.Equal(expected, p.ExitCode);
        }
        finally { dir.Delete(true); }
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
