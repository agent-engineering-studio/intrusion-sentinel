using System.Diagnostics;
using System.Text.RegularExpressions;
using IntrusionSentinel.Core.Analysis;
using IntrusionSentinel.Core.Models;
using IntrusionSentinel.Core.Parsing;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

/// <summary>The scripts of the page's sign-in, read as text and run with stand-ins: <c>dashboard.sh</c> (the nginx site, the
/// accounts, the jail), <c>xrc-page</c>, and the lab's copy of the site.</summary>
public sealed class PageScriptTests
{
    private static readonly string DashboardPath = RepoFile("deploy", "linux", "dashboard.sh");
    private static readonly string Dashboard = File.ReadAllText(DashboardPath);
    private static readonly string XrcPagePath = RepoFile("deploy", "linux", "xrc-page");
    private static readonly string XrcPage = File.ReadAllText(XrcPagePath);
    private static readonly string LabSite = File.ReadAllText(RepoFile("lab", "server", "nginx-sites", "tunnel"));

    private static string Site(string script) =>
        script[script.IndexOf("<<SITE", StringComparison.Ordinal)..script.IndexOf("\nSITE\n", StringComparison.Ordinal)];

    // Each "location … { … }" of a site, by its header.
    private static Dictionary<string, string> Locations(string site) =>
        Regex.Matches(site, @"location ([^{]+)\{((?:[^{}]|\{[^{}]*\})*)\}").ToDictionary(m => m.Groups[1].Value.Trim(), m => m.Groups[2].Value);

    [Fact]
    public void The_site_asks_for_no_password_of_its_own_and_opens_no_route_to_anyone()
    {
        var site = Site(Dashboard);

        Assert.DoesNotContain("auth_basic", site);
        Assert.DoesNotContain("htpasswd", site);
        // Every place that passes a request to the server's data adds the page's key, which makes the server ask who it is.
        foreach (var (where, body) in Locations(site).Where(l => l.Key.Contains("api") || l.Key.StartsWith("/auth", StringComparison.Ordinal)))
        {
            Assert.True(body.Contains("include $DASHBOARD_DIR/key.conf;"), $"location {where} passes no key");
            Assert.True(body.Contains(@"proxy_set_header X-Real-IP \$remote_addr;"), $"location {where} does not say the browser's address");
        }
        Assert.Contains(@"location ~ ^/(api/|brand\$|logo\$)", site);
        Assert.Contains("location / { return 404; }", site);
        Assert.DoesNotContain("/mcp", Regex.Replace(site, @"#.*", ""));
    }

    [Fact]
    public void Only_the_sign_in_takes_a_POST_and_what_the_page_reads_is_GET_only()
    {
        var locations = Locations(Site(Dashboard));

        Assert.Contains("limit_except GET POST { deny all; }", locations["/auth/"]);
        Assert.Contains("limit_except GET { deny all; }", locations.Single(l => l.Key.Contains("api")).Value);
    }

    [Fact]
    public void The_upgrade_keeps_the_old_account_and_says_that_the_map_is_closed()
    {
        Assert.Contains("page_accounts adopt --htpasswd \"$DASHBOARD_DIR/htpasswd\"", Dashboard);
        Assert.Contains("grep -q 'auth_basic' \"$site\"; then DASHBOARD_CLOSED=1", Dashboard);
        var install = File.ReadAllText(RepoFile("deploy", "linux", "install.sh"));
        Assert.Contains("CHANGED: the map of the monitoring page is no longer open.", install);
        Assert.Contains("is an administrator with the same password", install);
    }

    [Fact]
    public void A_password_goes_to_the_program_on_its_input_and_never_on_a_command_line()
    {
        Assert.Contains("printf '%s\\n' \"$DASHBOARD_PASSWORD\" | page_accounts \"${how[@]}\"", Dashboard);
        Assert.Contains("printf '%s\\n' \"$password\" | \"$BIN\" page \"$@\" --file \"$USERS\"", XrcPage);
        Assert.Contains("read -r -s -p", XrcPage);
        foreach (var script in new[] { Dashboard, XrcPage })
            Assert.DoesNotMatch(@"(page_accounts|\$BIN"" page)[^\n|]*\$(DASHBOARD_PASSWORD|password|one)\b", script);
    }

    [Fact]
    public void The_accounts_file_is_for_root_and_the_service_only()
    {
        Assert.Contains("chgrp \"$USER_NAME\" \"$PAGE_USERS\" && chmod 0640 \"$PAGE_USERS\"", Dashboard);
        Assert.Contains("own \"$USERS\"", XrcPage);
        Assert.Contains("own \"$ENV_FILE\"", XrcPage);
        Assert.Contains("chgrp \"$USER_NAME\" \"$1\" && chmod 0640 \"$1\"", XrcPage);
    }

    [Fact]
    public void The_entra_sign_in_is_checked_before_anything_is_written_and_undone_when_the_service_does_not_start()
    {
        var check = XrcPage.IndexOf("\"$BIN\" \"${check[@]}\"; then exit 1; fi", StringComparison.Ordinal);
        var written = XrcPage.IndexOf("echo \"Page__SignIn=entra\"", StringComparison.Ordinal);
        var undone = XrcPage.IndexOf("put back what there was", StringComparison.Ordinal);

        Assert.True(check > 0 && written > check && undone > written, "checked, then written, then put back on a failed start");
        Assert.DoesNotMatch("(?i)secret=|ClientSecret", XrcPage);
        Assert.Contains("sudo xrc-page entra off", XrcPage);
    }

    // The jail's pattern, as fail2ban reads it: <HOST> is the address, at the start of nginx's line.
    private static Regex JailPattern()
    {
        var line = Dashboard.Split('\n').Single(l => l.StartsWith("failregex = ", StringComparison.Ordinal))["failregex = ".Length..];
        return new Regex(line.Replace("<HOST>", @"(?<host>[0-9a-fA-F:.]+)"));
    }

    [Theory]
    [InlineData("""198.51.100.7 - - [30/Dec/2026:10:15:02 +0100] "POST /auth/login HTTP/1.1" 401 34 "https://192.0.2.10:8471/" "Mozilla/5.0" """, "198.51.100.7")]
    [InlineData("""2001:db8::42 - - [30/Dec/2026:10:15:02 +0100] "POST /auth/login HTTP/2.0" 429 70 "-" "curl/8.5.0" """, "2001:db8::42")]
    // The same sign-in, spelled so as not to be counted: another form of the address, a user name with a space in it.
    [InlineData("""198.51.100.7 - - [30/Dec/2026:10:15:02 +0100] "POST /auth/login?x=1 HTTP/1.1" 401 34 "-" "curl/8.5.0" """, "198.51.100.7")]
    [InlineData("""198.51.100.7 - - [30/Dec/2026:10:15:02 +0100] "POST /auth/./login/ HTTP/1.1" 401 34 "-" "curl/8.5.0" """, "198.51.100.7")]
    [InlineData("""198.51.100.7 - a user 203.0.113.9 [30/Dec/2026:10:15:02 +0100] "POST /auth/login HTTP/1.1" 401 34 "-" "curl/8.5.0" """, "198.51.100.7")]
    public void A_refused_sign_in_in_nginx_s_log_counts_for_the_jail(string line, string address)
    {
        var match = JailPattern().Match(line.TrimEnd());
        Assert.True(match.Success);
        Assert.Equal(address, match.Groups["host"].Value);
    }

    [Theory]
    [InlineData("""198.51.100.7 - - [30/Dec/2026:10:15:02 +0100] "POST /auth/login HTTP/1.1" 200 46 "-" "Mozilla/5.0" """)]
    [InlineData("""198.51.100.7 - - [30/Dec/2026:10:15:02 +0100] "GET /api/summary HTTP/1.1" 401 34 "-" "Mozilla/5.0" """)]
    [InlineData("""198.51.100.7 - - [30/Dec/2026:10:15:02 +0100] "GET /?x="POST /auth/login HTTP/1.1" 401 HTTP/1.1" 200 34 "-" "Mozilla/5.0" """)]
    [InlineData("""198.51.100.7 - - [30/Dec/2026:10:15:02 +0100] "GET / HTTP/1.1" 200 34 "-" "203.0.113.9 - - [x] \"POST /auth/login HTTP/1.1\" 401 " """)]
    public void A_sign_in_that_worked_or_a_line_that_only_quotes_one_does_not(string line) =>
        Assert.DoesNotMatch(JailPattern(), line.TrimEnd());

    [Fact]
    public void A_ban_of_the_page_s_jail_is_a_password_attack_on_a_web_sign_in()
    {
        Assert.Equal(AttackType.WebLoginBruteForce, AttackCatalog.FromJail("sentinel-page"));
        Assert.True(Fail2banLogParser.TryParse("2026-12-30 10:16:40,120 fail2ban.actions [812]: NOTICE [sentinel-page] Ban 198.51.100.7",
            TimeZoneInfo.Utc, out var ban));
        Assert.Equal("sentinel-page", ban!.Jail);
        Assert.Equal("198.51.100.7", ban.SourceIp);
        Assert.Contains("[sentinel-page]", Dashboard);
        Assert.Contains("fail2ban-client -t", Dashboard);
    }

    [Fact]
    public void The_lab_s_copy_of_the_site_follows_the_same_rule()
    {
        var page = LabSite[LabSite.IndexOf("listen 8093;", StringComparison.Ordinal)..];

        Assert.DoesNotContain("auth_basic", page);
        Assert.DoesNotContain("htpasswd", page);
        Assert.Contains("location /auth/ {", page);
        // The tunnel's controls are another program's: asked only for an administrator of the page, and their place wins
        // over the pattern that sends /api/ to the toolkit.
        Assert.Contains("location ^~ /api/tunnel/ {\n        auth_request /_page_admin;", page);
        Assert.Contains("location = /_page_admin {\n        internal;", page);
    }

    [Fact]
    public void The_script_explains_itself_and_refuses_what_it_does_not_know()
    {
        if (OperatingSystem.IsWindows() || !File.Exists("/bin/bash")) return;
        // Run as an ordinary user it would call sudo: only its text is checked for the commands, and bash for its grammar.
        var psi = new ProcessStartInfo("/bin/bash", ["-n", XrcPagePath]) { RedirectStandardError = true };
        using var p = Process.Start(psi)!;
        var errors = p.StandardError.ReadToEnd();
        p.WaitForExit();
        Assert.True(p.ExitCode == 0, errors);

        var first = XrcPage.Split('\n');
        Assert.StartsWith("set -euo pipefail", first[27]);
        Assert.Contains("usage() { sed -n '2,27p' \"$0\"", XrcPage);
        foreach (var command in new[] { "list", "add <name> --viewer", "add <name> --admin", "password <name>", "remove <name>", "entra off", "status" })
            Assert.Contains("xrc-page " + command, string.Join('\n', first[..27]));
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
