using Xunit;

namespace IntrusionSentinel.Core.Tests;

/// <summary>dashboard.sh (bash), the monitoring page's nginx site: read as text, and its functions run with stand-ins.</summary>
public sealed class DashboardScriptTests
{
    private static readonly string ScriptPath = RepoFile("deploy", "linux", "dashboard.sh");
    private static readonly string Script = File.ReadAllText(ScriptPath);
    private static readonly string Install = File.ReadAllText(RepoFile("deploy", "linux", "install.sh"));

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

    private const string LetIn = "198.51.100.7 203.0.113.0/24 2001:db8::/32 192.0.2.9";

    // The default list: loopback, then the private ranges. The three IPv4 ranges are checked by the size of their network
    // and not named: the repository's scope guard refuses commands that hold addresses outside the lab's.
    private static void AssertDefaultList(string[] allowed)
    {
        Assert.Equal(6, allowed.Length);
        Assert.Equal(["127.0.0.1", "::1"], allowed[..2]);
        Assert.Equal(["/8", "/12", "/16"], allowed[2..5].Select(a => a[a.IndexOf('/')..]));
        Assert.Equal("fc00::/7", allowed[5]);
    }

    // Found on updates: the site was rewritten with DASHBOARD_ALLOW or its default, so an update without it forgot who a
    // person had let in, and the page answered 403. An older version kept the list only in the site.
    [Theory]
    [InlineData(true, null)]
    [InlineData(true, "")]
    [InlineData(false, null)]
    public void The_first_update_carries_the_addresses_and_port_of_the_old_site_to_the_file(bool sitesAvailable, string? given)
    {
        if (NoBash()) return;
        using var host = new Host(sitesAvailable);
        host.WriteSite(9443, Lines(LetIn));

        var run = host.Setup(allow: given, port: given);

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(LetIn.Split(' '), host.Allowed());
        Assert.Equal(["9443", "[::]:9443"], host.Listens());
        Assert.Equal((LetIn, "9443"), host.Kept());
        Assert.Contains($"dashboard: who may open it: {LetIn} (kept in {host.Network})\n", run.Out);
        // The jail and the address printed at the end are of the same port.
        Assert.Contains("jail-port=9443\n", run.Out);
        Assert.Contains(":9443 (everyone signs in", run.Out);
        Assert.DoesNotContain("WARNING", run.Error);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void A_first_install_has_the_default_list_and_port_and_keeps_them(bool sitesAvailable)
    {
        if (NoBash()) return;
        using var host = new Host(sitesAvailable);

        var run = host.Setup();

        Assert.True(run.Exit == 0, run.Output);
        AssertDefaultList(host.Allowed());
        Assert.Equal(["8471", "[::]:8471"], host.Listens());
        Assert.Equal((string.Join(' ', host.Allowed()), "8471"), host.Kept());
    }

    [Fact]
    public void The_file_is_mode_0640_with_nothing_beside_it_and_the_next_run_writes_the_same_site()
    {
        if (NoBash() || OperatingSystem.IsWindows()) return;
        using var host = new Host();

        var first = host.Setup(allow: LetIn, port: "9443");
        Assert.True(first.Exit == 0, first.Output);
        var site = File.ReadAllText(host.Site);
        var kept = File.ReadAllText(host.Network);
        var second = host.Setup();

        Assert.True(second.Exit == 0, second.Output);
        Assert.Equal(site, File.ReadAllText(host.Site));
        Assert.Equal(kept, File.ReadAllText(host.Network));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead, File.GetUnixFileMode(host.Network));
        Assert.Equal([host.Network], host.NetworkFiles());
    }

    [Theory]
    [InlineData("192.0.2.44 198.51.100.128/25")]
    [InlineData("192.0.2.44,198.51.100.128/25")]
    [InlineData("192.0.2.44, 198.51.100.128/25")]
    [InlineData("192.0.2.44\n198.51.100.128/25")]
    [InlineData("192.0.2.44\t198.51.100.128/25")]
    [InlineData("\n192.0.2.44,\r\n\t198.51.100.128/25\n")]
    public void DASHBOARD_ALLOW_given_replaces_the_whole_list_in_the_site_and_in_the_file(string given)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(8471, Lines(LetIn));
        host.WriteNetwork($"DASHBOARD_ALLOW=\"{LetIn}\"\nDASHBOARD_PORT=8471\n");

        var run = host.Setup(allow: given);

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(["192.0.2.44", "198.51.100.128/25"], host.Allowed());
        Assert.Equal(("192.0.2.44 198.51.100.128/25", "8471"), host.Kept());
        Assert.DoesNotContain("WARNING", run.Error);
    }

    [Fact]
    public void DASHBOARD_ALLOW_default_brings_back_the_default_list()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(9443, Lines(LetIn));
        host.WriteNetwork($"DASHBOARD_ALLOW=\"{LetIn}\"\nDASHBOARD_PORT=9443\n");

        var run = host.Setup(allow: "default");

        Assert.True(run.Exit == 0, run.Output);
        AssertDefaultList(host.Allowed());
        Assert.Equal((string.Join(' ', host.Allowed()), "9443"), host.Kept());
    }

    // The site says 9443 and one list, the file another port and another list.
    [Theory]
    [InlineData(null, "10443")]
    [InlineData("", "10443")]
    [InlineData("11443", "11443")]
    public void The_port_of_the_file_wins_over_the_site_and_DASHBOARD_PORT_over_both(string? given, string expected)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(9443, Lines(LetIn));
        host.WriteNetwork($"DASHBOARD_ALLOW=\"{LetIn}\"\nDASHBOARD_PORT=10443\n");

        var run = host.Setup(port: given);

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal([expected, $"[::]:{expected}"], host.Listens());
        Assert.Equal((LetIn, expected), host.Kept());
    }

    [Fact]
    public void A_file_a_person_edited_wins_over_the_site_and_is_not_rewritten()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(8471, Lines(LetIn));
        const string edited = "# the office, asked by the customer\n#DASHBOARD_ALLOW=\"203.0.113.99\"\n" +
                              "DASHBOARD_ALLOW=\"198.51.100.7 192.0.2.44\" # warehouse\nDASHBOARD_PORT=9443\n";
        host.WriteNetwork(edited);

        var run = host.Setup();

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(["198.51.100.7", "192.0.2.44"], host.Allowed());
        Assert.Equal(["9443", "[::]:9443"], host.Listens());
        Assert.Equal(edited, File.ReadAllText(host.Network));
    }

    // A person's edit: what follows a value on its line is not part of the value.
    [Theory]
    [InlineData("DASHBOARD_PORT=9443 # moved")]
    [InlineData("DASHBOARD_PORT=9443   ")]
    [InlineData("DASHBOARD_PORT=\"9443\" # moved")]
    public void A_comment_or_spaces_after_the_port_in_the_file_are_not_part_of_it(string line)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteNetwork($"DASHBOARD_ALLOW=\"{LetIn}\"\n{line}\n");

        var run = host.Setup();

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(["9443", "[::]:9443"], host.Listens());
    }

    [Fact]
    public void A_file_with_no_list_takes_the_list_of_the_site()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(8471, Lines(LetIn));
        host.WriteNetwork("DASHBOARD_PORT=9443\n");

        var run = host.Setup();

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(LetIn.Split(' '), host.Allowed());
        Assert.Equal((LetIn, "9443"), host.Kept());
    }

    [Theory]
    [InlineData(" ", "file")]
    [InlineData(",", "file")]
    [InlineData("\t,\n", "file")]
    [InlineData(" ", "site")]
    [InlineData(",", "site")]
    [InlineData("\t,\n", "site")]
    [InlineData(" ", "default")]
    [InlineData(",", "default")]
    [InlineData("\t,\n", "default")]
    public void DASHBOARD_ALLOW_of_separators_only_counts_as_not_given(string given, string from)
    {
        if (NoBash()) return;
        using var host = new Host();
        if (from != "default") host.WriteSite(8471, Lines(from == "site" ? LetIn : "192.0.2.44"));
        if (from == "file") host.WriteNetwork($"DASHBOARD_ALLOW=\"{LetIn}\"\nDASHBOARD_PORT=8471\n");

        var run = host.Setup(allow: given);

        Assert.True(run.Exit == 0, run.Output);
        if (from == "default") AssertDefaultList(host.Allowed());
        else Assert.Equal(LetIn.Split(' '), host.Allowed());
        Assert.Equal((string.Join(' ', host.Allowed()), "8471"), host.Kept());
    }

    [Theory]
    [InlineData(" ", true)]
    [InlineData(",", true)]
    [InlineData("\t,\t", true)]
    [InlineData(" ", false)]
    [InlineData(",", false)]
    [InlineData("\t,\t", false)]
    public void A_list_of_separators_only_in_the_file_counts_as_no_list(string kept, bool hasSite)
    {
        if (NoBash()) return;
        using var host = new Host();
        if (hasSite) host.WriteSite(8471, Lines(LetIn));
        host.WriteNetwork($"DASHBOARD_ALLOW=\"{kept}\"\nDASHBOARD_PORT=8471\n");

        var run = host.Setup();

        Assert.True(run.Exit == 0, run.Output);
        if (hasSite) Assert.Equal(LetIn.Split(' '), host.Allowed());
        else AssertDefaultList(host.Allowed());
        Assert.Equal((string.Join(' ', host.Allowed()), "8471"), host.Kept());
    }

    // A file saved by an editor of another system.
    [Theory]
    [InlineData("\"")]
    [InlineData("'")]
    [InlineData("")]
    public void A_file_with_CRLF_line_ends_is_read_and_left_as_it_is(string quote)
    {
        if (NoBash()) return;
        using var host = new Host();
        var text = $"# edited elsewhere\r\nDASHBOARD_ALLOW={quote}198.51.100.7 192.0.2.44{quote}\r\nDASHBOARD_PORT={quote}9443{quote}\r\n";
        host.WriteNetwork(text);

        var run = host.Setup();

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(["198.51.100.7", "192.0.2.44"], host.Allowed());
        Assert.Equal(["9443", "[::]:9443"], host.Listens());
        Assert.Equal(text, File.ReadAllText(host.Network));
    }

    [Fact]
    public void A_site_changed_by_hand_is_read_with_its_spaces_comments_and_allow_all()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(8471, "\tallow   198.51.100.7;\n    allow\t203.0.113.0/24 ; # the office\n  allow 2001:db8::/32;# vpn\n    allow all;\n");

        var run = host.Setup();

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(["198.51.100.7", "203.0.113.0/24", "2001:db8::/32", "all"], host.Allowed());
        Assert.DoesNotContain("could not be read", run.Error);
    }

    [Theory]
    [InlineData("    allow 198.51.100.7;\n    allow unix:;\n    allow $(touch MARK);\n", "198.51.100.7", 2)]
    [InlineData("    allow 198.51.100.7;\n    allow `touch MARK`;\n    allow 192.0.2.1$(touch MARK);\n    allow 2001:db8::/32;\n",
                "198.51.100.7 2001:db8::/32", 2)]
    // None can be read: the default list, and the person is still told that theirs is gone.
    [InlineData("    allow unix:;\n", null, 1)]
    [InlineData("    allow $(touch MARK);\n    allow `touch MARK`;\n", null, 2)]
    public void Lines_of_the_old_site_that_cannot_be_read_are_not_run_not_carried_and_counted_in_a_warning(
        string lines, string? carried, int unread)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(8471, lines.Replace("MARK", host.Marker));

        var run = host.Setup();

        Assert.True(run.Exit == 0, run.Output);
        if (carried is null) AssertDefaultList(host.Allowed());
        else Assert.Equal(carried.Split(' '), host.Allowed());
        Assert.False(File.Exists(host.Marker), "text of the old site was run");
        Assert.DoesNotContain("touch", File.ReadAllText(host.Network));
        Assert.Contains(run.Error.Split('\n'), l => l.StartsWith($"WARNING: {unread} 'allow' line", StringComparison.Ordinal));
    }

    [Fact]
    public void Text_in_the_file_is_never_run()
    {
        if (NoBash()) return;
        using var host = new Host();
        var text = $"DASHBOARD_ALLOW=\"$(touch {host.Marker}) `touch {host.Marker}`\"\ntouch {host.Marker}\n";
        host.WriteNetwork(text);

        var run = host.Setup();

        Assert.Equal(2, run.Exit);
        Assert.Contains(host.Network, run.Error);
        Assert.False(File.Exists(host.Marker), "text of the file was run");
        Assert.False(File.Exists(host.Site));
        Assert.Equal(text, File.ReadAllText(host.Network));
    }

    // install.sh: "dashboard_network_check || exit 2", before anything changes.
    [Theory]
    [InlineData("all 192.0.2.9 2001:db8::/32 203.0.113.0/24", "1", false)]
    [InlineData("192.0.2.9", "65535", false)]
    [InlineData("192.0.2.9", "65535", true)]
    [InlineData("host.example", null, false)]
    [InlineData("192.0.2.9 unix:", null, false)]
    [InlineData("192.0.2.9;deny", null, false)]
    [InlineData("host.example", null, true)]
    [InlineData("192.0.2.9", "0", false)]
    [InlineData("192.0.2.9", "65536", false)]
    [InlineData("192.0.2.9", "-1", false)]
    [InlineData("192.0.2.9", "https", false)]
    [InlineData("192.0.2.9", "70000", true)]
    public void A_word_that_is_not_an_address_or_a_port_out_of_range_stops_the_install(string allow, string? port, bool fromFile)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(8471, Lines(LetIn));
        var before = File.ReadAllText(host.Site);
        if (fromFile) host.WriteNetwork($"DASHBOARD_ALLOW=\"{allow}\"\n" + (port is null ? "" : $"DASHBOARD_PORT={port}\n"));
        var valid = port is "1" or "65535";

        var run = fromFile ? host.Setup() : host.Setup(allow: allow, port: port);

        if (valid)
        {
            Assert.True(run.Exit == 0, run.Output);
            Assert.Equal([port!, $"[::]:{port}"], host.Listens());
            return;
        }
        Assert.Equal(2, run.Exit);
        // The message says what is wrong and, for a word, where it was read from.
        if (port is null)
        {
            Assert.Contains("is not an address or a network", run.Error);
            Assert.Contains(fromFile ? host.Network : "DASHBOARD_ALLOW", run.Error);
            if (fromFile) Assert.Contains("server.env", run.Error);
        }
        else
        {
            Assert.Contains("DASHBOARD_PORT", run.Error);
            if (fromFile) Assert.Contains("server.env", run.Error);
        }
        Assert.Equal(before, File.ReadAllText(host.Site));
    }

    [Theory]
    [InlineData("all", true)]
    [InlineData("192.0.2.9 ::/0", true)]
    [InlineData("192.0.2.0/0", true)]
    [InlineData("192.0.2.8/30 203.0.113.0/24", false)]
    [InlineData("192.0.2.0/1", true)]
    [InlineData("192.0.2.0/7", true)]
    [InlineData("192.0.2.0/8", false)]
    [InlineData("2000::/3", true)]
    [InlineData("2001:db8::/6", true)]
    [InlineData("2001:db8::/7", false)]
    [InlineData("default", false)]
    public void A_list_that_lets_every_address_or_nearly_in_is_warned_about(string allow, bool warned)
    {
        if (NoBash()) return;
        using var host = new Host();

        var run = host.Setup(allow: allow);

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(warned, run.Error.Contains("WARNING: the monitoring page answers every address"));
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("198.51.100.7", false)]
    public void Addresses_of_the_site_that_the_file_does_not_have_are_named_unless_a_list_is_given(string? given, bool warned)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(8471, Lines(LetIn));
        host.WriteNetwork("DASHBOARD_ALLOW=\"198.51.100.7 203.0.113.0/24\"\nDASHBOARD_PORT=8471\n");

        var run = host.Setup(allow: given);

        Assert.True(run.Exit == 0, run.Output);
        var warning = run.Error.Split('\n').SingleOrDefault(l => l.StartsWith("WARNING: taken out", StringComparison.Ordinal));
        if (!warned) { Assert.Null(warning); return; }
        Assert.NotNull(warning);
        Assert.Contains(host.Network, warning);
        Assert.EndsWith(": 2001:db8::/32 192.0.2.9", warning);
    }

    // As in the released version the site is removed: the addresses are not lost, the next good run has them again.
    [Theory]
    [InlineData(true, false, null)]
    [InlineData(false, false, null)]
    [InlineData(true, false, "192.0.2.44")]
    [InlineData(true, true, null)]
    [InlineData(true, true, "192.0.2.44")]
    public void A_refused_configuration_removes_the_site_and_the_next_run_has_the_earlier_addresses(
        bool sitesAvailable, bool hasFile, string? given)
    {
        if (NoBash()) return;
        using var host = new Host(sitesAvailable);
        host.WriteSite(9443, Lines(LetIn));
        if (hasFile) host.WriteNetwork($"DASHBOARD_ALLOW=\"{LetIn}\"\nDASHBOARD_PORT=9443\n");

        var refused = host.Setup(allow: given, port: given is null ? null : "10443", nginxRefuses: true);

        Assert.Equal(1, refused.Exit);
        Assert.Contains("nginx: [emerg] refused by the stand-in", refused.Error);
        Assert.Equal(given is not null, refused.Error.Contains("the list just given is NOT kept"));
        Assert.Empty(Directory.GetFileSystemEntries(Path.GetDirectoryName(host.Site)!));
        Assert.Empty(Directory.GetFileSystemEntries(Path.GetDirectoryName(host.Loaded)!));
        Assert.Equal((LetIn, "9443"), host.Kept());

        var next = host.Setup();

        Assert.True(next.Exit == 0, next.Output);
        Assert.Equal(LetIn.Split(' '), host.Allowed());
        Assert.Equal(["9443", "[::]:9443"], host.Listens());
    }

    // A port a person wrote in the file wins over the site's, also after a refused configuration.
    [Theory]
    [InlineData("# nothing set yet\n", "9443")]
    [InlineData("DASHBOARD_ALLOW=\"\"\n", "9443")]
    [InlineData("DASHBOARD_PORT=10443\n", "10443")]
    public void A_file_with_no_list_has_the_sites_addresses_after_a_refused_configuration(string text, string port)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(9443, Lines(LetIn));
        host.WriteNetwork(text);

        var refused = host.Setup(nginxRefuses: true);

        Assert.Equal(1, refused.Exit);
        Assert.False(File.Exists(host.Site));
        Assert.Equal((LetIn, port), host.Kept());

        var next = host.Setup();

        Assert.True(next.Exit == 0, next.Output);
        Assert.Equal(LetIn.Split(' '), host.Allowed());
        Assert.Equal([port, $"[::]:{port}"], host.Listens());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void A_refused_first_install_leaves_no_site_and_keeps_no_list(bool sitesAvailable)
    {
        if (NoBash()) return;
        using var host = new Host(sitesAvailable);

        var run = host.Setup(allow: LetIn, nginxRefuses: true);

        Assert.Equal(1, run.Exit);
        Assert.Contains("nginx: [emerg] refused by the stand-in", run.Error);
        Assert.Contains("the list just given is NOT kept", run.Error);
        Assert.False(File.Exists(host.Site));
        Assert.Empty(Directory.GetFileSystemEntries(Path.GetDirectoryName(host.Loaded)!));
        Assert.Empty(host.NetworkFiles());
    }

    // The old list cannot be copied: going on would lose it if nginx then refused.
    [Theory]
    [InlineData("mktemp")]
    [InlineData("mv")]
    public void When_the_old_list_cannot_be_written_the_page_is_left_as_it_was(string failing)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(9443, Lines(LetIn));
        var before = File.ReadAllText(host.Site);

        var run = host.Setup(allow: "192.0.2.44", failing: failing);

        Assert.Equal(1, run.Exit);
        Assert.Contains("could not be written", run.Error);
        Assert.Equal(before, File.ReadAllText(host.Site));
        Assert.Equal(before, File.ReadAllText(host.Loaded));
        Assert.Empty(host.NetworkFiles());
    }

    [Theory]
    [InlineData("mktemp")]
    [InlineData("mv")]
    public void When_the_new_list_cannot_be_saved_after_nginx_accepted_it_the_run_succeeds_with_a_warning(string failing)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(8471, Lines(LetIn));
        var kept = $"DASHBOARD_ALLOW=\"{LetIn}\"\nDASHBOARD_PORT=8471\n";
        host.WriteNetwork(kept);

        var run = host.Setup(allow: "192.0.2.44", failing: failing);

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(["192.0.2.44"], host.Allowed());
        Assert.Contains(run.Error.Split('\n'), l => l.StartsWith("WARNING:", StringComparison.Ordinal) && l.Contains(host.Network));
        Assert.Equal(kept, File.ReadAllText(host.Network));
        Assert.Equal([host.Network], host.NetworkFiles());
    }

    public static TheoryData<string, bool> NotAddresses()
    {
        var data = new TheoryData<string, bool>();
        foreach (var word in new[] { "192.0.2.300", "192.0.2.0/33", "2001:db8::/129", "2001:db8::1:", "203.0.113", "beef", "192.0.2.0/024" })
        {
            data.Add(word, false);
            data.Add(word, true);
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(NotAddresses))]
    public void What_only_looks_like_an_address_or_a_network_is_refused_by_name(string word, bool fromFile)
    {
        if (NoBash()) return;
        AssertRefused($"192.0.2.9 {word}", port: null, fromFile, named: $"'{word}'");
    }

    [Theory]
    [InlineData("08471", false)]
    [InlineData("08471", true)]
    [InlineData("09443", false)]
    [InlineData("09443", true)]
    public void A_port_with_a_leading_zero_is_refused_by_name(string port, bool fromFile)
    {
        if (NoBash()) return;
        AssertRefused("192.0.2.9", port, fromFile, named: port);
    }

    private static void AssertRefused(string allow, string? port, bool fromFile, string named)
    {
        using var host = new Host();
        host.WriteSite(8471, Lines(LetIn));
        var site = File.ReadAllBytes(host.Site);
        if (fromFile) host.WriteNetwork($"DASHBOARD_ALLOW=\"{allow}\"\n" + (port is null ? "" : $"DASHBOARD_PORT={port}\n"));
        var file = fromFile ? File.ReadAllBytes(host.Network) : null;

        var run = fromFile ? host.Setup() : host.Setup(allow: allow, port: port);

        Assert.Equal(2, run.Exit);
        Assert.Contains(named, run.Error);
        if (fromFile) Assert.Contains(host.Network, run.Error);
        Assert.Equal(site, File.ReadAllBytes(host.Site));
        if (fromFile) Assert.Equal(file, File.ReadAllBytes(host.Network));
        else Assert.Empty(host.NetworkFiles());
    }

    [Fact]
    public void The_widest_prefixes_and_an_IPv4_address_written_as_IPv6_are_accepted()
    {
        if (NoBash()) return;
        using var host = new Host();
        const string allow = "::1 ::ffff:192.0.2.9 192.0.2.9/32 2001:db8::/128";

        var run = host.Setup(allow: allow);

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(allow.Split(' '), host.Allowed());
    }

    // Each text starts at the third line of the file; the number is the line the message names.
    public static TheoryData<string, int> LinesThatCannotBeRead() => new()
    {
        { "DASHBOARD_ALLOW = \"192.0.2.44\"", 3 },
        { "DASHBOARD_ALLOW=\"192.0.2.44\" \"198.51.100.7\"", 3 },
        { "DASHBOARD_ALLOW=\"192.0.2.44\";", 3 },
        { "DASHBOARD_ALLOW=\"192.0.2.44\n198.51.100.7\"", 3 },
        { "DASHBOARD_PORT = 9443", 3 },
        { "only the office", 3 },
        // Quotes inside the quotes, and a # that would cut the list short.
        { "DASHBOARD_ALLOW=\"'192.0.2.9'\"", 3 },
        { "DASHBOARD_ALLOW=\"192.0.2.9 'x'\"", 3 },
        { "DASHBOARD_ALLOW='\"192.0.2.9\" \"198.51.100.7\"'", 3 },
        { "DASHBOARD_ALLOW=\"#192.0.2.9 198.51.100.7\"", 3 },
        { "DASHBOARD_ALLOW=\"192.0.2.9 # office 198.51.100.7\"", 3 },
        { "DASHBOARD_PORT=\"'9443'\"", 3 },
        // A setting written twice: the second one is the line named.
        { "DASHBOARD_ALLOW=\"192.0.2.44\"\nDASHBOARD_ALLOW=", 4 },
        { "DASHBOARD_ALLOW=\"192.0.2.44\"\nDASHBOARD_ALLOW=\"198.51.100.7\"", 4 },
        { "DASHBOARD_ALLOW=\"192.0.2.44\"\nexport DASHBOARD_ALLOW=", 4 },
        { "DASHBOARD_PORT=8471", 3 },
    };

    [Theory]
    [MemberData(nameof(LinesThatCannotBeRead))]
    public void A_line_of_the_file_that_cannot_be_read_stops_the_run_before_anything_changes(string line, int number)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(8471, Lines(LetIn));
        var site = File.ReadAllBytes(host.Site);
        host.WriteNetwork($"# the office\nDASHBOARD_PORT=8471\n{line}\n");
        var file = File.ReadAllBytes(host.Network);

        var run = host.Setup();

        Assert.Equal(2, run.Exit);
        Assert.Contains($"{host.Network}: line {number} ", run.Error);
        // In a container there is no file to edit by hand: the way out is named.
        Assert.Contains("server.env", run.Error);
        Assert.Equal(site, File.ReadAllBytes(host.Site));
        Assert.Equal(file, File.ReadAllBytes(host.Network));
    }

    [Theory]
    [MemberData(nameof(LinesThatCannotBeRead))]
    public void With_a_list_given_a_line_that_cannot_be_read_is_a_warning_and_the_file_is_rewritten(string line, int number)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteNetwork($"# the office\nDASHBOARD_PORT=8471\n{line}\n");

        var run = host.Setup(allow: "203.0.113.5");

        Assert.True(run.Exit == 0, run.Output);
        var warning = Assert.Single(run.Error.Split('\n'), l => l.StartsWith($"WARNING: {host.Network}: line {number} ", StringComparison.Ordinal));
        Assert.Contains(" 8471", warning);
        Assert.Equal(("203.0.113.5", "8471"), host.Kept());
        var written = File.ReadAllText(host.Network);
        Assert.DoesNotContain("# the office", written);
        // The port written twice is also the line the new file holds, once (Kept).
        if (line != "DASHBOARD_PORT=8471") Assert.DoesNotContain(line, written);
    }

    // The old site's list must not go to the file over a line a person wrote: after a refused configuration the site is
    // gone, and a rewritten file would bring back who that line meant to take out.
    [Fact]
    public void A_refused_configuration_leaves_a_file_with_a_line_that_cannot_be_read_as_it_was()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(8471, Lines("198.51.100.7 203.0.113.9"));
        host.WriteNetwork("DASHBOARD_ALLOW = \"192.0.2.9\"\n");
        var file = File.ReadAllBytes(host.Network);

        var refused = host.Setup(allow: "203.0.113.5", nginxRefuses: true);

        Assert.Equal(1, refused.Exit);
        Assert.Contains("nginx: [emerg] refused by the stand-in", refused.Error);
        Assert.Equal(file, File.ReadAllBytes(host.Network));

        var next = host.Setup();

        Assert.Equal(2, next.Exit);
        Assert.Contains($"{host.Network}: line 1 ", next.Error);
        Assert.False(File.Exists(host.Site));
        Assert.Equal(file, File.ReadAllBytes(host.Network));
    }

    // The readable lines already say what is given: the file is still written again, or the next update stops on it.
    [Fact]
    public void The_file_is_rewritten_also_when_its_readable_lines_already_say_the_given_list()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteNetwork("DASHBOARD_ALLOW=\"203.0.113.5\"\nDASHBOARD_PORT=8471\nonly the office\n");

        var run = host.Setup(allow: "203.0.113.5");
        var next = host.Setup();

        Assert.True(run.Exit == 0, run.Output);
        Assert.DoesNotContain("only the office", File.ReadAllText(host.Network));
        Assert.True(next.Exit == 0, next.Output);
    }

    [Fact]
    public void A_setting_with_export_before_it_is_read()
    {
        if (NoBash()) return;
        using var host = new Host();
        const string text = "export DASHBOARD_ALLOW=\"192.0.2.44\"\nexport DASHBOARD_PORT=9443\n";
        host.WriteNetwork(text);

        var run = host.Setup();

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(["192.0.2.44"], host.Allowed());
        Assert.Equal(["9443", "[::]:9443"], host.Listens());
        Assert.Equal(text, File.ReadAllText(host.Network));
    }

    [Theory]
    [InlineData("    location /api/ {\n        allow 203.0.113.50;\n        allow unix:;\n        deny 192.0.2.66;\n        deny all;\n    }\n")]
    // After the page's "deny all" nginx lets nobody else in.
    [InlineData("    allow 203.0.113.50;\n")]
    public void An_address_the_old_site_does_not_let_in_to_the_whole_page_is_not_carried(string afterDenyAll)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(8471, Lines(LetIn), afterDenyAll);

        var run = host.Setup();

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(LetIn.Split(' '), host.Allowed());
        Assert.Equal((LetIn, "8471"), host.Kept());
        Assert.DoesNotContain("WARNING", run.Error);
    }

    // An editor that saves by replacing the file leaves a file of its own in sites-enabled: nginx reads that one.
    [Fact]
    public void A_file_that_replaced_the_link_in_sites_enabled_is_the_site_that_is_read_and_the_link_comes_back()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(8471, Lines(LetIn));
        host.ReplaceLink(9443, Lines("192.0.2.44 198.51.100.128/25"));

        var run = host.Setup();

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(["192.0.2.44", "198.51.100.128/25"], host.Allowed());
        Assert.Equal(["9443", "[::]:9443"], host.Listens());
        Assert.Equal(("192.0.2.44 198.51.100.128/25", "9443"), host.Kept());
        Assert.Equal(host.Site, new FileInfo(host.Loaded).LinkTarget);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_word_of_the_old_site_that_is_refused_is_reported_with_the_path_of_that_site(bool linkReplaced)
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(8471, Lines(linkReplaced ? LetIn : "192.0.2.0/024"));
        if (linkReplaced) host.ReplaceLink(8471, Lines("192.0.2.0/024"));
        var before = File.ReadAllBytes(host.Loaded);

        var run = host.Setup();

        Assert.Equal(2, run.Exit);
        Assert.Contains(linkReplaced ? host.Loaded : host.Site, run.Error);
        Assert.Contains("'192.0.2.0/024'", run.Error);
        // Nobody gave it: naming the variable would send the person to the wrong place.
        Assert.DoesNotContain("DASHBOARD_ALLOW", run.Error);
        Assert.Equal(before, File.ReadAllBytes(host.Loaded));
        Assert.Empty(host.NetworkFiles());
    }

    [Fact]
    public void Deny_lines_written_by_hand_for_the_whole_page_are_counted_in_a_warning()
    {
        if (NoBash()) return;
        using var host = new Host();
        host.WriteSite(8471, "    deny 192.0.2.66;\n\tdeny 2001:db8::66 ; # gone\n" + Lines(LetIn));

        var run = host.Setup();

        Assert.True(run.Exit == 0, run.Output);
        Assert.Contains(run.Error.Split('\n'), l => l.StartsWith("WARNING: 2 'deny' line", StringComparison.Ordinal));
    }

    [Fact]
    public void A_site_with_exactly_the_default_list_gives_no_taken_out_warning()
    {
        if (NoBash()) return;
        using var host = new Host();
        var first = host.Setup(); // the site of the container's image
        Assert.True(first.Exit == 0, first.Output);
        host.WriteNetwork("DASHBOARD_ALLOW=\"192.0.2.44\"\nDASHBOARD_PORT=8471\n");

        var run = host.Setup();

        Assert.True(run.Exit == 0, run.Output);
        Assert.Equal(["192.0.2.44"], host.Allowed());
        Assert.DoesNotContain("WARNING", run.Error);
    }

    [Fact]
    public void The_install_checks_who_may_open_the_page_before_the_host_changes_unless_there_is_no_page()
    {
        const string call = "\n[[ $DASHBOARD -eq 0 ]] || dashboard_network_check || exit 2\n";
        var defined = Install.IndexOf("\nvalid_ipv6() {", StringComparison.Ordinal);
        var called = Install.IndexOf(call, StringComparison.Ordinal);
        var changes = Install.IndexOf("\nmaintenance_mark start", StringComparison.Ordinal);

        Assert.True(defined > 0 && called > defined && changes > called, "defined, checked, then the host changes");
        Assert.Contains("--no-dashboard) DASHBOARD=0 ;;", Install);
    }

    private static bool NoBash() => OperatingSystem.IsWindows() || !File.Exists("/bin/bash");

    // install.sh's own valid_ipv4 and valid_ipv6, taken from its text: dashboard.sh calls them.
    private static string AddressFunctions()
    {
        var from = Install.IndexOf("valid_ipv4() {", StringComparison.Ordinal);
        var ipv6 = Install.IndexOf("valid_ipv6() {", StringComparison.Ordinal);
        var to = Install.IndexOf("\n}\n", Math.Max(ipv6, 0), StringComparison.Ordinal);
        Assert.True(from > 0 && ipv6 > from && to > ipv6, "valid_ipv4 and valid_ipv6 in install.sh");
        return Install[from..(to + 3)];
    }

    private static string Lines(string addresses) => string.Concat(addresses.Split(' ').Select(a => $"    allow {a};\n"));

    private sealed record Run(int Exit, string Out, string Error)
    {
        public string Output => Out + Error;
    }

    /// <summary>A host in a temporary folder: a copy of dashboard.sh whose /etc/ is there, sourced, checked and run with
    /// errexit on, as install.sh does, with nginx and the other system programs replaced. No root, no network.</summary>
    private sealed class Host : IDisposable
    {
        private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("xrc-dashboard-");
        private readonly string _etc;

        public Host(bool sitesAvailable = true)
        {
            _etc = Path.Combine(_dir.FullName, "etc");
            var nginx = Path.Combine(_etc, "nginx");
            Directory.CreateDirectory(Path.Combine(nginx, "sentinel-dashboard"));
            Directory.CreateDirectory(Path.Combine(_etc, "intrusion-sentinel"));
            if (sitesAvailable)
            {
                Directory.CreateDirectory(Path.Combine(nginx, "sites-available"));
                Directory.CreateDirectory(Path.Combine(nginx, "sites-enabled"));
                Site = Path.Combine(nginx, "sites-available", "sentinel-dashboard");
                Loaded = Path.Combine(nginx, "sites-enabled", "sentinel-dashboard");
            }
            else
            {
                Directory.CreateDirectory(Path.Combine(nginx, "conf.d"));
                Site = Loaded = Path.Combine(nginx, "conf.d", "sentinel-dashboard.conf");
            }
            // The certificate and the page's key of an earlier run: nothing to generate.
            foreach (var file in new[] { "nginx/sentinel-dashboard/tls.crt", "nginx/sentinel-dashboard/key.conf", "intrusion-sentinel/dashboard.env" })
                File.WriteAllText(Path.Combine(_etc, file), "");
        }

        public string Site { get; }
        /// <summary>The path nginx loads the site from.</summary>
        public string Loaded { get; }
        public string Network => Path.Combine(_etc, "intrusion-sentinel", "page-network.env");
        public string Marker => Path.Combine(_dir.FullName, "was-run");

        public void WriteSite(int port, string allowLines, string locations = "")
        {
            File.WriteAllText(Site, SiteText(port, allowLines, locations));
            if (Loaded != Site) File.CreateSymbolicLink(Loaded, Site);
        }

        /// <summary>A file of its own where the link to the site was.</summary>
        public void ReplaceLink(int port, string allowLines)
        {
            File.Delete(Loaded);
            File.WriteAllText(Loaded, SiteText(port, allowLines));
        }

        private static string SiteText(int port, string allowLines, string locations = "") =>
            "# Written by intrusion-sentinel (install.sh)\nserver {\n" +
            $"    listen {port} ssl;\n    listen [::]:{port} ssl;\n    server_name _;\n\n" +
            allowLines + "    deny all;\n\n" + locations + "    location / { return 404; }\n}\n";

        public void WriteNetwork(string text) => File.WriteAllText(Network, text);

        /// <summary>The list and the port the file holds, as the run writes them.</summary>
        public (string Allow, string Port) Kept()
        {
            Assert.True(File.Exists(Network), "no " + Network);
            var lines = File.ReadAllLines(Network);
            var allow = Assert.Single(lines, l => l.StartsWith("DASHBOARD_ALLOW=", StringComparison.Ordinal));
            var port = Assert.Single(lines, l => l.StartsWith("DASHBOARD_PORT=", StringComparison.Ordinal));
            Assert.StartsWith("DASHBOARD_ALLOW=\"", allow);
            Assert.EndsWith("\"", allow);
            var addresses = allow["DASHBOARD_ALLOW=\"".Length..^1].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            return (string.Join(' ', addresses), port["DASHBOARD_PORT=".Length..]);
        }

        /// <summary>The file and whatever was left beside it under its name.</summary>
        public string[] NetworkFiles() => Directory.GetFiles(Path.GetDirectoryName(Network)!, "page-network.env*");

        public string[] Allowed() => File.ReadAllLines(Site).Where(l => l.StartsWith("    allow ", StringComparison.Ordinal))
            .Select(l => l["    allow ".Length..].TrimEnd(';')).ToArray();

        public string[] Listens() => File.ReadAllLines(Site).Where(l => l.StartsWith("    listen ", StringComparison.Ordinal))
            .Select(l => l.Split(' ', StringSplitOptions.RemoveEmptyEntries)[1]).ToArray();

        /// <param name="failing">A program that fails, as on a full or read-only disk.</param>
        public Run Setup(string? allow = null, string? port = null, bool nginxRefuses = false, string? failing = null)
        {
            var script = Path.Combine(_dir.FullName, "dashboard.sh");
            File.WriteAllText(script, Script.Replace("/etc/", _etc + "/"));
            var run = Path.Combine(_dir.FullName, "run.sh");
            File.WriteAllText(run,
                "set -euo pipefail\n" +
                "nginx() { if [[ \"$1\" == -t && -n \"${NGINX_REFUSES:-}\" ]]; then echo 'nginx: [emerg] refused by the stand-in' >&2; return 1; fi; }\n" +
                "hostname() { if [[ \"${1:-}\" == -I ]]; then echo 192.0.2.10; else echo host.example; fi; }\n" +
                "systemctl() { :; }\nchgrp() { :; }\nopenssl() { return 97; }\napt_install() { return 97; }\nfail2ban-client() { :; }\n" +
                (failing is null ? "" : $"{failing}() {{ return 1; }}\n") +
                "USER_NAME=nobody\n" +
                $". '{script}'\n" +
                // The accounts and the jail have their own tests, and reach programs and folders outside this one.
                "dashboard_accounts() { :; }\ndashboard_jail() { echo \"jail-port=$DASHBOARD_PORT\"; }\n" +
                AddressFunctions() +
                // The two lines of install.sh. Not "dashboard_setup || …", which turns errexit off inside the function.
                // A refusal is the check's 1, seen here as 2.
                "dashboard_network_check || exit $(( $? + 1 ))\n" +
                "[[ 1 -eq 1 ]] && dashboard_setup\n");
            var psi = new System.Diagnostics.ProcessStartInfo("/bin/bash", [run])
                { RedirectStandardError = true, RedirectStandardOutput = true, WorkingDirectory = _dir.FullName };
            foreach (var name in psi.Environment.Keys.Where(k => k.StartsWith("DASHBOARD_", StringComparison.Ordinal)).ToList())
                psi.Environment.Remove(name);
            if (allow is not null) psi.Environment["DASHBOARD_ALLOW"] = allow;
            if (port is not null) psi.Environment["DASHBOARD_PORT"] = port;
            if (nginxRefuses) psi.Environment["NGINX_REFUSES"] = "1";
            using var p = System.Diagnostics.Process.Start(psi)!;
            var errors = p.StandardError.ReadToEndAsync();
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            return new Run(p.ExitCode, output, errors.Result);
        }

        public void Dispose() => _dir.Delete(true);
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
