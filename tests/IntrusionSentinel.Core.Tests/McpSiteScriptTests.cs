using System.Diagnostics;
using Xunit;

namespace IntrusionSentinel.Core.Tests;

/// <summary>mcp-site.sh (bash), the MCP server published by the package on port 443, and what install.sh checks before
/// it: read as text, and the functions run with nginx replaced by a stub. Nothing listens and nothing is installed.</summary>
public sealed class McpSiteScriptTests
{
    private static readonly string ScriptPath = RepoFile("deploy", "linux", "mcp-site.sh");
    private static readonly string Script = File.ReadAllText(ScriptPath);
    private static readonly string Install = File.ReadAllText(RepoFile("deploy", "linux", "install.sh"));
    private static bool NoBash => OperatingSystem.IsWindows() || !File.Exists("/bin/bash");

    [Fact]
    public void The_site_serves_what_an_agent_calls_to_the_given_ranges_and_carries_no_key()
    {
        if (NoBash) return;
        var site = Run("nginx_has_modsecurity() { return 1; }\nmcp_site_text /c/tls.crt /c/tls.key 10.90.1.0/27 2001:db8::/48").Out;

        Assert.StartsWith("# Written by Intrusion Sentinel (mcp-site.sh). Changed by hand, it is overwritten.\n", site);
        Assert.Contains("    listen 443 ssl;\n    listen [::]:443 ssl;\n", site);
        // The lock is on the whole site, before any path: the ranges, then nobody else.
        var server = site.IndexOf("server {", StringComparison.Ordinal);
        var allow = site.IndexOf("    allow 10.90.1.0/27;\n    allow 2001:db8::/48;\n    deny all;\n", StringComparison.Ordinal);
        var location = site.IndexOf("    location ", StringComparison.Ordinal);
        Assert.True(server > 0 && allow > server && location > allow, "allow and deny in the server block, before the locations");
        // Four things an agent calls, each to the same path of the server, and nothing else: not the page, not its
        // sign-in, not the routes that answer without a key (/healthz, /livez, /brand, /logo).
        Assert.Equal(
            [
                "    location = /intrusion-mcp/mcp { proxy_pass http://127.0.0.1:8470/mcp; }",
                "    location /intrusion-mcp/api/ { proxy_pass http://127.0.0.1:8470/api/; }",
                "    location = /intrusion-mcp/a2a { proxy_pass http://127.0.0.1:8470/a2a; }",
                "    location = /intrusion-mcp/.well-known/agent-card.json { proxy_pass http://127.0.0.1:8470/.well-known/agent-card.json; }",
                "    location / { deny all; }",
            ],
            site.Split('\n').Where(l => l.TrimStart().StartsWith("location ", StringComparison.Ordinal)).ToArray());
        Assert.Equal(4, Count(site, "proxy_pass "));
        Assert.DoesNotContain("return 404", site);
        Assert.Contains("    proxy_set_header X-Real-IP $remote_addr;\n", site);
        Assert.Contains("    server_tokens off;\n", site);
        Assert.Contains("    keepalive_timeout 60s;\n", site);
        // Its own log: the agent's calls are not the sites' traffic the package reads to find attackers.
        Assert.Contains("    access_log /var/log/nginx/intrusion-sentinel-mcp.log;\n", site);
        Assert.Contains("    ssl_certificate     /c/tls.crt;\n    ssl_certificate_key /c/tls.key;\n", site);
        // The caller sends its own key: the site never adds one, and never names the page's.
        Assert.DoesNotContain("X-API-Key", site);
        Assert.DoesNotContain("key.conf", site);
        Assert.DoesNotContain("modsecurity", site);
    }

    [Fact]
    public void No_watch_of_a_cloud_has_a_path_in_the_site_the_one_server_answers_for_them()
    {
        if (NoBash) return;
        // One server for everything (specification 015): whatever watches the machine has, the site is the machine's alone.
        var site = Run("nginx_has_modsecurity() { return 1; }\nMCP_WATCH_LINES=$'azure-mcp 8472 -\\nazure-mcp-staging 8473 staging'\nmcp_site_text /c/tls.crt /c/tls.key 10.90.1.0/27").Out;
        Assert.DoesNotContain("azure-mcp", site);
        Assert.DoesNotContain("8472", site);
        Assert.Equal(4, Count(site, "proxy_pass "));
        Assert.Contains("One server for everything: it answers for the watches of a cloud on", site);
        // The script no longer lists the watches for the site, and the block for a customer's site is one block.
        Assert.DoesNotContain("mcp_watches()", Script);
        Assert.DoesNotContain("MCP_WATCH_LINES", Script);
        var block = Run("mcp_block").Out;
        Assert.Contains("  location /intrusion-mcp/ {\n", block);
        Assert.DoesNotContain("azure-mcp", block);
        Assert.Equal(1, Count(block, "proxy_pass "));
    }

    [Fact]
    public void Publishing_says_that_the_one_server_answers_for_every_watch()
    {
        if (NoBash) return;
        var dir = Directory.CreateTempSubdirectory("xrc-mcp-");
        try
        {
            var site = Path.Combine(dir.FullName, "site");
            var run = Run($"mcp_site_file() {{ echo '{site}'; }}\nnginx_has_modsecurity() {{ return 1; }}\nss() {{ :; }}\n" +
                          "mcp_certificate() { printf '/c/a\\n/c/b\\n'; }\nnginx() { :; }\nMCP_RANGES=(10.90.1.0/27)\nmcp_site_publish");
            Assert.Equal("MCP server: published on port 443 for 10.90.1.0/27. It answers for the machine and for every watch of a cloud on it, with the machine's own keys\n", run.Out);
            Assert.DoesNotContain("azure-mcp", File.ReadAllText(site));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void The_paths_an_earlier_version_gave_to_the_watches_are_taken_away_and_nothing_else_of_the_site_changes()
    {
        if (NoBash) return;
        var dir = Directory.CreateTempSubdirectory("xrc-mcp-old-");
        try
        {
            var site = Path.Combine(dir.FullName, "site");
            // The site as version 0.18 wrote it: the machine's paths, then two for each watch, for a person's addresses and certificate.
            var plain = Run("nginx_has_modsecurity() { return 1; }\nmcp_site_text /c/mine.crt /c/mine.key 192.0.2.7 198.51.100.0/24").Out;
            var old = plain.Replace("    location / { deny all; }\n",
                "    # The watches of Azure that are switched on: each is another service, and asks for its own key.\n" +
                "    location = /azure-mcp/mcp { proxy_pass http://127.0.0.1:8472/mcp; }\n" +
                "    location = /azure-mcp/api/cloud { proxy_pass http://127.0.0.1:8472/api/cloud; }\n" +
                "    location = /azure-mcp-staging/mcp { proxy_pass http://127.0.0.1:8473/mcp; }\n" +
                "    location = /azure-mcp-staging/api/cloud { proxy_pass http://127.0.0.1:8473/api/cloud; }\n" +
                "    location / { deny all; }\n", StringComparison.Ordinal);
            Assert.NotEqual(plain, old);
            File.WriteAllText(site, old);

            var run = Run($"mcp_site_file() {{ echo '{site}'; }}\nnginx() {{ :; }}\nmcp_site_unpublish_watches\necho \"rc=$?\"");
            Assert.Contains("MCP server: 2 path(s) of the watches of Azure were taken away from the site. The machine's own server answers for every watch now, with the machine's keys (intrusion_cloud_alerts)\n", run.Out);
            Assert.Contains("rc=0\n", run.Out);
            // Exactly the site of today for the same addresses and the same certificate.
            Assert.Equal(plain, File.ReadAllText(site));

            // Nothing left to take away: nothing is said and nothing is written.
            var again = Run($"mcp_site_file() {{ echo '{site}'; }}\nnginx() {{ echo called; }}\nmcp_site_unpublish_watches\necho \"rc=$?\"");
            Assert.Equal("rc=1\n", again.Out);

            // nginx refuses the site without them: the one that was there comes back, and that is said.
            File.WriteAllText(site, old);
            var refused = Run($"mcp_site_file() {{ echo '{site}'; }}\nnginx() {{ echo 'nginx: [emerg] no'; return 1; }}\nmcp_site_unpublish_watches\necho \"rc=$?\"");
            Assert.Contains("rc=1\n", refused.Out);
            Assert.Contains("could not be taken away, nginx refused the site without them (the one that was there is kept)", refused.Err);
            Assert.Equal(old, File.ReadAllText(site));

            // The rewrite fails half-way (a full disk): the site is as it was, and nothing says that it went well.
            File.WriteAllText(site, old);
            var full = Run($"mcp_site_file() {{ echo '{site}'; }}\nnginx() {{ :; }}\nsed() {{ return 1; }}\nmcp_site_unpublish_watches\necho \"rc=$?\"");
            Assert.Contains("rc=1\n", full.Out);
            Assert.DoesNotContain("were taken away", full.Out);
            Assert.Contains("could not be taken away from the site (it is left as it was)", full.Err);
            Assert.Equal(old, File.ReadAllText(site));

            // A site a person wrote is theirs, whatever is in it.
            File.WriteAllText(site, "server {\n    location = /azure-mcp/mcp { proxy_pass http://127.0.0.1:8472/mcp; }\n}\n");
            Assert.Equal("rc=1\n", Run($"mcp_site_file() {{ echo '{site}'; }}\nnginx() {{ :; }}\nmcp_site_unpublish_watches\necho \"rc=$?\"").Out);
            Assert.Contains("/azure-mcp/mcp", File.ReadAllText(site));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void An_upgrade_takes_the_old_paths_away_without_being_asked_and_the_check_says_what_is_left()
    {
        // A run that does not give MCP_ALLOW leaves the site's addresses as they are, and still takes the watches' paths away.
        Assert.Contains("(kept)\"\n  # The paths an earlier version gave to each watch of Azure go: this server answers for every watch now.\n  if mcp_site_unpublish_watches; then\n    MCP_STATE=changed\n", Install);
        // Where nothing is started, the paths still answer until nginx is reloaded: said.
        Assert.Contains("[[ $START -eq 1 ]] || echo \"MCP server: nginx still serves those paths until its next reload (sudo systemctl reload nginx)\"", Install);
        // An upgrade says in plain words what a key now reads and what stops answering, once.
        Assert.Contains("echo \"CHANGED: one MCP server for everything.", Install);
        Assert.Contains("Every key that reads the machine now reads every watch too: the main key, the propose key and every read key.", Install);
        Assert.Contains("must be connected to /intrusion-mcp/mcp instead, with the machine's key.", Install);
        Assert.Contains("remove them by hand: the install does not touch your site.", Install);
        Assert.Contains("[[ -f \"$TOOLKIT_STATE_DIR/cloud-watches.tsv\" ]] || CLOUD_FIRST=1", Install);
        // The watches that are set up are listed for the machine's server by name only: nothing of a settings file is read.
        Assert.Contains("if [[ \"$name\" =~ ^[a-z0-9]{1,20}$ && \"$name\" != default ]]; then printf '%s\\tazure\\n' \"$name\"; fi", Install);
        Assert.DoesNotContain("each with\nits own key", Install);
        var check = File.ReadAllText(RepoFile("deploy", "linux", "xrc-check"));
        // The check no longer tells a person to publish each watch for an AI agent.
        Assert.DoesNotContain("the published site does not lead to it", check);
        Assert.DoesNotContain("it asks for its own key", check);
        Assert.Contains("off \"the published site\" \"it still has $MCP_OLD path(s) of a watch of Azure, from an earlier version\"", check);
        Assert.Contains("ok \"one MCP server for everything: the machine's own answers for $CLOUD_REPORTS watch(es) of a cloud (intrusion_cloud_alerts), with the machine's keys\"", check);
        // A watch that has just started is a note; one that wrote nothing for three hours is off.
        Assert.Contains("it has not written its report for the machine's MCP server yet: it comes at its first reading", check);
        Assert.Contains("it runs and wrote no report for the machine's MCP server in the last 3 hours: an AI agent sees it as stopped", check);
        // A watch's folder is named in lower-case letters and digits before its name goes anywhere.
        Assert.Contains("[[ -z \"$w\" || \"$w\" =~ ^[a-z0-9]{1,20}$ ]] || continue", check);
    }

    [Fact]
    public void The_WAF_is_named_only_when_nginx_has_its_module()
    {
        if (NoBash) return;
        var site = Run("nginx_has_modsecurity() { return 0; }\nmcp_site_text /c/a /c/b 10.90.1.0/27").Out;
        Assert.Contains("    deny all;\n\n    modsecurity off;\n", site);
    }

    [Theory]
    // Another site of the customer's listens on 443, in any of the forms nginx takes.
    [InlineData("# configuration file /etc/nginx/sites-enabled/shop:\nserver {\n    listen 443 ssl;\n}\n", "/etc/nginx/sites-enabled/shop")]
    [InlineData("# configuration file /etc/nginx/conf.d/app.conf:\nserver {\n\tlisten [::]:443 ssl http2;\n}\n", "/etc/nginx/conf.d/app.conf")]
    [InlineData("# configuration file /etc/nginx/nginx.conf:\nhttp {\n  server { listen 80; }\n}\n# configuration file /etc/nginx/conf.d/a.conf:\n  listen 0.0.0.0:443;\n", "/etc/nginx/conf.d/a.conf")]
    // Our own site, the page on its port, port 80 and a port that only ends in 443 are not "another site on 443".
    [InlineData("# configuration file /etc/nginx/sites-enabled/intrusion-sentinel-mcp:\nserver {\n    listen 443 ssl;\n}\n", "")]
    [InlineData("# configuration file /etc/nginx/conf.d/intrusion-sentinel-mcp.conf:\nserver {\n    listen 443 ssl;\n}\n", "")]
    [InlineData("# configuration file /etc/nginx/sites-enabled/sentinel-dashboard:\nserver {\n    listen 8471 ssl;\n    listen 80;\n    listen 8443 ssl;\n    listen 4430;\n}\n", "")]
    [InlineData("# configuration file /etc/nginx/sites-enabled/x:\n    # listen 443 ssl;\n    listen 80; # not listen 443;\n", "")]
    // A server written on one line, a quoted port, a default server, a name before the port.
    [InlineData("# configuration file /etc/nginx/conf.d/one.conf:\nserver { listen 443 ssl; server_name a.example; }\n", "/etc/nginx/conf.d/one.conf")]
    [InlineData("# configuration file /etc/nginx/conf.d/q.conf:\n    listen \"443\" ssl;\n", "/etc/nginx/conf.d/q.conf")]
    [InlineData("# configuration file /etc/nginx/conf.d/d.conf:\n    listen 443 default_server;\n", "/etc/nginx/conf.d/d.conf")]
    [InlineData("# configuration file /etc/nginx/conf.d/n.conf:\n    server_name x; listen localhost:443;\n", "/etc/nginx/conf.d/n.conf")]
    public void Another_site_on_port_443_is_found_in_what_nginx_says_of_its_configuration(string configuration, string expected)
    {
        if (NoBash) return;
        var run = Run("nginx() { printf '%s' \"$NGINX_SAYS\"; }\nmcp_other_site_on_443 yes", ("NGINX_SAYS", configuration));
        Assert.Equal(expected, run.Out.Trim());
    }

    [Fact]
    public void A_file_with_our_name_that_is_not_ours_counts_as_another_site()
    {
        if (NoBash) return;
        // Left out of the search only when the file is really ours: asked with "no", our name is a site like any other.
        var says = "# configuration file /etc/nginx/sites-enabled/intrusion-sentinel-mcp:\n    listen 443 ssl;\n";
        Assert.Equal("/etc/nginx/sites-enabled/intrusion-sentinel-mcp",
            Run("nginx() { printf '%s' \"$NGINX_SAYS\"; }\nmcp_other_site_on_443 no", ("NGINX_SAYS", says)).Out.Trim());
    }

    [Theory]
    [InlineData("LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=1,fd=6),(\"nginx\",pid=2,fd=6))", "")]
    [InlineData("LISTEN 0 4096 *:443 *:* users:((\"caddy\",pid=9,fd=7))", "caddy")]
    [InlineData("LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=1,fd=6))\nLISTEN 0 128 [::]:443 [::]:* users:((\"docker-proxy\",pid=5,fd=4))", "docker-proxy")]
    [InlineData("LISTEN 0 128 0.0.0.0:443 0.0.0.0:*", "another program")]
    [InlineData("", "")]
    public void A_program_other_than_nginx_on_port_443_is_named(string listeners, string expected)
    {
        if (NoBash) return;
        var run = Run("ss() { printf '%s\\n' \"$SS_SAYS\"; }\nmcp_other_program_on_443", ("SS_SAYS", listeners));
        Assert.Equal(expected, run.Out.Trim());
    }

    [Fact]
    public void A_file_of_the_same_name_that_a_person_wrote_is_never_ours()
    {
        if (NoBash) return;
        var dir = Directory.CreateTempSubdirectory("xrc-mcp-");
        try
        {
            var theirs = Path.Combine(dir.FullName, "theirs");
            var ours = Path.Combine(dir.FullName, "ours");
            File.WriteAllText(theirs, "server { listen 443 ssl; }\n");
            File.WriteAllText(ours, "# Written by Intrusion Sentinel (mcp-site.sh). Changed by hand, it is overwritten.\nserver {\n    allow 10.90.1.0/27;\n    allow 192.0.2.7;\n    deny all;\n}\n");

            Assert.Equal("no", Run($"mcp_site_ours '{theirs}' || echo no").Out.Trim());
            Assert.Equal("yes", Run($"mcp_site_ours '{ours}' && echo yes").Out.Trim());
            Assert.Equal("no", Run($"mcp_site_ours '{dir.FullName}/missing' || echo no").Out.Trim());
            Assert.Equal("10.90.1.0/27 192.0.2.7", Run($"mcp_site_ranges '{ours}'").Out.Trim());

            // Publishing and removing stop at a file that is not ours, before nginx is even asked.
            var publish = Run($"mcp_site_file() {{ echo '{theirs}'; }}\nnginx() {{ echo asked; }}\nMCP_RANGES=(10.90.1.0/27)\nmcp_site_publish || echo refused");
            Assert.Equal("refused", publish.Out.Trim());
            Assert.Contains("was not written by the install", publish.Err);
            Assert.Equal("server { listen 443 ssl; }\n", File.ReadAllText(theirs));
            Assert.Equal("kept", Run($"mcp_site_file() {{ echo '{theirs}'; }}\nmcp_site_remove || echo kept").Out.Trim());
            Assert.True(File.Exists(theirs));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void Nothing_is_written_when_another_site_holds_the_port_and_the_block_is_printed()
    {
        if (NoBash) return;
        var dir = Directory.CreateTempSubdirectory("xrc-mcp-");
        try
        {
            var site = Path.Combine(dir.FullName, "site");
            var run = Run($"mcp_site_file() {{ echo '{site}'; }}\n" +
                          "nginx() { printf '# configuration file /etc/nginx/sites-enabled/shop:\\n listen 443 ssl;\\n'; }\n" +
                          "MCP_RANGES=(10.90.1.0/27)\nmcp_site_publish || echo refused");
            Assert.Equal("refused", run.Out.Trim());
            Assert.Contains("another site already listens on port 443 (/etc/nginx/sites-enabled/shop)", run.Err);
            Assert.Contains("location /intrusion-mcp/ {", run.Err);
            Assert.False(File.Exists(site));

            // The same when the port is held by a program that is not nginx, which nginx -t would not see.
            var held = Run($"mcp_site_file() {{ echo '{site}'; }}\nnginx() {{ :; }}\n" +
                           "ss() { printf 'LISTEN 0 4096 *:443 *:* users:((\"haproxy\",pid=9,fd=7))\\n'; }\n" +
                           "MCP_RANGES=(10.90.1.0/27)\nmcp_site_publish || echo refused");
            Assert.Equal("refused", held.Out.Trim());
            Assert.Contains("port 443 is held by haproxy, not by nginx", held.Err);
            Assert.False(File.Exists(site));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void A_site_nginx_refuses_is_removed_after_its_reason_is_read()
    {
        if (NoBash) return;
        var dir = Directory.CreateTempSubdirectory("xrc-mcp-");
        try
        {
            var site = Path.Combine(dir.FullName, "site");
            // nginx -T says there is no other site; nginx -t refuses, as long as our file is there.
            var body = $"mcp_site_file() {{ echo '{site}'; }}\nnginx_has_modsecurity() {{ return 1; }}\nss() {{ :; }}\n" +
                       $"mcp_certificate() {{ printf '/c/a\\n/c/b\\n'; }}\n" +
                       $"nginx() {{ if [[ \"$1\" == -t ]]; then if [[ -f '{site}' ]]; then echo 'nginx: [emerg] bind refused' >&2; return 1; fi; echo 'test is successful' >&2; fi; }}\n" +
                       "MCP_RANGES=(10.90.1.0/27)\nmcp_site_publish || echo refused";
            var run = Run(body);
            Assert.Equal("refused", run.Out.Trim());
            Assert.Contains("nginx refused the site:", run.Err);
            Assert.Contains("[emerg] bind refused", run.Err);
            Assert.DoesNotContain("test is successful", run.Err);
            Assert.False(File.Exists(site));

            // And when nginx accepts it, the site is there, ours, and said with its ranges.
            var good = Run(body.Replace("if [[ -f '" + site + "' ]]; then echo 'nginx: [emerg] bind refused' >&2; return 1; fi; ", ""));
            Assert.StartsWith("MCP server: published on port 443 for 10.90.1.0/27. ", good.Out.Trim());
            Assert.Equal("yes", Run($"mcp_site_ours '{site}' && echo yes").Out.Trim());

            // A change nginx refuses leaves the site that worked, word for word.
            var working = File.ReadAllText(site);
            var changed = Run(body.Replace("MCP_RANGES=(10.90.1.0/27)", "MCP_RANGES=(192.0.2.7)"));
            Assert.Equal("refused", changed.Out.Trim());
            Assert.Contains("the one that was there is kept", changed.Err);
            Assert.Equal(working, File.ReadAllText(site));

            Assert.Equal("MCP server: no longer published", Run($"mcp_site_file() {{ echo '{site}'; }}\nmcp_site_remove").Out.Trim());
            Assert.False(File.Exists(site));
        }
        finally { dir.Delete(true); }
    }

    [Theory]
    [InlineData("10.90.1.0/27", "")]
    [InlineData("192.0.2.7", "")]
    [InlineData("2001:db8::/48", "")]
    [InlineData("0.0.0.0/0", "nothing wider than /8")]
    [InlineData("::/0", "nothing wider than /32")]
    [InlineData("10.0.0.0/7", "nothing wider than /8")]
    [InlineData("0.0.0.0/1", "nothing wider than /8")]
    [InlineData("any", "is not an IPv4 or IPv6 address or network")]
    [InlineData("10.90.1.0/27;", "the network prefix must be")]
    [InlineData("10.90.1.0;/27", "is not an IPv4 or IPv6 address or network")]
    [InlineData("10.90.1.0/x", "the network prefix must be")]
    [InlineData("example.com", "is not an IPv4 or IPv6 address or network")]
    [InlineData("2001:db8:0:0:0:0:0:1:", "is not an IPv4 or IPv6 address or network")]   // nginx would refuse it later
    [InlineData("1::2:", "is not an IPv4 or IPv6 address or network")]
    [InlineData(":1::2", "is not an IPv4 or IPv6 address or network")]
    [InlineData("::1", "")]
    [InlineData("2001:db8::", "")]
    public void A_range_is_an_address_or_a_network_and_never_the_whole_internet(string range, string problem)
    {
        if (NoBash) return;
        // The install's own functions, taken from its text: the same rules as the trusted sources.
        var from = Install.IndexOf("valid_ipv4() {", StringComparison.Ordinal);
        var to = Install.IndexOf("if [[ -n \"${TRUSTED_SOURCES:-}\" && \"${TRUSTED_SOURCES,,}\" != none ]]; then", StringComparison.Ordinal);
        Assert.True(from > 0 && to > from);
        // The install needs bash 4 (it lowers text with ${x,,}): an older bash, as on a Mac, cannot run this part.
        var run = RunText("(( BASH_VERSINFO[0] >= 4 )) || exit 9\nset -euo pipefail\n" + Install[from..to] + "\nsource_problem \"$RANGE\"\n", ("RANGE", range));
        if (run.Code == 9) return;
        Assert.True(run.Code == 0, run.Err);
        var said = run.Out.Trim();
        if (problem.Length == 0) Assert.Equal("", said); else Assert.Contains(problem, said);
    }

    [Fact]
    public void The_install_checks_the_request_before_the_host_changes_and_leaves_the_machine_alone_without_it()
    {
        var check = Install.IndexOf("[[ -z \"$why\" ]] || { echo \"MCP_ALLOW: $why\" >&2; exit 2; }", StringComparison.Ordinal);
        var empty = Install.IndexOf("MCP_ALLOW: give at least one address or network, or none to remove the site", StringComparison.Ordinal);
        var certificate = Install.IndexOf("the certificate and its key go together", StringComparison.Ordinal);
        var changes = Install.IndexOf("maintenance_mark start", StringComparison.Ordinal);
        var publish = Install.IndexOf("if mcp_site_publish; then", StringComparison.Ordinal);
        Assert.True(check > 0 && empty > check && certificate > empty && certificate < changes && changes < publish,
            "ranges and certificate checked, then the host changes, then the site");
        // Not given: nothing is published and nothing removed; "none" removes; a refusal never stops the install.
        Assert.Contains("elif [[ ${#MCP_RANGES[@]} -gt 0 ]]; then\n  if mcp_site_publish; then\n    MCP_STATE=published\n", Install);
        Assert.Contains("if [[ \"${MCP_ALLOW:-}\" =~ ^[Nn][Oo][Nn][Ee]$ ]]; then\n  if mcp_site_remove; then", Install);
        // A removed site is taken from a running nginx at once, also when the install starts nothing.
        Assert.Contains("  echo \"MCP server: no longer published\"\n  mcp_site_start removed\n", Script);
        Assert.Contains("|MCP_(ALLOW|CERT|CERT_KEY)|", Install);
        // The package carries the script, and the check says the site.
        Assert.Contains("deploy/linux/mcp-site.sh", File.ReadAllText(RepoFile("deploy", "package.sh")));
        var checkScript = File.ReadAllText(RepoFile("deploy", "linux", "xrc-check"));
        Assert.Contains("ok \"the MCP server: published on port 443 for $MCP_FOR (every call still needs its key)\"", checkScript);
        Assert.Contains("grep -q '^# Written by Intrusion Sentinel (mcp-site.sh)'", checkScript);
    }

    private static (string Out, string Err, int Code) Run(string body, params (string Name, string Value)[] environment) =>
        RunText("set -uo pipefail\nsystemctl() { return 0; }\ndashboard_nginx() { return 0; }\n" + $". '{ScriptPath}'\n" + body + "\n", environment);

    private static (string Out, string Err, int Code) RunText(string text, params (string Name, string Value)[] environment)
    {
        var dir = Directory.CreateTempSubdirectory("xrc-mcp-run-");
        try
        {
            var run = Path.Combine(dir.FullName, "run.sh");
            File.WriteAllText(run, text);
            var psi = new ProcessStartInfo("/bin/bash", [run]) { RedirectStandardError = true, RedirectStandardOutput = true };
            foreach (var (name, value) in environment) psi.Environment[name] = value;
            using var p = Process.Start(psi)!;
            var error = p.StandardError.ReadToEndAsync();
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            return (output, error.Result, p.ExitCode);
        }
        finally { dir.Delete(true); }
    }

    private static int Count(string text, string part)
    {
        var n = 0;
        for (var i = text.IndexOf(part, StringComparison.Ordinal); i >= 0; i = text.IndexOf(part, i + part.Length, StringComparison.Ordinal)) n++;
        return n;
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
