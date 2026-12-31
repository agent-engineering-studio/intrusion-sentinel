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
    public void The_watches_of_Azure_that_are_switched_on_are_listed_and_the_others_are_left_out_and_said()
    {
        if (NoBash) return;
        var dir = Directory.CreateTempSubdirectory("xrc-mcp-etc-");
        try
        {
            var d = Directory.CreateDirectory(Path.Combine(dir.FullName, "azure.d")).FullName;
            File.WriteAllText(Path.Combine(dir.FullName, "azure.env"), "ApiKeys__Hash=x\n");
            File.WriteAllText(Path.Combine(d, "staging.env"), "ApiKeys__Hash=x\nUrls=http://127.0.0.1:8473\n");
            File.WriteAllText(Path.Combine(d, "draft.env"), "Urls=http://127.0.0.1:8474\n");            // never switched on
            File.WriteAllText(Path.Combine(d, "a; return 200.env"), "Urls=http://127.0.0.1:8475\n");    // a name nginx would read
            File.WriteAllText(Path.Combine(d, "UPPER.env"), "Urls=http://127.0.0.1:8476\n");
            File.WriteAllText(Path.Combine(d, "noport.env"), "ApiKeys__Hash=x\n");
            File.WriteAllText(Path.Combine(d, "twice.env"), "Urls=http://127.0.0.1:8477\nurls=http://127.0.0.1:8478\n");
            File.WriteAllText(Path.Combine(d, "public.env"), "Urls=http://0.0.0.0:8479\n");
            File.WriteAllText(Path.Combine(d, "server.env"), "Urls=http://127.0.0.1:8470\n");
            File.WriteAllText(Path.Combine(d, "page.env"), "Urls=http://127.0.0.1:8471\n");
            File.WriteAllText(Path.Combine(d, "first.env"), "Urls=http://127.0.0.1:8472\n");
            File.WriteAllText(Path.Combine(d, "low.env"), "Urls=http://127.0.0.1:443\n");
            File.WriteAllText(Path.Combine(d, "high.env"), "Urls=http://127.0.0.1:70000\n");
            File.WriteAllText(Path.Combine(d, "zsame.env"), "Urls=http://127.0.0.1:8473\n");            // staging's port
            File.WriteAllText(Path.Combine(d, "prod2.env"), "Urls=http://127.0.0.1:08480\n");
            File.WriteAllText(Path.Combine(d, "notes.txt"), "Urls=http://127.0.0.1:8481\n");
            File.WriteAllText(Path.Combine(d, "with-dash.env"), "Urls=http://127.0.0.1:8482\n");
            File.WriteAllText(Path.Combine(d, "aaaaaaaaaaaaaaaaaaaaa.env"), "Urls=http://127.0.0.1:8483\n");   // 21 characters
            File.WriteAllText(Path.Combine(d, "crlf.env"), "Urls=http://127.0.0.1:8484\r\n");
            File.WriteAllText(Path.Combine(d, "slash.env"), "Urls=http://127.0.0.1:8485/\n");
            File.WriteAllText(Path.Combine(d, "byname.env"), "Urls=http://localhost:8486\n");
            File.WriteAllText(Path.Combine(d, "other.env"), "Urls=http://127.0.0.1:8487\nASPNETCORE_URLS=http://0.0.0.0:9000\n");
            File.WriteAllText(Path.Combine(d, "mode.env"), "Urls=http://127.0.0.1:8488\nServer__Mode=host\n");
            File.WriteAllText(Path.Combine(d, "indent.env"), " Urls=http://127.0.0.1:8489\n");
            File.WriteAllText(Path.Combine(d, "crowdsec.env"), "Urls=http://127.0.0.1:8080\n");
            File.WriteAllText(Path.Combine(d, "movedpage.env"), "Urls=http://127.0.0.1:9443\n");

            // Every unit is enabled but the draft's.
            // Every unit is enabled but the draft's; a name systemd would refuse is never given to it.
            var run = Run("systemctl() { [[ \"$*\" =~ ^is-enabled\\ --quiet\\ intrusion-sentinel-azure(@[a-z0-9]+)?$ ]] || { echo \"asked: $*\" >&2; return 1; }; [[ \"$*\" != *@draft ]]; }\nmcp_watches",
                ("ETC_DIR", dir.FullName), ("DASHBOARD_PORT", "9443"));
            Assert.Equal("azure-mcp 8472 -\nazure-mcp-prod2 8480 prod2\nazure-mcp-staging 8473 staging\n", run.Out);
            Assert.DoesNotContain("asked:", run.Err);
            Assert.Equal(4, Count(run.Err, "its name must be lower-case letters and digits"));
            foreach (var hidden in new[] { "return 200", "UPPER", "with-dash", "aaaaaaaa" }) Assert.DoesNotContain(hidden, run.Err);
            foreach (var name in new[] { "noport", "twice", "public", "crlf", "slash", "byname", "other", "mode", "indent" })
                Assert.Contains($"Azure watch {name}: not published, its file must have one line Urls=http://127.0.0.1:<port> and no other that gives an address or a mode", run.Err);
            Assert.Contains("Azure watch crowdsec: not published, port 8080 is not a watch's own", run.Err);
            Assert.Contains("Azure watch movedpage: not published, port 9443 is not a watch's own", run.Err);
            Assert.Contains("Azure watch server: not published, port 8470 is not a watch's own", run.Err);
            Assert.Contains("Azure watch page: not published, port 8471 is not a watch's own", run.Err);
            Assert.Contains("Azure watch first: not published, port 8472 is not a watch's own", run.Err);
            Assert.Contains("Azure watch low: not published, port 443 is not a watch's own", run.Err);
            Assert.Contains("Azure watch high: not published, port 70000 is not a watch's own", run.Err);
            Assert.Contains("Azure watch zsame: not published, port 8473 is already another watch's", run.Err);
            Assert.DoesNotContain("draft", run.Err);

            // The first watch's unit gives its port and its mode: with a line of the file that would win over them, what
            // answers on 8472 may be something else, and it is not published.
            File.AppendAllText(Path.Combine(dir.FullName, "azure.env"), "server__mode=host\n");
            var moved = Run("mcp_watches", ("ETC_DIR", dir.FullName));
            Assert.DoesNotContain("azure-mcp 8472", moved.Out);
            Assert.Contains("Azure watch: not published, azure.env has a line that gives an address or a mode", moved.Err);

            // No watch is switched on: nothing published. A machine with none: nothing, and nothing said.
            Assert.Equal("", Run("systemctl() { return 1; }\nmcp_watches", ("ETC_DIR", dir.FullName)).Out);
            var empty = Run("mcp_watches", ("ETC_DIR", Path.Combine(dir.FullName, "missing")));
            Assert.Equal(("", ""), (empty.Out, empty.Err));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void A_watch_gets_its_MCP_server_and_its_report_by_their_exact_paths_and_nothing_else()
    {
        if (NoBash) return;
        const string text = "nginx_has_modsecurity() { return 1; }\nmcp_site_text /c/tls.crt /c/tls.key 10.90.1.0/27";
        var plain = Run(text).Out;
        var site = Run("MCP_WATCH_LINES=$'azure-mcp 8472 -\\nazure-mcp-staging 8473 staging'\n" + text).Out;

        var locations = site.Split('\n').Where(l => l.TrimStart().StartsWith("location ", StringComparison.Ordinal)).ToArray();
        Assert.Equal(
            [
                "    location = /azure-mcp/mcp { proxy_pass http://127.0.0.1:8472/mcp; }",
                "    location = /azure-mcp/api/cloud { proxy_pass http://127.0.0.1:8472/api/cloud; }",
                "    location = /azure-mcp-staging/mcp { proxy_pass http://127.0.0.1:8473/mcp; }",
                "    location = /azure-mcp-staging/api/cloud { proxy_pass http://127.0.0.1:8473/api/cloud; }",
                "    location / { deny all; }",
            ],
            locations[4..]);
        Assert.Equal(8, Count(site, "proxy_pass "));
        // Inside the same server block: the ranges and "deny all" stand before them, once, and no key is written.
        Assert.Equal(1, Count(site, "server {"));
        Assert.True(site.IndexOf("    deny all;\n", StringComparison.Ordinal) < site.IndexOf("/azure-mcp/mcp", StringComparison.Ordinal));
        Assert.DoesNotContain("X-API-Key", site);
        Assert.DoesNotContain("healthz", site);
        // Without a watch the site is the one it was: only the watches' lines and their comment are added.
        Assert.DoesNotContain("azure-mcp", plain);
        Assert.Equal(plain, string.Join('\n', site.Split('\n').Where(l => !l.Contains("azure-mcp", StringComparison.Ordinal) && !l.Contains("The watches of Azure", StringComparison.Ordinal))));
    }

    [Fact]
    public void Publishing_says_each_watch_and_the_block_for_a_site_of_the_customers_has_one_more_for_each()
    {
        if (NoBash) return;
        var dir = Directory.CreateTempSubdirectory("xrc-mcp-");
        try
        {
            var site = Path.Combine(dir.FullName, "site");
            const string watches = "mcp_watches() { printf 'azure-mcp 8472 -\\nazure-mcp-staging 8473 staging\\n'; }\n";
            var run = Run(watches + $"mcp_site_file() {{ echo '{site}'; }}\nnginx_has_modsecurity() {{ return 1; }}\nss() {{ :; }}\n" +
                          "mcp_certificate() { printf '/c/a\\n/c/b\\n'; }\nnginx() { :; }\nMCP_RANGES=(10.90.1.0/27)\nmcp_site_publish");
            Assert.Equal(
                "MCP server: published on port 443 for 10.90.1.0/27\n" +
                "Azure watch: published at /azure-mcp/mcp (it asks for its own key)\n" +
                "Azure watch staging: published at /azure-mcp-staging/mcp (it asks for its own key)\n", run.Out);
            Assert.Contains("    location = /azure-mcp-staging/api/cloud { proxy_pass http://127.0.0.1:8473/api/cloud; }\n", File.ReadAllText(site));

            // A watch switched off since: published again, its paths are gone.
            Run($"mcp_watches() {{ echo 'azure-mcp 8472 -'; }}\nmcp_site_file() {{ echo '{site}'; }}\nnginx_has_modsecurity() {{ return 1; }}\nss() {{ :; }}\n" +
                "mcp_certificate() { printf '/c/a\\n/c/b\\n'; }\nnginx() { :; }\nMCP_RANGES=(10.90.1.0/27)\nmcp_site_publish");
            Assert.DoesNotContain("staging", File.ReadAllText(site));
            Assert.Contains("/azure-mcp/mcp", File.ReadAllText(site));

            var block = Run(watches + "mcp_block").Out;
            Assert.Contains("  location /intrusion-mcp/ {\n", block);
            // For a watch the same two exact paths as the site, each with its own lock: never the whole service.
            Assert.Contains("  # the watch of Azure: it asks for its own key.", block);
            Assert.Contains("  location = /azure-mcp/mcp {\n      allow <AI agent address>;\n      deny  all;\n      proxy_pass http://127.0.0.1:8472/mcp;\n", block);
            Assert.Contains("  location = /azure-mcp/api/cloud {\n      allow <AI agent address>;\n      deny  all;\n      proxy_pass http://127.0.0.1:8472/api/cloud;\n", block);
            Assert.Contains("  # the watch of Azure 'staging': it asks for its own key.", block);
            Assert.Contains("  location = /azure-mcp-staging/mcp {\n", block);
            Assert.Contains("      proxy_pass http://127.0.0.1:8473/api/cloud;\n", block);
            Assert.DoesNotContain("location /azure-mcp", block);
            Assert.Equal(4, Count(block, "location = /azure-mcp"));
            Assert.DoesNotContain("azure-mcp", Run("mcp_watches() { :; }\nmcp_block").Out);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void The_check_says_a_watch_published_or_not_and_a_path_whose_watch_is_gone_or_moved()
    {
        if (NoBash) return;
        var check = File.ReadAllText(RepoFile("deploy", "linux", "xrc-check"));
        // That part of the check, taken from its text and run on a site and a folder of settings made for the test.
        var from = check.IndexOf("    mcp_published() {", StringComparison.Ordinal);
        var to = check.IndexOf("  fi\nfi\nif [[ -d /etc/nginx/sentinel-dashboard ]]; then\n  if [[ ! -e /etc/nginx/sites-available/sentinel-dashboard", StringComparison.Ordinal);
        Assert.True(from > 0 && to > from);
        var dir = Directory.CreateTempSubdirectory("xrc-mcp-check-");
        try
        {
            var d = Directory.CreateDirectory(Path.Combine(dir.FullName, "azure.d")).FullName;
            File.WriteAllText(Path.Combine(dir.FullName, "azure.env"), "ApiKeys__Hash=x\n");
            File.WriteAllText(Path.Combine(d, "staging.env"), "Urls=http://127.0.0.1:8473\n");   // published
            File.WriteAllText(Path.Combine(d, "added.env"), "Urls=http://127.0.0.1:8475\n");     // switched on after the site
            File.WriteAllText(Path.Combine(d, "started.env"), "Urls=http://127.0.0.1:8476\n");   // started, never enabled
            File.WriteAllText(Path.Combine(d, "moved.env"), "Urls=http://127.0.0.1:8490\n");     // the site has its old port
            File.WriteAllText(Path.Combine(d, "off.env"), "Urls=http://127.0.0.1:8478\n");       // switched off since
            var site = Path.Combine(dir.FullName, "site");
            File.WriteAllText(site, string.Concat(new[] { ("azure-mcp", 8472), ("azure-mcp-staging", 8473), ("azure-mcp-moved", 8477), ("azure-mcp-off", 8478), ("azure-mcp-gone", 8479) }
                .Select(w => $"    location = /{w.Item1}/mcp {{ proxy_pass http://127.0.0.1:{w.Item2}/mcp; }}\n    location = /{w.Item1}/api/cloud {{ proxy_pass http://127.0.0.1:{w.Item2}/api/cloud; }}\n")));
            var run = RunText(
                "set -uo pipefail\nSERVICE=intrusion-sentinel\nMCP_FOR=192.0.2.7\n" + $"ETC_DIR='{dir.FullName}'\nMCP_FILE='{site}'\n" +
                "ok() { echo \"ok $1\"; }\nnote() { echo \"note $1: $2\"; }\noff() { echo \"OFF $1: $2 | $3\"; }\n" +
                "systemctl() { case \"$1 $3\" in 'is-enabled '*@off|'is-enabled '*@started|'is-enabled '*@gone) return 1;; 'is-enabled '*) return 0;; 'is-active '*@started) return 0;; *) return 1;; esac; }\n" +
                check[from..to]);
            Assert.True(run.Code == 0, run.Err);
            Assert.Equal(
                [
                    "ok the watch of Azure: published at /azure-mcp/mcp (it asks for its own key)",
                    "note the watch of Azure 'added': the published site does not lead to it. To publish it: enable its unit if it is only started, then run install.sh again from the package's folder with MCP_ALLOW=\"192.0.2.7\"; the install says why when it leaves a watch out",
                    "ok the watch of Azure 'moved': published at /azure-mcp-moved/mcp (it asks for its own key)",
                    "ok the watch of Azure 'staging': published at /azure-mcp-staging/mcp (it asks for its own key)",
                    "note the watch of Azure 'started': the published site does not lead to it. To publish it: enable its unit if it is only started, then run install.sh again from the package's folder with MCP_ALLOW=\"192.0.2.7\"; the install says why when it leaves a watch out",
                    "OFF the published site: /azure-mcp-moved/ leads to port 8477, and that watch of Azure now answers on another | run install.sh again from the package's folder with MCP_ALLOW=\"192.0.2.7\"",
                    "OFF the published site: /azure-mcp-off/ leads to a watch of Azure that is no longer switched on (port 8478) | run install.sh again from the package's folder with MCP_ALLOW=\"192.0.2.7\": the path is taken away",
                    "OFF the published site: /azure-mcp-gone/ leads to a watch of Azure that is no longer switched on (port 8479) | run install.sh again from the package's folder with MCP_ALLOW=\"192.0.2.7\": the path is taken away",
                ],
                run.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries));
        }
        finally { dir.Delete(true); }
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
            Assert.Equal("MCP server: published on port 443 for 10.90.1.0/27", good.Out.Trim());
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
