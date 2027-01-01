using System.Diagnostics;
using System.Text.RegularExpressions;
using IntrusionSentinel.Core.Parsing;
using Xunit;

namespace IntrusionSentinel.Core.Tests;

/// <summary>deploy/linux/xrc-decoys, run for real in a throwaway folder that stands for the host's root.</summary>
public sealed class DecoyScriptTests : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("xrc-decoys-root-");
    private readonly string _script;

    private const string Backup = "var/backups/db-backup.env", Env = "srv/.env.production", Aws = "root/.aws/credentials";
    private const string Rules = "etc/falco/rules.d/sentinel-decoys.yaml", Site = "etc/intrusion-sentinel/site.env", State = "var/lib/sentinel-decoys";

    public DecoyScriptTests()
    {
        foreach (var d in new[] { "var/backups", "var/lib", "srv", "root", "etc/falco/rules.d", "etc/intrusion-sentinel", "bin" }) Directory.CreateDirectory(At(d));
        File.WriteAllText(At("etc/falco/.sentinel-managed"), "");
        File.WriteAllText(At(Site), "Site__Title=Mine\n");
        // What a host has and the test machine may not: Falco (which says yes or no to the rules), systemd, the service's group.
        Tool("falco", "[[ ! -f \"$0.refuses\" ]]");
        Tool("systemctl", "exit 0");
        Tool("chgrp", "exit 0");
        if (!OperatingSystem.IsLinux()) Tool("sha256sum", "shasum -a 256");
        var text = File.ReadAllText(RepoFile("deploy/linux/xrc-decoys"));
        Assert.Contains("\nROOT=\"\"\n", text);
        Assert.Contains("\nexport PATH=", text);
        text = text.Replace("\nROOT=\"\"\n", $"\nROOT=\"{_root.FullName}\"\n", StringComparison.Ordinal)
            .Replace("\nexport PATH=", $"\nexport PATH={At("bin")}:", StringComparison.Ordinal);
        text = Regex.Replace(text, @"\nif \[\[ \$EUID -ne 0 \]\].*\n", "\n"); // not root here
        _script = At("xrc-decoys");
        File.WriteAllText(_script, text);
    }

    public void Dispose() => _root.Delete(true);

    private string At(string path) => Path.Combine(_root.FullName, path);
    private string Read(string path) => File.ReadAllText(At(path));

    private void Tool(string name, string body)
    {
        File.WriteAllText(At("bin/" + name), $"#!/bin/bash\n{body}\n");
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(At("bin/" + name), (UnixFileMode)0b111_101_101);
    }

    private static string RepoFile(string path)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, path))) return Path.Combine(dir.FullName, path);
        throw new FileNotFoundException(path);
    }

    private (int Code, string Output) Run(string command, string? readers = null, string? web = null)
    {
        var psi = new ProcessStartInfo("/bin/bash", [_script, command]) { RedirectStandardOutput = true, RedirectStandardError = true };
        psi.Environment.Remove("DECOY_READERS");
        psi.Environment.Remove("DECOY_WEB_PATHS");
        if (readers is not null) psi.Environment["DECOY_READERS"] = readers;
        if (web is not null) psi.Environment["DECOY_WEB_PATHS"] = web;
        using var p = Process.Start(psi)!;
        var error = p.StandardError.ReadToEndAsync();
        var output = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode, output + error.Result);
    }

    private void Install(string? readers = null, string? web = null)
    {
        var (code, output) = Run("install", readers, web);
        Assert.True(code == 0, output);
    }

    [Fact]
    public void Install_places_the_decoys_the_rule_and_the_web_paths()
    {
        Install();

        Assert.All([Backup, Env, Aws], f => Assert.True(File.Exists(At(f)), f));
        if (!OperatingSystem.IsWindows())
        {
            Assert.True(File.GetUnixFileMode(At(Env)).HasFlag(UnixFileMode.OtherRead)); // an intruder without root finds it too
            Assert.False(File.GetUnixFileMode(At(Aws)).HasFlag(UnixFileMode.OtherRead));
            // Who can read the rule or the list knows what not to touch.
            foreach (var f in new[] { Rules, State + "/files.tsv" })
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(At(f)));
        }
        var rule = Read(Rules);
        Assert.Contains("- rule: " + FalcoParser.DecoyRule + "\n", rule);
        Assert.Contains("priority: CRITICAL", rule);
        Assert.Contains("evt.is_open_read=true", rule);
        Assert.All(["\"/var/backups/db-backup.env\"", "\"/srv/.env.production\"", "\"/root/.aws/credentials\""], f => Assert.Contains(f, rule));
        Assert.DoesNotContain(_root.FullName, rule);
        var site = Read(Site);
        Assert.StartsWith("Site__Title=Mine\n", site);
        var paths = Regex.Matches(site, "^Logs__DecoyPaths__\\d+=(.+)$", RegexOptions.Multiline).Select(m => m.Groups[1].Value).ToList();
        Assert.NotEmpty(paths);
        Assert.All(paths, p => Assert.True(DecoyPaths.IsValid(p), p));
    }

    [Fact]
    public void The_content_opens_nothing()
    {
        Install();
        var all = Read(Backup) + Read(Env) + Read(Aws);
        foreach (Match m in Regex.Matches(all, @"\d+\.\d+\.\d+\.\d+")) Assert.StartsWith("192.0.2.", m.Value);
        Assert.All(Regex.Matches(all, @"^\w*HOST\w*=(.+)$", RegexOptions.Multiline), m => Assert.EndsWith(".invalid", m.Groups[1].Value.Trim()));
        Assert.Contains("AKIAIOSFODNN7EXAMPLE", all); // AWS's own documentation key; gate:allow-secret
    }

    [Fact]
    public void Only_the_backup_programs_and_the_customers_own_are_left_out_by_the_path_of_the_executable()
    {
        Install(readers: "/opt/veeam/agent, /usr/local/bin/duplicity");
        var rule = Read(Rules);
        Assert.Contains("items: [\"/usr/bin/restic\", \"/usr/local/bin/restic\", \"/usr/bin/borg\", \"/usr/local/bin/borg\", \"/opt/veeam/agent\", \"/usr/local/bin/duplicity\"]", rule);
        Assert.Contains("not proc.exepath in (xrc_decoy_readers)", rule);
        // borg is a Python script: its executable is python3, and only the script's path tells it from any other.
        Assert.Contains("proc.args startswith \"/usr/bin/borg \"", rule);
        Assert.DoesNotContain("proc.name", rule);

        Install(); // a later run that gives none keeps them
        Assert.Contains("/opt/veeam/agent", Read(Rules));
        Install(readers: "none");
        Assert.DoesNotContain("/opt/veeam/agent", Read(Rules));
        Assert.Contains("/usr/bin/restic", Read(Rules));
    }

    [Theory]
    [InlineData("restic", null)]
    [InlineData("/usr/bin/python3", null)]
    [InlineData("/bin/bash", null)]
    [InlineData("/usr/bin/cat", null)]
    [InlineData("/opt/x\"]", null)]
    [InlineData(null, "/")]
    [InlineData(null, "admin")]
    [InlineData(null, "/a?b=1")]
    public void A_setting_that_would_blind_the_decoys_or_flag_visitors_is_refused_before_anything_changes(string? readers, string? web)
    {
        Assert.Equal(2, Run("check", readers, web).Code);
        Assert.Equal(2, Run("install", readers, web).Code);
        Assert.False(File.Exists(At(Env)));
        Assert.False(File.Exists(At(Rules)));
    }

    [Fact]
    public void The_customers_files_are_never_touched()
    {
        File.WriteAllText(At(Env), "REAL=1\n");
        Directory.CreateDirectory(At("root/.aws"));

        Install();

        Assert.Equal("REAL=1\n", Read(Env));
        Assert.False(File.Exists(At(Aws))); // someone uses AWS here: nothing is added to their folder
        Assert.DoesNotContain("/srv/.env.production", Read(Rules)); // nor watched: a real file has real readers
        Assert.True(File.Exists(At(Backup)));

        Assert.Equal(0, Run("remove").Code);
        Assert.Equal("REAL=1\n", Read(Env));
        Assert.True(Directory.Exists(At("root/.aws")));
        Assert.False(File.Exists(At(Backup)));
    }

    [Fact]
    public void A_second_install_changes_nothing()
    {
        Install(web: "/old-shop/");
        var before = new[] { Backup, Env, Aws, Rules, Site, State + "/files.tsv" }.Select(f => (Read(f), File.GetLastWriteTimeUtc(At(Env)))).ToList();
        Install();
        Assert.Equal(before, new[] { Backup, Env, Aws, Rules, Site, State + "/files.tsv" }.Select(f => (Read(f), File.GetLastWriteTimeUtc(At(Env)))).ToList());
        Assert.Contains("Logs__DecoyPaths__0=/old-shop/\n", Read(Site));

        Install(web: "none");
        Assert.DoesNotContain("DecoyPaths", Read(Site));
        Install();
        Assert.DoesNotContain("DecoyPaths", Read(Site)); // none is kept too
    }

    [Fact]
    public void Remove_takes_away_only_what_was_created_and_is_unchanged()
    {
        Install();
        File.AppendAllText(At(Env), "REAL_KEY=now used by someone\n");

        var (code, output) = Run("remove");

        Assert.True(code == 0, output);
        Assert.Contains("/srv/.env.production", output);
        Assert.True(File.Exists(At(Env)));
        Assert.All([Backup, Aws, Rules], f => Assert.False(File.Exists(At(f)), f));
        Assert.False(Directory.Exists(At("root/.aws"))); // it was ours, and empty
        Assert.False(Directory.Exists(At(State)));
        Assert.Equal("Site__Title=Mine\n", Read(Site));
        Assert.Equal(0, Run("remove").Code); // again: nothing to do
    }

    [Fact]
    public void Rules_falco_refuses_leave_the_host_as_it_was()
    {
        File.WriteAllText(At("bin/falco.refuses"), "");
        Assert.NotEqual(0, Run("install").Code);
        Assert.All([Backup, Env, Aws, Rules], f => Assert.False(File.Exists(At(f)), f));
        Assert.Equal("Site__Title=Mine\n", Read(Site));
        Assert.Empty(Directory.GetFiles(At("etc/falco/rules.d")));
    }

    [Fact]
    public void Without_the_toolkits_falco_nothing_is_installed()
    {
        File.Delete(At("etc/falco/.sentinel-managed"));
        Assert.NotEqual(0, Run("install").Code);
        Assert.False(File.Exists(At(Env)));
    }

    [Fact]
    public void Status_says_what_is_there_and_reads_no_decoy_under_its_own_name()
    {
        Install();
        File.AppendAllText(At(Backup), "x");
        File.Delete(At(Aws));
        var output = Run("status").Output;
        Assert.Matches(@"/srv/\.env\.production\s+in place", output);
        Assert.Matches(@"/var/backups/db-backup\.env\s+changed", output);
        Assert.Matches(@"/root/\.aws/credentials\s+missing", output);
        // The link the check reads instead of the decoy (Falco sees the name that is opened) does not stay behind.
        Assert.Equal([".env.production"], Directory.GetFileSystemEntries(At("srv")).Select(Path.GetFileName));
    }

    [Fact]
    public void The_installer_offers_it_only_on_request_and_the_package_ships_it()
    {
        var guardians = File.ReadAllText(RepoFile("deploy/linux/guardians.sh"));
        Assert.Matches("(?m)^GUARDIANS_SUPPORTED=\".*\\bdecoys\\b.*\"$", guardians);
        var install = File.ReadAllText(RepoFile("deploy/linux/install.sh"));
        Assert.Contains("DECOY_(READERS|WEB_PATHS)", install);
        var package = File.ReadAllText(RepoFile("deploy/package.sh"));
        Assert.Contains("\"$HERE/deploy/linux/xrc-decoys\"", package);
        Assert.Contains("\"$DIST/xrc-decoys\"", package);
        Assert.DoesNotMatch("ARG GUARDIANS=.*decoys", File.ReadAllText(RepoFile("deploy/docker/Dockerfile")));
        // The container's start rewrites its own Logs__ lines, not the decoys'.
        Assert.DoesNotContain("grep -v '^Logs__' ", File.ReadAllText(RepoFile("deploy/docker/files/usr/local/sbin/xrc-docker-start")));
    }
}
