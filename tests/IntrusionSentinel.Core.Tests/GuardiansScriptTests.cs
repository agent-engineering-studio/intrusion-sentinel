using System.Diagnostics;
using Xunit;

namespace IntrusionSentinel.Core.Tests;

/// <summary>The default set of guardians (specification 013): the functions of deploy/linux/guardians.sh that decide what
/// a run installs, run for real with every guardian's own installer replaced by a stub, in a throwaway folder. Nothing
/// is installed and nothing is started. The scripts around them are read as text.</summary>
public sealed class GuardiansScriptTests : IDisposable
{
    private static readonly string ScriptPath = RepoFile("deploy", "linux", "guardians.sh");
    private static readonly string Script = File.ReadAllText(ScriptPath);
    private static readonly string Install = File.ReadAllText(RepoFile("deploy", "linux", "install.sh"));
    private static bool NoBash => OperatingSystem.IsWindows() || !File.Exists("/bin/bash");

    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("xrc-guardians-");
    private string State => Path.Combine(_dir.FullName, "state");
    private string LeftOutFile => Path.Combine(State, "guardians-left-out.tsv");
    private string OutcomeFile => Path.Combine(State, "guardians.tsv");

    public void Dispose() => _dir.Delete(true);

    [Fact]
    public void A_run_that_names_nothing_installs_the_default_set_in_its_order()
    {
        if (NoBash) return;
        var run = Run("guardians_plan - '' '' || exit 2\necho \"run=${GUARDIANS_RUN[*]}\"\nguardians_run\necho \"start=${GUARDIANS_START[*]} failed=$GUARDIANS_FAILED\"");
        Assert.True(run.Code == 0, run.Err);
        Assert.Contains("run=fail2ban crowdsec suricata falco modsecurity audit\n", run.Out);
        Assert.Contains("start=fail2ban crowdsec suricata falco modsecurity audit failed=0\n", run.Out);
        Assert.Equal(["ran fail2ban", "ran crowdsec", "ran suricata", "ran falco", "ran modsecurity", "ran audit"],
            Lines(run.Out).Where(l => l.StartsWith("ran ", StringComparison.Ordinal)).ToArray());
        // The lines a person reads: one for each guardian, nothing of a package's own output in them.
        Assert.Equal(
            [
                "guardian fail2ban: installed", "guardian crowdsec: installed, detection only", "guardian suricata: installed, detection only",
                "guardian falco: installed, detection only", "guardian modsecurity: installed, detection only", "guardian audit: installed",
            ],
            Lines(run.Out).Where(l => l.StartsWith("guardian ", StringComparison.Ordinal)).ToArray());
        var rows = Rows(OutcomeFile);
        Assert.Equal(["fail2ban", "crowdsec", "suricata", "falco", "modsecurity", "audit"], rows.Select(r => r[0]).ToArray());
        Assert.All(rows, r => Assert.Equal(("installed", "", "", "", 6), (r[1], r[2], r[3], r[4], r.Length)));
        Assert.All(rows, r => Assert.Matches(@"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", r[5]));
        Assert.False(File.Exists(LeftOutFile));
    }

    [Fact]
    public void What_is_already_on_the_machine_is_said_as_already_there()
    {
        if (NoBash) return;
        var run = Run("PRESENT=' fail2ban suricata '\nguardians_plan - '' '' || exit 2\nguardians_preview 1\nguardians_run");
        Assert.Contains("guardians to add: crowdsec falco modsecurity audit\nguardians not added: none\nguardians left out by you: none\n", run.Out);
        Assert.Contains("guardian fail2ban: already there\n", run.Out);
        Assert.Contains("guardian suricata: already there\n", run.Out);
        Assert.Equal("present", Rows(OutcomeFile).Single(r => r[0] == "suricata")[1]);
        // Before the first guardian runs, the three lines have been said.
        Assert.True(run.Out.IndexOf("guardians to add:", StringComparison.Ordinal) < run.Out.IndexOf("ran ", StringComparison.Ordinal));
    }

    [Fact]
    public void A_guardian_the_organisation_set_up_itself_is_left_exactly_as_it_is_unless_a_person_names_it()
    {
        if (NoBash) return;
        // Suricata and ModSecurity are on the machine and carry no trace of the toolkit; Falco carries the toolkit's marker.
        var machine = "PRESENT=' fail2ban suricata libnginx-mod-http-modsecurity modsecurity-crs modsecurity falco '\n"
            + $"FAIL2BAN_JAIL='{_dir.FullName}/no-jail'; SURICATA_MARKER='{_dir.FullName}/no-suricata-marker'; MODSEC_DIR='{_dir.FullName}/no-modsec'; FALCO_MARKER='{_dir.FullName}/falco-marker'; : > \"$FALCO_MARKER\"\n";
        var run = Run(machine + "guardians_plan - '' '' || exit 2\nguardians_run\necho \"start=${GUARDIANS_START[*]}\"\ncat \"$CALLS\" 2>/dev/null || true");
        Assert.DoesNotContain("ran suricata", run.Out);
        Assert.DoesNotContain("ran modsecurity", run.Out);
        Assert.Contains("ran falco\n", run.Out);
        Assert.Contains("guardian suricata: already there, and not set up by this toolkit: left as it is. For the toolkit to set it up: --with suricata\n", run.Out);
        // A fail2ban a person keeps stopped is not started and gets no jail from a plain run.
        Assert.DoesNotContain("ran fail2ban", run.Out);
        Assert.Contains("guardian fail2ban: already there, and not set up by this toolkit: left as it is.", run.Out);
        // Not started either: its service is the organisation's.
        Assert.Contains("start=crowdsec falco audit\n", run.Out);
        Assert.Equal(["suricata", "present", ""], Rows(OutcomeFile).Single(r => r[0] == "suricata")[..3]);

        var named = Run(machine + "guardians_plan - 'suricata' '' || exit 2\nguardians_run");
        Assert.Contains("ran suricata\n", named.Out);
        Assert.DoesNotContain("ran modsecurity", named.Out);
    }

    [Fact]
    public void A_guardian_this_toolkit_began_to_install_is_finished_by_the_next_run_even_with_its_package_there()
    {
        if (NoBash) return;
        var first = Run("set -e\nguardian_crowdsec() { PRESENT+='crowdsec '; echo 'crowdsec: package in, then it broke'; false; }\nguardians_plan - '' '' || exit 2\nguardians_run");
        Assert.Contains("guardian crowdsec: NOT INSTALLED", first.Out);
        // The package is there and nothing of the toolkit's configuration is: without the record it would look like
        // the organisation's own, and never be finished.
        var next = Run($"set -e\nPRESENT=' crowdsec '\nCROWDSEC_CONF='{_dir.FullName}/no-crowdsec-conf'\nguardians_plan - '' '' || exit 2\nguardians_run");
        Assert.Contains("ran crowdsec\n", next.Out);
        Assert.Contains("guardian crowdsec: already there\n", next.Out);
        // Finished: the record goes, and from here on the guardian's own marker says whose it is.
        Assert.False(File.Exists(Path.Combine(State, "brought", "crowdsec")));
    }

    [Fact]
    public void A_guardian_of_the_default_set_that_does_not_start_is_said_and_the_install_goes_on()
    {
        if (NoBash) return;
        var run = Run("set -e\nguardians_start() { [[ \"$1\" != suricata ]] || { echo 'suricata: its unit failed'; false; }; echo \"started $1\"; }\n"
            + "guardians_plan - '' '' || exit 2\nguardians_run\nguardians_start_each\necho \"failed=$GUARDIANS_FAILED\"\nprintf '%s' \"$GUARDIANS_REPORT\"");
        Assert.True(run.Code == 0, run.Err);
        Assert.Contains("started crowdsec\n", run.Out);
        Assert.DoesNotContain("started suricata", run.Out);
        Assert.Contains("started falco\n", run.Out);
        Assert.Contains("started audit\n", run.Out);
        Assert.Contains("failed=1\n", run.Out);
        Assert.Contains("guardian suricata: NOT STARTED: it is installed and its service did not start: journalctl -u suricata -n 50, then run the install again\n", run.Out);
        Assert.Equal(1, Count(run.Out[run.Out.IndexOf("failed=1", StringComparison.Ordinal)..], "guardian suricata: "));
        Assert.Equal(["suricata", "failed", "install-failed"], Rows(OutcomeFile).Single(r => r[0] == "suricata")[..3]);
        Assert.Equal("installed", Rows(OutcomeFile).Single(r => r[0] == "falco")[1]);

        // One a person named stops the install, as before.
        var named = Run("set -e\nguardians_start() { [[ \"$1\" != wireguard ]] || false; }\nguardians_plan - 'wireguard' '' || exit 2\nguardians_run\nguardians_start_each\necho reached");
        Assert.NotEqual(0, named.Code);
        Assert.DoesNotContain("reached", named.Out);
    }

    [Fact]
    public void The_decoys_are_refused_before_anything_changes_when_this_machine_cannot_hold_Falco()
    {
        if (NoBash) return;
        var run = Run($"FALCO_MARKER='{_dir.FullName}/no-falco-marker'\nrm -f \"$KERNEL_BTF\"\nguardians_plan - 'decoys' '' || exit 2\ndecoys_check \"${{GUARDIANS_RUN[@]}}\"\necho \"rc=$?\"");
        Assert.Contains("rc=2\n", run.Out);
        Assert.Contains("--with decoys needs Falco, and this machine cannot hold it: this kernel has no BTF", run.Err);
        Assert.False(Directory.Exists(State));
    }

    [Fact]
    public void With_adds_to_the_default_set_and_only_gives_exactly_its_list()
    {
        if (NoBash) return;
        var with = Run("guardians_plan - 'egressfilter decoys wireguard' '' || exit 2\necho \"run=${GUARDIANS_RUN[*]} asked=$GUARDIANS_ASKED\"");
        Assert.Contains("run=fail2ban crowdsec suricata falco modsecurity audit decoys wireguard egressfilter asked=egressfilter decoys wireguard\n", with.Out);

        var only = Run("guardians_plan 'falco crowdsec' '' '' || exit 2\necho \"run=${GUARDIANS_RUN[*]} only=$GUARDIANS_ONLY\"\nguardians_left_out_write\nguardians_run");
        Assert.Contains("run=falco crowdsec only=1\n", only.Out);
        // An image's build remembers nothing and records nothing.
        Assert.False(File.Exists(LeftOutFile));
        Assert.False(File.Exists(OutcomeFile));

        var none = Run("guardians_plan '' '' '' || exit 2\necho \"run=[${GUARDIANS_RUN[*]-}]\"\nguardians_run\necho done");
        Assert.Contains("run=[]\n", none.Out);
        Assert.DoesNotContain("ran ", none.Out);
        Assert.Contains("done\n", none.Out);
    }

    [Theory]
    [InlineData("-", "nope", "", "--with: unknown package 'nope'")]
    [InlineData("-", "", "wireguard", "--without: 'wireguard' is not in the default set")]
    [InlineData("-", "", "nope", "--without: 'nope' is not in the default set")]
    [InlineData("-", "falco", "falco", "'falco' is both in --with and in --without")]
    [InlineData("falco", "audit", "", "--only gives the exact list")]
    [InlineData("falco", "", "audit", "--only gives the exact list")]
    [InlineData("falco nope", "", "", "--only: unknown package 'nope'")]
    [InlineData("-", "*", "", "--with: unknown package '*'")]
    public void A_wrong_request_is_refused_before_anything_is_written(string only, string with, string without, string said)
    {
        if (NoBash) return;
        var run = Run($"guardians_plan '{only}' '{with}' '{without}'\necho \"rc=$?\"");
        Assert.Contains("rc=2\n", run.Out);
        Assert.Contains(said, run.Err);
        Assert.False(Directory.Exists(State));
    }

    [Fact]
    public void A_guardian_left_out_stays_out_with_its_first_day_until_a_person_asks_for_it_again()
    {
        if (NoBash) return;
        var first = Run("guardians_plan - '' 'modsecurity suricata' || exit 2\nguardians_left_out_write\nguardians_run");
        Assert.DoesNotContain("ran modsecurity", first.Out);
        Assert.DoesNotContain("ran suricata", first.Out);
        Assert.Matches(@"guardian suricata: left out by you since \d{4}-\d\d-\d\d\n", first.Out);
        // The day is the first one: three later runs that say nothing keep the file byte for byte.
        File.WriteAllText(LeftOutFile, "suricata\t2026-01-02\nmodsecurity\t2026-01-02\n");
        for (var i = 0; i < 3; i++)
        {
            var later = Run("guardians_plan - '' '' || exit 2\nguardians_left_out_write\nguardians_preview 1\nguardians_run");
            Assert.DoesNotContain("ran modsecurity", later.Out);
            Assert.Contains("guardians left out by you: suricata modsecurity\n", later.Out);
            Assert.Contains("guardian modsecurity: left out by you since 2026-01-02\n", later.Out);
            Assert.Equal("suricata\t2026-01-02\nmodsecurity\t2026-01-02\n", File.ReadAllText(LeftOutFile));
        }
        Assert.Equal(("left-out", ""), (Rows(OutcomeFile).Single(r => r[0] == "modsecurity")[1], Rows(OutcomeFile).Single(r => r[0] == "modsecurity")[2]));
        // Leaving out again does not move the day.
        Run("guardians_plan - '' 'suricata' || exit 2\nguardians_left_out_write");
        Assert.Contains("suricata\t2026-01-02\n", File.ReadAllText(LeftOutFile));

        var back = Run("guardians_plan - 'modsecurity' '' || exit 2\nguardians_left_out_write\nguardians_run");
        Assert.Contains("ran modsecurity\n", back.Out);
        Assert.Equal("suricata\t2026-01-02\n", File.ReadAllText(LeftOutFile));
        var last = Run("guardians_plan - 'suricata' '' || exit 2\nguardians_left_out_write");
        Assert.True(last.Code == 0, last.Err);
        Assert.False(File.Exists(LeftOutFile));
    }

    [Fact]
    public void A_guardian_left_out_that_is_installed_is_not_removed_and_that_is_said()
    {
        if (NoBash) return;
        var run = Run("PRESENT=' falco '\nguardians_plan - '' 'falco' || exit 2\nguardians_left_out_write\nguardians_run\ncat \"$CALLS\" 2>/dev/null");
        Assert.DoesNotContain("ran falco", run.Out);
        Assert.Matches(@"guardian falco: left out by you since \d{4}-\d\d-\d\d\. It is still installed: this install removes nothing\n", run.Out);
        Assert.DoesNotContain("systemctl", run.Out);
    }

    [Fact]
    public void A_line_of_the_choice_that_the_install_did_not_write_is_ignored_and_not_repeated()
    {
        if (NoBash) return;
        Directory.CreateDirectory(State);
        File.WriteAllText(LeftOutFile, "falco\t2026-01-02\nwireguard\t2026-01-02\n$(touch /tmp/x)\t2026-01-02\naudit\tyesterday\ncrowdsec\t2026-01-02\textra\n");
        var run = Run("guardians_plan - '' '' || exit 2\necho \"run=${GUARDIANS_RUN[*]}\"\nprintf 'left=%s' \"$GUARDIANS_LEFT_OUT\"");
        Assert.Contains("run=fail2ban crowdsec suricata modsecurity audit\n", run.Out);
        Assert.Contains("left=falco\t2026-01-02\n", run.Out);
        Assert.Equal(4, Count(run.Err, "is not a choice this install wrote: ignored"));
        foreach (var hidden in new[] { "wireguard", "touch", "yesterday", "extra" }) Assert.DoesNotContain(hidden, run.Err);
    }

    [Fact]
    public void A_machine_with_too_little_memory_leaves_the_network_IDS_out_unless_a_person_names_it()
    {
        if (NoBash) return;
        var small = "echo 'MemTotal:        3997696 kB' > \"$MEMINFO\"\n";
        for (var i = 0; i < 2; i++)
        {
            var run = Run(small + "guardians_plan - '' '' || exit 2\nguardians_preview 1\nguardians_run\necho \"failed=$GUARDIANS_FAILED start=${GUARDIANS_START[*]}\"");
            Assert.DoesNotContain("ran suricata", run.Out);
            Assert.Contains("guardians not added: suricata (this machine has 3904 MB of memory, it needs 6000. To install it anyway: --with suricata)\n", run.Out);
            Assert.Contains("guardian suricata: not installed: this machine has 3904 MB of memory, it needs 6000. To install it anyway: --with suricata\n", run.Out);
            // An expected state: the others are installed and the result is not a failure.
            Assert.Contains("failed=0 start=fail2ban crowdsec falco modsecurity audit\n", run.Out);
            Assert.Equal(["suricata", "unavailable", "memory", "3904", "6000"], Rows(OutcomeFile).Single(r => r[0] == "suricata")[..5]);
        }
        var asked = Run(small + "guardians_plan - 'suricata' '' || exit 2\nguardians_run");
        Assert.Contains("ran suricata\n", asked.Out);
        Assert.Contains("guardian suricata: this machine has 3904 MB of memory and it is made for 6000: installed because you asked for it", asked.Err);
        // With the memory it lacked, the next plain run installs it. One that is there already is never judged.
        var grown = Run("echo 'MemTotal:        8131584 kB' > \"$MEMINFO\"\nguardians_plan - '' '' || exit 2\nguardians_run");
        Assert.Contains("ran suricata\n", grown.Out);
        var there = Run(small + "PRESENT=' suricata '\nguardians_plan - '' '' || exit 2\nguardians_run");
        Assert.Contains("guardian suricata: already there\n", there.Out);
    }

    [Theory]
    [InlineData("rm -f \"$KERNEL_BTF\"", "falco", "kernel", "guardian falco: not installed: this kernel has no BTF")]
    [InlineData("has_nginx() { return 1; }", "modsecurity", "no-web-server", "guardian modsecurity: not installed: there is no nginx on this machine")]
    [InlineData("nginx() { return 1; }", "modsecurity", "web-server-broken", "guardian modsecurity: not installed: nginx -t fails before any change")]
    public void What_a_guardian_needs_is_asked_before_it_is_installed(string machine, string guardian, string code, string said)
    {
        if (NoBash) return;
        var run = Run(machine + "\nguardians_plan - '' '' || exit 2\nguardians_run\necho \"failed=$GUARDIANS_FAILED\"");
        Assert.DoesNotContain($"ran {guardian}\n", run.Out);
        Assert.Contains(said, run.Out);
        Assert.Contains("failed=0\n", run.Out);
        Assert.Equal(["unavailable", code], Rows(OutcomeFile).Single(r => r[0] == guardian)[1..3]);
        Assert.Contains("ran audit\n", run.Out);
    }

    [Fact]
    public void A_guardian_that_fails_half_way_does_not_stop_the_next_and_is_not_started()
    {
        if (NoBash) return;
        // As install.sh runs it: under set -e, and plainly.
        var broken = "guardian_crowdsec() { echo 'crowdsec: half'; false; echo 'crowdsec: went on after a failure'; }\n";
        var run = Run("set -e\n" + broken + "guardians_plan - '' '' || exit 2\nguardians_run\necho \"failed=$GUARDIANS_FAILED start=${GUARDIANS_START[*]}\"\ncat \"$CALLS\"");
        Assert.True(run.Code == 0, run.Err);
        Assert.Contains("crowdsec: half\n", run.Out);
        Assert.DoesNotContain("went on after a failure", run.Out);
        Assert.Contains("guardian crowdsec: NOT INSTALLED: its installation failed: read the lines above, then run the install again\n", run.Out);
        Assert.Contains("ran suricata\n", run.Out);
        Assert.Contains("failed=1 start=fail2ban suricata falco modsecurity audit\n", run.Out);
        // This run brought it: its service does not stay half-configured.
        Assert.Contains("systemctl disable --now crowdsec\n", run.Out);
        Assert.Equal(["crowdsec", "failed", "install-failed"], Rows(OutcomeFile).Single(r => r[0] == "crowdsec")[..3]);

        // One that was there before is left as it was.
        var was = Run("set -e\nPRESENT=' crowdsec '\n" + broken + "guardians_plan - '' '' || exit 2\nguardians_run\necho \"failed=$GUARDIANS_FAILED\"\ncat \"$CALLS\" 2>/dev/null || true");
        Assert.Contains("failed=1\n", was.Out);
        Assert.DoesNotContain("systemctl disable", was.Out);
        Assert.Contains("guardian crowdsec: NOT SET UP: it was there before this run and is left as it was, but setting it up again failed", was.Out);

        // Repaired, the next run finishes it.
        var again = Run("set -e\nguardians_plan - '' '' || exit 2\nguardians_run\necho \"failed=$GUARDIANS_FAILED\"");
        Assert.Contains("failed=0\n", again.Out);
        Assert.Equal("installed", Rows(OutcomeFile).Single(r => r[0] == "crowdsec")[1]);

        // A guardian a person named stops the install, as it always did.
        var named = Run("set -e\nguardian_wireguard() { echo 'wireguard: half'; false; }\nguardians_plan - 'wireguard' '' || exit 2\nguardians_run\necho reached");
        Assert.NotEqual(0, named.Code);
        Assert.DoesNotContain("reached", named.Out);
    }

    [Fact]
    public void The_default_set_blocks_nothing_more_enables_no_firewall_and_opens_no_port()
    {
        Assert.Contains("\nGUARDIANS_DEFAULT=\"fail2ban crowdsec suricata falco modsecurity audit\"\n", Script);
        // The host firewall is never switched on by the package.
        Assert.DoesNotMatch(@"(?m)^[^#\n]*\bufw\s+(--force\s+)?enable\b", Script);
        // ModSecurity reads and does not block; CrowdSec's bouncer is installed off.
        Assert.Contains("\nSecRuleEngine DetectionOnly\n", Script);
        Assert.Matches(@"(?m)^\s*\[\[ -f ""\$CROWDSEC_CONF/bouncer-mode"" \]\] \|\| .*\boff\b", Script);
        // Falco's own web server is off: the watch inside the host listens on nothing.
        Assert.Contains("webserver:\n  enabled: false\n", Script);
        // Also before the package, which may start Falco at once.
        var early = Script.IndexOf("printf 'webserver:\\n  enabled: false\\n' > /etc/falco/config.d/sentinel.yaml", StringComparison.Ordinal);
        Assert.True(early > 0 && early < Script.IndexOf("FALCO_DRIVER_CHOICE=modern_ebpf apt_install falco", StringComparison.Ordinal));
    }

    [Fact]
    public void The_install_runs_the_plan_plainly_says_it_first_and_ends_with_3_when_a_guardian_failed()
    {
        var plan = Install.IndexOf("guardians_plan \"$ONLY_WORDS\" \"${WITH[*]}\" \"${WITHOUT[*]}\" || exit 2", StringComparison.Ordinal);
        var preview = Install.IndexOf("\nguardians_preview \"$DASHBOARD\"\n", StringComparison.Ordinal);
        var changes = Install.IndexOf("maintenance_mark start", StringComparison.Ordinal);
        var run = Install.IndexOf("\nguardians_run\n", StringComparison.Ordinal);
        var start = Install.IndexOf("\n  guardians_start_each\n", StringComparison.Ordinal);
        Assert.True(plan > 0 && preview > plan && changes > preview && run > changes && start > run, "checked, said, then the host changes, then started");
        // Never inside a condition: bash would ignore a failure half-way through a guardian's function.
        Assert.DoesNotMatch(@"(if|!|&&|\|\|)\s*guardians_run", Install);
        Assert.DoesNotContain("for g in \"${WITH[@]}\"; do \"guardian_$g\"; done", Install);
        Assert.Contains("|GUARDIANS_(WITH|WITHOUT)|", Install);
        // The choice of a person is written once the guardians are in, never before.
        Assert.Contains("\nguardians_run\nguardians_left_out_write\n", Install);
        Assert.Equal(1, Count(Install, "guardians_left_out_write"));
        // 3 always comes with its line, word for word: other commands end with 3 too.
        Assert.Equal(2, Count(Install, "[[ $GUARDIANS_FAILED -eq 0 ]] || ended_with_3"));
        Assert.DoesNotContain("|| exit 3", Install);
        Assert.Contains("ended_with_3() { echo \"install: ended with code 3, the server is installed and a guardian is not\"; exit 3; }", Install);
        Assert.EndsWith("guardians_said\n[[ $GUARDIANS_FAILED -eq 0 ]] || ended_with_3\n", Install);
        // --only is the exact list: the settings add nothing to it.
        Assert.Matches(@"if \[\[ \$ONLY_GIVEN -eq 1 \]\]; then\n  ONLY_WORDS=""\$\{ONLY\[\*\]\}""\nelse\n  ONLY_WORDS=""-""\n  if \[\[ -n ""\$\{GUARDIANS_WITH:-\}"" \]\]", Install);
        // The package carries what the install sources.
        Assert.Contains("deploy/linux/guardians.sh", File.ReadAllText(RepoFile("deploy", "package.sh")));
    }

    [Fact]
    public void The_image_and_the_lab_keep_their_own_list_and_the_guided_setup_names_no_guardian()
    {
        var docker = File.ReadAllText(RepoFile("deploy", "docker", "Dockerfile"));
        Assert.Contains("install.sh --no-start --only \"$GUARDIANS\"", docker);
        Assert.DoesNotContain("--with \"$GUARDIANS\"", docker);
        var start = File.ReadAllText(RepoFile("deploy", "docker", "files", "usr", "local", "sbin", "xrc-docker-start"));
        Assert.Contains("\"$PKG/install.sh\" --no-start --only \"$only\"", start);
        Assert.DoesNotMatch(@"install\.sh""? --no-start(?! --only)", start);

        var setup = File.ReadAllText(RepoFile("deploy", "azure", "setup.sh"));
        Assert.DoesNotContain("--with fail2ban", setup);
        Assert.Contains("./install.sh --no-start > /root/sentinel-install.log", setup);
        // 3 is "installed, a guardian is not": the setup goes on and shows the machine's own lines, cleaned.
        Assert.Equal(2, Count(setup, "[ \\$rc -eq 0 ] || { [ \\$rc -eq 3 ] && tail -n 1 /root/sentinel-install.log | grep -q '^install: ended with code 3, '; } || { echo \"INSTALL FAILED"));
        // fail2ban has a digit in its name: the lines are found with it, once each.
        Assert.Equal(2, Count(setup, "'^guardian [a-z0-9]+: '"));
        Assert.DoesNotContain("guardian [a-z]", setup);
        Assert.Contains("awk '!seen[\\$0]++'", setup);
        Assert.Contains("tr -cd 'A-Za-z0-9 .,:()/_-'", setup);
    }

    [Fact]
    public void The_check_and_the_Azure_only_mode_say_what_the_install_left()
    {
        var check = File.ReadAllText(RepoFile("deploy", "linux", "xrc-check"));
        Assert.Contains("GUARDIANS_FILE=/var/lib/sentinel-toolkit/guardians.tsv", check);
        // Only the install's own names, and numbers that are numbers: nothing else of the file is repeated.
        Assert.Contains("[[ \"$name\" =~ ^(fail2ban|crowdsec|suricata|falco|modsecurity|audit)$ ]] || continue", check);
        Assert.Contains("[[ \"$has\" =~ ^[0-9]{1,9}$ && \"$needs\" =~ ^[0-9]{1,9}$ ]]", check);
        // A failed installation is a part that is off; a choice and a machine too small are notes.
        Assert.Contains("failed) off \"the guardian $name\"", check);
        Assert.Contains("left-out) left=$((left + 1)); note \"the guardian $name\"", check);
        Assert.Contains("every one was left out: this machine is watched by nothing but its own logs", check);

        var perimeter = File.ReadAllText(RepoFile("deploy", "linux", "xrc-perimeter"));
        Assert.Contains("NOT covered by the mode, they fetch from outside Microsoft's services by themselves", perimeter);
        Assert.Contains("CrowdSec (", perimeter);
        Assert.Contains("Suricata (its rules)", perimeter);
        Assert.Equal(3, Count(perimeter, "guardians_outside"));
        // Leaving out does not remove: the hint does not promise it.
        Assert.Contains("One that is\"\n  echo \"  installed is not removed by that", perimeter);
    }

    private (string Out, string Err, int Code) Run(string body)
    {
        var calls = Path.Combine(_dir.FullName, "calls");
        File.Delete(calls);
        var memory = Path.Combine(_dir.FullName, "meminfo");
        var btf = Path.Combine(_dir.FullName, "btf");
        File.WriteAllText(memory, "MemTotal:       16303184 kB\n");
        File.WriteAllText(btf, "");
        var text = "set -uo pipefail\nHERE=/nonexistent\n" + $". '{ScriptPath}'\n"
            + $"TOOLKIT_STATE_DIR='{State}'; MEMINFO='{memory}'; KERNEL_BTF='{btf}'; CALLS='{calls}'\n"
            // What a host has and the test machine may not: its packages, systemd, nginx, and every guardian's installer.
            + "toolkit_state_dir() { mkdir -p \"$TOOLKIT_STATE_DIR\"; }\n"
            + "systemctl() { echo \"systemctl $*\" >> \"$CALLS\"; }\n"
            + "PRESENT=' '\ninstalled() { [[ \"$PRESENT\" == *\" $1 \"* ]]; }\nguardian_present() { [[ \"$PRESENT\" == *\" $1 \"* ]]; }\n"
            // On a machine the toolkit set up before, its traces are there: a guardian that is present is the toolkit's.
            + $"FAIL2BAN_JAIL='{ScriptPath}'; SURICATA_MARKER='{ScriptPath}'; FALCO_MARKER='{ScriptPath}'; MODSEC_DIR='{Path.GetDirectoryName(ScriptPath)}'; CROWDSEC_CONF='{_dir.FullName}'; : > '{_dir.FullName}/bouncer-mode'\n"
            + "nginx() { return 0; }\nhas_nginx() { return 0; }\n"
            + "for g in $GUARDIANS_SUPPORTED; do eval \"guardian_$g() { echo \\\"ran $g\\\"; }\"; done\n"
            + body + "\n";
        var file = Path.Combine(_dir.FullName, "run.sh");
        File.WriteAllText(file, text);
        var psi = new ProcessStartInfo("/bin/bash", [file]) { RedirectStandardError = true, RedirectStandardOutput = true };
        using var p = Process.Start(psi)!;
        var error = p.StandardError.ReadToEndAsync();
        var output = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        return (output, error.Result, p.ExitCode);
    }

    private static string[] Lines(string text) => text.Split('\n', StringSplitOptions.RemoveEmptyEntries);

    private static string[][] Rows(string file) => File.ReadAllLines(file).Select(l => l.Split('\t')).ToArray();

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
