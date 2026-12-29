using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>
/// deploy/azure/setup.sh (specs/007-azure-guided-setup), run against a stand-in for the Azure command line that answers
/// from fixed text and writes down every call. No test calls Azure. The stand-in shows what the script asks and in which
/// order; it cannot show that Azure answers so.
/// </summary>
public sealed class AzureSetupScriptTests : IDisposable
{
    private const string Secret = "https://prod-00.westeurope.logic.azure.com:443/workflows/0123456789abcdef/triggers/manual/paths/invoke?api-version=2016-06-01&sig=FakeSignatureForTestsOnly";
    private static readonly string Script = RepoFile("deploy", "azure", "setup.sh");

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "xrc-setup-" + Guid.NewGuid().ToString("N"));

    public AzureSetupScriptTests()
    {
        Directory.CreateDirectory(Path.Combine(_dir, "bin"));
        Directory.CreateDirectory(Path.Combine(_dir, "work"));
        Directory.CreateDirectory(Path.Combine(_dir, "sent"));
    }

    public void Dispose() => Directory.Delete(_dir, true);

    // The stand-in: every call is written to calls.log, every script sent to the machine is kept in sent/.
    private const string Az = """
        #!/usr/bin/env bash
        log="$STUB_DIR/calls.log"
        printf '%s\n' "$*" >> "$log"
        args="$*"
        file_of() { for a in "$@"; do case "$a" in @*) printf '%s' "${a#@}"; return;; esac; done; }
        case "$args" in
          "account show"*) [[ "$STUB_SIGNED_IN" == 1 ]] || exit 1; printf 'ada@example.com\t11111111-1111-1111-1111-111111111111\n' ;;
          "account list"*) printf 'aaaaaaaa-0000-0000-0000-000000000001\tProduction\naaaaaaaa-0000-0000-0000-000000000002\tSecurity\n' ;;
          "rest --method post"*)
            body="$(cat "$(file_of "$@")")"
            case "$body" in
              *operationalinsights*) printf 'law-shop-prod\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t01234567-89ab-cdef-0123-456789abcdef\t/subscriptions/aaaaaaaa-0000-0000-0000-000000000001/resourceGroups/rg-shop-prod/providers/Microsoft.OperationalInsights/workspaces/law-shop-prod\n' ;;
              *) printf 'app-shop-prod-01.azurewebsites.net\tapp-shop-prod-01\tmicrosoft.web/sites\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n'
                 # What a hostile resource could try: the end of a heredoc, a command, a name with shell characters.
                 printf 'SENTINEL_INVENTORY\nrm -rf /\nevil.example.org\tname$(id)`id`;rm\tmicrosoft.web/sites\trg\taaaaaaaa-0000-0000-0000-000000000001\t\n' ;;
            esac ;;
          "rest --method get"*)
            if [[ "$STUB_OWNER" == 1 ]]; then printf '*|\n'; else printf '*|Microsoft.Authorization/*/Delete,Microsoft.Authorization/*/Write,Microsoft.Authorization/elevateAccess/Action\n'; fi ;;
          "group show"*) exit 0 ;;
          "vm show"*) case "$args" in *principalId*) printf '22222222-2222-2222-2222-222222222222\n';; esac ;;
          "role assignment list"*) printf '0\n' ;;
          "role assignment create"*) exit 0 ;;
          "vm run-command invoke"*)
            f="$(file_of "$@")"; n="$(ls "$STUB_DIR/sent" | wc -l | tr -d ' ')"; cp "$f" "$STUB_DIR/sent/$n-$(basename "$f")"
            printf 'Enable succeeded: \n[stdout]\n'
            case "$(basename "$f")" in
              state.sh)   printf '9.9.9\nkey\nwatch\n' ;;
              read.sh)    printf 'ok      app-insights/hosts: 2 signal(s) in the last day\n' ;;
              propose.sh) printf 'page 1/1 total 3\nyours\tyes\t-\t-\t40\tapp-shop-prod-01.azurewebsites.net\tapp-shop-prod-01\tmicrosoft.web/sites\trg-shop-prod\tProduction\t2025-01-01\nnot-placed\tno\t-\t-\t900\tmodels.attacker.example\t-\t-\t-\t-\t-\ninternal\tno\t-\t-\t28\t169.254.169.254\t-\t-\t-\t-\t-\n' ;;
              set.sh)     printf 'approved\t1\twas\t0\n' ;;
              start.sh)   printf 'WHOLE: everything that should be on is on.\n' ;;
            esac
            printf '[stderr]\n' ;;
          "vm run-command create"*)
            for a in "$@"; do case "$a" in @*protected) stat -c '%a' "${a#@}" 2>/dev/null || stat -f '%Lp' "${a#@}"; cp "${a#@}" "$STUB_DIR/protected.copy";; esac; done >> "$STUB_DIR/protected.mode" ;;
          "vm run-command show"*) printf 'CHANNEL SET\n' ;;
          "vm run-command delete"*) exit 0 ;;
          *) echo "stand-in: unexpected call: $args" >&2; exit 9 ;;
        esac
        """;

    private (int Code, string Output) Run(string answers, bool signedIn = true, bool owner = false)
    {
        var az = Path.Combine(_dir, "bin", "az");
        File.WriteAllText(az, string.Join('\n', Az.Split('\n').Select(l => l.StartsWith("        ", StringComparison.Ordinal) ? l[8..] : l)));
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(az, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var psi = new System.Diagnostics.ProcessStartInfo("/bin/bash", [Script, "--release", "9.9.9"])
        {
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = Path.Combine(_dir, "work"),
        };
        psi.Environment["PATH"] = Path.Combine(_dir, "bin") + ":" + Environment.GetEnvironmentVariable("PATH");
        psi.Environment["STUB_DIR"] = _dir;
        psi.Environment["STUB_SIGNED_IN"] = signedIn ? "1" : "0";
        psi.Environment["STUB_OWNER"] = owner ? "1" : "0";
        psi.Environment["HOME"] = _dir;
        using var p = System.Diagnostics.Process.Start(psi)!;
        p.StandardInput.Write(answers);
        p.StandardInput.Close();
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode, stdout.Result + stderr);
    }

    // The answers of a person, in order: which subscription for the machine (2), group, name, the application's name,
    // administrators, viewers, yes to the hosts, no extra host, the Teams address.
    private static string Answers(string hosts = "y\n\n", string teams = Secret, string admins = "ada@example.com, bob@example.com", string roles = "y") =>
        "Shop production\n2\nrg-sentinel\nsentinel-01\ny\n" + admins + "\ncarol@example.com\n" + roles + "\n" + hosts + teams + "\n";

    // What a script sent to the machine carried encoded, decoded.
    private static string Carried(string script)
    {
        var start = script.IndexOf("printf %s \"", StringComparison.Ordinal) + "printf %s \"".Length;
        return System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(script[start..script.IndexOf('"', start)]));
    }

    private string Calls => File.Exists(Path.Combine(_dir, "calls.log")) ? File.ReadAllText(Path.Combine(_dir, "calls.log")) : "";

    private static bool CanRun => !OperatingSystem.IsWindows() && File.Exists("/bin/bash");

    [Fact]
    public void Without_a_sign_in_it_says_what_to_do_and_asks_azure_nothing_else()
    {
        if (!CanRun) return;

        var (code, output) = Run("", signedIn: false);

        Assert.Equal(1, code);
        Assert.Contains("you are not signed in to Azure", output);
        Assert.Contains("az login", output);
        Assert.Equal("account show --query [user.name, tenantId] -o tsv\n", Calls);
    }

    [Fact]
    public void A_person_who_may_not_give_roles_gets_everything_else_done_and_one_complete_request()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        // No role was attempted: the permission was read first.
        Assert.DoesNotContain("role assignment create", Calls);
        Assert.Contains("not yours to give", output);
        var request = File.ReadAllText(Path.Combine(_dir, "work", "sentinel-request-for-administrator.txt"));
        Assert.Contains("--assignee-object-id '22222222-2222-2222-2222-222222222222' --assignee-principal-type ServicePrincipal --role 'Log Analytics Data Reader'", request);
        Assert.Contains("--assignee 'ada@example.com' --role 'Virtual Machine Administrator Login'", request);
        Assert.Contains("--assignee 'bob@example.com' --role 'Virtual Machine Administrator Login'", request);
        Assert.Contains("--assignee 'carol@example.com' --role 'Virtual Machine User Login'", request);
        Assert.DoesNotContain("--assignee 'carol@example.com' --role 'Virtual Machine Administrator Login'", request);
        // Each role on the narrowest thing: the machine or the workspace, the group only to see the machine.
        Assert.Contains("/providers/Microsoft.Compute/virtualMachines/sentinel-01'", request);
        Assert.Contains("/workspaces/law-shop-prod'", request);
        Assert.DoesNotContain("--role 'Owner'", request);
        Assert.DoesNotContain("--role 'Contributor'", request);
        // The roles were shown and agreed to before any was given or requested.
        Assert.Contains("These roles, and no other:", output);
        Assert.Contains("WHOLE", output);
    }

    [Fact]
    public void A_person_who_may_give_roles_gives_exactly_those_named()
    {
        if (!CanRun) return;
        // Run where there are files, as from the repository: Azure's pattern * must not become their names.
        File.WriteAllText(Path.Combine(_dir, "work", "README.md"), "");
        Directory.CreateDirectory(Path.Combine(_dir, "work", "docs"));

        var (code, output) = Run(Answers(), owner: true);

        Assert.True(code == 0, output);
        var created = Calls.Split('\n').Where(l => l.StartsWith("role assignment create", StringComparison.Ordinal)).ToList();
        Assert.Equal(7, created.Count);   // the machine's identity; two administrators and one viewer, each with Reader to see the machine
        Assert.Single(created, l => l.Contains("Log Analytics Data Reader", StringComparison.Ordinal));
        Assert.Equal(2, created.Count(l => l.Contains("Virtual Machine Administrator Login", StringComparison.Ordinal)));
        Assert.Single(created, l => l.Contains("Virtual Machine User Login", StringComparison.Ordinal));
        Assert.Equal(3, created.Count(l => l.Contains("--role Reader", StringComparison.Ordinal)));
        Assert.False(File.Exists(Path.Combine(_dir, "work", "sentinel-request-for-administrator.txt")));
    }

    [Fact]
    public void Only_the_hosts_that_are_exactly_a_resource_are_proposed_and_approved_after_a_yes()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        Assert.Contains("YOURS", output);
        Assert.Contains("app-shop-prod-01.azurewebsites.net   <- app-shop-prod-01 (rg-shop-prod, Production)", output);
        Assert.Contains("NOT PLACED", output);
        Assert.Contains("INTERNAL ADDRESSES: never proposed", output);
        var set = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-set.sh").Single());
        // Added to what is approved, never replacing it; and only the proposed host.
        Assert.Contains("| base64 -d | /opt/intrusion-sentinel/IntrusionSentinel.Server azure hosts add\n", set);
        Assert.Equal("app-shop-prod-01.azurewebsites.net\n", Carried(set));
        // The list of the resources went to the machine with the subscription's name, for the person who reads it.
        var propose = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-propose.sh").Single());
        Assert.Contains("app-shop-prod-01.azurewebsites.net\tapp-shop-prod-01\tmicrosoft.web/sites\trg-shop-prod\tProduction\t2025-01-01T00:00:00Z\n", Carried(propose));
    }

    [Fact]
    public void Without_a_yes_no_host_is_approved_and_the_watch_is_not_started_by_the_setup()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(hosts: "\n"));

        Assert.True(code == 0, output);
        Assert.Empty(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-set.sh"));
        Assert.Contains("no host was approved", output);
        var start = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-start.sh").Single());
        Assert.Contains("if [ \"0\" = 1 ]", start);
    }

    [Fact]
    public void Nothing_that_azure_returns_can_become_a_command_on_the_machine()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        var propose = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-propose.sh").Single());
        // The script that runs as root holds the list only encoded: letters, digits and + / =, never a line of data.
        Assert.DoesNotContain("SENTINEL_INVENTORY", propose);
        Assert.DoesNotContain("rm -rf", propose);
        Assert.DoesNotContain("evil.example.org", propose);
        Assert.Equal(2, propose.TrimEnd('\n').Split('\n').Length);
        // And the list itself was checked here first: what is not a line of it is gone, odd characters are replaced.
        var carried = Carried(propose);
        Assert.DoesNotContain("SENTINEL_INVENTORY", carried);
        Assert.DoesNotContain("rm -rf", carried);
        Assert.Contains("evil.example.org\tname?(id)?id??rm\t", carried);
        Assert.Equal(2, carried.TrimEnd('\n').Split('\n').Length);
    }

    [Theory]
    [InlineData("ada@example.com\"; rm -rf ~ #")]
    [InlineData("$(id)@example.com")]
    [InlineData("ada@example.com' ; id '")]
    [InlineData("--role Owner")]
    public void A_name_that_is_not_a_sign_in_name_stops_before_any_role_is_given_or_requested(string admins)
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(admins: admins), owner: true);

        Assert.Equal(1, code);
        Assert.Contains("is not a person's sign-in name", output);
        Assert.DoesNotContain("role assignment create", Calls);
        Assert.False(File.Exists(Path.Combine(_dir, "work", "sentinel-request-for-administrator.txt")));
    }

    [Fact]
    public void Without_a_yes_no_role_is_given_or_requested()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(roles: ""), owner: true);

        Assert.True(code == 0, output);
        Assert.DoesNotContain("role assignment create", Calls);
        Assert.Contains("no role was given or requested", output);
    }

    [Fact]
    public void No_secret_is_on_a_command_line_or_in_what_is_sent_as_a_script()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        // The Teams address: never in the arguments of a call, never echoed, only in a file nobody else reads.
        Assert.DoesNotContain("FakeSignatureForTestsOnly", Calls);
        Assert.DoesNotContain("FakeSignatureForTestsOnly", output);
        Assert.All(Directory.GetFiles(Path.Combine(_dir, "sent")), f => Assert.DoesNotContain("FakeSignatureForTestsOnly", File.ReadAllText(f)));
        Assert.Equal("600", File.ReadAllText(Path.Combine(_dir, "protected.mode")).Trim());
        Assert.Equal("TEAMS_WORKFLOW_URL=" + Secret, File.ReadAllText(Path.Combine(_dir, "protected.copy")));
        Assert.Contains("--protected-parameters @", Calls);
        Assert.Contains("got " + Secret.Length + " characters", output);
    }

    [Fact]
    public void An_address_that_is_not_a_teams_workflow_stops_before_anything_is_sent()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(teams: "https://evil.example/hook?sig=FakeSignatureForTestsOnly"));

        Assert.Equal(1, code);
        Assert.Contains("not the address of a Teams workflow", output);
        Assert.DoesNotContain("run-command create", Calls);
        Assert.DoesNotContain("FakeSignatureForTestsOnly", output + Calls);
    }

    [Fact]
    public void The_script_never_tells_a_person_to_run_a_command_while_it_works()
    {
        var text = File.ReadAllText(Script);

        // What it cannot do goes in one file for an administrator; the only command it names to the person is the sign-in.
        Assert.Contains("sentinel-request-for-administrator.txt", text);
        Assert.DoesNotContain("run this command", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("paste the output", text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("--protected-parameters @", text);
        Assert.Contains("set -euo pipefail", text);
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
