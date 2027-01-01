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
              # Where the resources are (specification 017): nothing, unless a test asks for them.
              *"project location, name"*) [[ "${STUB_PLACES_FAIL:-}" == 1 ]] && exit 1
                 [[ "$STUB_REGIONS" == 1 ]] || exit 0
                 printf 'italynorth\tapp-shop-prod-01\n'
                 printf 'westeurope\tsql-shop\n'
                 # What a hostile resource could try: a quote, a command, a line break, a location that ends a command.
                 printf 'italynorth\tweb%sshop"x\n' "'"
                 printf 'italynorth\tname$(id)`id`\n'
                 printf 'italynorth\tbroken\nrm -rf /\n'
                 printf 'italy;north\tsemi-shop\n' ;;
              *"=~ 'microsoft.compute/virtualmachines' | project"*) [[ "$STUB_MACHINE" == 1 ]] && printf 'sentinel-01\trg-sentinel\taaaaaaaa-0000-0000-0000-000000000002\nbad name;rm\trg\taaaaaaaa-0000-0000-0000-000000000002\n' ;;
              *operationalinsights*) [[ "$STUB_TWO" == 1 ]] && printf 'law-shop-staging\trg-shop-staging\taaaaaaaa-0000-0000-0000-000000000001\t11112222-89ab-cdef-0123-456789abcdef\t/subscriptions/aaaaaaaa-0000-0000-0000-000000000001/resourceGroups/rg-shop-staging/providers/Microsoft.OperationalInsights/workspaces/law-shop-staging\n'
                 printf 'law-shop-prod\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t01234567-89ab-cdef-0123-456789abcdef\t/subscriptions/aaaaaaaa-0000-0000-0000-000000000001/resourceGroups/rg-shop-prod/providers/Microsoft.OperationalInsights/workspaces/law-shop-prod\n' ;;
              # The addresses the organisation's resources leave from: none, unless a test asks for them.
              *possibleOutboundIpAddresses*) [[ "$STUB_ORIGINS" == 1 ]] || exit 0
                 printf '198.51.100.7\tnat-shop\tmicrosoft.network/publicipaddresses\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n'
                 printf '198.51.100.8\tnat-shop\tmicrosoft.network/publicipaddresses\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n'
                 # Made just now: a public address somebody put in a subscription the person can read.
                 printf '198.51.100.66\tpip-sandbox\tmicrosoft.network/publicipaddresses\trg-sandbox\taaaaaaaa-0000-0000-0000-000000000001\t2999-01-01T00:00:00Z\n'
                 printf '203.0.113.17\tapp-shop-prod-01\tmicrosoft.web/sites\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n'
                 printf '203.0.113.18\tapp-shop-prod-01\tmicrosoft.web/sites\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n'
                 # Two apps on the same servers leave from the same address: one address, not two.
                 printf '203.0.113.18\tapp-shop-prod-02\tmicrosoft.web/sites\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n'
                 printf '2001:db8:1:2::9\tca-shop\tmicrosoft.app/containerapps\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t\n'
                 # What a hostile resource could try: a name in place of an address, a command, a network, shell characters,
                 # and text made of an address's characters that is not one.
                 printf 'evil.example.org\tx\tmicrosoft.web/sites\trg\taaaaaaaa-0000-0000-0000-000000000001\t\n'
                 printf '$(id)\tx\tmicrosoft.web/sites\trg\taaaaaaaa-0000-0000-0000-000000000001\t\n'
                 printf '198.51.100.0/24\tx\tmicrosoft.web/sites\trg\taaaaaaaa-0000-0000-0000-000000000001\t\n'
                 printf ':::\tbadcolons\tmicrosoft.web/sites\trg\taaaaaaaa-0000-0000-0000-000000000001\t\n'
                 printf '1:2\tbadshort\tmicrosoft.web/sites\trg\taaaaaaaa-0000-0000-0000-000000000001\t\n'
                 printf '198.51.100.9\tname$(id)`id`;rm\tmicrosoft.network/publicipaddresses\trg\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n' ;;
              # The other names of a resource (specification 016): a region of a database account, its graph interface, the
              # endpoints of an AI account, and where telemetry is sent. One question fails: the setup goes on.
              *"properties.locations"*) printf 'https://cosmos-shop-westeurope.documents.azure.com:443/\tcosmos-shop\tmicrosoft.documentdb/databaseaccounts\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n' ;;
              *".gremlin.cosmos.azure.com"*) printf 'cosmos-shop.gremlin.cosmos.azure.com\tcosmos-shop\tmicrosoft.documentdb/databaseaccounts\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n' ;;
              *".gremlin.cosmosdb.azure.com"*) exit 1 ;;
              *"properties.endpoints"*) printf 'https://ai-shop.services.ai.azure.com\tai-shop\tmicrosoft.cognitiveservices/accounts\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n' ;;
              *IngestionEndpoint*) printf 'https://westeurope-1.in.applicationinsights.azure.com\tappi-shop\tmicrosoft.insights/components\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n'
                 printf '$(id)\tx\tmicrosoft.insights/components\trg\taaaaaaaa-0000-0000-0000-000000000001\t\n' ;;
              *) printf 'app-shop-prod-01.azurewebsites.net\tapp-shop-prod-01\tmicrosoft.web/sites\trg-shop-prod\taaaaaaaa-0000-0000-0000-000000000001\t2025-01-01T00:00:00Z\n'
                 # What a hostile resource could try: the end of a heredoc, a command, a name with shell characters.
                 printf 'SENTINEL_INVENTORY\nrm -rf /\nevil.example.org\tname$(id)`id`;rm\tmicrosoft.web/sites\trg\taaaaaaaa-0000-0000-0000-000000000001\t\n' ;;
            esac ;;
          "rest --method get"*)
            if [[ "$STUB_OWNER" == 1 ]]; then printf '*|\n'; else printf '*|Microsoft.Authorization/*/Delete,Microsoft.Authorization/*/Write,Microsoft.Authorization/elevateAccess/Action\n'; fi ;;
          "group show"*) exit 0 ;;
          "vm show"*) case "$args" in *userAssignedIdentities*) printf '33333333-3333-3333-3333-33333333AAAA\t44444444-4444-4444-4444-444444444444\n';; *principalId*) printf '22222222-2222-2222-2222-222222222222\n';; esac ;;
          "role assignment list"*) printf '0\n' ;;
          "role assignment create"*) exit 0 ;;
          "vm run-command invoke"*)
            f="$(file_of "$@")"; n="$(ls "$STUB_DIR/sent" | wc -l | tr -d ' ')"; cp "$f" "$STUB_DIR/sent/$n-$(basename "$f")"
            # Azure's shape: the output, then an empty line before [stderr], whatever the script wrote.
            printf 'Enable succeeded: \n[stdout]\n'
            case "$(basename "$f")" in
              state.sh)   if [[ "$STUB_UNREAD" == 1 ]]; then printf '9.9.9\nkey\nwatch\tShop-Prod\tunknown\n'; else printf '9.9.9\nkey\n'; [[ "$STUB_CLIENT" == 1 ]] && printf 'client\t33333333-3333-3333-3333-33333333aaaa\n'; printf 'watch\t-\t01234567-89AB-cdef-0123-456789abcdef\n'; fi ;;
              init.sh)    printf 'written\t/etc/intrusion-sentinel/azure.d/lawshopstaging.env\tnew\thosts=0\n' ;;
              read.sh)    if [[ "$STUB_REFUSED" == 1 ]]; then printf 'REFUSED the workspace refuses the machine%ss identity: it needs the role Log Analytics Data Reader on the workspace.\n' "'"; else printf 'ok      app-insights/hosts: 2 signal(s) in the last day\n'; fi ;;
              propose.sh) printf 'page 1/1 total 3\nyours\tyes\t-\t-\t40\tapp-shop-prod-01.azurewebsites.net\tapp-shop-prod-01\tmicrosoft.web/sites\trg-shop-prod\tProduction\t2025-01-01\nnot-placed\tno\t-\t-\t900\tmodels.attacker.example\t-\t-\t-\t-\t-\ninternal\tno\t-\t-\t28\t169.254.169.254\t-\t-\t-\t-\t-\n' ;;
              set.sh)     printf 'approved\t1\twas\t0\n' ;;
              sources.sh) [[ "$STUB_MISSING" == 1 ]] && printf 'MISSING defender: its logs never reached this workspace (%s is not there).\nMISSING sql-audit: its logs never reached this workspace.\nMISSING evil;rm: x\n' "'SecurityAlert'" ;;
              sources-set.sh) printf 'sources\tapp-insights,sql-audit,waf\toff\tdefender\n' ;;
              origins-list.sh) printf '198.51.100.8\n' ;;
              origins-set.sh)  printf 'origins\t4\twas\t1\n' ;;
              regions-list.sh) if [[ -n "${STUB_LISTED:-}" ]]; then printf '%s\n' "$STUB_LISTED"; elif [[ "$STUB_REGIONS_SET" == 1 ]]; then printf 'italynorth:web-old\n'; fi ;;
              regions-propose.sh) [[ "${STUB_PROPOSE:-}" == fail ]] && exit 1
                                  if [[ "${STUB_PROPOSE:-}" == silent ]]; then :; elif [[ -n "${STUB_PROPOSAL:-}" ]]; then printf '%s\n' "$STUB_PROPOSAL"; else printf 'region\titalynorth:app-shop-prod-01\nregion\twesteurope:sql-shop\nunplaced\tlegacy-api\nrm -rf /; $(id)\n'; fi ;;
              regions-set.sh)  printf 'regions\t2\twas\t0\n' ;;
              start.sh)   printf 'WHOLE: everything that should be on is on.\n' ;;
            esac
            printf '\n[stderr]\n' ;;
          "vm run-command create"*)
            for a in "$@"; do case "$a" in @*protected) stat -c '%a' "${a#@}" 2>/dev/null || stat -f '%Lp' "${a#@}"; cp "${a#@}" "$STUB_DIR/protected.copy";; esac; done >> "$STUB_DIR/protected.mode" ;;
          "vm run-command show"*) printf 'CHANNEL SET\n' ;;
          "vm run-command delete"*) exit 0 ;;
          *) echo "stand-in: unexpected call: $args" >&2; exit 9 ;;
        esac
        """;

    private (int Code, string Output) Run(string answers, bool signedIn = true, bool owner = false, bool machine = false, bool two = false, bool unread = false, bool client = false,
        bool origins = false, bool missing = false, bool refused = false, bool regions = false, bool regionsSet = false,
        (string Name, string Value)? stub = null, bool merged = false)
    {
        var az = Path.Combine(_dir, "bin", "az");
        File.WriteAllText(az, string.Join('\n', Az.Split('\n').Select(l => l.StartsWith("        ", StringComparison.Ordinal) ? l[8..] : l)));
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(az, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        // Merged: one pipe for both outputs, so that what is said and what is asked keep their order.
        string[] command = merged ? ["-c", "exec /bin/bash \"$0\" \"$@\" 2>&1", Script, "--release", "9.9.9"] : [Script, "--release", "9.9.9"];
        var psi = new System.Diagnostics.ProcessStartInfo("/bin/bash", command)
        {
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = Path.Combine(_dir, "work"),
        };
        psi.Environment["PATH"] = Path.Combine(_dir, "bin") + ":" + Environment.GetEnvironmentVariable("PATH");
        psi.Environment["STUB_DIR"] = _dir;
        psi.Environment["STUB_SIGNED_IN"] = signedIn ? "1" : "0";
        psi.Environment["STUB_OWNER"] = owner ? "1" : "0";
        psi.Environment["STUB_MACHINE"] = machine ? "1" : "0";
        psi.Environment["STUB_TWO"] = two ? "1" : "0";
        psi.Environment["STUB_UNREAD"] = unread ? "1" : "0";
        psi.Environment["STUB_CLIENT"] = client ? "1" : "0";
        psi.Environment["STUB_ORIGINS"] = origins ? "1" : "0";
        psi.Environment["STUB_MISSING"] = missing ? "1" : "0";
        psi.Environment["STUB_REFUSED"] = refused ? "1" : "0";
        psi.Environment["STUB_REGIONS"] = regions ? "1" : "0";
        psi.Environment["STUB_REGIONS_SET"] = regionsSet ? "1" : "0";
        if (stub is { } s) psi.Environment[s.Name] = s.Value;
        psi.Environment["HOME"] = _dir;
        using var p = System.Diagnostics.Process.Start(psi)!;
        p.StandardInput.Write(answers);
        p.StandardInput.Close();
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode, stdout.Result + stderr);
    }

    // The answers of a person, in order: which subscription for the machine (2), group, name, yes it is the machine,
    // administrators, viewers, yes to the hosts, no extra host, the Teams address.
    // <paramref name="origins"/>: the answers about the origins of the database logins, asked only when Azure names some.
    private static string Answers(string hosts = "y\n\n", string teams = Secret, string admins = "ada@example.com, bob@example.com", string roles = "y", string origins = "") =>
        "2\nrg-sentinel\nsentinel-01\ny\n" + admins + "\ncarol@example.com\n" + roles + "\n" + hosts + origins + teams + "\ny\n";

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
        Assert.Equal("account show --query [[user.name, tenantId]] -o tsv\n", Calls);
    }

    [Fact]
    public void A_list_to_choose_from_shows_names_and_no_id()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        Assert.Contains("   1. Production\n", output);
        Assert.Contains("   2. Security\n", output);
        Assert.DoesNotContain("1. aaaaaaaa-0000", output);
    }

    [Fact]
    public void A_machine_that_exists_is_chosen_from_a_list_and_no_name_is_typed()
    {
        if (!CanRun) return;

        // 1: the machine found; then yes it is the one, and the rest as always.
        var (code, output) = Run("1\ny\nada@example.com\ncarol@example.com\ny\ny\n\n" + Secret + "\ny\n", machine: true);

        Assert.True(code == 0, output);
        Assert.Contains("   1. sentinel-01   (group rg-sentinel, subscription Security)\n", output);
        Assert.Contains("   2. a new machine\n", output);
        // A line that is not a machine's name never reaches the list.
        Assert.DoesNotContain("bad name", output);
        Assert.DoesNotContain("Resource group of the machine", output);
        Assert.Contains("vm show --subscription aaaaaaaa-0000-0000-0000-000000000002 -g rg-sentinel -n sentinel-01", Calls);
    }

    [Fact]
    public void Two_workspaces_are_two_watches_and_only_the_new_one_gets_a_name_and_a_key()
    {
        if (!CanRun) return;

        // Both workspaces; a new machine's questions; roles; then the new watch (staging, first in the list): yes, its name,
        // Enter after its key, its hosts; then the watch that exists: its hosts; the Teams address.
        var answers = "1,2\n2\nrg-sentinel\nsentinel-01\ny\n\n\ny\ny\nShop staging\n\ny\n\ny\n\n" + Secret + "\ny\n";
        var (code, output) = Run(answers, two: true);

        Assert.True(code == 0, output);
        Assert.Contains("law-shop-staging   (group rg-shop-staging, subscription Production)", output);
        // The reader's role on each workspace, and on nothing else.
        var request = File.ReadAllText(Path.Combine(_dir, "work", "sentinel-request-for-administrator.txt"));
        Assert.Contains("/workspaces/law-shop-prod'", request);
        Assert.Contains("/workspaces/law-shop-staging'", request);
        // The workspace the machine watches already keeps its settings: one init only, for the other, as a named watch.
        var init = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-init.sh").Single());
        Assert.Contains("azure init --workspace \"11112222-89ab-cdef-0123-456789abcdef\" --name \"Shop staging\"", init);
        Assert.Contains(" --instance lawshopstaging", init);
        Assert.Contains("This watch is set already", output);
        // Each watch's hosts are proposed to that watch, and both are started.
        var proposals = Directory.GetFiles(Path.Combine(_dir, "sent"), "*-propose.sh").Select(File.ReadAllText).ToList();
        Assert.Equal(2, proposals.Count);
        Assert.Single(proposals, t => t.Contains("--instance lawshopstaging"));
        var start = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-start.sh").Single());
        Assert.Contains("for u in intrusion-sentinel-azure@lawshopstaging intrusion-sentinel-azure; do", start);
        Assert.Contains("xrc-alerts test", start);
    }

    [Fact]
    public void A_watch_on_the_machine_that_is_not_understood_stops_before_a_new_one_is_written()
    {
        if (!CanRun) return;

        // The machine answers with a watch whose id cannot be read: the workspace chosen is then "not watched yet".
        var (code, output) = Run(Answers(), unread: true);

        Assert.Equal(1, code);
        Assert.Contains("a watch on the machine was not understood", output);
        Assert.Empty(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-init.sh"));
    }

    [Theory]
    [InlineData("010")]
    [InlineData("0")]
    [InlineData("3")]
    [InlineData("1;id")]
    public void An_answer_that_is_not_a_number_of_the_list_chooses_nothing(string answer)
    {
        if (!CanRun) return;

        var (code, output) = Run(string.Concat(Enumerable.Repeat(answer + "\n", 5)), two: true);

        Assert.Equal(1, code);
        Assert.Contains("no choice was made", output);
        Assert.DoesNotContain("vm show", Calls);
    }

    [Fact]
    public void A_machine_that_reads_the_logs_with_an_identity_made_for_it_uses_that_one_for_a_new_workspace()
    {
        if (!CanRun) return;

        var answers = "1,2\n2\nrg-sentinel\nsentinel-01\ny\n\n\ny\ny\nShop staging\n\ny\n\ny\n\n" + Secret + "\ny\n";
        var (code, output) = Run(answers, two: true, client: true);

        Assert.True(code == 0, output);
        var request = File.ReadAllText(Path.Combine(_dir, "work", "sentinel-request-for-administrator.txt"));
        Assert.Contains("--assignee-object-id '44444444-4444-4444-4444-444444444444'", request);
        Assert.DoesNotContain("22222222-2222-2222-2222-222222222222", request);
        var init = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-init.sh").Single());
        Assert.Contains(" --client-id 33333333-3333-3333-3333-33333333aaaa --instance lawshopstaging", init);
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
    public void Every_name_azure_gives_to_a_resource_goes_to_the_machine_and_a_question_that_fails_stops_nothing()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        var inventory = Carried(File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-propose.sh").Single()));
        Assert.Contains("https://cosmos-shop-westeurope.documents.azure.com:443/\tcosmos-shop\t", inventory);
        Assert.Contains("cosmos-shop.gremlin.cosmos.azure.com\tcosmos-shop\t", inventory);
        Assert.Contains("https://ai-shop.services.ai.azure.com\tai-shop\t", inventory);
        Assert.Contains("https://westeurope-1.in.applicationinsights.azure.com\tappi-shop\t", inventory);
        // What is not a host name never travels, and no line twice.
        Assert.DoesNotContain("$(id)", inventory);
        var lines = inventory.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(lines.Length, lines.Distinct().Count());
        // Each question asks one property, and builds the graph's name only from the account's own.
        var script = File.ReadAllText(Script);
        Assert.Contains("mv-expand l = properties.locations | extend h = tostring(l.documentEndpoint)", script);
        Assert.Contains("where tostring(c.name) =~ 'EnableGremlin' | extend h = strcat(tolower(name), '.gremlin.cosmos.azure.com')", script);
    }

    [Fact]
    public void The_addresses_the_resources_leave_from_are_proposed_in_two_groups_and_only_a_yes_approves()
    {
        if (!CanRun) return;

        // Yes to the organisation's own public addresses, no to those shared with other customers of Azure.
        var (code, output) = Run(Answers(origins: "y\nn\n"), origins: true);

        Assert.True(code == 0, output);
        Assert.Contains("YOURS ALONE, WHILE THE RESOURCE EXISTS: public addresses of your subscriptions, such as a NAT gateway, a firewall or a machine (3)", output);
        // What is approved already is not asked again.
        Assert.Contains("  nat-shop (rg-shop-prod, Production): 198.51.100.7\n", output);
        // A resource made lately is marked, as a new host is.
        Assert.Contains("  pip-sandbox (rg-sandbox, Production): 198.51.100.66   NEW: created 2999-01-01, look twice\n", output);
        Assert.Contains("When you delete one of these resources its address goes back to Azure: remove the origin then", output);
        // Addresses are counted, not rows: two apps share one.
        Assert.Contains("SHARED WITH OTHER CUSTOMERS OF AZURE: the addresses Azure gives to your web apps and container apps to go out (3)", output);
        Assert.Contains("  app-shop-prod-01 (rg-shop-prod, Production): 203.0.113.17, 203.0.113.18\n", output);
        Assert.DoesNotContain("badcolons", output);
        Assert.DoesNotContain("badshort", output);
        Assert.Contains("  ca-shop (rg-shop-prod, Production): 2001:db8:1:2::9\n", output);
        Assert.Contains("approving them also silences a login of theirs to your database", output);
        var set = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-origins-set.sh").Single());
        Assert.Contains("| base64 -d | /opt/intrusion-sentinel/IntrusionSentinel.Server azure origins add\n", set);
        // Only what a person said yes to, and only addresses: no name, no network, no command, whatever Azure returned.
        Assert.Equal("198.51.100.66\n198.51.100.7\n198.51.100.9\n", Carried(set));
        Assert.DoesNotContain("evil.example.org", output);
        Assert.DoesNotContain("$(id)", output);
        Assert.DoesNotContain("`id`", output);
        Assert.Contains("Approved now: 4 origin(s) in all.", output);
    }

    // The scripts sent to the machine, in the order they were sent.
    private List<(int Order, string Name, string Text)> Sent() =>
        [.. Directory.GetFiles(Path.Combine(_dir, "sent")).Select(f => (Name: Path.GetFileName(f).Split('-', 2), Path: f))
            .Select(f => (int.Parse(f.Name[0], System.Globalization.CultureInfo.InvariantCulture), f.Name[1], File.ReadAllText(f.Path))).OrderBy(f => f.Item1)];

    private string One(string name) => Assert.Single(Sent(), s => s.Name == name).Text;

    [Fact]
    public void The_regions_of_the_resources_are_proposed_and_a_yes_writes_exactly_those()
    {
        if (!CanRun) return;

        // The question on the regions comes after the one on the sources.
        var (code, output) = Run(Answers(origins: "y\n\ny\n"), missing: true, regions: true);

        Assert.True(code == 0, output);
        var names = Sent().Select(s => s.Name).ToList();
        Assert.Equal(["regions-list.sh", "regions-propose.sh", "regions-set.sh"], names.Where(n => n.StartsWith("regions-", StringComparison.Ordinal)));
        Assert.True(names.IndexOf("sources-set.sh") < names.IndexOf("regions-list.sh"), string.Join(", ", names));
        Assert.Equal("/opt/intrusion-sentinel/IntrusionSentinel.Server azure regions list | cut -c1-60\n", One("regions-list.sh"));
        Assert.Contains("/opt/intrusion-sentinel/IntrusionSentinel.Server azure regions propose --inventory \"$f\"", One("regions-propose.sh"));
        var inventory = Carried(One("regions-propose.sh"));
        Assert.Contains("italynorth\tapp-shop-prod-01\n", inventory);
        Assert.Contains("westeurope\tsql-shop\n", inventory);
        var set = One("regions-set.sh");
        Assert.Contains("| base64 -d | /opt/intrusion-sentinel/IntrusionSentinel.Server azure regions set\n", set);
        Assert.Equal("italynorth:app-shop-prod-01\nwesteurope:sql-shop\n", Carried(set));
        // The person reads the proposal, and what is in no region.
        Assert.Contains("italynorth", output);
        Assert.Contains("sql-shop", output);
        Assert.Contains("legacy-api", output);
        Assert.Contains("The Teams channel is set.", output);
    }

    [Theory]
    [InlineData("n\n")]
    [InlineData("\n")]
    public void Without_a_yes_no_region_is_written_and_the_setup_ends_well(string answer)
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(origins: answer), regions: true);

        Assert.True(code == 0, output);
        Assert.Single(Sent(), s => s.Name == "regions-propose.sh");
        Assert.DoesNotContain(Sent(), s => s.Name == "regions-set.sh");
        Assert.Contains("The Teams channel is set.", output);
        Assert.Contains("WHOLE", output);
    }

    [Fact]
    public void No_name_or_location_of_a_resource_can_become_a_command_or_reach_the_screen_as_it_is()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(origins: "y\n"), regions: true);

        Assert.True(code == 0, output);
        Assert.All(Sent().Where(s => s.Name.StartsWith("regions-", StringComparison.Ordinal)), s =>
        {
            Assert.DoesNotContain("rm -rf", s.Text);
            Assert.DoesNotContain("$(id)", s.Text);
            Assert.DoesNotContain("`id`", s.Text);
            Assert.DoesNotContain("shop\"x", s.Text);
        });
        var propose = One("regions-propose.sh");
        Assert.Equal(2, propose.TrimEnd('\n').Split('\n').Length);
        // The list itself was checked here first: a location is a word, a name holds nothing a shell reads.
        var inventory = Carried(propose);
        Assert.All(inventory.TrimEnd('\n').Split('\n'), l => Assert.Matches("^[A-Za-z0-9]+\t[^\t'\"`$;\\\\]+$", l));
        Assert.DoesNotContain("rm -rf", inventory);
        var set = Carried(One("regions-set.sh"));
        Assert.DoesNotContain("rm -rf", set);
        Assert.DoesNotContain("$(id)", set);
        Assert.DoesNotContain("rm -rf", output);
        Assert.DoesNotContain("$(id)", output);
        Assert.DoesNotContain("`id`", output);
    }

    [Fact]
    public void With_no_resource_found_nothing_is_asked_about_regions_and_the_answers_are_not_shifted()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        Assert.DoesNotContain(Sent(), s => s.Name is "regions-propose.sh" or "regions-set.sh");
        Assert.Contains("The Teams channel is set.", output);
    }

    [Fact]
    public void Regions_that_are_set_already_are_kept_said_and_neither_proposed_nor_written()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(), regions: true, regionsSet: true);

        Assert.True(code == 0, output);
        Assert.Single(Sent(), s => s.Name == "regions-list.sh");
        Assert.DoesNotContain(Sent(), s => s.Name is "regions-propose.sh" or "regions-set.sh");
        Assert.Matches("(?i)(region[^\n]*(already|kept))|((already|kept)[^\n]*region)", output);
        Assert.Contains("The Teams channel is set.", output);
    }

    [Fact]
    public void With_one_proposed_region_a_person_is_told_before_the_question_that_every_attempt_has_a_line()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(origins: "y\n"), regions: true, merged: true,
            stub: ("STUB_PROPOSAL", "region\titalynorth\nunplaced\tlegacy-api"));

        Assert.True(code == 0, output);
        var question = output.IndexOf("Show these regions on the map?", StringComparison.Ordinal);
        Assert.True(question >= 0, output);
        Assert.Contains("every attempt has a line to it", output[..question]);
        Assert.Equal("italynorth\n", Carried(One("regions-set.sh")));
    }

    [Fact]
    public void A_workspace_that_does_not_answer_the_proposal_is_said_as_that_and_not_as_no_region_found()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(), regions: true, stub: ("STUB_PROPOSAL", "the workspace did not answer: HTTP 500"));

        Assert.True(code == 0, output);
        Assert.Single(Sent(), s => s.Name == "regions-propose.sh");
        Assert.Contains("did not answer", output);
        Assert.DoesNotMatch("(?i)no region (was )?found", output);
        Assert.DoesNotContain("Show these regions", output);
        Assert.DoesNotContain(Sent(), s => s.Name == "regions-set.sh");
        Assert.Contains("The Teams channel is set.", output);
        Assert.Contains("WHOLE", output);
    }

    [Theory]
    [InlineData("STUB_PROPOSE", "silent", "the machine gave no answer")]
    [InlineData("STUB_PROPOSE", "fail", "the machine did not answer")]
    [InlineData("STUB_PROPOSAL", "note\tthe log names no component in the last day", "the log names no component in the last day")]
    [InlineData("STUB_PROPOSAL", "unplaced\tothers: the log names too many components to read them all", "the log names too many components to read them all")]
    public void A_proposal_with_no_region_says_why_asks_nothing_and_the_setup_ends_well(string name, string value, string said)
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(), regions: true, stub: (name, value));

        Assert.True(code == 0, output);
        Assert.Single(Sent(), s => s.Name == "regions-propose.sh");
        Assert.Contains(said, output);
        Assert.DoesNotContain("Show these regions", output);
        Assert.DoesNotContain(Sent(), s => s.Name == "regions-set.sh");
        Assert.Contains("The Teams channel is set.", output);
        Assert.Contains("WHOLE", output);
    }

    [Theory]
    [InlineData("unplaced\tlegacy-api", "in no region found: legacy-api")]
    [InlineData("note\tthe log names no component in the last day", "the log names no component in the last day")]
    public void A_proposal_of_only_what_could_not_be_placed_says_that_no_region_was_found_and_shows_it(string proposal, string shown)
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(), regions: true, stub: ("STUB_PROPOSAL", proposal));

        Assert.True(code == 0, output);
        Assert.Contains("No region was found", output);
        Assert.Contains(shown, output);
        Assert.DoesNotContain("no region is proposed for the map:", output);
        Assert.DoesNotContain(Sent(), s => s.Name == "regions-set.sh");
        Assert.Contains("The Teams channel is set.", output);
    }

    [Fact]
    public void An_error_the_machine_says_after_a_note_is_the_reason_and_not_that_no_region_was_found()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(), regions: true, stub: ("STUB_PROPOSAL",
            "note\tthe components of app-insights could not be read\nthere are too many components or regions to propose: set them by hand (azure regions set)"));

        Assert.True(code == 0, output);
        Assert.Single(Sent(), s => s.Name == "regions-propose.sh");
        Assert.Contains("too many components or regions", output);
        Assert.DoesNotContain("No region was found", output);
        Assert.DoesNotContain("Show these regions", output);
        Assert.DoesNotContain(Sent(), s => s.Name == "regions-set.sh");
        Assert.Contains("The Teams channel is set.", output);
        Assert.Contains("WHOLE", output);
    }

    [Fact]
    public void When_azure_gives_no_resource_that_can_be_placed_it_is_said_and_nothing_is_asked()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        Assert.Contains("Azure shows you no web app", output);
        Assert.DoesNotContain("Show these regions", output);
        Assert.DoesNotContain(Sent(), s => s.Name is "regions-propose.sh" or "regions-set.sh");
        Assert.Contains("The Teams channel is set.", output);
        Assert.Contains("WHOLE", output);
    }

    [Fact]
    public void Locations_that_azure_does_not_give_are_said_as_not_read_and_nothing_is_asked()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(), regions: true, stub: ("STUB_PLACES_FAIL", "1"));

        Assert.True(code == 0, output);
        Assert.Contains("the regions of your resources could not be read", output);
        Assert.DoesNotContain("Show these regions", output);
        Assert.DoesNotContain(Sent(), s => s.Name is "regions-propose.sh" or "regions-set.sh");
        Assert.Contains("The Teams channel is set.", output);
        Assert.Contains("WHOLE", output);
    }

    [Fact]
    public void A_region_written_by_hand_with_capitals_is_set_already_and_is_kept()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(), regions: true, stub: ("STUB_LISTED", "ItalyNorth:web-old"));

        Assert.True(code == 0, output);
        Assert.Single(Sent(), s => s.Name == "regions-list.sh");
        Assert.DoesNotContain(Sent(), s => s.Name is "regions-propose.sh" or "regions-set.sh");
        Assert.Matches("(?i)(region[^\n]*(already|kept))|((already|kept)[^\n]*region)", output);
        Assert.DoesNotContain("Show these regions", output);
        Assert.Contains("The Teams channel is set.", output);
    }

    [Fact]
    public void A_workspace_that_refuses_the_machine_is_said_and_the_setup_goes_on_to_the_end()
    {
        if (!CanRun) return;

        // No question about hosts is asked: the answers go straight to the channel.
        var (code, output) = Run(Answers(hosts: ""), refused: true);

        Assert.True(code == 0, output);
        Assert.Contains("NOTE: the machine cannot read the workspace yet: the workspace refuses the machines identity", output);
        Assert.Empty(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-propose.sh"));
        Assert.Empty(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-set.sh"));
    }

    [Fact]
    public void A_source_that_never_reached_the_workspace_is_left_out_only_after_a_yes()
    {
        if (!CanRun) return;

        // Yes for the first one that is missing, Enter for the second: only the first is left out.
        var (code, output) = Run(Answers(origins: "y\n\n"), missing: true);

        Assert.True(code == 0, output);
        Assert.Contains("The logs of 'defender' never reached this workspace. Leave them out of this watch", output);
        Assert.Contains("sql-audit: kept.", output);
        var set = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-sources-set.sh").Single());
        Assert.Equal("/opt/intrusion-sentinel/IntrusionSentinel.Server azure sources off defender\n", set);
        // A name that is not one of the fixed list is never asked about and never written.
        Assert.DoesNotContain("evil", output);
    }

    [Fact]
    public void With_every_source_there_nothing_is_asked_and_nothing_is_left_out()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers());

        Assert.True(code == 0, output);
        Assert.DoesNotContain("Leave them out of this watch", output);
        Assert.Empty(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-sources-set.sh"));
    }

    [Fact]
    public void Without_a_yes_no_origin_is_approved_and_without_addresses_nothing_is_asked()
    {
        if (!CanRun) return;

        var (code, output) = Run(Answers(origins: "n\nn\n"), origins: true);
        Assert.True(code == 0, output);
        Assert.Empty(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-origins-set.sh"));
        Assert.Contains("No origin was approved.", output);
        Assert.Contains("None of them is approved. To approve only some, on the machine: azure origins add <address>.", output);

        // Azure names no address: one sentence, no question, and the answers that follow are not taken for it.
        Directory.Delete(Path.Combine(_dir, "sent"), true);
        Directory.CreateDirectory(Path.Combine(_dir, "sent"));
        var (plain, said) = Run(Answers());
        Assert.True(plain == 0, said);
        Assert.Contains("No outgoing address was found for your resources", said);
        Assert.Empty(Directory.GetFiles(Path.Combine(_dir, "sent"), "*-origins-*.sh"));
        Assert.Contains("The Teams channel is set.", said);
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
        Assert.Contains("for u in ; do", start);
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
        // The two lines of the first question, and one for each of the four other names of a resource (specification 016).
        Assert.Equal(6, carried.TrimEnd('\n').Split('\n').Length);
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
