using System.Globalization;
using IntrusionSentinel.Core.Cloud;

namespace IntrusionSentinel.Server.Cloud;

/// <summary>
/// The commands a setup uses on the machine, so that no person writes a settings file by hand
/// (specs/007-azure-guided-setup):
/// <list type="bullet">
/// <item><c>azure init --workspace &lt;id&gt; --name &lt;text&gt; --key-hash &lt;sha256&gt; [--client-id &lt;id&gt;] [--instance &lt;name&gt;]</c>:
/// writes the settings of a watch. The key itself never comes here: only its fingerprint.</item>
/// <item><c>azure hosts list | add &lt;host&gt;… | remove &lt;host&gt;… | set</c> (<c>set</c> reads the hosts on its input, one a
/// line): the approved hosts, numbered by the command.</item>
/// <item><c>azure hosts propose --inventory &lt;file&gt; [--page &lt;n&gt;]</c>: the hosts the application called in the last day,
/// placed against the host names of the organisation's resources. It approves nothing.</item>
/// </list>
/// Every command takes <c>[--instance &lt;name&gt;]</c> for a named watch, or <c>[--env-file &lt;file&gt;]</c>. Exit 0 done, 1 refused or
/// failed (with the reason), 2 usage. The answers are plain lines, tab-separated where a program reads them, and short:
/// what Azure returns of a command run on a machine is cut to its last 4 KB.
/// </summary>
public static class AzureSetupCommand
{
    /// <summary>How many hosts one page of a proposal carries: under 4 KB also with the longest names.</summary>
    public const int PageSize = 12;

    private const string Usage =
        "usage: azure init --workspace <id> --name <text> --key-hash <sha256> [--client-id <id>] [--instance <name>]\n" +
        "       azure hosts list|add [<host>...]|remove <host>...|set [--instance <name>]   (add without a host, and set, read them on the input)\n" +
        "       azure hosts propose --inventory <file> [--page <n>] [--instance <name>]\n" +
        "       azure origins list|add [<address or network>...]|remove <address or network>... [--instance <name>]   (add without one reads them on the input)\n" +
        "       azure sources list|off <source>...|on <source>... [--instance <name>]   (a source that is off is not expected in this workspace)\n" +
        "       azure regions list|set [<region>[:<component>,<component>...]...]|remove <region>...|propose --inventory <file> [--instance <name>]   (set without one reads them on the input)\n" +
        "       azure request [<settings file>...]   (what the watches cannot read, and what to ask; no file: every watch of this machine)";

    /// <summary>
    /// <c>azure sources list | off &lt;source&gt;… | on &lt;source&gt;…</c>: which kinds of log a watch expects in its workspace
    /// (specification 016). A source that is off is not read, is not a fault in the check and does not make the watch
    /// unhealthy; the report goes on naming it as not watched there. Only a person runs it, as root on the machine or
    /// through the guided setup: nothing an agent can call does. The last source cannot be switched off. It changes the
    /// settings file and nothing else: the watch reads it at its next start.
    /// </summary>
    public static int Sources(string[] args, TextWriter output, string directory = AzureEnvFile.DefaultDirectory)
    {
        if (args.Length == 0 || args[0] is not ("list" or "off" or "on") || !Options(args[1..], ["--instance", "--env-file"], out var o, out var given))
        {
            output.WriteLine(Usage);
            return 2;
        }
        try
        {
            o.TryGetValue("--instance", out var instance);
            var path = o.TryGetValue("--env-file", out var file) ? file : AzureEnvFile.PathOf(instance, directory);
            if (!File.Exists(path)) throw new InvalidOperationException($"{path} does not exist: the watch is not set up yet (azure init)");
            var lines = File.ReadAllLines(path);
            // As the service reads the file: no line is every source. (A line that names none of them stops the service at its start.)
            var written = AzureEnvFile.Sources(lines);
            var on = written.Count == 0 ? CloudSources.All.ToList()
                : CloudSources.All.Where(s => written.Contains(s, StringComparer.OrdinalIgnoreCase)).ToList();
            if (args[0] == "list" && given.Count == 0)
            {
                foreach (var source in CloudSources.All) output.WriteLine($"{source}\t{(on.Contains(source) ? "on" : "off")}");
                return 0;
            }
            if (args[0] == "list" || given.Count == 0)
            {
                output.WriteLine(Usage);
                return 2;
            }
            var named = given.Select(g => CloudSources.All.FirstOrDefault(s => string.Equals(s, g.Trim(), StringComparison.OrdinalIgnoreCase))
                ?? throw new InvalidOperationException($"'{Shown(g)}' is not a source: one of {string.Join(", ", CloudSources.All)}.")).ToList();
            var next = args[0] == "on" ? on.Concat(named).ToList() : on.Where(s => !named.Contains(s)).ToList();
            var updated = AzureEnvFile.WithSources(lines, next);
            AzureEnvFile.Write(path, updated);
            var now = CloudSources.All.Where(next.Contains).ToList();
            output.WriteLine($"sources\t{string.Join(",", now)}\toff\t{string.Join(",", CloudSources.All.Except(now))}");
            output.WriteLine($"the watch reads them at its next start: sudo systemctl restart intrusion-sentinel-azure{(string.IsNullOrEmpty(instance) ? "" : "@" + instance)}");
            return 0;
        }
        catch (InvalidOperationException ex) { output.WriteLine(ex.Message); return 1; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { output.WriteLine($"a file cannot be read or written ({ex.GetType().Name})"); return 1; }
    }

    /// <summary>
    /// <c>azure origins list | add &lt;address or network&gt;… | remove &lt;address or network&gt;…</c>: where the organisation's own
    /// database logins come from. A login from one of them is not reported as a new origin, and stays in the report. Only a
    /// person runs it, as root on the machine or through the guided setup: nothing an agent can call does. It changes the settings file and nothing else: the watch
    /// reads it at its next start, and the command says how to start it again.
    /// </summary>
    public static int Origins(string[] args, TextReader input, TextWriter output, string directory = AzureEnvFile.DefaultDirectory)
    {
        if (args.Length == 0 || args[0] is not ("list" or "add" or "remove") || !Options(args[1..], ["--instance", "--env-file"], out var o, out var given))
        {
            output.WriteLine(Usage);
            return 2;
        }
        try
        {
            o.TryGetValue("--instance", out var instance);
            var path = o.TryGetValue("--env-file", out var file) ? file : AzureEnvFile.PathOf(instance, directory);
            if (!File.Exists(path)) throw new InvalidOperationException($"{path} does not exist: the watch is not set up yet (azure init)");
            var lines = File.ReadAllLines(path);
            var written = AzureEnvFile.Origins(lines);
            // A line somebody wrote by hand that is not an origin stops the watch at its start: add and remove take it away.
            var current = written.Where(w => SqlOrigins.TryParse(w, out _, out _)).ToList();
            IEnumerable<string> next;
            switch (args[0])
            {
                case "list" when given.Count == 0:
                    foreach (var origin in written) output.WriteLine(origin);
                    return 0;
                case "add":
                    next = current.Concat(given.Count > 0 ? given : Given(input));
                    break;
                case "remove" when given.Count > 0:
                {
                    var gone = given.Select(g => SqlOrigins.TryParse(g, out var origin, out var problem) ? origin.Text
                        : throw new InvalidOperationException($"'{Shown(g)}': {problem}.")).ToHashSet(StringComparer.Ordinal);
                    next = current.Where(c => !(SqlOrigins.TryParse(c, out var origin, out _) && gone.Contains(origin.Text)));
                    break;
                }
                default:
                    output.WriteLine(Usage);
                    return 2;
            }
            var updated = AzureEnvFile.WithOrigins(lines, next);
            AzureEnvFile.Write(path, updated);
            output.WriteLine($"origins\t{AzureEnvFile.Origins(updated).Count.ToString(CultureInfo.InvariantCulture)}\twas\t{written.Count.ToString(CultureInfo.InvariantCulture)}");
            if (written.Count > current.Count)
                output.WriteLine($"taken away: {(written.Count - current.Count).ToString(CultureInfo.InvariantCulture)} line(s) of the file that were not an address or a network");
            output.WriteLine($"the watch reads them at its next start: sudo systemctl restart intrusion-sentinel-azure{(string.IsNullOrEmpty(instance) ? "" : "@" + instance)}");
            return 0;
        }
        catch (InvalidOperationException ex) { output.WriteLine(ex.Message); return 1; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { output.WriteLine($"a file cannot be read or written ({ex.GetType().Name})"); return 1; }
    }

    /// <summary>The most text and lines of a proposal: what Azure returns of a command run on a machine is cut to its last 4 KB.</summary>
    private const int MaxProposal = 3000;
    private const int MaxProposalLines = 40;

    /// <summary>
    /// <c>azure regions list | set [&lt;region&gt;[:&lt;component&gt;,…]…] | remove &lt;region&gt;… | propose --inventory &lt;file&gt;</c>: where the
    /// application is, for the lines on the page's map (specification 017). <c>set</c> replaces them all. <c>propose</c> places
    /// the components this watch's log names against a list of resources (region, tab, name) and writes nothing. Only a
    /// person runs it, as root on the machine or through the guided setup: nothing an agent can call does.
    /// </summary>
    public static int Regions(string[] args, TextReader input, TextWriter output, Func<AzureOptions, ILogAnalytics>? logsFor = null, string directory = AzureEnvFile.DefaultDirectory)
    {
        if (args.Length == 0 || args[0] is not ("list" or "set" or "remove" or "propose") || !Options(args[1..], ["--instance", "--env-file", "--inventory"], out var o, out var given)
            || (args[0] == "propose") != o.ContainsKey("--inventory") || (args[0] is "list" or "propose" && given.Count > 0) || (args[0] == "remove" && given.Count == 0))
        {
            output.WriteLine(Usage);
            return 2;
        }
        try
        {
            o.TryGetValue("--instance", out var instance);
            var path = o.TryGetValue("--env-file", out var file) ? file : AzureEnvFile.PathOf(instance, directory);
            if (!File.Exists(path)) throw new InvalidOperationException($"{path} does not exist: the watch is not set up yet (azure init)");
            var lines = File.ReadAllLines(path);
            var written = AzureEnvFile.Regions(lines);
            if (args[0] == "list")
            {
                foreach (var region in written) output.WriteLine(CloudRegions.TryParse(region, out var read, out _) ? read.Text : Shown(string.Concat(region.Where(c => !char.IsControl(c)))));
                return 0;
            }
            if (args[0] == "propose")
            {
                var options = AzureCommand.Read(lines);
                options.Validate(forCheck: true);
                var inventory = File.ReadAllLines(o["--inventory"]);
                var logs = logsFor?.Invoke(options) ?? new LogAnalyticsClient(LogAnalyticsClient.CreateHttp(), LogAnalyticsClient.CreateCredential(options), options);
                var (components, cut, unread) = ComponentsAsync(options, logs).GetAwaiter().GetResult();
                foreach (var source in unread) output.WriteLine($"note\tthe components of {source} could not be read: its logs, or the column with their name, are not in the workspace");
                if (components.Count == 0) output.WriteLine("note\tthe log names no component in the last day");
                return ProposeRegions(components, cut, inventory, output);
            }
            List<CloudRegion> next;
            var lost = 0;
            if (args[0] == "set")
            {
                next = (given.Count > 0 ? given : Given(input)).Select(Region).ToList();
                if (next.Count == 0) throw new InvalidOperationException("no region was given: azure regions set <region>[:<component>,…]; to take one away, azure regions remove <region>");
            }
            else
            {
                var gone = given.Select(g => Region(g).Name).ToHashSet(StringComparer.Ordinal);
                // A line somebody wrote by hand that is not a region stops the watch at its start: remove takes it away too.
                var current = written.Select(w => CloudRegions.TryParse(w, out var region, out _) ? region : null).OfType<CloudRegion>().ToList();
                lost = written.Count - current.Count;
                next = current.Where(r => !gone.Contains(r.Name)).ToList();
            }
            AzureEnvFile.Write(path, AzureEnvFile.WithRegions(lines, next));
            output.WriteLine($"regions\t{next.Count.ToString(CultureInfo.InvariantCulture)}\twas\t{written.Count.ToString(CultureInfo.InvariantCulture)}");
            if (lost > 0) output.WriteLine($"taken away: {lost.ToString(CultureInfo.InvariantCulture)} line(s) of the file that were not a region");
            if (next.Count == 1) output.WriteLine($"with one region ({next[0].Name}) every attempt has a line to it, whatever component was tried");
            output.WriteLine($"the watch reads them at its next start: sudo systemctl restart intrusion-sentinel-azure{(string.IsNullOrEmpty(instance) ? "" : "@" + instance)}");
            return 0;
        }
        catch (InvalidOperationException ex) { output.WriteLine(ex.Message); return 1; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { output.WriteLine($"a file cannot be read or written ({ex.GetType().Name})"); return 1; }
        catch (Exception ex) when (ex is LogAnalyticsException or CloudAnswerException) { output.WriteLine($"the workspace did not answer: {ex.Message}"); return 1; }
    }

    private static CloudRegion Region(string text) => CloudRegions.TryParse(text, out var region, out var problem) ? region
        : throw new InvalidOperationException($"'{Shown(text)}': {problem}.");

    /// <summary>The parts of the application as the sources of this watch name them in the last day, without repeating one.</summary>
    internal static async Task<(IReadOnlyList<string> Names, bool Cut, IReadOnlyList<string> Unread)> ComponentsAsync(AzureOptions options, ILogAnalytics logs)
    {
        var (names, cut, unread) = (new List<string>(), false, new List<string>());
        foreach (var source in options.ActiveSources.Where(s => s is CloudSources.AppInsights or CloudSources.SqlAudit))
            try
            {
                var table = await logs.QueryAsync(CloudQueries.Components(source), CancellationToken.None);
                cut |= table.Partial || table.Rows.Count >= CloudQueries.MaxRows;
                names.AddRange(table.Rows.Select(r => r.Text("component")));
            }
            // The logs of this source never reached the workspace: the other one can still name its components. The caller says it.
            catch (Exception ex) when (ex is LogAnalyticsException or CloudAnswerException && AzureCommand.Absent(ex.Message) is not null) { unread.Add(source); }
        return (names.Where(n => n.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList(), cut, unread);
    }

    private static int ProposeRegions(IReadOnlyList<string> components, bool cut, IEnumerable<string> inventory, TextWriter output)
    {
        var where = inventory.Select(l => l.Split('\t')).Where(c => c.Length == 2 && CloudRegions.IsComponent(c[1]))
            .ToLookup(c => c[1].Trim(), c => c[0].Trim().ToLowerInvariant(), StringComparer.OrdinalIgnoreCase);
        var (placed, others) = (new SortedDictionary<string, List<string>>(StringComparer.Ordinal), new List<string>());
        foreach (var component in components)
        {
            var at = where[component].Distinct(StringComparer.Ordinal).ToList();
            if (at.Count > 1) others.Add($"twice\t{CloudRegions.Show(component)}");
            else if (at.Count == 1 && CloudRegions.IsComponent(component) && CloudRegions.TryParse(at[0], out var region, out _))
                (placed.TryGetValue(region.Name, out var there) ? there : placed[region.Name] = []).Add(component.Trim());
            else others.Add($"unplaced\t{CloudRegions.Show(component)}");
        }
        var regions = placed.Select(p => new CloudRegion(p.Key, placed.Count == 1 ? [] : p.Value)).ToList();
        if (regions.Exists(r => r.Components.Count > CloudRegions.MaxComponents) || regions.Sum(r => r.Text.Length + 8) > MaxProposal || CloudRegions.Problem(regions) is not null)
            throw new InvalidOperationException("there are too many components or regions to propose: set them by hand (azure regions set)");
        // The regions last: if the answer is cut, its beginning is what is lost.
        // Room for two more lines: how many are not shown, and that the log's own answer was cut.
        var room = MaxProposal - regions.Sum(r => r.Text.Length + 8);
        var shown = others.Take(MaxProposalLines - 2 - regions.Count).TakeWhile(line => (room -= line.Length + 1) >= 0).ToList();
        foreach (var line in shown) output.WriteLine(line);
        if (cut) output.WriteLine("unplaced\tothers: the log names too many components to read them all");
        if (others.Count > shown.Count) output.WriteLine($"unplaced\tand {(others.Count - shown.Count).ToString(CultureInfo.InvariantCulture)} more");
        foreach (var region in regions) output.WriteLine($"region\t{region.Text}");
        return 0;
    }

    // What a person typed, to say back in an error: short and without control characters.
    private static string Shown(string text)
    {
        var clean = new string(text.Trim().Select(c => char.IsControl(c) ? ' ' : c).ToArray());
        return clean.Length > 80 ? clean[..80] + "…" : clean;
    }

    public static int Init(string[] args, TextWriter output, string directory = AzureEnvFile.DefaultDirectory,
        string records = IntrusionSentinel.Server.Sources.ToolkitRecordFiles.DefaultDirectory)
    {
        if (!Options(args, ["--workspace", "--name", "--key-hash", "--client-id", "--instance", "--env-file"], out var o, out var rest) || rest.Count > 0)
        {
            output.WriteLine(Usage);
            return 2;
        }
        try
        {
            if (!o.TryGetValue("--workspace", out var workspace) || !Guid.TryParse(workspace, out var id))
                throw new InvalidOperationException("--workspace: the workspace's id, such as 01234567-89ab-cdef-0123-456789abcdef (its 'customerId' in Azure)");
            if (!o.TryGetValue("--name", out var name) || Name(name) is not { } shown)
                throw new InvalidOperationException("--name: how the messages call this watch, 1 to 60 letters, digits, spaces and . _ -");
            if (!o.TryGetValue("--key-hash", out var hash) || hash.Length != 64 || !hash.All(Uri.IsHexDigit))
                throw new InvalidOperationException("--key-hash: the SHA-256 of the key, 64 hexadecimal characters. The key itself is never given to this command");
            Guid? client = null;
            if (o.TryGetValue("--client-id", out var clientText))
                client = Guid.TryParse(clientText, out var c) ? c : throw new InvalidOperationException("--client-id: the client id of the machine's identity");
            o.TryGetValue("--instance", out var instance);
            var path = o.TryGetValue("--env-file", out var file) ? file : AzureEnvFile.PathOf(instance, directory);

            var settings = new List<(string, string)>
            {
                ("ApiKeys__Hash", hash.ToLowerInvariant()),
                ("Azure__WorkspaceId", id.ToString("D")),
                ("Azure__Name", shown),
            };
            if (client is { } clientId) settings.Add(("Azure__ManagedIdentityClientId", clientId.ToString("D")));
            // A named watch listens on its own port: without the line it would not start.
            if (!string.IsNullOrEmpty(instance))
                settings.Add(("Urls", $"http://127.0.0.1:{AzureEnvFile.PortFor(instance, directory).ToString(CultureInfo.InvariantCulture)}"));

            var before = File.Exists(path) ? File.ReadAllLines(path) : [];
            AzureEnvFile.Write(path, AzureEnvFile.WithSettings(before, settings));
            // The machine's own server names this watch from now on, also before it starts: it reads the list, not this folder.
            if (!o.ContainsKey("--env-file")) AzureEnvFile.WriteWatchList(directory, records);
            output.WriteLine($"written\t{path}\t{(before.Length == 0 ? "new" : "updated")}\thosts={AzureEnvFile.Hosts(before).Count.ToString(CultureInfo.InvariantCulture)}");
            return 0;
        }
        catch (InvalidOperationException ex) { output.WriteLine(ex.Message); return 1; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { output.WriteLine($"the settings file cannot be written ({ex.GetType().Name})"); return 1; }
    }

    public static int Hosts(string[] args, TextReader input, TextWriter output, Func<AzureOptions, ILogAnalytics>? logsFor = null, TimeProvider? clock = null,
        string directory = AzureEnvFile.DefaultDirectory)
    {
        if (args.Length == 0 || args[0] is not ("list" or "add" or "remove" or "set" or "propose")
            || !Options(args[1..], ["--instance", "--env-file", "--inventory", "--page"], out var o, out var names))
        {
            output.WriteLine(Usage);
            return 2;
        }
        try
        {
            o.TryGetValue("--instance", out var instance);
            var path = o.TryGetValue("--env-file", out var file) ? file : AzureEnvFile.PathOf(instance, directory);
            if (!File.Exists(path)) throw new InvalidOperationException($"{path} does not exist: the watch is not set up yet (azure init)");
            var lines = File.ReadAllLines(path);
            var current = AzureEnvFile.Hosts(lines);
            switch (args[0])
            {
                case "list" when names.Count == 0:
                    foreach (var host in current) output.WriteLine(host);
                    return 0;
                case "add" when names.Count > 0:
                    return Save(path, lines, current.Concat(names), current.Count, output);
                // No name given: the hosts to add come on the input, one a line. What is approved already stays.
                case "add":
                    return Save(path, lines, current.Concat(Given(input)), current.Count, output);
                case "remove" when names.Count > 0:
                {
                    var gone = names.Select(HostProposal.Normalize).ToHashSet(StringComparer.Ordinal);
                    return Save(path, lines, current.Where(h => !gone.Contains(HostProposal.Normalize(h))), current.Count, output);
                }
                case "set" when names.Count == 0:
                {
                    return Save(path, lines, Given(input), current.Count, output);
                }
                case "propose" when names.Count == 0 && o.TryGetValue("--inventory", out var inventory):
                {
                    var page = o.TryGetValue("--page", out var p) && int.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n >= 1 ? n : 1;
                    var options = AzureCommand.Read(lines);
                    options.Validate(forCheck: true);
                    var logs = logsFor?.Invoke(options) ?? new LogAnalyticsClient(LogAnalyticsClient.CreateHttp(), LogAnalyticsClient.CreateCredential(options), options);
                    return ProposeAsync(options, logs, HostProposal.ReadInventory(File.ReadLines(inventory)), page, output, clock ?? TimeProvider.System)
                        .GetAwaiter().GetResult();
                }
                default:
                    output.WriteLine(Usage);
                    return 2;
            }
        }
        catch (InvalidOperationException ex) { output.WriteLine(ex.Message); return 1; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { output.WriteLine($"a file cannot be read or written ({ex.GetType().Name})"); return 1; }
        catch (Exception ex) when (ex is LogAnalyticsException or CloudAnswerException) { output.WriteLine($"the workspace did not answer: {ex.Message}"); return 1; }
    }

    private static List<string> Given(TextReader input)
    {
        var given = new List<string>();
        while (input.ReadLine() is { } line) if (!string.IsNullOrWhiteSpace(line)) given.Add(line.Trim());
        return given;
    }

    private static int Save(string path, string[] lines, IEnumerable<string> hosts, int before, TextWriter output)
    {
        var updated = AzureEnvFile.WithHosts(lines, hosts);
        AzureEnvFile.Write(path, updated);
        output.WriteLine($"approved\t{AzureEnvFile.Hosts(updated).Count.ToString(CultureInfo.InvariantCulture)}\twas\t{before.ToString(CultureInfo.InvariantCulture)}");
        return 0;
    }

    /// <summary>
    /// One page of the proposal. First line: <c>page n/m total t</c>. Then one host a line, tab-separated: group, proposed,
    /// new, approved, calls, host, resource, type, resource group, subscription, created. The host is a name the
    /// application called, read from the logs: it is data to show, and the fields after it come from the setup's own list.
    /// </summary>
    internal static async Task<int> ProposeAsync(AzureOptions options, ILogAnalytics logs, IReadOnlyList<ResourceHost> inventory, int page, TextWriter output,
        TimeProvider clock)
    {
        var now = clock.GetUtcNow();
        var approved = options.Policy.ApprovedHosts;
        // Asked with nothing approved, so that every host the application called comes back, the approved ones too.
        var all = options.Policy with { ApprovedHosts = [] };
        var called = new List<CalledHost>();
        foreach (var query in CloudQueries.For(CloudSources.AppInsights, all, (int)CloudWatch.MaxWindow.TotalMinutes, now).Where(q => q.Id == CloudQueries.Hosts))
        {
            var table = await logs.QueryAsync(query, CancellationToken.None);
            called.AddRange(CloudRules.Read(query.Id, table, all, now)
                .Where(s => s.Rule is CloudRules.UnapprovedHost or CloudRules.InternalAddress)
                .Select(s => new CalledHost(s.Subject, s.Count, s.Rule == CloudRules.InternalAddress)));
        }
        var placed = HostProposal.Place(called, inventory, approved, now);
        var pages = Math.Max(1, (placed.Count + PageSize - 1) / PageSize);
        output.WriteLine($"page {Math.Min(page, pages).ToString(CultureInfo.InvariantCulture)}/{pages.ToString(CultureInfo.InvariantCulture)} total {placed.Count.ToString(CultureInfo.InvariantCulture)}");
        foreach (var p in placed.Skip((Math.Min(page, pages) - 1) * PageSize).Take(PageSize))
            output.WriteLine(string.Join('\t', p.Group, p.Proposed ? "yes" : "no", p.New ? "new" : "-", p.Approved ? "approved" : "-",
                p.Calls.ToString(CultureInfo.InvariantCulture), p.Host, Cut(p.Resource), Cut(p.Type), Cut(p.ResourceGroup), Cut(p.Subscription),
                p.Created?.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "-"));
        return 0;
    }

    // A field of a page: short, so that a page fits what Azure returns, and with nothing that could end the line.
    private static string Cut(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return "-";
        var clean = new string(text.Select(c => char.IsControl(c) ? ' ' : c).ToArray()).Trim();
        return clean.Length > 40 ? clean[..39] + "…" : clean;
    }

    // The name in the messages: shown to people, written in a settings file. Nothing that could end the line or the value.
    private static string? Name(string text)
    {
        var name = text.Trim();
        return name.Length is >= 1 and <= 60 && name.All(c => char.IsLetterOrDigit(c) || c is ' ' or '.' or '_' or '-') ? name : null;
    }

    /// <summary>The options that take a value, and what is left. False when an option is unknown, repeated or has no value.</summary>
    private static bool Options(string[] args, string[] known, out Dictionary<string, string> options, out List<string> rest)
    {
        options = new Dictionary<string, string>(StringComparer.Ordinal);
        rest = [];
        for (var i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal)) { rest.Add(args[i]); continue; }
            if (!known.Contains(args[i]) || i + 1 >= args.Length || !options.TryAdd(args[i], args[i + 1])) return false;
            i++;
        }
        return true;
    }
}
