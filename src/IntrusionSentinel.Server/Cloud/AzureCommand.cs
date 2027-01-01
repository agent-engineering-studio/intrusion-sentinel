using System.Globalization;
using IntrusionSentinel.Core.Cloud;

namespace IntrusionSentinel.Server.Cloud;

/// <summary>
/// <c>… azure check [--env-file &lt;file&gt;]</c>: asks each source its questions once, with the service's settings, and says what came
/// back, or that a source never reached the workspace. It sends no alert and keeps nothing. Exit 0 every source answered, 1 at least one did not (or the settings are wrong), 2 usage.
/// </summary>
public static class AzureCommand
{
    public const string DefaultEnvFile = "/etc/intrusion-sentinel/azure.env";

    /// <summary>The most components in no region that the check names: the others are a number.</summary>
    private const int MaxWithoutLine = 10;
    private const string Usage = "usage: azure check [--env-file <file>] | azure init ... | azure hosts ... | azure origins ... | azure sources ... | azure regions ... | azure request (azure hosts for their usage)";

    public static int Run(string[] args, TextWriter output)
    {
        // What a setup uses, so that nobody writes a settings file by hand: see AzureSetupCommand.
        if (args is ["init", ..]) return AzureSetupCommand.Init(args[1..], output);
        if (args is ["hosts", ..]) return AzureSetupCommand.Hosts(args[1..], Console.In, output);
        if (args is ["origins", ..]) return AzureSetupCommand.Origins(args[1..], Console.In, output);
        if (args is ["regions", ..]) return AzureSetupCommand.Regions(args[1..], Console.In, output);
        if (args is ["sources", ..]) return AzureSetupCommand.Sources(args[1..], output);
        if (args is ["request", ..]) return Request(args[1..], output);
        string? file;
        if (args is ["check"]) file = File.Exists(DefaultEnvFile) ? DefaultEnvFile : null;
        else if (args is ["check", "--env-file", var given]) file = given;
        else { output.WriteLine(Usage); return 2; }
        AzureOptions options;
        try
        {
            options = Read(file is null ? [] : File.ReadAllLines(file));
            options.Validate(forCheck: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { output.WriteLine($"{file} cannot be read ({ex.GetType().Name})"); return 1; }
        catch (InvalidOperationException ex) { output.WriteLine(ex.Message); return 1; }
        output.WriteLine(PerimeterLine(Lines(PerimeterEnvFile), Lines(Alerts.AlertsCommand.DefaultEnvFile)));
        var client = new LogAnalyticsClient(LogAnalyticsClient.CreateHttp(), LogAnalyticsClient.CreateCredential(options), options);
        return CheckAsync(options, client, output, TimeProvider.System).GetAwaiter().GetResult();
    }

    public const string PerimeterEnvFile = "/etc/intrusion-sentinel/perimeter.env";

    private static string[] Lines(string file)
    {
        try { return File.Exists(file) ? File.ReadAllLines(file) : []; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
    }

    /// <summary>One line of the check: whether the Azure-only mode is on, what it refuses, and where the alerts go. From the
    /// two settings files as they are written; only names, never a value.</summary>
    internal static string PerimeterLine(IEnumerable<string> perimeter, IEnumerable<string> alerts)
    {
        var on = perimeter.Select(l => l.Trim()).Any(l => l.StartsWith("Perimeter__AzureOnly=", StringComparison.Ordinal) &&
            string.Equals(l["Perimeter__AzureOnly=".Length..].Trim().Trim('"', '\''), "true", StringComparison.OrdinalIgnoreCase));
        var set = alerts.Select(l => l.Trim()).Where(l => l.Length > 0 && l[0] != '#').Select(l => l.Split('=', 2)).Where(p => p.Length == 2 && p[1].Trim().Length > 0)
            .Select(p => p[0]).ToHashSet(StringComparer.Ordinal);
        var channels = new List<string>();
        if (!on && set.Contains("Alerts__Telegram__BotToken") && set.Contains("Alerts__Telegram__ChatId")) channels.Add("telegram");
        if (set.Contains("Alerts__Teams__WorkflowUrl")) channels.Add("teams");
        var where = channels.Count > 0 ? string.Join(", ", channels) : "none";
        return on
            ? $"azure-only: on. Refused: {string.Join(", ", Core.Perimeter.OutsidePolicy.Refused(true))}. Alerts: {where}"
            : $"azure-only: off. Alerts: {where}";
    }

    internal static async Task<int> CheckAsync(AzureOptions options, ILogAnalytics logs, TextWriter output, TimeProvider clock)
    {
        var ok = true;
        var now = clock.GetUtcNow();
        var policy = options.Policy;
        foreach (var source in options.ActiveSources)
        {
            // A table or a column the workspace does not know: the source never sent anything here. Said once for the source,
            // and its other questions, which would fail the same way, are not asked.
            string? absent = null;
            // The question for the watch's own memory gives no signal: the check does not ask it.
            foreach (var query in CloudQueries.For(source, policy, (int)CloudWatch.MaxWindow.TotalMinutes, now).Where(q => q.Id != CloudQueries.SqlServers))
            {
                try
                {
                    var table = await logs.QueryAsync(query, CancellationToken.None);
                    var signals = CloudRules.Read(query.Id, table, policy, now);
                    var cut = table.Partial || table.Rows.Count >= CloudQueries.MaxRows ? ", answer cut" : "";
                    output.WriteLine($"ok      {source}/{query.Id}: {signals.Count} signal(s) in the last day{cut}");
                    // Bracketed like the messages, except the hosts to approve: a person who knows them copies them into the settings.
                    var plain = policy.ApprovedHosts.Count == 0 && query.Id == CloudQueries.Hosts;
                    foreach (var s in signals) output.WriteLine($"          {s.Rule}: {(plain ? s.Subject : CloudAlerts.Safe(s.Subject))} ({s.Count})");
                }
                catch (Exception ex) when (ex is LogAnalyticsException or CloudAnswerException)
                {
                    ok = false;
                    // The workspace refuses the machine: every other question would be refused too. Said once, for the watch.
                    if (CloudGaps.KindOf(ex.Message) == CloudGaps.Role)
                    {
                        output.WriteLine("REFUSED the workspace refuses the machine's identity: it needs the role Log Analytics Data Reader on the workspace (a new role takes some minutes). No source is read.");
                        return 1;
                    }
                    if ((absent = Absent(ex.Message)) is not null) break;
                    output.WriteLine($"FAILED  {source}/{query.Id}: {ex.Message}");
                }
            }
            if (absent is null)
            {
                try
                {
                    var last = (await logs.QueryAsync(CloudQueries.Freshness(source), CancellationToken.None)).Rows.FirstOrDefault()?.Time("lastSeen");
                    var always = CloudSources.AlwaysHasData(source);
                    output.WriteLine(last is { } at ? $"ok      {source}: the latest data arrived {(int)(now - at).TotalMinutes} minutes ago"
                        : always ? $"EMPTY   {source}: no data in the last day. Is it sent to this workspace?"
                        : $"EMPTY   {source}: no data in the last 30 days. Normal if nothing happened: check that it is sent to this workspace.");
                    ok &= last is not null || !always;
                }
                catch (Exception ex) when (ex is LogAnalyticsException or CloudAnswerException)
                {
                    ok = false;
                    if ((absent = Absent(ex.Message)) is null) output.WriteLine($"FAILED  {source}: {ex.Message}");
                }
            }
            if (absent is not null) output.WriteLine($"MISSING {source}: its logs never reached this workspace ({absent} is not there).");
        }
        // A source a person said is not expected here: asked only whether its logs are there after all.
        foreach (var source in options.SourcesOff)
        {
            DateTimeOffset? last = null;
            try { last = (await logs.QueryAsync(CloudQueries.Freshness(source), CancellationToken.None)).Rows.FirstOrDefault()?.Time("lastSeen"); }
            catch (Exception ex) when (ex is LogAnalyticsException or CloudAnswerException) { }
            output.WriteLine(last is null
                ? $"SKIPPED {source}: not expected in this workspace, by a person's choice (azure sources)."
                : $"PRESENT {source}: said to be not expected here, and its logs are in this workspace. To watch it: azure sources on {source}");
        }
        // Of several regions, an attempt has a line on the map only to that of a component somebody placed (specification 017).
        if (options.AppRegions.Count > 1)
        {
            try
            {
                var (components, cut, unread) = await AzureSetupCommand.ComponentsAsync(options, logs);
                foreach (var source in unread) output.WriteLine($"NO LINE ?: the components of {source} could not be read: its logs, or the column with their name, are not in the workspace");
                if (cut) output.WriteLine("NO LINE ?: the log names too many components to read them all, so some in no region may not be named");
                var without = components.Where(c => CloudRegions.Of(options.AppRegions, [c]).Count == 0).ToList();
                if (without.Count > MaxWithoutLine) output.WriteLine($"NO LINE ?: {(without.Count - MaxWithoutLine).ToString(CultureInfo.InvariantCulture)} more components are in no region than those named here");
                foreach (var component in without.Take(MaxWithoutLine))
                    output.WriteLine($"NO LINE {CloudRegions.Show(component)}: in no region, so its attempts have no line on the map (azure regions set)");
            }
            catch (Exception ex) when (ex is LogAnalyticsException or CloudAnswerException) { output.WriteLine("NO LINE ?: the components of the log could not be read, so those in no region are not named"); }
        }
        if (options.RulesOff.Count > 0) output.WriteLine($"OFF     {string.Join(", ", options.RulesOff)}: no source or no list for these rules, or switched off by name.");
        if (policy.ApprovedHosts.Count == 0 && options.ActiveSources.Contains(CloudSources.AppInsights))
            output.WriteLine("Azure:ApprovedHosts is empty: the hosts above are those the application called in the last day. Approve only the ones you recognise: an attacker's may be among them.");
        return ok ? 0 : 1;
    }

    /// <summary>
    /// <c>azure request [&lt;settings file&gt;…]</c>: what the watches cannot read and what to ask of whom (specification 016).
    /// With no file, every watch of the machine. It asks each source one light question, changes nothing and sends nothing:
    /// the text is for a person to send. Exit 0, or 2 for a usage error.
    /// </summary>
    public static int Request(string[] files, TextWriter output, Func<AzureOptions, ILogAnalytics>? logsFor = null, string directory = AzureEnvFile.DefaultDirectory)
    {
        if (files.Any(f => f.StartsWith("--", StringComparison.Ordinal))) { output.WriteLine(Usage); return 2; }
        var all = files.Length > 0 ? files.ToList() : WatchFiles(directory);
        var gaps = new List<CloudGap>();
        foreach (var file in all)
        {
            var watch = WatchId(file);
            try
            {
                var options = Read(File.ReadAllLines(file));
                options.Validate(forCheck: true);
                var logs = logsFor?.Invoke(options) ?? new LogAnalyticsClient(LogAnalyticsClient.CreateHttp(), LogAnalyticsClient.CreateCredential(options), options);
                gaps.AddRange(GapsAsync(watch, options, logs).GetAwaiter().GetResult());
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { gaps.Add(new CloudGap(CloudGaps.Other, "", watch, watch, "", "", $"its settings cannot be read ({ex.GetType().Name})")); }
            // The reason can repeat a value of the file, which the reader of the request does not need.
            catch (InvalidOperationException) { gaps.Add(new CloudGap(CloudGaps.Other, "", watch, watch, "", "", "its settings are not valid")); }
        }
        output.Write(CloudGaps.Request(gaps));
        return 0;
    }

    /// <summary>The gaps of one watch: one question for each source it expects. A refusal is one gap for the whole watch.</summary>
    internal static async Task<IReadOnlyList<CloudGap>> GapsAsync(string watch, AzureOptions options, ILogAnalytics logs)
    {
        var identity = options.Credential != AzureOptions.ManagedIdentity ? $"the credential '{options.Credential}' of the machine"
            : string.IsNullOrWhiteSpace(options.ManagedIdentityClientId) ? "the machine's own identity (system-assigned)"
            : $"the machine's user-assigned identity with client id {options.ManagedIdentityClientId.Trim()}";
        var gaps = new List<CloudGap>();
        foreach (var source in options.ActiveSources)
        {
            try { await logs.QueryAsync(CloudQueries.Reached(source), CancellationToken.None); }
            catch (Exception ex) when (ex is LogAnalyticsException or CloudAnswerException)
            {
                var kind = CloudGaps.KindOf(ex.Message);
                gaps.Add(new CloudGap(kind, kind == CloudGaps.Role ? "" : source, watch, options.Name, options.WorkspaceId ?? "", identity, kind == CloudGaps.Other ? ex.Message : ""));
                if (kind == CloudGaps.Role) break;
            }
        }
        return gaps;
    }

    // The settings files of the machine's watches: the first one, then the named ones by name.
    private static List<string> WatchFiles(string directory)
    {
        var files = new List<string>();
        try
        {
            if (File.Exists(Path.Combine(directory, "azure.env"))) files.Add(Path.Combine(directory, "azure.env"));
            var named = Path.Combine(directory, "azure.d");
            if (Directory.Exists(named))
                files.AddRange(Directory.EnumerateFiles(named, "*.env").Where(f => AzureEnvFile.IsInstanceName(Path.GetFileNameWithoutExtension(f))).Order(StringComparer.Ordinal));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return files;
    }

    // A watch's id from the name of its settings file: the first watch, or lower-case letters and digits.
    private static string WatchId(string file)
    {
        var name = Path.GetFileNameWithoutExtension(file);
        return AzureEnvFile.IsInstanceName(name) && Path.GetFileName(Path.GetDirectoryName(Path.GetFullPath(file))) == "azure.d" ? name : CloudWatches.DefaultId;
    }

    /// <summary>The table or column Azure says it cannot resolve, as a quoted name of letters, digits and underscores; "a table or a
    /// column" when it names none that way. Null for any other failure.</summary>
    internal static string? Absent(string reason)
    {
        if (!reason.Contains("Failed to resolve", StringComparison.OrdinalIgnoreCase)) return null;
        var name = System.Text.RegularExpressions.Regex.Match(reason, @"named '([A-Za-z0-9_]{1,64})'");
        return name.Success ? $"'{name.Groups[1].Value}'" : "a table or a column";
    }

    /// <summary>The environment, then the file's lines over it, as systemd would. AZURE_* go to the process, for the identity library.</summary>
    internal static AzureOptions Read(IEnumerable<string> lines)
    {
        var values = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines.Select(l => l.Trim()).Where(l => l.Length > 0 && l[0] != '#' && l.IndexOf('=') > 0))
        {
            var eq = line.IndexOf('=');
            var (key, value) = (line[..eq].Trim(), line[(eq + 1)..].Trim());
            if (value.Length >= 2 && value[0] == value[^1] && value[0] is '"' or '\'') value = value[1..^1];
            if (key.StartsWith("AZURE_", StringComparison.Ordinal)) Environment.SetEnvironmentVariable(key, value);
            else values[key.Replace("__", ":", StringComparison.Ordinal)] = value;
        }
        return new ConfigurationBuilder().AddEnvironmentVariables().AddInMemoryCollection(values).Build()
            .GetSection(AzureOptions.SectionName).Get<AzureOptions>() ?? new AzureOptions();
    }
}
