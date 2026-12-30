using IntrusionSentinel.Core.Cloud;

namespace IntrusionSentinel.Server.Cloud;

/// <summary>
/// <c>… azure check [--env-file &lt;file&gt;]</c>: asks each source its questions once, with the service's settings, and says what came
/// back, or that a source never reached the workspace. It sends no alert and keeps nothing. Exit 0 every source answered, 1 at least one did not (or the settings are wrong), 2 usage.
/// </summary>
public static class AzureCommand
{
    public const string DefaultEnvFile = "/etc/intrusion-sentinel/azure.env";
    private const string Usage = "usage: azure check [--env-file <file>] | azure init ... | azure hosts ... (azure hosts for their usage)";

    public static int Run(string[] args, TextWriter output)
    {
        // What a setup uses, so that nobody writes a settings file by hand: see AzureSetupCommand.
        if (args is ["init", ..]) return AzureSetupCommand.Init(args[1..], output);
        if (args is ["hosts", ..]) return AzureSetupCommand.Hosts(args[1..], Console.In, output);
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
        var client = new LogAnalyticsClient(LogAnalyticsClient.CreateHttp(), LogAnalyticsClient.CreateCredential(options), options);
        return CheckAsync(options, client, output, TimeProvider.System).GetAwaiter().GetResult();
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
            foreach (var query in CloudQueries.For(source, policy, (int)CloudWatch.MaxWindow.TotalMinutes, now))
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
        if (options.RulesOff.Count > 0) output.WriteLine($"OFF     {string.Join(", ", options.RulesOff)}: no source or no list for these rules, or switched off by name.");
        if (policy.ApprovedHosts.Count == 0 && options.ActiveSources.Contains(CloudSources.AppInsights))
            output.WriteLine("Azure:ApprovedHosts is empty: the hosts above are those the application called in the last day. Approve only the ones you recognise: an attacker's may be among them.");
        return ok ? 0 : 1;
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
