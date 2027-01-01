using System.Text.Json;
using IntrusionSentinel.Core.Cloud;
using IntrusionSentinel.Server.Alerts;

namespace IntrusionSentinel.Server.Cloud;

/// <summary>
/// Every <see cref="AzureOptions.Interval"/>: asks each source its questions, one after the other, keeps what the rules recognise and
/// sends what a person must know. A source that fails is marked and never stops the others. After a stop it looks back to the last good
/// reading, at most a day. It reads Azure and writes two files in its own
/// state folder: its state, and the places of the attempts for the page's map (<see cref="CloudPlaces.FileName"/>).
/// </summary>
public sealed class CloudWatch(AzureOptions options, ILogAnalytics logs, IAlertSender sender, AlertOptions alerts, TimeProvider clock, ILogger<CloudWatch> log) : BackgroundService
{
    /// <summary>The least arrival window: each record is read many times, so one missed round loses nothing.</summary>
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(60);
    public static readonly TimeSpan MaxWindow = TimeSpan.FromHours(24);

    /// <summary>The questions that read many days, or change slowly.</summary>
    public static readonly TimeSpan SlowEvery = TimeSpan.FromMinutes(5);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly Lock _gate = new();
    private readonly string _path = ResolvePath(options.StatePath);
    private readonly CloudPolicy _policy = options.Policy;
    private CloudState? _state;
    private volatile bool _sendFailing;
    private bool _saveFailing;

    public CloudReport Report(int hours)
    {
        lock (_gate) return CloudReport.Build(State, options.ActiveSources, clock.GetUtcNow(), options.Limits, options.Name, alerts.Enabled && !_sendFailing, options.RulesOff, hours,
            options.Policy.KnownSqlOrigins, options.SourcesOff);
    }

    private CloudState State => _state ??= Load();

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        log.LogInformation("Azure: reading {Sources} every {Seconds} s; alerts {Alerts}", string.Join(", ", options.ActiveSources), (int)options.Interval.TotalSeconds,
            alerts.Describe());
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await RunOnceAsync(stoppingToken); }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            // Never the service: a bug costs this round only.
            catch (Exception ex) { log.LogError("Azure: a round failed ({Error})", ex.GetType().Name); }
            try { await Task.Delay(options.Interval, clock, stoppingToken); }
            catch (OperationCanceledException) { return; }
        }
    }

    /// <summary>One round. Returns how many messages left.</summary>
    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        foreach (var source in options.ActiveSources) await ReadAsync(source, ct);
        try { return await SendAsync(ct); }
        finally { Save(); }
    }

    private async Task ReadAsync(string source, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        DateTimeOffset? last, fresh;
        bool failing;
        lock (_gate)
        {
            var s = State.Source(source);
            (last, fresh, failing) = (s.LastRead, s.FreshRead, s.FailingSince is not null);
        }
        if (source == CloudSources.SqlAudit && !failing && now - last < SlowEvery) return;

        var signals = new List<CloudSignal>();
        var (partial, cut) = (false, false);
        try
        {
            foreach (var query in CloudQueries.For(source, _policy, WindowMinutes(last, now), now))
            {
                var table = await logs.QueryAsync(query, ct);
                // Which database servers are in their first days: remembered before this reading's logins are judged.
                if (query.Id == CloudQueries.SqlServers)
                {
                    lock (_gate) State.Remember(CloudRules.Servers(table), now);
                    continue;
                }
                partial |= table.Partial;
                cut |= table.Partial || table.Rows.Count >= CloudQueries.MaxRows;
                signals.AddRange(CloudRules.Read(query.Id, table, _policy, now));
            }
            var askFresh = fresh is null || now - fresh >= SlowEvery;
            var arrived = askFresh ? (await logs.QueryAsync(CloudQueries.Freshness(source), ct)).Rows.FirstOrDefault()?.Time("lastSeen") : null;
            lock (_gate)
            {
                var s = State.Source(source);
                // Stopped for longer than the longest look back: what arrived before it is never read.
                var gap = last is { } l && now - l > MaxWindow;
                if (State.Add(signals, now) || cut || gap) s.CutAt = now;
                (s.FailingSince, s.Error) = (null, null);
                // Azure left something out: the next reading looks back over the same time.
                if (!partial) s.LastRead = now;
                if (askFresh) { s.FreshRead = now; s.LastData = arrived ?? s.LastData; }
            }
            if (failing) log.LogInformation("Azure: {Source} can be read again", source);
        }
        // Any error: one bad row must neither stop the other sources nor leave this one looking healthy.
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            var why = ex is LogAnalyticsException or CloudAnswerException ? ex.Message : $"unexpected error ({ex.GetType().Name})";
            lock (_gate)
            {
                var s = State.Source(source);
                // What was already recognised in this round is kept. LastRead stays: the next good reading looks back to it.
                if (State.Add(signals, now)) s.CutAt = now;
                s.FailingSince ??= now;
                s.Error = why;
            }
            if (!failing) log.LogWarning("Azure: {Source} cannot be read: {Error}", source, why);
        }
    }

    /// <summary>From the last good reading, with ten minutes to spare; a day at the first start.</summary>
    public static int WindowMinutes(DateTimeOffset? last, DateTimeOffset now)
    {
        var back = last is { } l ? now - l + TimeSpan.FromMinutes(10) : MaxWindow;
        return (int)Math.Ceiling((back < Window ? Window : back > MaxWindow ? MaxWindow : back).TotalMinutes);
    }

    private async Task<int> SendAsync(CancellationToken ct)
    {
        if (!alerts.Enabled) return 0;
        var now = clock.GetUtcNow();
        IReadOnlyList<CloudMessage> messages;
        lock (_gate) messages = CloudAlerts.Plan(State, options.ActiveSources, now, options.Limits, options.Name, alerts.Lang);
        var sent = 0;
        foreach (var m in messages)
        {
            var result = await sender.SendAsync(m.Text, ct);
            if (!result.Ok)
            {
                // Not marked as said: it is tried again at the next round.
                if (!_sendFailing) log.LogWarning("Azure: no channel took a message ({Error}); tried again", alerts.Scrub(result.Error ?? "no reason"));
                _sendFailing = true;
                break;
            }
            _sendFailing = false;
            lock (_gate) CloudAlerts.Sent(State, m, now);
            sent++;
        }
        return sent;
    }

    private CloudState Load()
    {
        try { return File.Exists(_path) ? JsonSerializer.Deserialize<CloudState>(File.ReadAllText(_path), Json) ?? new CloudState() : new CloudState(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            log.LogWarning("Azure: the state file cannot be read ({Error}): starting from nothing", ex.GetType().Name);
            return new CloudState();
        }
    }

    private void Save()
    {
        string text, places, report;
        lock (_gate)
        {
            text = JsonSerializer.Serialize(State, Json);
            places = JsonSerializer.Serialize(CloudPlaces.Build(State, options.ActiveSources, clock.GetUtcNow(), options.Limits, options.Name, options.AppRegions), Json);
            // For the machine's own server, which answers an AI agent for every watch (specification 015): this watch's whole
            // report, as its own tool gives it. No key is in it, and the reader needs none.
            report = JsonSerializer.Serialize(CloudWatches.ForFile(CloudWatches.Azure,
                CloudReport.Build(State, options.ActiveSources, clock.GetUtcNow(), options.Limits, options.Name, alerts.Enabled && !_sendFailing, options.RulesOff,
                    CloudReport.MaxHours, options.Policy.KnownSqlOrigins, options.SourcesOff),
                clock.GetUtcNow(), (int)options.Interval.TotalSeconds), Json);
        }
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            File.WriteAllText(_path + ".tmp", text);
            File.Move(_path + ".tmp", _path, overwrite: true);
            // For the page's map, read by the service of the page: the places of the attempts and nothing else.
            var forPage = Path.Combine(Path.GetDirectoryName(_path)!, CloudPlaces.FileName);
            File.WriteAllText(forPage + ".tmp", places);
            File.Move(forPage + ".tmp", forPage, overwrite: true);
            var forServer = Path.Combine(Path.GetDirectoryName(_path)!, CloudWatches.FileName);
            File.WriteAllText(forServer + ".tmp", report);
            File.Move(forServer + ".tmp", forServer, overwrite: true);
            _saveFailing = false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            if (!_saveFailing) log.LogWarning("Azure: the state cannot be saved ({Error}): a restart may repeat alerts", ex.GetType().Name);
            _saveFailing = true;
        }
    }

    private static string ResolvePath(string? configured)
    {
        if (!string.IsNullOrWhiteSpace(configured)) return Path.GetFullPath(configured);
        var state = Environment.GetEnvironmentVariable("STATE_DIRECTORY");
        return Path.Combine(string.IsNullOrWhiteSpace(state) ? Path.Combine(Path.GetTempPath(), "intrusion-sentinel") : state.Split(':')[0], "cloud-state.json");
    }
}
