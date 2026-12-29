using System.Text;
using IntrusionSentinel.Core.Guard;
using IntrusionSentinel.Core.LabTests;
using IntrusionSentinel.Core.Queries;

namespace IntrusionSentinel.Server.LabTests;

/// <summary>
/// On the lab's test server only (<see cref="LabRegistration"/>): every 10 seconds samples the guardians, reads the attacker's
/// record and judges the steps that ended <see cref="Settle"/> ago, once. It changes nothing on the host: it writes only its own
/// results. An error is logged once per streak, never with the record's text, and never stops the toolkit.
/// </summary>
public sealed class LabTestService(LabTestOptions options, string host, Func<DateTimeOffset, HostFacts> facts, Func<DateTimeOffset, Period, GuardianHistory, LabEvidence> evidence,
    LabTestStore store, TimeProvider clock, ILogger<LabTestService> log) : BackgroundService
{
    public static readonly TimeSpan Every = TimeSpan.FromSeconds(10);

    /// <summary>The VPN's state is written every minute, and the logs are read again after 10 seconds.</summary>
    public static readonly TimeSpan Settle = TimeSpan.FromSeconds(75);

    private readonly GuardianHistory _guardians = new();
    private volatile Seen _seen = new(new LabRecordState("missing", 0, 0), []);
    private bool _failing;

    private sealed record Seen(LabRecordState Record, IReadOnlyList<RunStep> Steps);

    public static LabTestService Create(IServiceProvider sp, LabTestOptions options)
    {
        var queries = sp.GetRequiredService<IntrusionQueries>();
        var guard = sp.GetRequiredService<GuardQueries>();
        var inspector = sp.GetRequiredService<IHostInspector>();
        return new LabTestService(options, queries.Host, inspector.Inspect,
            (now, window, guardians) => new LabEvidence(
                queries.Events(now, window),
                p => queries.Attempts(now, p, null, null, null, IntrusionQueries.MaxTop).Top.ToDictionary(r => r.Ip, r => r.AttackTypes, StringComparer.Ordinal),
                p => guard.Posture(now, p).Findings.Select(f => f.Id).ToList(),
                guard.Vpn(now).Peers.Where(p => p is { RemoteIp: not null, LastHandshake: not null }).Select(p => new VpnSeen(p.RemoteIp!, p.LastHandshake!.Value)).ToList(),
                guardians),
            sp.GetRequiredService<LabTestStore>(), sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<ILogger<LabTestService>>());
    }

    /// <summary>The report as of the last round; null when the run is not known.</summary>
    public LabReportResult? Report(string? runId, int top)
    {
        var seen = _seen;
        return LabReport.Build(host, seen.Record, seen.Steps, store.Results, runId, top);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                // Off the caller's thread: the host's start does not wait for the first round.
                await Task.Run(RunOnce, stoppingToken);
                _failing = false;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            catch (Exception ex)
            {
                if (!_failing) log.LogWarning("Lab test report: a round failed ({Error}); it is tried again every {Seconds} s", ex.GetType().Name, (int)Every.TotalSeconds);
                _failing = true;
            }
            try { await Task.Delay(Every, clock, stoppingToken); }
            catch (OperationCanceledException) { return; }
        }
    }

    /// <summary>One round: sample, read, judge what is ready. Returns how many steps were judged.</summary>
    public int RunOnce()
    {
        var now = clock.GetUtcNow();
        _guardians.Add(GuardianSample.Of(facts(now)));

        if (!TryReadExpectations(out var expectations)) { _seen = new Seen(new LabRecordState("unreadable", 0, 0), []); return 0; }
        var (status, text, cut) = ReadRecord();
        var record = text is null ? RunRecord.Empty : RunRecordReader.Parse(text, expectations!, now, cut);
        _seen = new Seen(new LabRecordState(status, record.Rejected, record.OtherVersion), record.Steps);

        var known = store.Results.Select(r => (r.RunId, r.Step)).ToHashSet();
        var ready = record.Steps.Where(s => !known.Contains((s.RunId, s.Step)) && IsReady(s, now)).ToList();
        if (ready.Count == 0) return 0;
        store.Add(ready.Select(s => Judge(s, record.Steps, expectations!, now)).ToList());
        return ready.Count;
    }

    private StepResult Judge(RunStep step, IReadOnlyList<RunStep> all, LabExpectations expectations, DateTimeOffset now)
    {
        var window = TestJudge.WindowOf(step, all, expectations);
        var facts = evidence(now, window, _guardians);
        var result = TestJudge.Judge(step, all, expectations, facts, now);
        if (result.Tests.Count == 0) return result;
        // The findings of the moment of the judgement, over the run's own period.
        var open = facts.Findings(window).ToHashSet(StringComparer.Ordinal);
        var tests = expectations.Find(step.Scenario)!.Tests.ToDictionary(t => t.Id, StringComparer.Ordinal);
        return result with { Tests = result.Tests.Select(t => GapAdvisor.Advise(t, tests[t.Id], open)).ToList() };
    }

    private static bool IsReady(RunStep s, DateTimeOffset now) =>
        s.EndedAt is { } end ? now - end >= Settle : now - s.StartedAt >= TestJudge.Interrupted + Settle;

    private bool TryReadExpectations(out LabExpectations? expectations)
    {
        try { expectations = LabExpectations.Parse(File.ReadAllBytes(options.ExpectationsPath)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { expectations = null; }
        return expectations is not null;
    }

    private (string Status, string? Text, bool Cut) ReadRecord()
    {
        try
        {
            using var file = new FileStream(options.RecordPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (file.Length == 0) return ("empty", null, false);
            var cut = file.Length > RunRecordReader.MaxBytes;
            if (cut) file.Seek(-RunRecordReader.MaxBytes, SeekOrigin.End);
            var bytes = new byte[(int)Math.Min(file.Length, RunRecordReader.MaxBytes)];
            var read = file.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
            return (cut ? "too-large" : "ok", Encoding.UTF8.GetString(bytes, 0, read), cut);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { return ("missing", null, false); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return ("unreadable", null, false); }
    }
}
