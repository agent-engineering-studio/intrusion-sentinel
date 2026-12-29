using System.Text.Json;
using IntrusionSentinel.Core.LabTests;

namespace IntrusionSentinel.Server.LabTests;

/// <summary>The <c>LabTests</c> section: read only on a host with the lab marker.</summary>
public sealed class LabTestOptions
{
    public const string SectionName = "LabTests";

    /// <summary>The attacker's record: a read-only mount, outside the StateDirectory.</summary>
    public string RecordPath { get; set; } = "/var/lib/lab-runs/runs.jsonl";

    /// <summary>What each scenario should cause: only the lab's image has this file.</summary>
    public string ExpectationsPath { get; set; } = "/etc/intrusion-sentinel/lab-tests.json";

    /// <summary>The results; null = lab-tests.json in the service's state directory.</summary>
    public string? StatePath { get; set; }
}

/// <summary>
/// The judged steps, kept in lab-tests.json across restarts: the latest <see cref="MaxRuns"/> runs. A step is judged once and never
/// replaced. As for the proposals, a damaged file is moved aside, never overwritten; without a usable file it runs in memory.
/// </summary>
public sealed class LabTestStore
{
    public const int MaxRuns = 100;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly ILogger<LabTestStore> _log;
    private readonly string? _path;
    private readonly Lock _lock = new();
    private IReadOnlyList<StepResult> _results = [];
    private bool _saveFailed;

    public LabTestStore(LabTestOptions options, ILogger<LabTestStore> log)
    {
        _log = log;
        _path = ResolvePath(options.StatePath);
        Load();
    }

    /// <summary>The results kept, oldest first.</summary>
    public IReadOnlyList<StepResult> Results { get { lock (_lock) return _results; } }

    public void Add(IReadOnlyCollection<StepResult> judged)
    {
        lock (_lock)
        {
            var known = _results.Select(r => (r.RunId, r.Step)).ToHashSet();
            var added = judged.Where(r => known.Add((r.RunId, r.Step))).ToList();
            if (added.Count == 0) return;
            var all = _results.Concat(added).OrderBy(r => r.From).ToList();
            var keep = all.GroupBy(r => r.RunId).OrderByDescending(g => g.Max(r => r.From)).Take(MaxRuns).Select(g => g.Key).ToHashSet();
            _results = all.Where(r => keep.Contains(r.RunId)).ToList();
            Save();
        }
    }

    private void Load()
    {
        if (_path is null || !File.Exists(_path)) return;
        try
        {
            var text = File.ReadAllText(_path);
            var kept = JsonSerializer.Deserialize<List<StepResult>>(text, Json) ?? [];
            if (kept.Any(r => r is not { RunId: not null, Scenario: not null, UnexpectedSignals: not null, Tests: not null })) throw new JsonException("a result is incomplete");
            _results = kept;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _log.LogWarning("Cannot read the lab's test results {Path} ({Error}): they will not be overwritten", _path, ex.GetType().Name);
            _saveFailed = true;
        }
        catch (JsonException ex)
        {
            var aside = $"{_path}.bad-{DateTime.UtcNow:yyyyMMddHHmmss}";
            _log.LogWarning("The lab's test results {Path} are damaged ({Error}): moved to {Aside}, starting empty", _path, ex.GetType().Name, aside);
            try { File.Move(_path, aside); }
            catch (Exception move) when (move is IOException or UnauthorizedAccessException) { _saveFailed = true; }
        }
    }

    private void Save()
    {
        if (_path is null || _saveFailed) return;
        try
        {
            var tmp = _path + ".tmp";
            using (var stream = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(stream, _results, Json);
                stream.Flush(flushToDisk: true);
            }
            File.Move(tmp, _path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Kept in memory; the next result tries again.
            _log.LogWarning("Cannot save the lab's test results {Path}: {Error}", _path, ex.GetType().Name);
        }
    }

    private string? ResolvePath(string? configured)
    {
        try
        {
            var state = Environment.GetEnvironmentVariable("STATE_DIRECTORY");
            var path = !string.IsNullOrWhiteSpace(configured) ? Path.GetFullPath(configured)
                : Path.Combine(!string.IsNullOrWhiteSpace(state) ? state.Split(Path.PathSeparator)[0] : Path.Combine(Path.GetTempPath(), "intrusion-sentinel"), "lab-tests.json");
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            return path;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _log.LogWarning("The lab's test results will not persist: {Error}", ex.GetType().Name);
            return null;
        }
    }
}
