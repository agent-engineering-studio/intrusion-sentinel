using System.Text.Json;
using IntrusionSentinel.Core.Trials;

namespace IntrusionSentinel.Server.Trials;

/// <summary>One entry of <c>Trials:Targets</c>.</summary>
public sealed class TrialTargetOptions
{
    public string? Host { get; set; }
    public bool Production { get; set; }
    public string? Watch { get; set; }
}

/// <summary>
/// <c>Trials:Targets</c>: the applications that may be tested from the lab (specification 010). Empty, as it is unless a
/// person of this server fills it: no permit can be made. <c>Trials:PermitsFile</c>: where the permits are kept; with no
/// path, <c>trial-permits.json</c> in the systemd <c>StateDirectory</c>.
/// </summary>
public sealed class TrialOptions
{
    public const string SectionName = "Trials";
    public List<TrialTargetOptions> Targets { get; set; } = [];
    public string? PermitsFile { get; set; }

    public IReadOnlyList<TrialTarget> Usable() =>
        TrialPermits.Targets(Targets.Select(t => t.Host is null ? null : new TrialTarget(t.Host, t.Production, t.Watch ?? "")));
}

/// <summary>
/// The permits, in memory and in a small JSON file so that a restart does not lose who asked for what. It holds no code:
/// only its SHA-256. If the file cannot be written a permit is refused: a permit that leaves no record is not given.
/// </summary>
public sealed class TrialPermitStore
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private const int MaxFileBytes = 256 * 1024;
    private readonly Lock _io = new();
    private readonly string _path;
    private readonly ILogger<TrialPermitStore> _log;
    private IReadOnlyList<TrialPermit> _permits;

    public TrialPermitStore(TrialOptions options, ILogger<TrialPermitStore> log)
    {
        _log = log;
        _path = ResolvePath(options.PermitsFile);
        _permits = Load();
    }

    public IReadOnlyList<TrialPermit> All()
    {
        lock (_io) return _permits;
    }

    /// <summary>False: the file could not be written, and the permit is not kept.</summary>
    public bool Add(TrialPermit permit)
    {
        lock (_io)
        {
            var next = TrialPermits.Keep(_permits, permit);
            if (!Save(next)) return false;
            _permits = next;
            return true;
        }
    }

    /// <summary>Notes the console's last check of a permit. Kept in memory when the file cannot be written.</summary>
    public void Checked(string id, DateTimeOffset at, string from)
    {
        lock (_io)
        {
            _permits = [.. _permits.Select(p => p.Id == id ? p with { LastCheckAt = at, LastCheckFrom = from } : p)];
            Save(_permits);
        }
    }

    private IReadOnlyList<TrialPermit> Load()
    {
        try
        {
            var file = new FileInfo(_path);
            if (!file.Exists || file.Length > MaxFileBytes) return [];
            var read = JsonSerializer.Deserialize<List<TrialPermit>>(File.ReadAllText(_path), Json) ?? [];
            return [.. read.Where(p => p is { Id: not null, ObjectId: not null, Host: not null }).TakeLast(TrialPermits.MaxKept)];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            _log.LogWarning("Cannot read the permits of the trials {Path}: {Error}", _path, ex.Message);
            return [];
        }
    }

    private bool Save(IReadOnlyList<TrialPermit> permits)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var tmp = _path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(permits, Json));
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            File.Move(tmp, _path, overwrite: true);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _log.LogWarning("Cannot save the permits of the trials {Path}: {Error}", _path, ex.Message);
            return false;
        }
    }

    private static string ResolvePath(string? configured)
    {
        if (!string.IsNullOrWhiteSpace(configured)) return Path.GetFullPath(configured);
        var state = Environment.GetEnvironmentVariable("STATE_DIRECTORY");
        var dir = !string.IsNullOrWhiteSpace(state) ? state.Split(Path.PathSeparator)[0] : Path.Combine(Path.GetTempPath(), "intrusion-sentinel");
        return Path.Combine(dir, "trial-permits.json");
    }
}
