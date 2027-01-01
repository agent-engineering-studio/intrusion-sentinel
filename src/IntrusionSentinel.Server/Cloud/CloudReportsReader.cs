using System.Text.Json;
using IntrusionSentinel.Core.Cloud;

namespace IntrusionSentinel.Server.Cloud;

/// <summary>
/// For the machine's own MCP server (specification 015): reads what each watch of a cloud on this machine wrote for it
/// (<see cref="CloudWatches.FileName"/>, in the watch's state folder), so that one server answers for every watch. It holds
/// no key of a watch and asks no workspace anything: it reads files. A watch is found by the report in its state folder
/// and, when it never started, by the list the install keeps of the watches that were set up (<c>setUp</c>): the
/// service may not open the folder of the watches' settings, where their keys are. <c>Root</c>: where the state folders are.
/// </summary>
public sealed class CloudReportsReader(TimeProvider clock, string root = AzurePlacesReader.DefaultRoot, Func<IReadOnlyList<string>?>? setUp = null)
{
    /// <summary>A watch writes at most <see cref="CloudWatches.MaxSignalsWritten"/> signals: more than this is not its file.</summary>
    private const int MaxBytes = 8 * 1024 * 1024;
    private const int MaxWatches = 32;
    private static readonly TimeSpan Reuse = TimeSpan.FromSeconds(10);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly Lock _gate = new();
    private (DateTimeOffset At, List<(string Id, CloudReportFile? File, bool Bad, bool SetUp)> Watches, bool Listed)? _read;

    public CloudWatchesReport Report(int hours, string? watch = null)
    {
        var (found, listed, now) = Found();
        return CloudWatches.Build(found, now, hours, watch, listed);
    }

    /// <summary>The watches, and whether they could all be listed.</summary>
    public (IReadOnlyList<CloudCoverage> Watches, bool Listed) Coverage()
    {
        var (found, listed, now) = Found();
        return (CloudWatches.Coverage(found, now), listed);
    }

    // The files are read at most once every few seconds, whoever asks and however often.
    private (List<(string Id, CloudReportFile? File, bool Bad, bool SetUp)> Found, bool Listed, DateTimeOffset Now) Found()
    {
        var now = clock.GetUtcNow();
        lock (_gate)
        {
            if (_read is not { } kept || now - kept.At >= Reuse || now < kept.At)
            {
                var (watches, listed) = Files();
                _read = (now, watches, listed);
            }
            return (_read.Value.Watches, _read.Value.Listed, now);
        }
    }

    private (List<(string Id, CloudReportFile? File, bool Bad, bool SetUp)>, bool Listed) Files()
    {
        // The watches the install knows as set up. No list: an install of an earlier version, and a watch that never
        // started cannot be named, which the answer says.
        var known = setUp?.Invoke();
        var listed = known is not null;
        var ids = new SortedSet<string>(known ?? [], StringComparer.Ordinal);
        try
        {
            // "intrusion-sentinel-azure" is the first watch, "intrusion-sentinel-azure-<name>" a named one: a folder called
            // otherwise is not one. "default" is the first watch's id and no watch's name.
            if (Directory.Exists(root))
                foreach (var dir in Directory.EnumerateDirectories(root, AzurePlacesReader.Prefix + "*"))
                {
                    var rest = Path.GetFileName(dir)[AzurePlacesReader.Prefix.Length..];
                    if (rest.Length == 0) ids.Add(CloudWatches.DefaultId);
                    else if (rest[0] == '-' && AzureEnvFile.IsInstanceName(rest[1..])) ids.Add(rest[1..]);
                    // A folder that reads as the first watch's id: two watches would answer to one name.
                    else if (rest == "-" + CloudWatches.DefaultId) listed = false;
                }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { listed = false; }

        var watches = new List<(string, CloudReportFile?, bool, bool)>();
        foreach (var id in ids.Take(MaxWatches))
        {
            var folder = Path.Combine(root, id == CloudWatches.DefaultId ? AzurePlacesReader.Prefix : $"{AzurePlacesReader.Prefix}-{id}");
            var (file, bad) = Load(Path.Combine(folder, CloudWatches.FileName));
            watches.Add((id, file, bad, known?.Contains(id, StringComparer.Ordinal) == true));
        }
        // More watches than one answer takes: said, never left out in silence.
        if (ids.Count > MaxWatches) listed = false;
        return (watches, listed);
    }

    // A regular file, not a link, read up to the limit and no further. Null and not bad: there is no file. Bad: there is
    // something, and it is not what a watch writes.
    private static (CloudReportFile? File, bool Bad) Load(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists) return (null, false);
            if (info.LinkTarget is not null || (info.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory | FileAttributes.Device)) != 0) return (null, true);
            if (info.Length > MaxBytes) return (null, true);
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            // As long as the file said it is, and one byte more: a file that grows while it is read is not taken past the limit.
            var buffer = new byte[Math.Min(info.Length, MaxBytes) + 1];
            var read = 0;
            while (read < buffer.Length && stream.Read(buffer, read, buffer.Length - read) is > 0 and var n) read += n;
            if (read == buffer.Length) return (null, true);
            var file = JsonSerializer.Deserialize<CloudReportFile>(buffer.AsSpan(0, read), Json);
            return file is null ? (null, true) : (file, false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or NotSupportedException) { return (null, true); }
    }
}
