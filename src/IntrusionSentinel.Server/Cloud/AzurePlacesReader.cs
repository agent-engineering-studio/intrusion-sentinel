using System.Text.Json;
using IntrusionSentinel.Core.Cloud;

namespace IntrusionSentinel.Server.Cloud;

/// <summary>
/// For the page's map: reads what each watch of Azure on this machine wrote for it (<see cref="CloudPlaces.FileName"/>, in the
/// watch's state folder). The service of the page holds no key of a watch and asks none anything: it reads a file that carries
/// places and nothing else. A watch added later is found by its folder. <c>Root</c>: where the state folders are.
/// </summary>
public sealed class AzurePlacesReader(TimeProvider clock, string root = AzurePlacesReader.DefaultRoot)
{
    public const string DefaultRoot = "/var/lib";
    public const string Prefix = "intrusion-sentinel-azure";
    private const int MaxBytes = 2 * 1024 * 1024;
    private const int MaxWatches = 16;
    private static readonly TimeSpan Reuse = TimeSpan.FromSeconds(10);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    // The table of the cities is part of the program: read once, when the page first asks.
    private static readonly Lazy<CloudCities> Cities = new(ReadCities);
    private readonly Lock _gate = new();
    private (DateTimeOffset At, List<(string, CloudPlacesFile?)> Watches)? _read;

    public CloudPlacesView Read(int hours, bool publicView = false)
    {
        var now = clock.GetUtcNow();
        List<(string, CloudPlacesFile?)> watches;
        // The route has no password: the files are read at most once every few seconds, whoever asks.
        lock (_gate)
        {
            if (_read is not { } kept || now - kept.At >= Reuse || now < kept.At) _read = (now, Files());
            watches = _read.Value.Watches;
        }
        return CloudPlaces.ForPage(watches, now, hours, publicView, Cities.Value);
    }

    internal static CloudCities ReadCities()
    {
        using var stream = typeof(AzurePlacesReader).Assembly.GetManifestResourceStream("cities.tsv");
        if (stream is null) return CloudCities.None;
        using var reader = new StreamReader(stream);
        return CloudCities.Parse(reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries));
    }

    private List<(string, CloudPlacesFile?)> Files()
    {
        var watches = new List<(string, CloudPlacesFile?)>();
        try
        {
            if (!Directory.Exists(root)) return watches;
            // "intrusion-sentinel-azure" is the first watch, "intrusion-sentinel-azure-<name>" a named one: a folder called
            // otherwise is not one. Named first, counted after: a wrong folder never takes the place of a watch.
            var folders = Directory.EnumerateDirectories(root, Prefix + "*").Select(dir => (dir, rest: Path.GetFileName(dir)[Prefix.Length..]))
                .Where(f => f.rest.Length == 0 || (f.rest[0] == '-' && f.rest.Length is > 1 and <= 21 && f.rest[1..].All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9')))
                .OrderBy(f => f.dir, StringComparer.Ordinal).ToList();
            foreach (var (dir, rest) in folders.Take(MaxWatches))
                watches.Add((rest.Length == 0 ? "Azure" : rest[1..], Load(Path.Combine(dir, CloudPlaces.FileName))));
            // More watches than the page takes: said as one that does not answer, never left out in silence.
            if (folders.Count > MaxWatches) watches.Add(($"+{folders.Count - MaxWatches}", null));
        }
        // The folders cannot be listed: a watch that does not answer, not "no watch on this machine".
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { watches.Add(("Azure", null)); }
        return watches;
    }

    // A regular file, not a link, read up to the limit and no further: a file that grows, or one that is not a file, costs nothing.
    private static CloudPlacesFile? Load(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.LinkTarget is not null || (info.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory | FileAttributes.Device)) != 0) return null;
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buffer = new byte[MaxBytes + 1];
            var read = 0;
            while (read < buffer.Length && stream.Read(buffer, read, buffer.Length - read) is > 0 and var n) read += n;
            return read > MaxBytes ? null : JsonSerializer.Deserialize<CloudPlacesFile>(buffer.AsSpan(0, read), Json);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or NotSupportedException) { return null; }
    }
}
