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
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public CloudPlacesView Read(int hours)
    {
        var watches = new List<(string, CloudPlacesFile?)>();
        try
        {
            if (Directory.Exists(root))
                foreach (var dir in Directory.EnumerateDirectories(root, Prefix + "*").Order(StringComparer.Ordinal).Take(MaxWatches))
                {
                    // "intrusion-sentinel-azure" is the first watch, "intrusion-sentinel-azure-<name>" a named one.
                    var rest = Path.GetFileName(dir)[Prefix.Length..];
                    if (rest.Length > 0 && (rest[0] != '-' || rest.Length > 21 || !rest[1..].All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9'))) continue;
                    watches.Add((rest.Length == 0 ? "Azure" : rest[1..], Load(Path.Combine(dir, CloudPlaces.FileName))));
                }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return CloudPlaces.ForPage(watches, clock.GetUtcNow(), hours);
    }

    private static CloudPlacesFile? Load(string path)
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists && info.Length <= MaxBytes ? JsonSerializer.Deserialize<CloudPlacesFile>(File.ReadAllText(path), Json) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or NotSupportedException) { return null; }
    }
}
