using System.Globalization;
using IntrusionSentinel.Core.Cloud;

namespace IntrusionSentinel.Server.Cloud;

/// <summary>
/// The settings file of one watch of Azure (<c>azure.env</c>, or <c>azure.d/&lt;name&gt;.env</c>), changed without a
/// person numbering anything by hand. The approved hosts are the lines <c>Azure__ApprovedHosts__N</c>: they are always
/// written again together, numbered from 0 with no gap, because a gap would silently drop every host after it. Every other
/// line, comments included, stays as it is and where it is.
/// </summary>
public static class AzureEnvFile
{
    public const string HostsPrefix = "Azure__ApprovedHosts__";
    public const string OriginsPrefix = "Azure__KnownSqlOrigins__";
    public const string DefaultDirectory = "/etc/intrusion-sentinel";
    public const int FirstInstancePort = 8473;

    /// <summary>The approved hosts in the file, in the order of their numbers.</summary>
    public static IReadOnlyList<string> Hosts(IEnumerable<string> lines) =>
        [.. lines.Select(HostLine).Where(h => h is not null).OrderBy(h => h!.Value.Index).Select(h => h!.Value.Host)];

    /// <summary>
    /// The file's lines with exactly these approved hosts. Each must be an exact host name: a pattern, an address or
    /// anything else is refused, and then nothing is changed. Without case, no duplicates, in the order given.
    /// </summary>
    public static IReadOnlyList<string> WithHosts(IEnumerable<string> lines, IEnumerable<string> hosts)
    {
        var clean = new List<string>();
        foreach (var raw in hosts)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            var host = HostProposal.Normalize(raw) is { } h && string.Equals(h, raw.Trim().TrimEnd('.'), StringComparison.OrdinalIgnoreCase) ? h
                // An address in numbers, exactly: the service takes one too (a managed identity's own token address, approved knowingly).
                : System.Net.IPAddress.TryParse(raw.Trim(), out var ip) && ip.ToString() == raw.Trim() ? raw.Trim() : null;
            if (host is null)
                throw new InvalidOperationException($"'{Show(raw)}' is not an exact host name. No wildcard, scheme, port or path: a pattern would also approve an attacker's host.");
            if (!clean.Contains(host, StringComparer.Ordinal)) clean.Add(host);
        }
        var kept = lines.Where(l => HostLine(l) is null).ToList();
        while (kept.Count > 0 && string.IsNullOrWhiteSpace(kept[^1])) kept.RemoveAt(kept.Count - 1);
        kept.AddRange(clean.Select((h, i) => $"{HostsPrefix}{i.ToString(CultureInfo.InvariantCulture)}={h}"));
        return kept;
    }

    /// <summary>The origins of database logins a person approved, as the file has them, in the order of their numbers.</summary>
    public static IReadOnlyList<string> Origins(IEnumerable<string> lines) =>
        [.. lines.Select(l => Numbered(l, OriginsPrefix)).Where(h => h is not null).OrderBy(h => h!.Value.Index).Select(h => h!.Value.Host)];

    /// <summary>
    /// The file's lines with exactly these approved origins, numbered from 0 with no gap as the hosts are. Each must be an
    /// address or a network no wider than <see cref="SqlOrigins"/> allows; anything else is refused, and then nothing is
    /// changed. Written in one form (a network by its first address), no duplicates, in the order given.
    /// </summary>
    public static IReadOnlyList<string> WithOrigins(IEnumerable<string> lines, IEnumerable<string> origins)
    {
        var clean = new List<string>();
        foreach (var raw in origins)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            if (!SqlOrigins.TryParse(raw, out var origin, out var problem)) throw new InvalidOperationException($"'{Show(raw)}': {problem}.");
            if (!clean.Contains(origin.Text, StringComparer.Ordinal)) clean.Add(origin.Text);
        }
        var kept = lines.Where(l => Numbered(l, OriginsPrefix) is null).ToList();
        while (kept.Count > 0 && string.IsNullOrWhiteSpace(kept[^1])) kept.RemoveAt(kept.Count - 1);
        kept.AddRange(clean.Select((o, i) => $"{OriginsPrefix}{i.ToString(CultureInfo.InvariantCulture)}={o}"));
        return kept;
    }

    public const string RegionsPrefix = "Azure__Regions__";

    /// <summary>The regions of the application, as the file has them, in the order of their numbers.</summary>
    public static IReadOnlyList<string> Regions(IEnumerable<string> lines) =>
        [.. lines.Select(l => Numbered(l, RegionsPrefix)).Where(h => h is not null).OrderBy(h => h!.Value.Index).Select(h => h!.Value.Host)];

    /// <summary>The file's lines with exactly these regions, numbered from 0 with no gap. Regions that cannot stand together are
    /// refused, and then nothing is changed.</summary>
    public static IReadOnlyList<string> WithRegions(IEnumerable<string> lines, IReadOnlyList<CloudRegion> regions)
    {
        if (CloudRegions.Problem(regions) is { } problem) throw new InvalidOperationException($"{problem}.");
        var kept = lines.Where(l => Numbered(l, RegionsPrefix) is null).ToList();
        while (kept.Count > 0 && string.IsNullOrWhiteSpace(kept[^1])) kept.RemoveAt(kept.Count - 1);
        kept.AddRange(regions.Select((r, i) => $"{RegionsPrefix}{i.ToString(CultureInfo.InvariantCulture)}={r.Text}"));
        return kept;
    }

    public const string SourcesPrefix = "Azure__Sources__";

    /// <summary>The sources the file names, in the order of their numbers. None: the watch reads them all.</summary>
    public static IReadOnlyList<string> Sources(IEnumerable<string> lines) =>
        [.. lines.Select(l => Numbered(l, SourcesPrefix)).Where(h => h is not null).OrderBy(h => h!.Value.Index).Select(h => h!.Value.Host)];

    /// <summary>
    /// The file's lines with exactly these sources read, numbered from 0 with no gap. All of them is written as no line at
    /// all, which is how the service reads "every source". A name that is not a source, or no source at all, is refused, and
    /// then nothing is changed.
    /// </summary>
    public static IReadOnlyList<string> WithSources(IEnumerable<string> lines, IEnumerable<string> sources)
    {
        var on = new List<string>();
        foreach (var raw in sources)
        {
            var source = CloudSources.All.FirstOrDefault(s => string.Equals(s, raw.Trim(), StringComparison.OrdinalIgnoreCase))
                ?? throw new InvalidOperationException($"'{Show(raw)}' is not a source: one of {string.Join(", ", CloudSources.All)}.");
            if (!on.Contains(source, StringComparer.Ordinal)) on.Add(source);
        }
        if (on.Count == 0) throw new InvalidOperationException("a watch reads at least one source: to stop watching this workspace, stop its service instead.");
        var kept = lines.Where(l => Numbered(l, SourcesPrefix) is null).ToList();
        if (on.Count == CloudSources.All.Count) return kept;
        var ordered = CloudSources.All.Where(on.Contains).Select((s, i) => $"{SourcesPrefix}{i.ToString(CultureInfo.InvariantCulture)}={s}").ToList();
        var firstHost = kept.FindIndex(l => HostLine(l) is not null);
        if (firstHost >= 0) kept.InsertRange(firstHost, ordered); else kept.AddRange(ordered);
        return kept;
    }

    /// <summary>The file's lines with these settings: a setting that is there is replaced where it is, a new one is added.</summary>
    public static IReadOnlyList<string> WithSettings(IEnumerable<string> lines, IReadOnlyList<(string Key, string Value)> settings)
    {
        var result = lines.ToList();
        foreach (var (key, value) in settings)
        {
            if (value.Any(char.IsControl)) throw new InvalidOperationException($"{key}: the value holds a character that cannot be in a settings file");
            var line = $"{key}={value}";
            var at = result.FindIndex(l => KeyOf(l) == key);
            if (at >= 0)
            {
                result[at] = line;
                // Written once only: a second line of the same setting would win or lose depending on who reads the file.
                for (var i = result.Count - 1; i > at; i--) if (KeyOf(result[i]) == key) result.RemoveAt(i);
            }
            else
            {
                var firstHost = result.FindIndex(l => HostLine(l) is not null);
                if (firstHost >= 0) result.Insert(firstHost, line); else result.Add(line);
            }
        }
        return result;
    }

    /// <summary>The value of a setting in the file, or null.</summary>
    public static string? Setting(IEnumerable<string> lines, string key) =>
        lines.Select(l => (Key: KeyOf(l), Line: l)).LastOrDefault(l => l.Key == key).Line is { } line ? Unquote(line[(line.IndexOf('=') + 1)..].Trim()) : null;

    /// <summary>
    /// Writes the file where it is, so that its owner, its group and its permissions stay: the service reads it by its
    /// group. A new file is readable by its owner only, and the caller gives it its group.
    /// </summary>
    public static void Write(string path, IEnumerable<string> lines)
    {
        var text = string.Join('\n', lines) + "\n";
        if (!File.Exists(path))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using var created = new FileStream(path, options);
            created.Write(System.Text.Encoding.UTF8.GetBytes(text));
            return;
        }
        File.WriteAllText(path, text, new System.Text.UTF8Encoding(false));
    }

    /// <summary>The settings file of a watch: the first one, or a named one. The name is lower-case letters and digits.</summary>
    public static string PathOf(string? instance, string directory = DefaultDirectory)
    {
        if (string.IsNullOrEmpty(instance)) return Path.Combine(directory, "azure.env");
        if (!IsInstanceName(instance)) throw new InvalidOperationException("the name of a watch is 1 to 20 lower-case letters and digits, such as 'staging'");
        return Path.Combine(directory, "azure.d", instance + ".env");
    }

    /// <summary>A watch's name: lower-case letters and digits. Never <c>default</c>, which is the id of the first watch in the
    /// answers of the machine's own server.</summary>
    public static bool IsInstanceName(string name) =>
        name.Length is >= 1 and <= 20 && name.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9') && name != IntrusionSentinel.Core.Cloud.CloudWatches.DefaultId;

    /// <summary>
    /// The list of the watches that are set up, for the machine's own server, which may not open this folder: the names of
    /// the settings files and nothing of what is in them. Written whole, in the installer's own folder (root's). Nothing is
    /// written when that folder is not there: the install makes it, and writes the list itself at every run.
    /// </summary>
    public static bool WriteWatchList(string directory, string records)
    {
        if (!Directory.Exists(records)) return false;
        var ids = new List<string>();
        if (File.Exists(Path.Combine(directory, "azure.env"))) ids.Add(IntrusionSentinel.Core.Cloud.CloudWatches.DefaultId);
        var named = Path.Combine(directory, "azure.d");
        if (Directory.Exists(named))
            ids.AddRange(Directory.EnumerateFiles(named, "*.env").Select(f => Path.GetFileNameWithoutExtension(f)).Where(IsInstanceName).Order(StringComparer.Ordinal));
        var path = Path.Combine(records, IntrusionSentinel.Server.Sources.ToolkitRecordFiles.CloudWatchesName);
        File.WriteAllText(path + ".tmp", string.Concat(ids.Select(id => $"{id}\t{IntrusionSentinel.Core.Cloud.CloudWatches.Azure}\n")));
        File.Move(path + ".tmp", path, overwrite: true);
        return true;
    }

    /// <summary>
    /// A port for a new named watch: the first from <see cref="FirstInstancePort"/> that no other named watch has in its
    /// <c>Urls</c> line. The watch's own port is kept when it has one.
    /// </summary>
    public static int PortFor(string instance, string directory = DefaultDirectory)
    {
        var folder = Path.Combine(directory, "azure.d");
        var taken = new HashSet<int>();
        if (Directory.Exists(folder))
            foreach (var file in Directory.EnumerateFiles(folder, "*.env"))
            {
                var port = PortOf(Setting(File.ReadAllLines(file), "Urls"));
                if (port is null) continue;
                if (Path.GetFileNameWithoutExtension(file) == instance) return port.Value;
                taken.Add(port.Value);
            }
        var next = FirstInstancePort;
        while (taken.Contains(next)) next++;
        return next;
    }

    private static int? PortOf(string? urls)
    {
        if (urls is null) return null;
        var colon = urls.LastIndexOf(':');
        return colon >= 0 && int.TryParse(urls[(colon + 1)..].TrimEnd('/'), NumberStyles.None, CultureInfo.InvariantCulture, out var port) ? port : null;
    }

    private static (int Index, string Host)? HostLine(string line) => Numbered(line, HostsPrefix);

    private static (int Index, string Host)? Numbered(string line, string prefix)
    {
        // As the service reads the file: the key without case and without spaces around it. Any line of this setting is
        // one of ours, whatever stands for its number: left in the file it would stay approved, unseen by the list.
        var text = line.Trim();
        var eq = text.IndexOf('=');
        if (eq < 0 || text[0] == '#') return null;
        var key = text[..eq].Trim();
        if (!key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return null;
        var index = int.TryParse(key[prefix.Length..], NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : int.MaxValue;
        return (index, Unquote(text[(eq + 1)..].Trim()));
    }

    private static string? KeyOf(string line)
    {
        var text = line.Trim();
        if (text.Length == 0 || text[0] == '#') return null;
        var eq = text.IndexOf('=');
        return eq > 0 ? text[..eq].Trim() : null;
    }

    private static string Unquote(string value) =>
        value.Length >= 2 && value[0] == value[^1] && value[0] is '"' or '\'' ? value[1..^1] : value;

    // What a person typed, to say back in an error: short and without control characters.
    private static string Show(string text)
    {
        var clean = new string(text.Trim().Select(c => char.IsControl(c) ? ' ' : c).ToArray());
        return clean.Length > 80 ? clean[..80] + "…" : clean;
    }
}
