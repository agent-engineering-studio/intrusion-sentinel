using System.Collections.Concurrent;
using System.Net;
using IntrusionSentinel.Core.Cloud;
using IntrusionSentinel.Core.Geo;
using IntrusionSentinel.Core.Guard;
using IntrusionSentinel.Core.Perimeter;
using IntrusionSentinel.Server.Cloud;

namespace IntrusionSentinel.Server.Perimeter;

/// <summary>
/// The places of the addresses in the Azure-only mode, from the customer's own Log Analytics workspace
/// (<see cref="PlaceQuery"/>). A page never waits for Azure: <see cref="Locate"/> answers what is already known and notes
/// what is not, and the notes are asked in the background, up to <see cref="PlaceQuery.MaxBatch"/> addresses in one
/// query, at most once every <see cref="Every"/>. An answer is kept a day; so is "Azure has no place for it", so the
/// same address is not asked again and again. When the workspace does not answer, the addresses stay without a place and
/// <see cref="Attribution"/> says why: no other source is asked.
/// </summary>
public sealed class WorkspacePlaces : IGeoLocator, IDisposable
{
    public static readonly TimeSpan Every = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan Keep = TimeSpan.FromHours(24);
    private const int MaxKnown = 50_000;
    private const int MaxWaiting = 5_000;

    private readonly ILogAnalytics _logs;
    private readonly TimeProvider _clock;
    private readonly ILogger _logger;
    private readonly ConcurrentDictionary<string, (GeoLocation Place, DateTimeOffset At)> _known = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, byte> _waiting = new(StringComparer.Ordinal);
    private readonly Timer? _timer;
    private volatile string? _problem;
    private int _asking;

    public WorkspacePlaces(ILogAnalytics logs, TimeProvider clock, ILogger logger, bool background = true)
    {
        _logs = logs;
        _clock = clock;
        _logger = logger;
        if (background) _timer = new Timer(_ => _ = AskAsync(CancellationToken.None), null, TimeSpan.FromSeconds(5), Every);
    }

    public string? Attribution => _problem is { } why ? $"{PlaceQuery.Attribution} Not answering now: {why}." : PlaceQuery.Attribution;

    public GeoLocation Locate(string ip)
    {
        if (PlaceQuery.Normal(ip) is not { } address)
            return GeoLocation.Of(IPAddress.TryParse(ip, out var parsed) ? IpScope.Classify(parsed) : GeoLocation.Unknown);
        if (_known.TryGetValue(address, out var known) && _clock.GetUtcNow() - known.At < Keep) return known.Place;
        if (_waiting.Count < MaxWaiting) _waiting.TryAdd(address, 0);
        // What was known and is now old is still shown while the new answer is asked.
        return known.Place ?? GeoLocation.Of(GeoLocation.Public);
    }

    /// <summary>One round: asks the workspace for the places that are waiting. Never two at once. The number of addresses answered.</summary>
    public async Task<int> AskAsync(CancellationToken ct)
    {
        if (Interlocked.Exchange(ref _asking, 1) == 1) return 0;
        try
        {
            var batch = _waiting.Keys.Take(PlaceQuery.MaxBatch).ToList();
            if (PlaceQuery.For(batch) is not { } query) return 0;
            var places = PlaceQuery.Read(await _logs.QueryAsync(query, ct), batch);
            var now = _clock.GetUtcNow();
            // Full: the oldest tenth goes, so that a flood of invented addresses cannot stop new ones from having a place.
            if (_known.Count + places.Count > MaxKnown)
                foreach (var old in _known.OrderBy(k => k.Value.At).Take(MaxKnown / 10).Select(k => k.Key).ToList()) _known.TryRemove(old, out _);
            foreach (var (ip, place) in places)
            {
                if (_known.Count < MaxKnown) _known[ip] = (place, now);
                _waiting.TryRemove(ip, out _);
            }
            if (_problem is not null) _logger.LogInformation("Places: the workspace answers again");
            _problem = null;
            return places.Count;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            // Said once for each new reason, not every 30 seconds. The addresses wait: they are asked again at the next round.
            // Our own reasons are said as they are; any other failure by its kind only.
            var reason = ex is LogAnalyticsException or CloudAnswerException ? ex.Message : ex.GetType().Name;
            if (_problem != reason) _logger.LogWarning("Places: the workspace did not give the places ({Reason}): the addresses are shown without one", reason);
            _problem = reason;
            return 0;
        }
        finally { Interlocked.Exchange(ref _asking, 0); }
    }

    public void Dispose() => _timer?.Dispose();
}

/// <summary>The Azure-only mode with no workspace named: every address keeps its kind and has no place, and the reason is said.</summary>
public sealed class PlacesOff(string reason) : IGeoLocator
{
    public string? Attribution => $"No places: {reason}.";

    public GeoLocation Locate(string ip) => GeoLocation.Of(IPAddress.TryParse(ip, out var parsed) ? IpScope.Classify(parsed) : GeoLocation.Unknown);
}

/// <summary>
/// Where the server is on the map in the Azure-only mode: the Azure region the machine's own metadata service names
/// (an address local to the machine: nothing leaves it), looked up in <see cref="AzureRegions"/>. No region, or one the
/// table does not know: no marker. Asked at start and then every half hour, never while a page waits.
/// </summary>
public sealed class MetadataSiteLocation : ISiteLocation, IDisposable
{
    public static readonly Uri Address = new($"http://{OutsidePolicy.MetadataHost}/metadata/instance/compute/location?api-version=2021-02-01&format=text");
    private readonly HttpClient _http;
    private readonly ILogger _logger;
    private readonly Timer? _timer;
    private readonly CancellationTokenSource _stopped = new();
    private volatile SiteLocation _current = new();

    public MetadataSiteLocation(HttpClient http, ILogger logger, bool background = true)
    {
        _http = http;
        _logger = logger;
        if (background) _timer = new Timer(_ => _ = ResolveAsync(_stopped.Token), null, TimeSpan.FromSeconds(3), TimeSpan.FromMinutes(30));
    }

    public SiteLocation Current => _current;

    public async Task ResolveAsync(CancellationToken ct)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, Address);
            request.Headers.Add("Metadata", "true");
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(5));
            using var response = await _http.SendAsync(request, cts.Token);
            if (!response.IsSuccessStatusCode) return;
            var name = (await response.Content.ReadAsStringAsync(cts.Token)).Trim();
            if (AzureRegions.Find(name) is { } region) _current = new SiteLocation(region.Latitude, region.Longitude, region.City, region.Country);
            else _logger.LogInformation("Site: the machine's Azure region is not one the toolkit has a place for: no marker for the server on the map");
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or ObjectDisposedException)
        {
            _logger.LogDebug("Site: the machine's metadata did not answer ({Error})", ex.GetType().Name);
        }
    }

    // A question still in the air is dropped: the service does not wait for it to stop.
    public void Dispose()
    {
        _timer?.Dispose();
        _stopped.Cancel();
        _http.Dispose();
    }
}
