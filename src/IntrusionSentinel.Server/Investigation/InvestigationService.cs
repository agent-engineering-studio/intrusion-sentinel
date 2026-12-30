using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using IntrusionSentinel.Core.Geo;
using IntrusionSentinel.Core.Investigation;
using IntrusionSentinel.Core.Queries;

namespace IntrusionSentinel.Server.Investigation;

/// <summary>
/// Settings of the investigations (<c>Investigation:*</c>, from the .env through site.env: INVESTIGATION_*). Only public
/// sources, read passively: the attacker's address is never scanned or contacted. The reputation services are off
/// until their key is set: each one receives the address being investigated, and only when a person or an agent asks
/// for the dossier of that address, never for the background noise in bulk.
/// </summary>
public sealed class InvestigationOptions
{
    public const string SectionName = "Investigation";

    /// <summary>Ask the internet registry (RDAP) who owns the network and where abuse goes. Sends the address to rdap.org and the registry.</summary>
    public bool Rdap { get; set; } = true;

    public string RdapUrl { get; set; } = "https://rdap.org/ip/";

    /// <summary>Look up the address's name (PTR). The query may reach a DNS server of the attacker's network.</summary>
    public bool ReverseDns { get; set; } = true;

    /// <summary>CrowdSec CTI key (free tier: https://app.crowdsec.net/settings/cti-api-keys).</summary>
    public string? CrowdsecCtiKey { get; set; }

    /// <summary>AbuseIPDB key (free tier: https://www.abuseipdb.com/account/api).</summary>
    public string? AbuseIpDbKey { get; set; }

    /// <summary>GreyNoise community key (free: https://viz.greynoise.io/account).</summary>
    public string? GreyNoiseKey { get; set; }

    /// <summary>In the Azure-only mode the name is not looked up, unless a person turns this on: the question goes to the
    /// machine's resolver, which then asks name servers that the owner of the address runs.</summary>
    public bool ReverseDnsInAzureOnly { get; set; }

    public int TimeoutSeconds { get; set; } = 6;

    /// <summary>How long an outside answer is reused for the same address.</summary>
    public int CacheHours { get; set; } = 12;

    public bool AnyReputation => !string.IsNullOrWhiteSpace(CrowdsecCtiKey) || !string.IsNullOrWhiteSpace(AbuseIpDbKey) || !string.IsNullOrWhiteSpace(GreyNoiseKey);
}

/// <summary>Builds the dossier of an address: the logs (<see cref="IntrusionQueries"/>) plus the outside sources, in parallel, cached.</summary>
public sealed class InvestigationService(InvestigationOptions options, HttpClient http, TimeProvider clock, ILogger<InvestigationService> logger,
    Perimeter.PerimeterOptions? perimeter = null, Perimeter.IMicrosoftIntelligence? microsoft = null)
{
    private bool AzureOnly => perimeter?.AzureOnly == true;

    private readonly ConcurrentDictionary<string, (DateTimeOffset At, object? Value)> _cache = new();

    /// <summary>Own client, no logging handlers: the reputation keys travel in headers and must never reach a log.</summary>
    public static HttpClient CreateClient(Perimeter.PerimeterOptions? perimeter = null)
    {
        // In the Azure-only mode a host that is not Microsoft's is refused here, whoever asks, and no redirect is followed.
        var client = new HttpClient(Perimeter.PerimeterHandler.Over(perimeter ?? new Perimeter.PerimeterOptions(), redirects: true));
        client.DefaultRequestHeaders.UserAgent.ParseAdd("intrusion-sentinel");
        return client;
    }

    public async Task<InvestigationResult> InvestigateAsync(IntrusionQueries queries, DateTimeOffset now, Period period, string ip, bool outside,
        CancellationToken ct)
    {
        var detail = queries.IpDetail(now, period, ip);
        var location = detail.Report?.Location ?? queries.Locate(ip);
        var actor = queries.ActorOf(now, period, ip);
        var notes = new List<string>();

        string? rdns = null;
        RegistryInfo? registry = null;
        var reputation = new List<ReputationEntry>();
        var lab = IpScope.IsDocumentation(ip);
        if (detail.Trusted || location.Scope != GeoLocation.Public)
            notes.Add("outside: not asked (a trusted or non-public address)");
        else if (lab)
        {
            // The lab's attackers are documentation addresses (RFC 5737): no registry knows them. An invented registry
            // (example.net, RFC 2606) lets the lab show the whole dossier, abuse report included.
            notes.Add("outside: not asked (a documentation address of the lab: invented registry)");
            registry = new RegistryInfo(location.Network, $"EXAMPLE-NET-AS{location.Asn}", null, location.CountryCode, location.AsOrganization,
                ["abuse@example.net"], "lab (invented)");
        }
        else if (!outside)
            notes.Add("outside: not asked (outside=false)");
        else if (AzureOnly)
        {
            // Nothing leaves Microsoft's services: no public registry and no reputation service, even with their keys set.
            // The registration and the reputation come from Microsoft's own intelligence, when the machine's identity may
            // read it; when it may not, the notes say what is missing and nothing else is asked in its place.
            if (options.ReverseDns && options.ReverseDnsInAzureOnly) rdns = await Cached($"rdns:{ip}", () => ReverseDnsAsync(ip, ct));
            else notes.Add($"reverse DNS: off ({Core.Perimeter.OutsidePolicy.Mode}: the lookup would reach name servers of the address's own network; Investigation:ReverseDnsInAzureOnly turns it on)");
            if (microsoft is null)
                notes.Add($"registry and reputation: off ({Core.Perimeter.OutsidePolicy.Mode}, and Microsoft's intelligence is not set up on this server)");
            else if (await CachedAnswer($"microsoft:{ip}", () => microsoft.AskAsync(ip, ct)) is { } answer)
            {
                registry = answer.Registry;
                if (answer.Reputation is { } entry) reputation.Add(entry);
                notes.AddRange(answer.Notes);
            }
            notes.Add($"outside: only Microsoft's services were asked ({Core.Perimeter.OutsidePolicy.Mode}: RDAP and the reputation services are off, their keys ignored)");
        }
        else
        {
            var rdnsTask = options.ReverseDns ? Cached($"rdns:{ip}", () => ReverseDnsAsync(ip, ct)) : Task.FromResult<string?>(null);
            var rdapTask = options.Rdap ? Cached($"rdap:{ip}", () => RdapAsync(ip, ct)) : Task.FromResult<RegistryInfo?>(null);
            var repTasks = new List<Task<ReputationEntry?>>();
            if (!string.IsNullOrWhiteSpace(options.CrowdsecCtiKey))
                repTasks.Add(Cached($"cti:{ip}", () => Reputation("crowdsec-cti", $"https://cti.api.crowdsec.net/v2/smoke/{ip}",
                    r => r.Headers.Add("x-api-key", options.CrowdsecCtiKey), (j, a) => OutsideAnswers.CrowdsecCti(j, a), ip, $"https://app.crowdsec.net/cti/{ip}", ct)));
            if (!string.IsNullOrWhiteSpace(options.AbuseIpDbKey))
                repTasks.Add(Cached($"abuseipdb:{ip}", () => Reputation("abuseipdb", $"https://api.abuseipdb.com/api/v2/check?ipAddress={Uri.EscapeDataString(ip)}&maxAgeInDays=90",
                    r => r.Headers.Add("Key", options.AbuseIpDbKey), (j, a) => OutsideAnswers.AbuseIpDb(j, a), ip, $"https://www.abuseipdb.com/check/{ip}", ct)));
            if (!string.IsNullOrWhiteSpace(options.GreyNoiseKey))
                repTasks.Add(Cached($"greynoise:{ip}", () => Reputation("greynoise", $"https://api.greynoise.io/v3/community/{Uri.EscapeDataString(ip)}",
                    r => r.Headers.Add("key", options.GreyNoiseKey), (j, a) => OutsideAnswers.GreyNoise(j, a), ip, $"https://viz.greynoise.io/ip/{ip}", ct)));

            rdns = await rdnsTask;
            registry = await rdapTask;
            foreach (var t in repTasks) if (await t is { } entry) reputation.Add(entry);
            if (!options.Rdap) notes.Add("registry: off (INVESTIGATION_RDAP=off)");
            else if (registry is null) notes.Add("registry: no answer from RDAP");
            if (!options.AnyReputation) notes.Add("reputation: no service configured (INVESTIGATION_CROWDSEC_CTI_KEY, INVESTIGATION_ABUSEIPDB_KEY, INVESTIGATION_GREYNOISE_KEY)");
        }

        return InvestigationBuilder.Build(detail, ip, location, actor, rdns, registry, reputation, notes, now);
    }

    // Microsoft's answer for an address, remembered for as long as it says.
    private async Task<Perimeter.MicrosoftAnswer?> CachedAnswer(string key, Func<Task<Perimeter.MicrosoftAnswer>> fetch)
    {
        var now = clock.GetUtcNow();
        if (_cache.TryGetValue(key, out var hit) && now - hit.At < TimeSpan.FromHours(Math.Max(options.CacheHours, 0)))
            return (Perimeter.MicrosoftAnswer?)hit.Value;
        var value = await fetch();
        // Kept as long as the answer says: a whole one or "Microsoft has no record" for the usual time, a refusal for a
        // few minutes (the permission may be given meanwhile, but every dossier must not ask Graph twice), no answer not at all.
        var whole = TimeSpan.FromHours(Math.Max(options.CacheHours, 0));
        var keep = value.KeepFor ?? whole;
        if (keep > TimeSpan.Zero) _cache[key] = (now - (whole > keep ? whole - keep : TimeSpan.Zero), value);
        if (_cache.Count > 5000) foreach (var old in _cache.Where(c => now - c.Value.At > whole).Select(c => c.Key).ToList()) _cache.TryRemove(old, out _);
        return value;
    }

    private async Task<T?> Cached<T>(string key, Func<Task<T?>> fetch)
    {
        var now = clock.GetUtcNow();
        if (_cache.TryGetValue(key, out var hit) && now - hit.At < TimeSpan.FromHours(Math.Max(options.CacheHours, 0)))
            return (T?)hit.Value;
        var value = await fetch();
        // An error is not kept: the next request asks again.
        if (value is not ReputationEntry { Verdict: ReputationVerdicts.Error }) _cache[key] = (now, value);
        if (_cache.Count > 5000) foreach (var old in _cache.Where(c => now - c.Value.At > TimeSpan.FromHours(options.CacheHours)).Select(c => c.Key).ToList()) _cache.TryRemove(old, out _);
        return value;
    }

    private CancellationTokenSource Timeout(CancellationToken ct)
    {
        var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(options.TimeoutSeconds, 1, 30)));
        return cts;
    }

    private async Task<string?> ReverseDnsAsync(string ip, CancellationToken ct)
    {
        using var cts = Timeout(ct);
        try
        {
            var entry = await Dns.GetHostEntryAsync(ip, cts.Token);
            return entry.HostName is { Length: > 0 } name && name != ip ? OutsideAnswers.Clean(name) : null;
        }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or OperationCanceledException or ArgumentException)
        {
            // The caller went away: not an answer. Kept, it would say "no name" for hours.
            if (ex is OperationCanceledException && ct.IsCancellationRequested) throw;
            return null;
        }
    }

    private async Task<RegistryInfo?> RdapAsync(string ip, CancellationToken ct)
    {
        using var cts = Timeout(ct);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, options.RdapUrl + Uri.EscapeDataString(ip));
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/rdap+json"));
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            using var response = await http.SendAsync(request, cts.Token);
            if (!response.IsSuccessStatusCode) return null;
            using var doc = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(cts.Token), default, cts.Token);
            var source = response.RequestMessage?.RequestUri is { } u ? $"RDAP {u.Host}" : "RDAP";
            return OutsideAnswers.Rdap(doc.RootElement, source);
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or JsonException)
        {
            // The caller went away: not an answer. Kept, it would say "no abuse desk" for hours.
            if (ex is OperationCanceledException && ct.IsCancellationRequested) throw;
            logger.LogInformation("RDAP lookup failed: {Error}", ex.GetType().Name);
            return null;
        }
    }

    private async Task<ReputationEntry?> Reputation(string provider, string url, Action<HttpRequestMessage> auth, Func<JsonElement, string, ReputationEntry> read,
        string ip, string link, CancellationToken ct)
    {
        using var cts = Timeout(ct);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            auth(request);
            using var response = await http.SendAsync(request, cts.Token);
            if (response.StatusCode == HttpStatusCode.NotFound) return new(provider, ReputationVerdicts.Unknown, null, "never seen", [], null, link);
            if (!response.IsSuccessStatusCode)
                return new(provider, ReputationVerdicts.Error, null, $"HTTP {(int)response.StatusCode}", [], null, link);
            using var doc = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(cts.Token), default, cts.Token);
            return read(doc.RootElement, ip);
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or JsonException)
        {
            // The type only: the message of an HTTP error can hold the URL.
            logger.LogInformation("Reputation {Provider} failed: {Error}", provider, ex.GetType().Name);
            return new(provider, ReputationVerdicts.Error, null, ex is OperationCanceledException ? "timeout" : "no answer", [], null, link);
        }
    }
}
