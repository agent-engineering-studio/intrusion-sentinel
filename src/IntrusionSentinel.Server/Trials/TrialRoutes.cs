using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using IntrusionSentinel.Core.Trials;
using IntrusionSentinel.Server.Authentication;
using IntrusionSentinel.Server.Page;

namespace IntrusionSentinel.Server.Trials;

/// <summary>
/// The permit for a trial from the lab (specification 010). Two routes are for the page of an administrator who signed in
/// with Microsoft Entra ID: which applications may be tested, and a permit for one of them. One is for the lab's console,
/// with an API key: whether a code holds now. None is an MCP tool: an AI agent cannot ask for a permit. A permit starts
/// nothing: the lab, on a person's own machine, sends the requests.
/// </summary>
public static class TrialRoutes
{
    private const int MaxBodyBytes = 4096;
    /// <summary>Checks of a code in a minute for one key: a code is not guessed, and Azure is not asked without end.</summary>
    public const int ChecksAMinute = 30;
    private static readonly TimeSpan AskAzureEvery = TimeSpan.FromMinutes(1);

    /// <summary>What the routes remember between requests: when Azure was last asked about a person, and the checks of a key.</summary>
    public sealed class Memory
    {
        public ConcurrentDictionary<string, DateTimeOffset> Asked { get; } = new(StringComparer.OrdinalIgnoreCase);
        public ConcurrentDictionary<string, Queue<DateTimeOffset>> Checks { get; } = new(StringComparer.Ordinal);
    }

    public static void AddTrials(this WebApplicationBuilder builder)
    {
        var options = builder.Configuration.GetSection(TrialOptions.SectionName).Get<TrialOptions>() ?? new TrialOptions();
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton<TrialPermitStore>();
        builder.Services.AddSingleton(new Memory());
    }

    public static void MapTrials(this WebApplication app)
    {
        var auth = app.MapGroup("/auth").AllowAnonymous();

        auth.MapGet("/trial-targets", async (HttpContext http, PagePeople people, TrialOptions options) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            if (await Administrator(http, people) is { } refusal) return refusal;
            return Results.Json(new { targets = options.Usable().Select(t => new { host = t.Host, production = t.Production, watch = t.Watch }) });
        });

        auth.MapPost("/trial-permits", async (HttpContext http, PagePeople people, TrialOptions options, TrialPermitStore store, TimeProvider clock) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            if (await Administrator(http, people) is { } refusal) return refusal;
            var person = (await people.PersonAsync(http))!;
            // Asked again from Azure now: a role taken away a minute ago gives no permit.
            var roles = http.RequestServices.GetService<IMachineRoles>();
            if (roles is null || person.Id is null || !await roles.IsAdministratorAsync(person.Id, fresh: true, http.RequestAborted))
                return Refuse(StatusCodes.Status403Forbidden, "a permit is for an administrator of this machine");
            if (await Read<TrialPermitRequest>(http) is not { } request) return Refuse(StatusCodes.Status400BadRequest, "not a request for a permit");

            var code = TrialPermits.NewCode();
            var (permit, error) = TrialPermits.Issue(request, code, person.Id, person.Name, options.Usable(), clock.GetUtcNow());
            if (permit is null) return Refuse(StatusCodes.Status400BadRequest, error!);
            // One live permit for an application: two labs would each send inside their own limit, and the application
            // would get both. Who needs another withdraws the live ones first.
            if (TrialPermits.Live(store.All(), permit.Host, clock.GetUtcNow()) is { } live)
                return Refuse(StatusCodes.Status409Conflict, $"a permit for this application is live until {live.ExpiresAt:HH:mm} UTC: withdraw it first");
            if (!store.Add(permit)) return Refuse(StatusCodes.Status503ServiceUnavailable, "the permit could not be written, so it was not given");
            // The server's own record of who asked to test what, and until when. Never the code.
            Log(http).LogWarning("TRIAL PERMIT given to {Name} ({Id}) for {Host} (production={Production}) until {Until:o}, from {Address}; authorisation kept at: {Kept}",
                permit.Name, permit.ObjectId, permit.Host, permit.Production, permit.ExpiresAt, people.Address(http), permit.AuthorisationKeptAt);
            return Results.Json(new { code, expiresAt = permit.ExpiresAt, host = permit.Host, production = permit.Production }, statusCode: StatusCodes.Status201Created);
        });

        // A code that was lost, or a trial to end from here: every live permit stops holding, and the lab's console
        // learns it at its next check, within a minute.
        auth.MapPost("/trial-permits/withdraw", async (HttpContext http, PagePeople people, TrialPermitStore store, TimeProvider clock) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            if (await Administrator(http, people) is { } refusal) return refusal;
            if (await Read<Dictionary<string, JsonElement>>(http) is null) return Refuse(StatusCodes.Status400BadRequest, "not a request of the page");
            var person = (await people.PersonAsync(http))!;
            var withdrawn = store.WithdrawAll(clock.GetUtcNow());
            Log(http).LogWarning("TRIAL PERMITS withdrawn by {Name} ({Id}) from {Address}: {Count}", person.Name, person.Id, people.Address(http), withdrawn);
            return Results.Json(new { withdrawn });
        });

        app.MapPost("/api/trial-permits/check", async (HttpContext http, TrialOptions options, TrialPermitStore store, Memory memory, TimeProvider clock) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            var now = clock.GetUtcNow();
            var key = http.User.FindFirst(KeyClaims.AgentId)?.Value ?? "key";
            if (!Allowed(memory, key, now)) return Results.StatusCode(StatusCodes.Status429TooManyRequests);
            var asked = await Read<CheckRequest>(http);
            if (TrialPermits.ByCode(store.All(), asked?.Code) is not { } permit) return No(TrialPermits.Unknown);

            var roles = http.RequestServices.GetService<IMachineRoles>();
            var administrator = false;
            if (roles is not null)
            {
                // Azure is asked again at most once a minute for a person; in between, its last answer counts.
                var fresh = !memory.Asked.TryGetValue(permit.ObjectId, out var last) || now - last >= AskAzureEvery;
                if (fresh) memory.Asked[permit.ObjectId] = now;
                administrator = await roles.IsAdministratorAsync(permit.ObjectId, fresh, http.RequestAborted);
            }
            var targets = options.Usable();
            if (TrialPermits.WhyNot(permit, targets, administrator, now) is { } reason) return No(reason);

            var from = Address(http);
            store.Checked(permit.Id, now, from);
            return Results.Json(new
            {
                holds = true, @operator = permit.Name, host = permit.Host, production = permit.Production, watch = permit.Watch,
                expiresAt = permit.ExpiresAt, seenFrom = from,
                // Said to the operator before a trial on staging: its watch is also production's, and its messages go to the same people.
                watchAlsoReadsProduction = !permit.Production && targets.Any(t => t.Production && t.Watch == permit.Watch),
            });
        }).RequireAuthorization(KeyPolicies.Query);
    }

    private sealed record CheckRequest(string? Code);

    private static IResult No(string reason) => Results.Json(new { holds = false, reason });

    private static IResult Refuse(int status, string error) => Results.Json(new { error }, statusCode: status);

    /// <summary>Null for an administrator of the page who signed in with Entra; otherwise the refusal, as <c>/auth/admin</c>
    /// gives it. The password sign-in never passes: there "administrator" is a kind of account, not the role in Azure.</summary>
    private static async Task<IResult?> Administrator(HttpContext http, PagePeople people)
    {
        if (!people.FromPage(http)) return Results.NotFound();
        return await people.PersonAsync(http) switch
        {
            null => Results.StatusCode(StatusCodes.Status401Unauthorized),
            { Admin: false } => Results.StatusCode(StatusCodes.Status403Forbidden),
            { Method: not PageOptions.EntraId } or { Id: null } => Refuse(StatusCodes.Status403Forbidden, "a permit needs the sign-in with Microsoft Entra ID"),
            _ => null,
        };
    }

    private static bool Allowed(Memory memory, string key, DateTimeOffset now)
    {
        var times = memory.Checks.GetOrAdd(key, _ => new Queue<DateTimeOffset>());
        lock (times)
        {
            while (times.Count > 0 && now - times.Peek() >= TimeSpan.FromMinutes(1)) times.Dequeue();
            if (times.Count >= ChecksAMinute) return false;
            times.Enqueue(now);
            return true;
        }
    }

    /// <summary>The address a check came from: the one the host's own nginx saw, when the request comes from it.</summary>
    private static string Address(HttpContext http)
    {
        var remote = http.Connection.RemoteIpAddress;
        if ((remote is null || IPAddress.IsLoopback(remote)) && http.Request.Headers.TryGetValue(PagePeople.RealAddressHeader, out var real) &&
            IPAddress.TryParse(real.ToString(), out var parsed))
            return parsed.ToString();
        return remote?.ToString() ?? "unknown";
    }

    // A JSON object, read up to its limit and no further. Null: larger, not JSON, or not sent as JSON (a form of another
    // site cannot send JSON with the person's session).
    private static async Task<T?> Read<T>(HttpContext http) where T : class
    {
        if (http.Request.ContentType is not { } type || !type.StartsWith("application/json", StringComparison.OrdinalIgnoreCase)) return null;
        if (http.Request.ContentLength is > MaxBodyBytes) return null;
        var buffer = new byte[MaxBodyBytes + 1];
        var read = 0;
        while (read < buffer.Length)
        {
            var n = await http.Request.Body.ReadAsync(buffer.AsMemory(read), http.RequestAborted);
            if (n == 0) break;
            read += n;
        }
        if (read > MaxBodyBytes) return null;
        try { return JsonSerializer.Deserialize<T>(buffer.AsSpan(0, read), new JsonSerializerOptions(JsonSerializerDefaults.Web)); }
        catch (JsonException) { return null; }
    }

    private static ILogger Log(HttpContext http) => http.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("Trials");
}
