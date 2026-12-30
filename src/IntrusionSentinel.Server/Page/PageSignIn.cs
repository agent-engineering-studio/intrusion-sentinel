using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using IntrusionSentinel.Core.Page;
using IntrusionSentinel.Server.Authentication;

namespace IntrusionSentinel.Server.Page;

/// <summary>A person who signed in to the page: who, how, and whether they also see the administrator's part.</summary>
public sealed record PagePerson(string Name, string Method, string? Id, bool Admin);

/// <summary>What <c>/auth/login</c> takes.</summary>
public sealed record PageLoginRequest(string? Name, string? Password);

/// <summary>
/// Who is behind a request of the page. The package's nginx adds the page's own key to what a browser asks: a request
/// with that key needs a person who signed in. What the person is, is looked up at every request and never kept in the
/// session: an account that is removed, a password that is changed or a role that is taken away counts at once.
/// </summary>
public sealed partial class PagePeople(PageOptions options, PageAccountsFile accounts, IMachineRoles? roles)
{
    private const string PersonItem = "xrc-page-person";
    internal const string RealAddressHeader = "X-Real-IP";

    [GeneratedRegex(@"^[A-Za-z0-9._@+-]{1,120}$")]
    private static partial Regex ShownNameRegex();

    public PageOptions Options => options;

    /// <summary>Whether the request carries the page's key: it comes from a browser, through the package's nginx.</summary>
    public bool FromPage(HttpContext http) =>
        http.User.Identity?.IsAuthenticated == true &&
        string.Equals(http.User.FindFirst(KeyClaims.AgentId)?.Value, options.KeyId, StringComparison.Ordinal);

    /// <summary>The person of this request's session, or null: no session, one made with the other way to sign in, an
    /// account that is gone or whose password changed since.</summary>
    public async Task<PagePerson?> PersonAsync(HttpContext http)
    {
        if (http.Items.TryGetValue(PersonItem, out var kept)) return kept as PagePerson;
        var person = await FindAsync(http);
        http.Items[PersonItem] = person;
        return person;
    }

    private async Task<PagePerson?> FindAsync(HttpContext http)
    {
        var session = await http.AuthenticateAsync(PageSignIn.CookieScheme);
        if (!session.Succeeded || session.Principal is not { } principal) return null;
        var name = principal.FindFirst(PageSignIn.NameClaim)?.Value;
        if (name is null || principal.FindFirst(PageSignIn.MethodClaim)?.Value != options.Method) return null;

        if (!options.IsEntra)
        {
            if (PageAccounts.Find(accounts.Read(), name) is not { } account) return null;
            if (principal.FindFirst(PageSignIn.StampClaim)?.Value != Stamp(account)) return null;
            return new PagePerson(account.Name, PageOptions.Password, null, account.Admin);
        }
        var id = principal.FindFirst(PageSignIn.IdClaim)?.Value;
        if (id is null || roles is null) return null;
        return new PagePerson(name, PageOptions.EntraId, id, await roles.IsAdministratorAsync(id, fresh: false, http.RequestAborted));
    }

    /// <summary>The browser's address: the one nginx saw, when the request comes through it.</summary>
    public string Address(HttpContext http)
    {
        if (FromPage(http) && http.Request.Headers.TryGetValue(RealAddressHeader, out var real) && IPAddress.TryParse(real.ToString(), out var parsed))
            return parsed.ToString();
        return http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    }

    /// <summary>Changes with the password: a session made before a password was changed stops being one.</summary>
    public static string Stamp(PageAccount account) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(account.Hash)))[..16];

    /// <summary>A name from Microsoft's sign-in, shown and logged only when it is plain; otherwise the account's id.</summary>
    public static string ShownName(string? name, string id) => name is not null && ShownNameRegex().IsMatch(name) ? name : id;
}

/// <summary>
/// The page's sign-in: the session, the routes under <c>/auth</c>, and the gate that every request of the page passes.
/// Nobody sees anything before signing in; who signs in sees the map; an administrator also sees the rest. The keys of
/// the AI agents and of the REST API are not part of this: a request with one of them never meets the gate.
/// </summary>
public static class PageSignIn
{
    public const string CookieScheme = "Page";
    public const string EntraScheme = "Entra";
    public const string CookieName = "__Host-xrc-page";
    public const string PlainCookieName = "xrc-page";
    public const string NameClaim = "page_name";
    public const string MethodClaim = "page_method";
    public const string IdClaim = "page_id";
    public const string StampClaim = "page_stamp";
    private const string PublicViewItem = "xrc-page-public-view";
    private const int MaxLoginBytes = 4096;

    /// <summary>What the map reads. A viewer gets these and nothing else, always in the public view.</summary>
    private static readonly string[] MapRoutes = ["/api/summary", "/api/banned", "/api/site", "/api/azure-places"];

    public static void AddPageSignIn(this WebApplicationBuilder builder, PageOptions options, AuthenticationBuilder authentication)
    {
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(sp => new PageAccountsFile(options.AccountsFile, sp.GetRequiredService<ILogger<PageAccountsFile>>()));
        builder.Services.AddSingleton(new SignInThrottle());
        builder.Services.AddSingleton(sp => new PagePeople(options, sp.GetRequiredService<PageAccountsFile>(), sp.GetService<IMachineRoles>()));
        // The keys that protect the session live in memory: a restart of the service ends every session, and nothing
        // about a session is written to disk.
        builder.Services.AddSingleton<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>(new Microsoft.AspNetCore.DataProtection.EphemeralDataProtectionProvider());

        authentication.AddCookie(CookieScheme, o =>
        {
            // "__Host-": the browser keeps it only from HTTPS, for this host alone, for every path.
            o.Cookie.Name = options.PlainHttp ? PlainCookieName : CookieName;
            o.Cookie.HttpOnly = true;
            o.Cookie.SecurePolicy = options.PlainHttp ? CookieSecurePolicy.None : CookieSecurePolicy.Always;
            o.Cookie.SameSite = SameSiteMode.Lax;
            o.Cookie.Path = "/";
            o.ExpireTimeSpan = options.Session;
            o.SlidingExpiration = false;
            o.Events.OnRedirectToLogin = ctx => { ctx.Response.StatusCode = StatusCodes.Status401Unauthorized; return Task.CompletedTask; };
            o.Events.OnRedirectToAccessDenied = ctx => { ctx.Response.StatusCode = StatusCodes.Status403Forbidden; return Task.CompletedTask; };
        });

        if (!options.IsEntra) return;
        var entra = options.Entra;
        builder.Services.AddSingleton<IMachineRoles>(sp => new MachineRoles(entra, MachineRoles.CreateHttp(), MachineRoles.IdentityToken(entra),
            sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<ILogger<MachineRoles>>()));
        authentication.AddOpenIdConnect(EntraScheme, o =>
        {
            // Only "who is this": an ID token signed by Microsoft, sent back in a form. No code to exchange, so no secret
            // on the machine; no access token is asked for or received.
            o.Authority = entra.Authority;
            o.ClientId = entra.ClientId;
            o.ResponseType = "id_token";
            o.ResponseMode = "form_post";
            o.CallbackPath = PageEntraOptions.CallbackPath;
            o.SignInScheme = CookieScheme;
            o.SaveTokens = false;
            o.GetClaimsFromUserInfoEndpoint = false;
            o.MapInboundClaims = false;
            o.UseTokenLifetime = false;
            o.Prompt = "select_account";
            o.Scope.Clear();
            o.Scope.Add("openid");
            o.Scope.Add("profile");
            o.TokenValidationParameters.ValidateIssuer = true;
            o.TokenValidationParameters.ValidIssuer = entra.Authority;
            o.TokenValidationParameters.ValidAudience = entra.ClientId;
            o.Events.OnRedirectToIdentityProvider = ctx =>
            {
                // The address registered in Entra ID, never one built from what the browser sent.
                ctx.ProtocolMessage.RedirectUri = entra.RedirectUri;
                return Task.CompletedTask;
            };
            o.Events.OnMessageReceived = async ctx =>
            {
                // An answer is taken only through the page's own site. This runs before the server has looked at the key,
                // so the key is looked at here; anything else is left to the routes, which have none for it.
                var key = await ctx.HttpContext.AuthenticateAsync(ApiKeyAuthenticationHandler.SchemeName);
                if (!key.Succeeded || key.Principal?.FindFirst(KeyClaims.AgentId)?.Value != options.KeyId) ctx.SkipHandler();
            };
            o.Events.OnTokenValidated = ctx =>
            {
                var token = ctx.Principal;
                var tenant = token?.FindFirst("tid")?.Value;
                var id = token?.FindFirst("oid")?.Value;
                if (!string.Equals(tenant, entra.TenantId, StringComparison.OrdinalIgnoreCase) || !MachineRole.IsGuid(id))
                {
                    ctx.Fail("the account is not of the organisation that owns this page");
                    return Task.CompletedTask;
                }
                var name = PagePeople.ShownName(token!.FindFirst("preferred_username")?.Value, id!);
                ctx.Principal = Principal(name, PageOptions.EntraId, id, null);
                return Task.CompletedTask;
            };
            o.Events.OnTicketReceived = async ctx =>
            {
                // Back to the page itself, whatever the request said.
                ctx.ReturnUri = "/";
                ctx.Properties!.IsPersistent = false;
                var people = ctx.HttpContext.RequestServices.GetRequiredService<PagePeople>();
                var roles = ctx.HttpContext.RequestServices.GetRequiredService<IMachineRoles>();
                var id = ctx.Principal!.FindFirst(IdClaim)!.Value;
                var admin = await roles.IsAdministratorAsync(id, fresh: true, ctx.HttpContext.RequestAborted);
                Log(ctx.HttpContext).LogInformation("Page: {Account} signed in as {Kind} (Microsoft Entra ID) from {Address}",
                    ctx.Principal.FindFirst(NameClaim)!.Value, admin ? "administrator" : "viewer", people.Address(ctx.HttpContext));
            };
            o.Events.OnRemoteFailure = ctx =>
            {
                var people = ctx.HttpContext.RequestServices.GetRequiredService<PagePeople>();
                // The kind of failure, never the answer itself: it can hold a token.
                Log(ctx.HttpContext).LogWarning("Page: a sign-in with Microsoft Entra ID from {Address} was refused: {Reason}",
                    people.Address(ctx.HttpContext), Why(ctx.Failure));
                ctx.Response.Redirect("/?signin=refused");
                ctx.HandleResponse();
                return Task.CompletedTask;
            };
        });
    }

    /// <summary>
    /// The gate, after the key is known and before any route runs. A request with the page's key is a person's: without a
    /// session it is refused, a viewer gets only the map's routes, an administrator every GET. Refused here, a route never
    /// starts: a viewer learns nothing from an error, a count or a timing of the administrator's part.
    /// </summary>
    public static void UsePageGate(this WebApplication app)
    {
        var people = app.Services.GetRequiredService<PagePeople>();
        app.Use(async (http, next) =>
        {
            var path = http.Request.Path;
            if (!people.FromPage(http) || path.StartsWithSegments("/auth") || path.StartsWithSegments("/livez") || path.StartsWithSegments("/healthz"))
            {
                await next(http);
                return;
            }
            http.Response.Headers.CacheControl = "no-store";
            if (await people.PersonAsync(http) is not { } person)
            {
                await Refuse(http, StatusCodes.Status401Unauthorized, "sign in to see this page");
                return;
            }
            var reads = HttpMethods.IsGet(http.Request.Method) || HttpMethods.IsHead(http.Request.Method);
            var map = IsMapRoute(path);
            var own = map || path.Equals("/brand", StringComparison.OrdinalIgnoreCase) || path.Equals("/logo", StringComparison.OrdinalIgnoreCase);
            if (!reads || (!own && !path.StartsWithSegments("/api")))
            {
                await Refuse(http, StatusCodes.Status403Forbidden, "the page only reads, and only its own data");
                return;
            }
            if (!own && !person.Admin)
            {
                await Refuse(http, StatusCodes.Status403Forbidden, "this part is for administrators: you are signed in as a viewer");
                return;
            }
            if (map) http.Items[PublicViewItem] = true;
            await next(http);
        });
    }

    /// <summary>Whether the map's routes answer in the public view: for every person of the page, and for a proxy that says so.</summary>
    public static bool PublicView(HttpContext http) =>
        http.Items.ContainsKey(PublicViewItem) || http.Request.Headers.ContainsKey(RestApi.PublicViewHeader);

    public static void MapPageSignIn(this WebApplication app)
    {
        var auth = app.MapGroup("/auth").AllowAnonymous();

        // What the page asks first: how to sign in here, and who the browser's session is. "none": the request did not
        // come through the package's nginx, and the page asks for a key as it always did.
        auth.MapGet("/me", async (HttpContext http, PagePeople people) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            if (!people.FromPage(http)) return Results.Json(new { signIn = "none" });
            var person = await people.PersonAsync(http);
            return Results.Json(new { signIn = people.Options.Method, signedIn = person is not null, name = person?.Name, admin = person?.Admin ?? false });
        });

        auth.MapPost("/login", async (HttpContext http, PagePeople people, PageAccountsFile accounts, SignInThrottle throttle, TimeProvider clock) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            if (!people.FromPage(http)) return Results.NotFound();
            // Only what the page itself sends: JSON, which a form on another site cannot send, and no larger than a name
            // and a password.
            if (!http.Request.HasJsonContentType()) return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
            if (await ReadLogin(http) is not { } body) return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
            // One way in for each server: with the Entra sign-in on, a user name and a password are not even looked at.
            if (people.Options.IsEntra) return Results.Json(new { error = "this page signs in with Microsoft Entra ID" }, statusCode: StatusCodes.Status400BadRequest);

            var address = people.Address(http);
            var log = Log(http);
            var now = clock.GetUtcNow();
            var typed = body.Name?.Trim() ?? "";
            // What was typed is text from outside: logged only when it is a name the file could hold.
            var name = PageAccounts.IsName(typed) ? typed : "(not a name)";
            // Counted now, in the same step that checks the wait: guesses sent all at once are looked at one by one.
            var wait = throttle.Begin(name, address, now);
            if (wait > TimeSpan.Zero)
            {
                log.LogWarning("Page: sign-in refused for {Account} from {Address}: too many wrong passwords, wait {Seconds}s", name, address, (int)wait.TotalSeconds);
                http.Response.Headers.RetryAfter = ((int)Math.Ceiling(wait.TotalSeconds)).ToString(System.Globalization.CultureInfo.InvariantCulture);
                return Results.Json(new { error = "too many wrong passwords: wait and try again", waitSeconds = (int)Math.Ceiling(wait.TotalSeconds) },
                    statusCode: StatusCodes.Status429TooManyRequests);
            }

            var account = PageAccounts.IsName(typed) ? PageAccounts.Find(accounts.Read(), typed) : null;
            var right = PageAccounts.Verify(body.Password ?? "", account?.Hash ?? PageAccounts.Nobody) && account is not null;
            if (!right)
            {
                log.LogWarning("Page: sign-in refused for {Account} from {Address}: wrong name or password", name, address);
                return Results.Json(new { error = "wrong name or password" }, statusCode: StatusCodes.Status401Unauthorized);
            }
            throttle.Succeeded(name, address);
            await http.SignInAsync(CookieScheme, Principal(account!.Name, PageOptions.Password, null, PagePeople.Stamp(account)),
                new AuthenticationProperties { IsPersistent = false });
            log.LogInformation("Page: {Account} signed in as {Kind} (password) from {Address}", account.Name, account.Admin ? "administrator" : "viewer", address);
            if (PageAccounts.IsOld(account.Hash))
                log.LogWarning("Page: the password of {Account} is kept in the old form of before the upgrade: set it again with sudo xrc-page password {Account}", account.Name, account.Name);
            return Results.Json(new { signedIn = true, name = account.Name, admin = account.Admin });
        });

        // Ends the session in this browser. With the Entra sign-in the page then goes to Microsoft's own sign-out, so the
        // next person at this browser is not let in as the one before.
        auth.MapPost("/logout", async (HttpContext http, PagePeople people) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            if (!people.FromPage(http)) return Results.NotFound();
            // Only the page's own request (JSON, which a form on another site cannot send): nobody else signs a person out.
            if (!http.Request.HasJsonContentType()) return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
            var person = await people.PersonAsync(http);
            await http.SignOutAsync(CookieScheme);
            if (person is not null) Log(http).LogInformation("Page: {Account} signed out", person.Name);
            var entra = people.Options.Entra;
            return Results.Json(new
            {
                signedIn = false,
                next = people.Options.IsEntra
                    ? $"https://login.microsoftonline.com/{entra.TenantId.ToLowerInvariant()}/oauth2/v2.0/logout?post_logout_redirect_uri={Uri.EscapeDataString(entra.Origin + "/")}"
                    : null,
            });
        });

        // For a proxy that guards something of its own with the page's administrators (nginx's auth_request): only yes or
        // no, never a name.
        auth.MapGet("/admin", async (HttpContext http, PagePeople people) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            if (!people.FromPage(http)) return Results.NotFound();
            return await people.PersonAsync(http) switch
            {
                null => Results.StatusCode(StatusCodes.Status401Unauthorized),
                { Admin: false } => Results.StatusCode(StatusCodes.Status403Forbidden),
                _ => Results.NoContent(),
            };
        });

        auth.MapGet("/entra", (HttpContext http, PagePeople people) =>
            people.FromPage(http) && people.Options.IsEntra
                ? Results.Challenge(new AuthenticationProperties { RedirectUri = "/" }, [EntraScheme])
                : Results.NotFound());
    }

    // The body, read up to its limit and no further. Null: larger than the limit. Not JSON, or not an object: no name and
    // no password, which is a wrong sign-in like any other.
    private static async Task<PageLoginRequest?> ReadLogin(HttpContext http)
    {
        var buffer = new byte[MaxLoginBytes + 1];
        var read = 0;
        while (read < buffer.Length)
        {
            var n = await http.Request.Body.ReadAsync(buffer.AsMemory(read), http.RequestAborted);
            if (n == 0) break;
            read += n;
        }
        if (read > MaxLoginBytes) return null;
        try
        {
            return System.Text.Json.JsonSerializer.Deserialize<PageLoginRequest>(buffer.AsSpan(0, read), System.Text.Json.JsonSerializerOptions.Web)
                   ?? new PageLoginRequest(null, null);
        }
        catch (System.Text.Json.JsonException) { return new PageLoginRequest(null, null); }
    }

    private static ClaimsPrincipal Principal(string name, string method, string? id, string? stamp)
    {
        var claims = new List<Claim> { new(NameClaim, name), new(MethodClaim, method) };
        if (id is not null) claims.Add(new Claim(IdClaim, id));
        if (stamp is not null) claims.Add(new Claim(StampClaim, stamp));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, CookieScheme));
    }

    private static bool IsMapRoute(PathString path)
    {
        var value = (path.Value ?? "").TrimEnd('/');
        return MapRoutes.Any(r => string.Equals(r, value, StringComparison.OrdinalIgnoreCase));
    }

    private static Task Refuse(HttpContext http, int status, string error)
    {
        http.Response.StatusCode = status;
        return http.Response.WriteAsJsonAsync(new { error, signIn = http.RequestServices.GetRequiredService<PageOptions>().Method });
    }

    private static string Why(Exception? failure) => failure switch
    {
        null => "no answer",
        AuthenticationFailureException { Message: var m } when m.Contains("organisation", StringComparison.Ordinal) => "an account of another organisation",
        _ when failure.Message.Contains("Correlation", StringComparison.OrdinalIgnoreCase) => "the answer does not belong to a sign-in started here",
        _ when failure.GetType().Name.Contains("Nonce", StringComparison.Ordinal) || failure.InnerException?.GetType().Name.Contains("Nonce", StringComparison.Ordinal) == true
            => "the answer was used before, or was not asked for here",
        _ when failure.GetType().Name.StartsWith("SecurityToken", StringComparison.Ordinal) || failure.InnerException?.GetType().Name.StartsWith("SecurityToken", StringComparison.Ordinal) == true
            => "the answer is not a valid one for this page (" + (failure.InnerException ?? failure).GetType().Name + ")",
        _ => failure.GetType().Name,
    };

    private static ILogger Log(HttpContext http) => http.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("Page");
}
