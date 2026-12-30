using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using IntrusionSentinel.Core.Page;
using IntrusionSentinel.Core.Trials;
using IntrusionSentinel.Server.Page;
using IntrusionSentinel.Server.Trials;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Trials;

/// <summary>
/// The permit for a trial, with the real <c>Program</c> in memory. As in the tests of the Entra sign-in, Microsoft is not
/// asked anything: the sign-in answers are tokens signed here, and the role on the machine is a list kept in the test.
/// No request leaves the test, and no trial is started: a permit starts nothing.
/// </summary>
public sealed class TrialRoutesTests : IDisposable
{
    private const string AgentKey = "test-only-agent-key-0000000000000";
    private const string PageKey = "test-only-page-key-00000000000000";
    private const string Tenant = "aaaaaaaa-1111-2222-3333-444444444444";
    private const string Client = "cccccccc-1111-2222-3333-444444444444";
    private const string Anna = "11111111-2222-3333-4444-555555555555";
    private const string Marco = "66666666-2222-3333-4444-555555555555";
    private const string Machine = "/subscriptions/00000000-0000-0000-0000-0000000000aa/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-example";
    private const string Staging = "staging.app.example";
    private const string Production = "app.example";
    private static readonly string Authority = $"https://login.microsoftonline.com/{Tenant}/v2.0";

    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("xrc-trials-");
    private readonly RSA _microsoft = RSA.Create(2048);
    private readonly Roles _roles = new();
    private readonly Clock _clock = new(DateTimeOffset.UtcNow);
    private readonly WebApplicationFactory<Program> _app;

    private sealed class Roles : IMachineRoles
    {
        public HashSet<string> Administrators { get; } = [Anna];
        public List<(string Id, bool Fresh)> Asked { get; } = [];

        public Task<bool> IsAdministratorAsync(string objectId, bool fresh, CancellationToken ct)
        {
            Asked.Add((objectId, fresh));
            return Task.FromResult(Administrators.Contains(objectId));
        }
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan by) => _now += by;
    }

    public TrialRoutesTests() => _app = Server(entra: true);

    private WebApplicationFactory<Program> Server(bool entra) => new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
    {
        b.UseSetting("Server:Mode", "simulated");
        b.UseSetting("ApiKeys:Hash", Hash(AgentKey));
        b.UseSetting("ApiKeys:Keys:0:Id", "dashboard");
        b.UseSetting("ApiKeys:Keys:0:Hash", Hash(PageKey));
        b.UseSetting("Page:AccountsFile", Accounts);
        b.UseSetting("Page:AzureStateRoot", Path.Combine(_dir.FullName, "azure"));
        b.UseSetting("Actions:Path", Path.Combine(_dir.FullName, "actions.json"));
        b.UseSetting("Advice:Path", Path.Combine(_dir.FullName, "advice.json"));
        b.UseSetting("Remediation:StateDir", Path.Combine(_dir.FullName, "remediation"));
        b.UseSetting("Trials:PermitsFile", Permits);
        b.UseSetting("Trials:Targets:0:Host", Staging);
        b.UseSetting("Trials:Targets:1:Host", Production);
        b.UseSetting("Trials:Targets:1:Production", "true");
        b.UseSetting("Trials:Targets:1:Watch", "prod");
        if (!entra) return;
        b.UseSetting("Page:SignIn", "entra");
        b.UseSetting("Page:Entra:TenantId", Tenant);
        b.UseSetting("Page:Entra:ClientId", Client);
        b.UseSetting("Page:Entra:PublicUrl", "https://sentinel.example:8471");
        b.UseSetting("Page:Entra:MachineId", Machine);
        b.ConfigureServices(s =>
        {
            s.AddSingleton<IMachineRoles>(_roles);
            s.AddSingleton<TimeProvider>(_clock);
            s.PostConfigure<OpenIdConnectOptions>(PageSignIn.EntraScheme, o =>
            {
                var known = new OpenIdConnectConfiguration { Issuer = Authority, AuthorizationEndpoint = $"https://login.microsoftonline.com/{Tenant}/oauth2/v2.0/authorize" };
                known.SigningKeys.Add(new RsaSecurityKey(_microsoft) { KeyId = "test" });
                o.Configuration = known;
                o.ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(known);
            });
        });
    });

    private string Accounts => Path.Combine(_dir.FullName, "page-users");
    private string Permits => Path.Combine(_dir.FullName, "trial-permits.json");

    public void Dispose()
    {
        _app.Dispose();
        _microsoft.Dispose();
        _dir.Delete(true);
    }

    private static string Hash(string key) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)));

    private static HttpClient Browser(WebApplicationFactory<Program> app)
    {
        var client = app.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Add("X-API-Key", PageKey);
        client.DefaultRequestHeaders.Add("X-Real-IP", "198.51.100.7");
        return client;
    }

    private HttpClient Console()
    {
        var client = _app.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Add("X-API-Key", AgentKey);
        client.DefaultRequestHeaders.Add("X-Real-IP", "203.0.113.7");
        return client;
    }

    private async Task<HttpClient> SignedIn(string account, string name)
    {
        var browser = Browser(_app);
        using var start = await browser.GetAsync("/auth/entra");
        var asked = start.Headers.Location!.Query.TrimStart('?').Split('&').Select(p => p.Split('=', 2))
            .ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1].Replace('+', ' ')));
        var made = DateTime.UtcNow;
        var token = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Authority, Audience = Client, IssuedAt = made, NotBefore = made, Expires = made.AddMinutes(10),
            Subject = new ClaimsIdentity([new Claim("tid", Tenant), new Claim("oid", account), new Claim("preferred_username", name),
                new Claim("nonce", asked["nonce"]), new Claim("sub", "subject-of-" + account)]),
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(_microsoft) { KeyId = "test" }, SecurityAlgorithms.RsaSha256),
        });
        using var answer = await browser.PostAsync(PageEntraOptions.CallbackPath,
            new FormUrlEncodedContent(new Dictionary<string, string> { ["id_token"] = token, ["state"] = asked["state"] }));
        Assert.Equal(HttpStatusCode.Redirect, answer.StatusCode);
        return browser;
    }

    private static object Ask(string host = Staging, int minutes = 30, string kept = "shared folder, security") =>
        new { host, minutes, authorisationKeptAt = kept };

    private static async Task<string> Code(HttpClient browser, object? ask = null)
    {
        using var answer = await browser.PostAsJsonAsync("/auth/trial-permits", ask ?? Ask());
        Assert.Equal(HttpStatusCode.Created, answer.StatusCode);
        return (await answer.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("code").GetString()!;
    }

    private static async Task<JsonElement> Check(HttpClient console, string code)
    {
        using var answer = await console.PostAsJsonAsync("/api/trial-permits/check", new { code });
        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        return await answer.Content.ReadFromJsonAsync<JsonElement>();
    }

    [Fact]
    public async Task Only_an_administrator_of_the_page_sees_the_applications_that_may_be_tested()
    {
        using var direct = _app.CreateClient();
        direct.DefaultRequestHeaders.Add("X-API-Key", AgentKey);
        Assert.Equal(HttpStatusCode.NotFound, (await direct.GetAsync("/auth/trial-targets")).StatusCode);
        using var nobody = Browser(_app);
        Assert.Equal(HttpStatusCode.Unauthorized, (await nobody.GetAsync("/auth/trial-targets")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await nobody.PostAsJsonAsync("/auth/trial-permits", Ask())).StatusCode);
        using var viewer = await SignedIn(Marco, "marco@example.org");
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.GetAsync("/auth/trial-targets")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostAsJsonAsync("/auth/trial-permits", Ask())).StatusCode);

        using var admin = await SignedIn(Anna, "anna@example.org");
        var targets = (await admin.GetFromJsonAsync<JsonElement>("/auth/trial-targets")).GetProperty("targets");
        Assert.Equal([Staging, Production], targets.EnumerateArray().Select(t => t.GetProperty("host").GetString()));
        Assert.True(targets[1].GetProperty("production").GetBoolean());
        Assert.False(File.Exists(Permits));
    }

    [Fact]
    public async Task A_permit_is_given_after_asking_Azure_again_and_its_code_is_kept_nowhere()
    {
        using var admin = await SignedIn(Anna, "anna@example.org");
        _roles.Asked.Clear();
        var code = await Code(admin);

        Assert.Contains((Anna, true), _roles.Asked);
        var kept = File.ReadAllText(Permits);
        Assert.DoesNotContain(code, kept);
        Assert.Contains(TrialPermits.IdOf(code), kept);
        Assert.Contains(Anna, kept);

        using var console = Console();
        var answer = await Check(console, code);
        Assert.True(answer.GetProperty("holds").GetBoolean());
        Assert.Equal(("anna@example.org", Staging, false, "203.0.113.7"), (answer.GetProperty("operator").GetString(), answer.GetProperty("host").GetString(),
            answer.GetProperty("production").GetBoolean(), answer.GetProperty("seenFrom").GetString()));
        Assert.Contains("203.0.113.7", File.ReadAllText(Permits));
    }

    [Fact]
    public async Task A_role_taken_away_gives_no_permit_and_ends_the_one_already_given()
    {
        using var admin = await SignedIn(Anna, "anna@example.org");
        var code = await Code(admin);
        using var console = Console();
        Assert.True((await Check(console, code)).GetProperty("holds").GetBoolean());

        _roles.Administrators.Clear();
        Assert.Equal(HttpStatusCode.Forbidden, (await admin.PostAsJsonAsync("/auth/trial-permits", Ask())).StatusCode);
        _clock.Advance(TimeSpan.FromMinutes(1));
        var answer = await Check(console, code);
        Assert.False(answer.GetProperty("holds").GetBoolean());
        Assert.Equal(TrialPermits.NotAdministrator, answer.GetProperty("reason").GetString());
    }

    [Fact]
    public async Task Azure_is_asked_again_at_most_once_a_minute_for_a_person()
    {
        using var admin = await SignedIn(Anna, "anna@example.org");
        var code = await Code(admin);
        using var console = Console();
        _roles.Asked.Clear();
        for (var n = 0; n < 5; n++) await Check(console, code);
        Assert.Equal(1, _roles.Asked.Count(a => a.Fresh));
        _clock.Advance(TimeSpan.FromMinutes(1));
        await Check(console, code);
        Assert.Equal(2, _roles.Asked.Count(a => a.Fresh));
    }

    [Fact]
    public async Task A_permit_ends_with_its_time_and_a_wrong_code_is_only_unknown()
    {
        using var admin = await SignedIn(Anna, "anna@example.org");
        var code = await Code(admin, Ask(minutes: 5));
        using var console = Console();
        foreach (var wrong in new[] { "", "nothing", code[..^1], code + "0", TrialPermits.IdOf(code) })
            Assert.Equal(TrialPermits.Unknown, (await Check(console, wrong)).GetProperty("reason").GetString());
        using var noBody = await console.PostAsync("/api/trial-permits/check", new StringContent("code=" + code, Encoding.UTF8, "application/x-www-form-urlencoded"));
        Assert.Equal(TrialPermits.Unknown, (await noBody.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("reason").GetString());

        _clock.Advance(TimeSpan.FromMinutes(5));
        Assert.Equal(TrialPermits.Expired, (await Check(console, code)).GetProperty("reason").GetString());
    }

    [Theory]
    [InlineData("other.example", 30, "kept somewhere")]
    [InlineData(Staging, 61, "kept somewhere")]
    [InlineData(Staging, 30, "")]
    [InlineData(Production, 30, "kept somewhere")]
    public async Task A_request_outside_the_rules_gives_no_permit(string host, int minutes, string kept)
    {
        using var admin = await SignedIn(Anna, "anna@example.org");
        using var answer = await admin.PostAsJsonAsync("/auth/trial-permits", Ask(host, minutes, kept));
        Assert.Equal(HttpStatusCode.BadRequest, answer.StatusCode);
        Assert.False(File.Exists(Permits));
    }

    [Fact]
    public async Task Production_gets_a_permit_only_inside_its_window_and_the_check_says_it_is_production()
    {
        using var admin = await SignedIn(Anna, "anna@example.org");
        var now = _clock.GetUtcNow();
        var code = await Code(admin, new { host = Production, minutes = 30, authorisationKeptAt = "kept somewhere", windowFrom = now.AddMinutes(-1), windowUntil = now.AddMinutes(10) });
        using var console = Console();
        var answer = await Check(console, code);
        Assert.True(answer.GetProperty("production").GetBoolean());
        Assert.Equal("prod", answer.GetProperty("watch").GetString());
        _clock.Advance(TimeSpan.FromMinutes(10));
        Assert.False((await Check(console, code)).GetProperty("holds").GetBoolean());
    }

    [Fact]
    public async Task A_form_of_another_site_and_the_page_itself_cannot_ask_for_what_is_not_theirs()
    {
        using var admin = await SignedIn(Anna, "anna@example.org");
        // Not JSON: what a form on another site could send with the person's session.
        using var form = await admin.PostAsync("/auth/trial-permits", new FormUrlEncodedContent(new Dictionary<string, string> { ["host"] = Staging, ["minutes"] = "30" }));
        Assert.Equal(HttpStatusCode.BadRequest, form.StatusCode);
        using var large = await admin.PostAsJsonAsync("/auth/trial-permits", Ask(kept: new string('x', 5000)));
        Assert.Equal(HttpStatusCode.BadRequest, large.StatusCode);
        // The page's key only reads: a browser cannot check a code, with or without a session.
        using var check = await admin.PostAsJsonAsync("/api/trial-permits/check", new { code = "x" });
        Assert.Equal(HttpStatusCode.Forbidden, check.StatusCode);
        using var noKey = _app.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await noKey.PostAsJsonAsync("/api/trial-permits/check", new { code = "x" })).StatusCode);
    }

    [Fact]
    public async Task An_application_has_one_live_permit_and_an_administrator_withdraws_them()
    {
        using var admin = await SignedIn(Anna, "anna@example.org");
        var code = await Code(admin);
        using var second = await admin.PostAsJsonAsync("/auth/trial-permits", Ask());
        Assert.Equal(HttpStatusCode.Conflict, second.StatusCode);

        using var viewer = await SignedIn(Marco, "marco@example.org");
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostAsJsonAsync("/auth/trial-permits/withdraw", new { })).StatusCode);
        using var form = await admin.PostAsync("/auth/trial-permits/withdraw", new FormUrlEncodedContent(new Dictionary<string, string>()));
        Assert.Equal(HttpStatusCode.BadRequest, form.StatusCode);
        using var console = Console();
        Assert.True((await Check(console, code)).GetProperty("holds").GetBoolean());

        using var withdrawn = await admin.PostAsJsonAsync("/auth/trial-permits/withdraw", new { });
        Assert.Equal(1, (await withdrawn.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("withdrawn").GetInt32());
        Assert.Equal(TrialPermits.Revoked, (await Check(console, code)).GetProperty("reason").GetString());
        // And another may be asked, now that none is live.
        await Code(admin);
    }

    [Fact]
    public void With_no_place_of_its_own_the_permits_stay_in_memory()
    {
        var before = Environment.GetEnvironmentVariable("STATE_DIRECTORY");
        Environment.SetEnvironmentVariable("STATE_DIRECTORY", null);
        try
        {
            var store = new TrialPermitStore(new TrialOptions(), Microsoft.Extensions.Logging.Abstractions.NullLogger<TrialPermitStore>.Instance);
            var targets = TrialPermits.Targets([new TrialTarget(Staging, false, "")]);
            var permit = TrialPermits.Issue(new TrialPermitRequest(Staging, 5, "kept somewhere", null, null), "code", Anna, "anna", targets, DateTimeOffset.UtcNow).Permit!;
            Assert.True(store.Add(permit));
            Assert.Single(store.All());
            Assert.False(File.Exists(Path.Combine(Path.GetTempPath(), "intrusion-sentinel", "trial-permits.json")));
        }
        finally { Environment.SetEnvironmentVariable("STATE_DIRECTORY", before); }
    }

    [Fact]
    public async Task A_key_checks_codes_thirty_times_a_minute_and_no_more()
    {
        using var console = Console();
        for (var n = 0; n < TrialRoutes.ChecksAMinute; n++) await Check(console, "guess-" + n);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await console.PostAsJsonAsync("/api/trial-permits/check", new { code = "one more" })).StatusCode);
        _clock.Advance(TimeSpan.FromMinutes(1));
        await Check(console, "after a minute");
    }

    [Fact]
    public async Task The_password_sign_in_gives_no_permit_even_to_an_administrator_account()
    {
        File.WriteAllText(Accounts, PageAccounts.Write([new PageAccount("anna", PageAccounts.Admin, PageAccounts.Hash("amministra-2026"))]));
        using var app = Server(entra: false);
        using var browser = Browser(app);
        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsJsonAsync("/auth/login", new { name = "anna", password = "amministra-2026" })).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await browser.GetAsync("/auth/admin")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.GetAsync("/auth/trial-targets")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await browser.PostAsJsonAsync("/auth/trial-permits", Ask())).StatusCode);
        Assert.False(File.Exists(Permits));
    }
}
