using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using IntrusionSentinel.Server.Page;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

/// <summary>
/// The sign-in with Microsoft Entra ID, with the real <c>Program</c> in memory. Microsoft is not asked anything: the
/// sign-in answers are tokens signed here with a key made for the test, which the server is told to trust in the place of
/// Microsoft's published keys, and the role on the machine is answered by a list kept in the test.
/// </summary>
public sealed class EntraSignInTests : IDisposable
{
    private const string AgentKey = "test-only-agent-key-0000000000000";
    private const string PageKey = "test-only-page-key-00000000000000";
    private const string Tenant = "aaaaaaaa-1111-2222-3333-444444444444";
    private const string OtherTenant = "bbbbbbbb-1111-2222-3333-444444444444";
    private const string Client = "cccccccc-1111-2222-3333-444444444444";
    private const string Anna = "11111111-2222-3333-4444-555555555555";
    private const string Marco = "66666666-2222-3333-4444-555555555555";
    private const string PublicUrl = "https://sentinel.example:8471";
    private const string Machine = "/subscriptions/00000000-0000-0000-0000-0000000000aa/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-example";
    private static readonly string Authority = $"https://login.microsoftonline.com/{Tenant}/v2.0";

    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("xrc-page-entra-");
    private readonly RSA _microsoft = RSA.Create(2048);
    private readonly RSA _someoneElse = RSA.Create(2048);
    private readonly Roles _roles = new();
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

    public EntraSignInTests()
    {
        _app = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseSetting("Server:Mode", "simulated");
            b.UseSetting("ApiKeys:Hash", Hash(AgentKey));
            b.UseSetting("ApiKeys:Keys:0:Id", "dashboard");
            b.UseSetting("ApiKeys:Keys:0:Hash", Hash(PageKey));
            b.UseSetting("Page:SignIn", "entra");
            b.UseSetting("Page:Entra:TenantId", Tenant);
            b.UseSetting("Page:Entra:ClientId", Client);
            b.UseSetting("Page:Entra:PublicUrl", PublicUrl);
            b.UseSetting("Page:Entra:MachineId", Machine);
            b.UseSetting("Page:AccountsFile", Path.Combine(_dir.FullName, "page-users"));
            b.UseSetting("Page:AzureStateRoot", Path.Combine(_dir.FullName, "azure"));
            b.UseSetting("Actions:Path", Path.Combine(_dir.FullName, "actions.json"));
            b.UseSetting("Advice:Path", Path.Combine(_dir.FullName, "advice.json"));
            b.UseSetting("Remediation:StateDir", Path.Combine(_dir.FullName, "remediation"));
            b.ConfigureServices(s =>
            {
                s.AddSingleton<IMachineRoles>(_roles);
                s.PostConfigure<OpenIdConnectOptions>(PageSignIn.EntraScheme, o =>
                {
                    var known = new OpenIdConnectConfiguration { Issuer = Authority, AuthorizationEndpoint = $"https://login.microsoftonline.com/{Tenant}/oauth2/v2.0/authorize" };
                    known.SigningKeys.Add(new RsaSecurityKey(_microsoft) { KeyId = "test" });
                    o.Configuration = known;
                    o.ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(known);
                });
            });
        });
    }

    public void Dispose()
    {
        _app.Dispose();
        _microsoft.Dispose();
        _someoneElse.Dispose();
        _dir.Delete(true);
    }

    private static string Hash(string key) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)));

    private HttpClient Browser()
    {
        var client = _app.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Add("X-API-Key", PageKey);
        client.DefaultRequestHeaders.Add("X-Real-IP", "198.51.100.7");
        return client;
    }

    // The first half of a sign-in: the page sends the browser to Microsoft. What comes back is what the answer must carry.
    private static async Task<(string State, string Nonce, Dictionary<string, string> Asked)> Start(HttpClient browser)
    {
        using var answer = await browser.GetAsync("/auth/entra");
        Assert.Equal(HttpStatusCode.Redirect, answer.StatusCode);
        var asked = answer.Headers.Location!.Query.TrimStart('?').Split('&').Select(p => p.Split('=', 2))
            .ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1].Replace('+', ' ')));
        Assert.Equal("login.microsoftonline.com", answer.Headers.Location.Host);
        return (asked["state"], asked["nonce"], asked);
    }

    private string Token(string nonce, string account = Anna, string tenant = Tenant, string? issuer = null, string audience = Client, RSA? signedBy = null,
        string name = "anna@example.org", TimeSpan? age = null)
    {
        var made = DateTime.UtcNow - (age ?? TimeSpan.Zero);
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer ?? Authority,
            Audience = audience,
            IssuedAt = made,
            NotBefore = made,
            Expires = made.AddMinutes(10),
            Subject = new ClaimsIdentity([new Claim("tid", tenant), new Claim("oid", account), new Claim("preferred_username", name), new Claim("nonce", nonce),
                new Claim("sub", "subject-of-" + account)]),
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(signedBy ?? _microsoft) { KeyId = "test" }, SecurityAlgorithms.RsaSha256),
        });
    }

    private static Task<HttpResponseMessage> Answer(HttpClient browser, string token, string state) =>
        browser.PostAsync(PageEntraOptions.CallbackPath, new FormUrlEncodedContent(new Dictionary<string, string> { ["id_token"] = token, ["state"] = state }));

    private async Task<HttpClient> SignedIn(string account, string name)
    {
        var browser = Browser();
        var (state, nonce, _) = await Start(browser);
        using var answer = await Answer(browser, Token(nonce, account, name: name), state);
        Assert.Equal(HttpStatusCode.Redirect, answer.StatusCode);
        Assert.Equal("/", answer.Headers.Location!.OriginalString);
        return browser;
    }

    private static async Task<string> Me(HttpClient browser) => await browser.GetStringAsync("/auth/me");

    [Fact]
    public async Task The_browser_is_sent_to_Microsoft_for_this_organisation_and_only_to_know_who_the_person_is()
    {
        using var browser = Browser();
        var (_, nonce, asked) = await Start(browser);

        Assert.Equal(Client, asked["client_id"]);
        Assert.Equal("id_token", asked["response_type"]);
        Assert.Equal("form_post", asked["response_mode"]);
        Assert.Equal("openid profile", asked["scope"]);
        Assert.Equal("select_account", asked["prompt"]);
        Assert.Equal(PublicUrl + "/auth/entra/callback", asked["redirect_uri"]);
        Assert.True(nonce.Length > 20);
        Assert.False(asked.ContainsKey("client_secret"));
    }

    [Fact]
    public async Task Who_holds_the_role_on_the_machine_is_an_administrator()
    {
        using var browser = await SignedIn(Anna, "anna@example.org");

        Assert.Equal("""{"signIn":"entra","signedIn":true,"name":"anna@example.org","admin":true}""", await Me(browser));
        using var guardians = await browser.GetAsync("/api/guardians");
        Assert.Equal(HttpStatusCode.OK, guardians.StatusCode);
        // Asked to Azure at the sign-in, whatever was remembered.
        Assert.Contains((Anna, true), _roles.Asked);
    }

    [Fact]
    public async Task An_account_of_the_organisation_without_the_role_is_a_viewer()
    {
        using var browser = await SignedIn(Marco, "marco@example.org");

        Assert.Equal("""{"signIn":"entra","signedIn":true,"name":"marco@example.org","admin":false}""", await Me(browser));
        using var map = await browser.GetAsync("/api/summary");
        using var guardians = await browser.GetAsync("/api/guardians");
        Assert.Equal(HttpStatusCode.OK, map.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, guardians.StatusCode);
    }

    [Fact]
    public async Task An_administrator_whose_role_is_taken_away_becomes_a_viewer_with_no_new_sign_in()
    {
        using var browser = await SignedIn(Anna, "anna@example.org");
        using (var before = await browser.GetAsync("/api/guardians")) Assert.Equal(HttpStatusCode.OK, before.StatusCode);

        _roles.Administrators.Clear();

        using var after = await browser.GetAsync("/api/guardians");
        Assert.Equal(HttpStatusCode.Forbidden, after.StatusCode);
        Assert.Contains("\"admin\":false", await Me(browser));
    }

    [Fact]
    public async Task An_account_of_another_organisation_is_refused()
    {
        using var browser = Browser();
        var (state, nonce, _) = await Start(browser);

        // Signed by Microsoft for real, but for a person of another directory.
        using var answer = await Answer(browser, Token(nonce, tenant: OtherTenant), state);

        Assert.Equal("/?signin=refused", answer.Headers.Location!.OriginalString);
        Assert.Contains("\"signedIn\":false", await Me(browser));
        Assert.Empty(_roles.Asked);
    }

    public static TheoryData<string> Forged => ["issuer", "audience", "key", "nonce", "old", "unsigned"];

    [Theory]
    [MemberData(nameof(Forged))]
    public async Task An_answer_that_Microsoft_did_not_give_for_this_sign_in_is_refused(string what)
    {
        using var browser = Browser();
        var (state, nonce, _) = await Start(browser);
        var token = what switch
        {
            "issuer" => Token(nonce, issuer: $"https://login.microsoftonline.com/{OtherTenant}/v2.0"),
            "audience" => Token(nonce, audience: "dddddddd-1111-2222-3333-444444444444"),
            "key" => Token(nonce, signedBy: _someoneElse),
            "nonce" => Token("a-nonce-this-page-never-made"),
            "old" => Token(nonce, age: TimeSpan.FromHours(2)),
            _ => Unsigned(Token(nonce)),
        };

        using var answer = await Answer(browser, token, state);

        Assert.Equal("/?signin=refused", answer.Headers.Location!.OriginalString);
        Assert.Contains("\"signedIn\":false", await Me(browser));
        using var map = await browser.GetAsync("/api/summary");
        Assert.Equal(HttpStatusCode.Unauthorized, map.StatusCode);
    }

    // The same claims with "alg":"none" and no signature.
    private static string Unsigned(string token)
    {
        var header = Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"alg":"none","typ":"JWT"}""")).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return header + "." + token.Split('.')[1] + ".";
    }

    [Fact]
    public async Task An_answer_is_good_once_and_only_in_the_browser_that_asked()
    {
        using var browser = Browser();
        var (state, nonce, _) = await Start(browser);
        var token = Token(nonce);
        using (var first = await Answer(browser, token, state)) Assert.Equal("/", first.Headers.Location!.OriginalString);

        // The same answer sent again by the same browser, and by another one that took a copy of it.
        using var again = await Answer(browser, token, state);
        using var thief = Browser();
        using var stolen = await Answer(thief, token, state);

        Assert.Equal("/?signin=refused", again.Headers.Location!.OriginalString);
        Assert.Equal("/?signin=refused", stolen.Headers.Location!.OriginalString);
        Assert.Contains("\"signedIn\":false", await Me(thief));
    }

    [Fact]
    public async Task With_the_entra_sign_in_a_user_name_and_a_password_are_not_accepted()
    {
        File.WriteAllText(Path.Combine(_dir.FullName, "page-users"),
            Core.Page.PageAccounts.Write([new Core.Page.PageAccount("anna", "admin", Core.Page.PageAccounts.Hash("amministra-2026"))]));
        using var browser = Browser();

        using var answer = await browser.PostAsJsonAsync("/auth/login", new { name = "anna", password = "amministra-2026" });

        Assert.Equal(HttpStatusCode.BadRequest, answer.StatusCode);
        Assert.False(answer.Headers.Contains("Set-Cookie"));
        Assert.Contains("\"signedIn\":false", await Me(browser));
    }

    [Fact]
    public async Task A_name_that_is_not_plain_text_is_shown_as_the_account_s_id()
    {
        using var browser = await SignedIn(Marco, "<img src=x onerror=alert(1)>");
        Assert.Contains($"\"name\":\"{Marco}\"", await Me(browser));
    }

    [Fact]
    public async Task The_sign_out_ends_the_session_here_and_sends_the_browser_to_end_Microsoft_s()
    {
        using var browser = await SignedIn(Anna, "anna@example.org");

        using var signOut = await browser.PostAsync("/auth/logout", new StringContent("{}", Encoding.UTF8, "application/json"));
        var body = await signOut.Content.ReadAsStringAsync();

        Assert.Contains($"https://login.microsoftonline.com/{Tenant}/oauth2/v2.0/logout?post_logout_redirect_uri={Uri.EscapeDataString(PublicUrl + "/")}", body);
        using var after = await browser.GetAsync("/api/summary");
        Assert.Equal(HttpStatusCode.Unauthorized, after.StatusCode);
    }

    [Fact]
    public async Task An_answer_is_taken_only_through_the_page_s_own_site()
    {
        using var browser = Browser();
        var (state, nonce, _) = await Start(browser);
        // The same good answer, sent straight to the server without the page's key.
        using var direct = _app.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
        using var answer = await Answer(direct, Token(nonce), state);
        Assert.Equal(HttpStatusCode.NotFound, answer.StatusCode);
        Assert.False(answer.Headers.Contains("Set-Cookie"));
        Assert.Empty(_roles.Asked);
    }

    [Fact]
    public async Task The_sign_in_is_started_only_from_the_page()
    {
        using var agent = _app.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        agent.DefaultRequestHeaders.Add("X-API-Key", AgentKey);
        using var answer = await agent.GetAsync("/auth/entra");
        Assert.Equal(HttpStatusCode.NotFound, answer.StatusCode);
    }
}
