using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using IntrusionSentinel.Core.Page;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

/// <summary>The real <c>Program</c> in memory, in the simulated mode: no port is opened and no log of the machine is read.
/// The page's key stands for the package's nginx, which adds it to what a browser asks.</summary>
public sealed class PageGateTests : IDisposable
{
    private const string AgentKey = "test-only-agent-key-0000000000000";
    private const string PageKey = "test-only-page-key-00000000000000";
    private const string AdminPassword = "amministra-2026";
    private const string ViewerPassword = "guarda-la-mappa";
    private static readonly string[] MapRoutes = ["/api/summary", "/api/banned", "/api/site", "/api/azure-places"];
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("xrc-page-gate-");
    private readonly PageClock _clock = new(new DateTimeOffset(2026, 12, 30, 9, 0, 0, TimeSpan.Zero));
    private readonly WebApplicationFactory<Program> _app;

    public PageGateTests()
    {
        File.WriteAllText(Accounts, PageAccounts.Write([
            new PageAccount("anna", PageAccounts.Admin, PageAccounts.Hash(AdminPassword)),
            new PageAccount("marco", PageAccounts.Viewer, PageAccounts.Hash(ViewerPassword)),
        ]));
        _app = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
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
            b.ConfigureServices(s => s.AddSingleton<TimeProvider>(_clock));
        });
    }

    private sealed class PageClock(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan by) => _now += by;
    }

    private string Accounts => Path.Combine(_dir.FullName, "page-users");

    public void Dispose()
    {
        _app.Dispose();
        _dir.Delete(true);
    }

    private static string Hash(string key) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)));

    // https: the session's cookie is Secure, and the client keeps it only for an https address.
    private HttpClient Browser(string address = "198.51.100.7")
    {
        var client = _app.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Add("X-API-Key", PageKey);
        client.DefaultRequestHeaders.Add("X-Real-IP", address);
        return client;
    }

    private static Task<HttpResponseMessage> SignIn(HttpClient browser, string name, string password) =>
        browser.PostAsJsonAsync("/auth/login", new { name, password });

    private async Task<HttpClient> SignedIn(string name, string password)
    {
        var browser = Browser();
        using var answer = await SignIn(browser, name, password);
        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        return browser;
    }

    // Every GET route the server has, with something in the place of each parameter.
    private IEnumerable<string> GetRoutes() => _app.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>()
        .Where(e => e.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods.Contains("GET") == true)
        .Select(e => "/" + System.Text.RegularExpressions.Regex.Replace(e.RoutePattern.RawText!.Trim('/'), @"\{ip\}", "198.51.100.9"))
        .Select(r => System.Text.RegularExpressions.Regex.Replace(r, @"\{[^}]+\}", "x"))
        .Distinct();

    private static bool Open(string route) => route.StartsWith("/auth", StringComparison.Ordinal) || route is "/livez" or "/healthz";

    [Fact]
    public async Task Without_a_session_nothing_the_page_reads_is_answered()
    {
        using var _ = _app.CreateClient();   // starts the server, so the routes exist
        using var browser = Browser();
        var routes = GetRoutes().Where(r => !Open(r)).ToList();
        Assert.Contains("/api/summary", routes);
        Assert.Contains("/api/guardians", routes);
        Assert.Contains("/brand", routes);
        Assert.True(routes.Count > 20, "the routes were not found");

        foreach (var route in routes)
        {
            using var answer = await browser.GetAsync(route);
            var body = await answer.Content.ReadAsStringAsync();
            Assert.True(answer.StatusCode == HttpStatusCode.Unauthorized, $"{route} answered {(int)answer.StatusCode} with no session");
            Assert.Contains("sign in", body);
            Assert.DoesNotContain("\"host\"", body);
        }

        using var me = await browser.GetAsync("/auth/me");
        Assert.Equal("""{"signIn":"password","signedIn":false,"name":null,"admin":false}""", await me.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task A_viewer_sees_the_map_and_is_refused_every_other_thing()
    {
        using var browser = await SignedIn("marco", ViewerPassword);

        foreach (var route in GetRoutes().Where(r => !Open(r)))
        {
            using var answer = await browser.GetAsync(route);
            if (MapRoutes.Contains(route) || route is "/brand" or "/logo")
            {
                Assert.True(answer.StatusCode == HttpStatusCode.OK, $"{route} answered {(int)answer.StatusCode} to a viewer");
                continue;
            }
            Assert.True(answer.StatusCode == HttpStatusCode.Forbidden, $"{route} answered {(int)answer.StatusCode} to a viewer");
            // What is not the page's own data (the agents' faces) is refused to anyone at a browser.
            Assert.Contains(route.StartsWith("/api", StringComparison.Ordinal) ? "for administrators" : "only its own data", await answer.Content.ReadAsStringAsync());
        }
        // The same refusal whatever is asked: a wrong address, a wrong parameter, another way to write the route.
        foreach (var route in new[] { "/api/ips/not-an-address/investigation", "/api/attempts?minLevel=nonsense", "/API/Guardians", "/api/guardians/", "/api/nothing-here" })
        {
            using var answer = await browser.GetAsync(route);
            Assert.Equal(HttpStatusCode.Forbidden, answer.StatusCode);
        }
    }

    [Fact]
    public async Task An_administrator_sees_the_map_and_the_rest_and_the_page_still_only_reads()
    {
        using var browser = await SignedIn("anna", AdminPassword);

        foreach (var route in new[] { "/api/summary", "/api/guardians", "/api/posture", "/api/admin-activity", "/api/fixes", "/api/actions", "/brand" })
        {
            using var answer = await browser.GetAsync(route);
            Assert.True(answer.StatusCode == HttpStatusCode.OK, $"{route} answered {(int)answer.StatusCode} to an administrator");
        }
        using var write = await browser.PostAsJsonAsync("/api/advice", new { id = "x" });
        Assert.Equal(HttpStatusCode.Forbidden, write.StatusCode);
        using var mcp = await browser.PostAsync("/mcp", new StringContent("{}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.Forbidden, mcp.StatusCode);
    }

    [Fact]
    public async Task The_map_is_the_public_one_for_whoever_signed_in()
    {
        using var viewer = await SignedIn("marco", ViewerPassword);
        using var admin = await SignedIn("anna", AdminPassword);
        using var agent = _app.CreateClient();
        agent.DefaultRequestHeaders.Add("X-API-Key", AgentKey);
        agent.DefaultRequestHeaders.Add(IntrusionSentinel.Server.RestApi.PublicViewHeader, "1");

        // The clock does not move, so the three answers are of the same moment.
        var asViewer = await viewer.GetStringAsync("/api/summary?hours=24");
        var asAdmin = await admin.GetStringAsync("/api/summary?hours=24");
        var asBefore = await agent.GetStringAsync("/api/summary?hours=24");

        Assert.Equal(asBefore, asViewer);
        Assert.Equal(asBefore, asAdmin);
    }

    [Fact]
    public async Task A_key_of_an_agent_works_as_before_with_no_session()
    {
        using var agent = _app.CreateClient();
        agent.DefaultRequestHeaders.Add("X-API-Key", AgentKey);

        foreach (var route in new[] { "/api/summary", "/api/guardians", "/api/admin-activity", "/api/hosts" })
        {
            using var answer = await agent.GetAsync(route);
            Assert.True(answer.StatusCode == HttpStatusCode.OK, $"{route} answered {(int)answer.StatusCode} to an agent's key");
        }
        using var me = await agent.GetAsync("/auth/me");
        Assert.Equal("""{"signIn":"none"}""", await me.Content.ReadAsStringAsync());
        // The sign-in is the page's: it does not exist for a request that did not come through the package's nginx.
        using var login = await SignIn(agent, "anna", AdminPassword);
        Assert.Equal(HttpStatusCode.NotFound, login.StatusCode);

        using var nobody = _app.CreateClient();
        using var refused = await nobody.GetAsync("/api/summary");
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
    }

    [Fact]
    public async Task The_session_ends_at_the_sign_out_and_after_its_time()
    {
        using var browser = await SignedIn("anna", AdminPassword);
        using (var before = await browser.GetAsync("/api/guardians")) Assert.Equal(HttpStatusCode.OK, before.StatusCode);
        using (var signOut = await browser.PostAsync("/auth/logout", new StringContent("{}", Encoding.UTF8, "application/json"))) Assert.Equal(HttpStatusCode.OK, signOut.StatusCode);
        using (var after = await browser.GetAsync("/api/guardians")) Assert.Equal(HttpStatusCode.Unauthorized, after.StatusCode);

        using var second = await SignedIn("anna", AdminPassword);
        _clock.Advance(TimeSpan.FromHours(7.9));
        using (var still = await second.GetAsync("/api/guardians")) Assert.Equal(HttpStatusCode.OK, still.StatusCode);
        _clock.Advance(TimeSpan.FromHours(0.2));
        using (var late = await second.GetAsync("/api/guardians")) Assert.Equal(HttpStatusCode.Unauthorized, late.StatusCode);
    }

    [Fact]
    public async Task Another_site_cannot_sign_a_person_out()
    {
        using var browser = await SignedIn("anna", AdminPassword);
        // What a form on another site can send: no JSON.
        using var forged = await browser.PostAsync("/auth/logout", new FormUrlEncodedContent([]));
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, forged.StatusCode);
        Assert.False(forged.Headers.Contains("Set-Cookie"));
        using var still = await browser.GetAsync("/api/guardians");
        Assert.Equal(HttpStatusCode.OK, still.StatusCode);
    }

    [Fact]
    public async Task Guesses_sent_all_at_once_are_not_all_looked_at()
    {
        using var browser = Browser("203.0.113.80");
        var answers = await Task.WhenAll(Enumerable.Range(0, 40).Select(_ => SignIn(browser, "anna", "non-e-questa")));
        Assert.Equal(5, answers.Count(a => a.StatusCode == HttpStatusCode.Unauthorized));
        Assert.Equal(35, answers.Count(a => a.StatusCode == HttpStatusCode.TooManyRequests));
        foreach (var a in answers) a.Dispose();
        // The person who knows the password still enters from another address.
        using var anna = await SignIn(Browser("192.0.2.33"), "anna", AdminPassword);
        Assert.Equal(HttpStatusCode.OK, anna.StatusCode);
    }

    [Fact]
    public async Task The_session_is_a_cookie_that_a_script_cannot_read_and_that_goes_only_over_https()
    {
        using var browser = Browser();
        using var answer = await SignIn(browser, "marco", ViewerPassword);
        var cookie = Assert.Single(answer.Headers.GetValues("Set-Cookie"));

        Assert.StartsWith("__Host-xrc-page=", cookie);
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=lax", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("expires=", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("marco", cookie);
        Assert.Equal("""{"signedIn":true,"name":"marco","admin":false}""", await answer.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task An_account_that_is_removed_or_made_a_viewer_or_given_a_new_password_counts_at_once()
    {
        using var browser = await SignedIn("anna", AdminPassword);
        var anna = PageAccounts.Parse(File.ReadAllText(Accounts))[0];

        Rewrite(anna with { Kind = PageAccounts.Viewer });
        using (var asViewer = await browser.GetAsync("/api/guardians")) Assert.Equal(HttpStatusCode.Forbidden, asViewer.StatusCode);

        Rewrite(anna with { Hash = PageAccounts.Hash("un'altra-password") });
        using (var oldSession = await browser.GetAsync("/api/summary")) Assert.Equal(HttpStatusCode.Unauthorized, oldSession.StatusCode);

        Rewrite();
        using var gone = await SignIn(Browser("198.51.100.20"), "anna", AdminPassword);
        Assert.Equal(HttpStatusCode.Unauthorized, gone.StatusCode);
    }

    // The file's time has the precision of the file system: the size or the time must change for it to be read again.
    private void Rewrite(params PageAccount[] accounts)
    {
        File.WriteAllText(Accounts, PageAccounts.Write(accounts));
        File.SetLastWriteTimeUtc(Accounts, File.GetLastWriteTimeUtc(Accounts).AddSeconds(Random.Shared.Next(2, 1000)));
    }

    [Fact]
    public async Task Wrong_passwords_are_refused_the_same_way_for_a_wrong_name_and_then_slowed_down()
    {
        using var browser = Browser("203.0.113.40");
        using var wrongPassword = await SignIn(browser, "anna", "non-e-questa");
        using var wrongName = await SignIn(browser, "nessuno", AdminPassword);
        Assert.Equal(HttpStatusCode.Unauthorized, wrongPassword.StatusCode);
        Assert.Equal(await wrongPassword.Content.ReadAsStringAsync(), await wrongName.Content.ReadAsStringAsync());

        for (var i = 0; i < 4; i++) (await SignIn(browser, "anna", "non-e-questa")).Dispose();
        using var slowed = await SignIn(browser, "anna", AdminPassword);
        Assert.Equal(HttpStatusCode.TooManyRequests, slowed.StatusCode);
        Assert.Equal("30", slowed.Headers.GetValues("Retry-After").Single());

        _clock.Advance(TimeSpan.FromSeconds(31));
        using var again = await SignIn(Browser("203.0.113.41"), "marco", ViewerPassword);
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
    }

    [Theory]
    [InlineData("""{"name":"anna"}""", "application/json", HttpStatusCode.Unauthorized)]
    [InlineData("""{"name":"anna\nroot","password":"x"}""", "application/json", HttpStatusCode.Unauthorized)]
    [InlineData("name=anna&password=amministra-2026", "application/x-www-form-urlencoded", HttpStatusCode.UnsupportedMediaType)]
    public async Task A_sign_in_that_is_not_the_page_s_own_is_refused(string body, string type, HttpStatusCode expected)
    {
        using var browser = Browser("203.0.113.60");
        using var answer = await browser.PostAsync("/auth/login", new StringContent(body, Encoding.UTF8, type));
        Assert.Equal(expected, answer.StatusCode);
        Assert.False(answer.Headers.Contains("Set-Cookie"));
    }

    [Fact]
    public async Task A_sign_in_larger_than_a_name_and_a_password_is_not_read()
    {
        using var browser = Browser("203.0.113.61");
        var body = JsonSerializer.Serialize(new { name = "anna", password = new string('x', 5000) });
        using var answer = await browser.PostAsync("/auth/login", new StringContent(body, Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, answer.StatusCode);
    }
}
