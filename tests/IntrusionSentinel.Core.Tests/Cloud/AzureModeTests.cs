using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>The real <c>Program</c>, started in memory: no port is opened. The credential is <c>environment</c> with no variable
/// set, which fails on the machine: nothing is sent to Azure.</summary>
public sealed class AzureModeTests : IDisposable
{
    private const string Key = "test-only-key-000000000000000000";
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("xrc-azure-mode-");

    public void Dispose() => _dir.Delete(true);

    private WebApplicationFactory<Program> App(string mode) => new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
    {
        b.UseSetting("Server:Mode", mode);
        b.UseSetting("ApiKeys:Hash", Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Key))));
        b.UseSetting("Azure:WorkspaceId", "00000000-0000-0000-0000-000000000001");
        b.UseSetting("Azure:Credential", "environment");
        b.UseSetting("Azure:ApprovedHosts:0", "model.example");
        b.UseSetting("Azure:StatePath", Path.Combine(_dir.FullName, "cloud-state.json"));
        b.UseSetting("Actions:Path", Path.Combine(_dir.FullName, "actions.json"));
    });

    private static HttpClient WithKey(WebApplicationFactory<Program> app)
    {
        var client = app.CreateClient();
        client.DefaultRequestHeaders.Add("X-API-Key", Key);
        client.DefaultRequestHeaders.Add("Accept", "application/json, text/event-stream");
        return client;
    }

    private static async Task<string> Mcp(HttpClient client, string method, string parameters = "{}")
    {
        var body = $$"""{"jsonrpc":"2.0","id":1,"method":"{{method}}","params":{{parameters}}}""";
        using var response = await client.PostAsync("/mcp", new StringContent(body, Encoding.UTF8, "application/json"));
        return await response.Content.ReadAsStringAsync();
    }

    [Fact]
    public async Task The_azure_mode_offers_one_tool_and_nothing_about_a_host()
    {
        using var app = App("azure");
        using var client = WithKey(app);
        var tools = await Mcp(client, "tools/list");
        Assert.Equal(["intrusion_cloud_alerts"], System.Text.RegularExpressions.Regex.Matches(tools, "\"name\":\"(intrusion_[a-z_]+)\"").Select(m => m.Groups[1].Value));
        Assert.Contains("\"readOnlyHint\":true", tools);

        var answer = await Mcp(client, "tools/call", """{"name":"intrusion_cloud_alerts","arguments":{}}""");
        Assert.Contains("healthy", answer);
        Assert.Contains("are not being watched", answer);

        foreach (var path in new[] { "/", "/api/summary", "/api/actions", "/api/fixes", "/.well-known/agent-card.json" })
            Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync(path)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/cloud")).StatusCode);
    }

    [Fact]
    public async Task The_azure_answers_need_a_key()
    {
        using var app = App("azure");
        using var client = app.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/cloud")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsync("/mcp", new StringContent("{}", Encoding.UTF8, "application/json"))).StatusCode);
    }

    [Fact]
    public async Task The_other_modes_never_offer_the_azure_tool()
    {
        using var app = App("simulated");
        using var client = WithKey(app);
        var tools = await Mcp(client, "tools/list");
        Assert.Contains("intrusion_summary", tools);
        Assert.DoesNotContain("intrusion_cloud", tools);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/cloud")).StatusCode);
    }
}
