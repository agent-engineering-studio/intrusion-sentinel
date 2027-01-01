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
        // Where the machine's own server looks for the watches of a cloud: a folder of the test, never the machine's.
        b.UseSetting("Page:AzureStateRoot", Path.Combine(_dir.FullName, "state"));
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
    public async Task The_machines_own_server_answers_for_every_watch_with_its_one_key_and_only_reads()
    {
        // One watch of the machine, as it writes its report for the machine's own server (specification 015).
        var folder = Directory.CreateDirectory(Path.Combine(_dir.FullName, "state", "intrusion-sentinel-azure-staging")).FullName;
        var now = DateTimeOffset.UtcNow;
        var state = new IntrusionSentinel.Core.Cloud.CloudState();
        state.Signals["k"] = new IntrusionSentinel.Core.Cloud.CloudSignal("unapproved-host", "Critical", "models.attacker.example", now, now, 3,
            new Dictionary<string, string>(), "k") { FoundAt = now, SeenAt = now };
        var report = IntrusionSentinel.Core.Cloud.CloudReport.Build(state, [], now, new(TimeSpan.FromHours(2), TimeSpan.FromMinutes(15)), "shop staging", true, [], 720);
        File.WriteAllText(Path.Combine(folder, IntrusionSentinel.Core.Cloud.CloudWatches.FileName), System.Text.Json.JsonSerializer.Serialize(
            IntrusionSentinel.Core.Cloud.CloudWatches.ForFile("azure", report, now, 60), new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web)));

        using var app = App("simulated");
        using var client = WithKey(app);
        var tools = await Mcp(client, "tools/list");
        Assert.Contains("intrusion_summary", tools);
        // The two tools about the clouds are read-only, as every tool but the three that the constitution names.
        var source = File.ReadAllText(RepoFile("src", "IntrusionSentinel.Server", "Tools", "IntrusionTools.cs"));
        foreach (var tool in new[] { "intrusion_cloud_alerts", "intrusion_coverage" })
        {
            Assert.Contains($"\"name\":\"{tool}\"", tools);
            Assert.Contains($"[McpServerTool(Name = \"{tool}\", ReadOnly = true)", source);
        }

        var answer = await Mcp(client, "tools/call", """{"name":"intrusion_cloud_alerts","arguments":{}}""");
        Assert.Contains("models.attacker.example", answer);
        Assert.Contains("staging", answer);
        Assert.Contains("shop staging", answer);
        var coverage = await Mcp(client, "tools/call", """{"name":"intrusion_coverage","arguments":{}}""");
        Assert.Contains("staging", coverage);
        Assert.Contains("azure", coverage);

        // The same for a program that does not speak MCP, and nothing without a key.
        var api = await client.GetAsync("/api/cloud?watch=staging");
        Assert.Equal(HttpStatusCode.OK, api.StatusCode);
        Assert.Contains("models.attacker.example", await api.Content.ReadAsStringAsync());
        using var nobody = app.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await nobody.GetAsync("/api/cloud")).StatusCode);
    }

    [Fact]
    public async Task A_machine_with_no_watch_says_that_no_cloud_is_watched()
    {
        using var app = App("simulated");
        using var client = WithKey(app);
        var answer = await Mcp(client, "tools/call", """{"name":"intrusion_cloud_alerts","arguments":{}}""");
        // No watch wrote anything, and the answer is an answer, not an error.
        Assert.Contains("watches", answer);
        Assert.DoesNotContain("models.attacker.example", answer);
        Assert.DoesNotContain("\"isError\":true", answer);
    }

    private static string RepoFile(params string[] parts)
    {
        for (var dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            var candidate = Path.Combine([dir, .. parts]);
            if (File.Exists(candidate)) return candidate;
        }
        throw new FileNotFoundException($"{Path.Combine(parts)} not found in any parent of {AppContext.BaseDirectory}");
    }
}
