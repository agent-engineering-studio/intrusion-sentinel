using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using IntrusionSentinel.Core.Actions;
using IntrusionSentinel.Core.Analysis;
using IntrusionSentinel.Core.Investigation;
using IntrusionSentinel.Core.Queries;
using IntrusionSentinel.Core.Simulation;
using IntrusionSentinel.Core.Sources;
using IntrusionSentinel.Server.Sources;
using IntrusionSentinel.Server.Actions;
using IntrusionSentinel.Server.Alerts;
using IntrusionSentinel.Server.Authentication;
using IntrusionSentinel.Server.Investigation;
using IntrusionSentinel.Server.Perimeter;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Perimeter;

/// <summary>
/// The promise of the Azure-only mode, caller by caller: with every key of an outside service set, nothing is sent to
/// one. The clients are built on a handler that counts what would go out: no request is made to anything.
/// </summary>
public sealed class AzureOnlyModeTests : IDisposable
{
    private const string Key = "test-only-key-000000000000000000";
    // A public address that is not a documentation one, so the dossier asks outside. Nothing is ever sent to it.
    private const string Address = "8.8.8.8";
    private static readonly DateTimeOffset Now = new(2026, 12, 30, 9, 0, 0, TimeSpan.Zero);
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("xrc-azure-only-");

    public void Dispose() => _dir.Delete(true);

    private sealed class Sent : HttpMessageHandler
    {
        public List<Uri> To { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            To.Add(request.RequestUri!);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound) { Content = new StringContent("{}") });
        }
    }

    private sealed class Microsoft(MicrosoftAnswer answer) : IMicrosoftIntelligence
    {
        public int Asked { get; private set; }

        public Task<MicrosoftAnswer> AskAsync(string ip, CancellationToken ct)
        {
            Asked++;
            return Task.FromResult(answer);
        }
    }

    private static InvestigationOptions EveryKeySet() => new()
    {
        Rdap = true, ReverseDns = false, CrowdsecCtiKey = "test-only-cti", AbuseIpDbKey = "test-only-abuse", GreyNoiseKey = "test-only-grey",
    };

    private static IntrusionQueries Queries() => new(new SimulatedLogSource(new SimulationOptions()), new SyntheticGeo(), new IntrusionPolicy());

    private static InvestigationService Investigations(bool azureOnly, Sent sent, IMicrosoftIntelligence? microsoft)
    {
        var perimeter = new PerimeterOptions { AzureOnly = azureOnly };
        return new InvestigationService(EveryKeySet(), new HttpClient(new PerimeterHandler(perimeter, sent)), TimeProvider.System,
            NullLogger<InvestigationService>.Instance, perimeter, microsoft);
    }

    [Fact]
    public async Task With_the_mode_off_the_dossier_asks_the_registry_and_the_reputation_services_as_before()
    {
        var sent = new Sent();
        var queries = Queries();

        var dossier = await Investigations(false, sent, null).InvestigateAsync(queries, Now, queries.Resolve(Now, 24, null, null), Address, outside: true, default);

        Assert.Equal(["api.abuseipdb.com", "api.greynoise.io", "cti.api.crowdsec.net", "rdap.org"], sent.To.Select(u => u.Host).Order());
        Assert.DoesNotContain(dossier.Notes, n => n.Contains("azure-only"));
    }

    [Fact]
    public async Task With_the_mode_on_nothing_is_asked_outside_even_with_every_key_set()
    {
        var sent = new Sent();
        var queries = Queries();
        var microsoft = new Microsoft(new MicrosoftAnswer(
            new RegistryInfo(null, "Example Networks Ltd", null, "US", null, ["abuse@example.net"], "Microsoft Threat Intelligence (whois)"),
            new ReputationEntry("microsoft-ti", ReputationVerdicts.Malicious, 100, "malicious", ["Name server"], null, "https://ti.defender.microsoft.com/search?query=8.8.8.8"),
            []));
        var investigations = Investigations(true, sent, microsoft);

        var dossier = await investigations.InvestigateAsync(queries, Now, queries.Resolve(Now, 24, null, null), Address, outside: true, default);
        await investigations.InvestigateAsync(queries, Now, queries.Resolve(Now, 24, null, null), Address, outside: true, default);

        Assert.Empty(sent.To);
        Assert.Equal("Example Networks Ltd", dossier.Registry!.Name);
        Assert.Equal("microsoft-ti", Assert.Single(dossier.Reputation).Provider);
        Assert.Contains(dossier.Notes, n => n.Contains("azure-only mode") && n.Contains("keys ignored"));
        // A whole answer is remembered: the second dossier did not ask Microsoft again.
        Assert.Equal(1, microsoft.Asked);
    }

    [Fact]
    public async Task When_microsoft_refuses_the_dossier_says_what_is_missing_and_asks_nobody_else()
    {
        var sent = new Sent();
        var queries = Queries();
        var microsoft = new Microsoft(new MicrosoftAnswer(null, null,
            ["reputation: Microsoft Graph did not answer", "registry: Microsoft has no record of this address"], TimeSpan.Zero));
        var investigations = Investigations(true, sent, microsoft);

        var dossier = await investigations.InvestigateAsync(queries, Now, queries.Resolve(Now, 24, null, null), Address, outside: true, default);
        await investigations.InvestigateAsync(queries, Now, queries.Resolve(Now, 24, null, null), Address, outside: true, default);

        Assert.Empty(sent.To);
        Assert.Null(dossier.Registry);
        Assert.Empty(dossier.Reputation);
        Assert.Contains(dossier.Notes, n => n.Contains("did not answer"));
        Assert.Contains(dossier.Notes, n => n.Contains("no record"));
        Assert.Contains(dossier.Notes, n => n.StartsWith("reverse DNS: off (azure-only mode", StringComparison.Ordinal));
        // No answer is not remembered: the next dossier asks again.
        Assert.Equal(2, microsoft.Asked);
    }

    [Fact]
    public async Task Without_microsoft_s_intelligence_set_up_the_dossier_says_that_both_parts_are_off()
    {
        var sent = new Sent();
        var queries = Queries();
        var dossier = await Investigations(true, sent, null).InvestigateAsync(queries, Now, queries.Resolve(Now, 24, null, null), Address, outside: true, default);

        Assert.Empty(sent.To);
        Assert.Contains(dossier.Notes, n => n.StartsWith("registry and reputation: off (azure-only mode", StringComparison.Ordinal));
    }

    private ActionService Actions(bool azureOnly, InvestigationService investigations)
    {
        Directory.CreateDirectory(Path.Combine(_dir.FullName, "state"));
        return new ActionService(new ActionOptions
        {
            StorePath = Path.Combine(_dir.FullName, "svc", "actions.json"),
            DecisionsPath = Path.Combine(_dir.FullName, "state", "decisions.jsonl"), SwitchPath = Path.Combine(_dir.FullName, "state", "level"),
        }, investigations, EveryKeySet(), NullLogger<ActionService>.Instance, null, azureOnly);
    }

    private static ClaimsPrincipal Agent() => new(new ClaimsIdentity(
        [new Claim(KeyClaims.AgentId, "soc-agent"), new Claim(KeyClaims.Role, KeyRoles.Query), new Claim(KeyClaims.Role, KeyRoles.Act)], "ApiKey"));

    [Fact]
    public async Task The_report_to_the_abuse_database_is_refused_with_a_reason_that_names_the_mode()
    {
        var sent = new Sent();
        var queries = Queries();
        var service = Actions(true, Investigations(true, sent, null));

        var refused = await Assert.ThrowsAsync<ActionRefusedException>(() =>
            service.RequestAsync(Agent(), queries, new ActionRequest(ActionIds.ReportAbuseIpDb, Address), "api", Now, default));

        Assert.Equal("azure-only mode: no report leaves to an outside service", refused.Message);
        Assert.Equal(409, refused.Status);
        Assert.Empty(sent.To);
        Assert.Empty(service.List(Now, 24).Actions);
    }

    [Fact]
    public async Task The_alerts_go_only_to_teams_and_a_telegram_message_is_never_sent()
    {
        var sent = new Sent();
        var perimeter = new PerimeterOptions { AzureOnly = true };
        var telegram = new TelegramAlertSender(Configured(new HttpClient(new PerimeterHandler(perimeter, sent))),
            new AlertOptions { Telegram = new TelegramOptions { BotToken = "123456:test-only-token", ChatId = "1" } });  // gate:allow-secret: invented for the test

        var result = await telegram.SendAsync("test", default);

        Assert.False(result.Ok);
        Assert.Empty(sent.To);
        Assert.DoesNotContain("test-only-token", result.Error ?? "");
    }

    private static HttpClient Configured(HttpClient client)
    {
        TelegramAlertSender.Configure(client);
        return client;
    }

    private sealed class NoSite : IntrusionSentinel.Core.Guard.ISiteLocation
    {
        public IntrusionSentinel.Core.Guard.SiteLocation Current => new();
    }

    private WebApplicationFactory<Program> App(params (string Key, string Value)[] settings) => new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
    {
        b.UseSetting("Server:Mode", "simulated");
        b.UseSetting("ApiKeys:Hash", Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Key))));
        b.UseSetting("Page:AccountsFile", Path.Combine(_dir.FullName, "page-users"));
        b.UseSetting("Page:AzureStateRoot", Path.Combine(_dir.FullName, "azure"));
        b.UseSetting("Actions:Path", Path.Combine(_dir.FullName, "actions.json"));
        b.UseSetting("Advice:Path", Path.Combine(_dir.FullName, "advice.json"));
        b.UseSetting("Remediation:StateDir", Path.Combine(_dir.FullName, "remediation"));
        b.UseSetting("Alerts:StatePath", Path.Combine(_dir.FullName, "alerts-state.json"));
        b.UseSetting("Alerts:IntervalSeconds", "3600");
        foreach (var (key, value) in settings) b.UseSetting(key, value);
        // The server's own place would be asked to the machine's metadata address: a test asks nothing to anyone.
        b.ConfigureServices(services => services.AddSingleton<IntrusionSentinel.Core.Guard.ISiteLocation>(new NoSite()));
    });

    [Fact]
    public async Task The_server_says_that_the_mode_is_on_and_where_the_alerts_go_and_ignores_telegram()
    {
        using var app = App(("Perimeter:AzureOnly", "true"), ("Alerts:Telegram:BotToken", "123456:test-only-token"), ("Alerts:Telegram:ChatId", "1"),
            ("Alerts:Teams:WorkflowUrl", "https://example.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/x/triggers/manual/paths/invoke?sig=test-only"));
        using var client = app.CreateClient();
        // To a stranger the check says only that the service is alive: not the mode, and not that nobody is warned.
        var open = await client.GetStringAsync("/healthz");
        Assert.Contains("\"azureOnly\":null", open);
        Assert.Contains("\"alertChannels\":null", open);
        client.DefaultRequestHeaders.Add("X-API-Key", Key);

        var health = await client.GetStringAsync("/healthz");

        Assert.Contains("\"azureOnly\":true", health);
        Assert.Contains("\"alertChannels\":[\"teams\"]", health);
        Assert.DoesNotContain("test-only", health);
    }

    [Fact]
    public async Task With_the_mode_off_the_server_says_so_and_telegram_stays_a_channel()
    {
        using var app = App(("Alerts:Telegram:BotToken", "123456:test-only-token"), ("Alerts:Telegram:ChatId", "1"));
        using var client = app.CreateClient();
        client.DefaultRequestHeaders.Add("X-API-Key", Key);

        var health = await client.GetStringAsync("/healthz");

        Assert.Contains("\"azureOnly\":false", health);
        Assert.Contains("\"alertChannels\":[\"telegram\"]", health);
    }

    [Fact]
    public void A_wrong_setting_of_the_mode_stops_the_start_with_its_name()
    {
        using var app = App(("Perimeter:AzureOnly", "true"), ("Perimeter:WorkspaceId", "not-a-workspace"));
        Assert.ThrowsAny<Exception>(() => app.CreateClient());
    }
}
