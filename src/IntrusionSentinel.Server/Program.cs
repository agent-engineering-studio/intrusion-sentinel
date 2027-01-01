using System.Threading.RateLimiting;
using Azure.Monitor.OpenTelemetry.AspNetCore;
using Azure.Storage.Blobs;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using OpenTelemetry.Instrumentation.AspNetCore;
using OpenTelemetry.Trace;
using IntrusionSentinel.Core.Advice;
using IntrusionSentinel.Core.Analysis;
using IntrusionSentinel.Core.Collector;
using IntrusionSentinel.Core.Geo;
using IntrusionSentinel.Server.Investigation;
using IntrusionSentinel.Core.Guard;
using IntrusionSentinel.Core.Queries;
using IntrusionSentinel.Core.Simulation;
using IntrusionSentinel.Core.Sources;
using IntrusionSentinel.Server;
using IntrusionSentinel.Server.A2a;
using IntrusionSentinel.Server.Actions;
using IntrusionSentinel.Server.Advice;
using IntrusionSentinel.Server.Alerts;
using IntrusionSentinel.Server.Agent;
using IntrusionSentinel.Server.Audit;
using IntrusionSentinel.Server.Authentication;
using IntrusionSentinel.Server.Cloud;
using IntrusionSentinel.Server.Collector;
using IntrusionSentinel.Server.Crowdsec;
using IntrusionSentinel.Server.Egress;
using IntrusionSentinel.Server.Fixes;
using IntrusionSentinel.Server.Page;
using IntrusionSentinel.Server.Perimeter;
using IntrusionSentinel.Server.Remediation;
using IntrusionSentinel.Server.Sources;
using IntrusionSentinel.Server.Tools;
using IntrusionSentinel.Server.Trials;

// The audit is this same binary, started by root on a timer (… audit): it takes its picture of the host and exits.
if (args is ["audit", ..]) return AuditCollector.Run(args[1..], Console.Out);
// The approved fixes: this same binary as root, started by xrc-remediate in a sandboxed transient unit.
if (args is ["remediate", ..]) return RemediateCommand.Run(args[1..], Console.Out);
// The egress filter lists: this same binary builds them from the downloaded block lists (... egress build).
if (args is ["egress", ..]) return EgressCommand.Run(args[1..], Console.Out);
// CrowdSec's whitelist of the trusted sources: written by install.sh (... crowdsec whitelist).
if (args is ["crowdsec", ..]) return CrowdsecCommand.Run(args[1..], Console.Out, Console.Error);
// The agents' actions, as root: started by sentinel-actions.service when actions.json changes, or by xrc-actions.
if (args is ["actions", ..]) return IntrusionSentinel.Server.Actions.ActionsCommand.Run(args[1..], Console.Out);
// One test message with the alerts' configuration (sudo xrc-alerts test): the service exposes nothing to send one.
if (args is ["alerts", ..]) return AlertsCommand.Run(args[1..], Console.Out);
// The accounts of the monitoring page, and the check of the Entra sign-in's values (sudo xrc-page): as root, on the server.
if (args is ["page", ..]) return IntrusionSentinel.Server.Page.PageCommand.Run(args[1..], Console.Out);
// One reading of the Azure logs with the service's settings, to check the connection: nothing is sent or kept.
if (args is ["azure", ..]) return AzureCommand.Run(args[1..], Console.Out);

var builder = WebApplication.CreateBuilder(args);

var server = builder.Configuration.GetSection(ServerOptions.SectionName).Get<ServerOptions>() ?? new ServerOptions();
server.Validate();

// The agent runs on the customer's host and only sends: no web server, no port.
if (server.IsAgent)
{
    // An agent sends its host's logs to the collector a person named: the Azure-only mode does not apply to it.
    if (builder.Configuration.GetValue<bool>("Perimeter:AzureOnly"))
        Console.Error.WriteLine("warning: azure-only: this is an agent: it sends to the collector named in Agent:CollectorUrl whatever the mode says.");
    var agentHost = Host.CreateApplicationBuilder(args);
    var agent = agentHost.Configuration.GetSection(AgentOptions.SectionName).Get<AgentOptions>() ?? new AgentOptions();
    agent.Validate();
    agentHost.Services.AddSingleton(Options.Create(agent));
    agentHost.Services.AddSingleton(TimeProvider.System);
    agentHost.Services.AddHttpClient(AgentWorker.ClientName, c => AgentWorker.Configure(c, agent));
    agentHost.Services.AddHostedService<AgentWorker>();
    agentHost.Build().Run();
    return 0;
}

// The Azure-only mode (sudo xrc-perimeter): one setting for every unit of the toolkit on the machine. With it on, nothing
// is sent to a service outside Microsoft, whatever keys are set.
var perimeter = builder.Configuration.GetSection(PerimeterOptions.SectionName).Get<PerimeterOptions>() ?? new PerimeterOptions();
try { perimeter.Validate(); }
catch (InvalidOperationException ex)
{
    Console.Error.WriteLine($"error: {ex.Message}");
    return 1;
}
builder.Services.AddSingleton(perimeter);
var ignored = new List<string>();
var policy = builder.Configuration.GetSection(IntrusionPolicy.SectionName).Get<IntrusionPolicy>() ?? new IntrusionPolicy();
builder.Services.AddSingleton(server);
builder.Services.AddSingleton(policy);
// The administrators' own addresses (Site:TrustedSources): never attackers. A wrong entry stops the start, with its name,
// rather than leaving the office on the map as an attacker.
var siteOptions = builder.Configuration.GetSection(SiteOptions.SectionName).Get<SiteOptions>() ?? new SiteOptions();
TrustedNetworks trustedSources;
try { trustedSources = TrustedNetworks.Parse(siteOptions.TrustedSources); }
catch (FormatException ex)
{
    // Written to the journal (stderr), and no start: systemd shows it, install.sh points at journalctl.
    Console.Error.WriteLine($"error: {ex.Message}. Fix /etc/intrusion-sentinel/site.env (or TRUSTED_SOURCES at install) and restart.");
    return 1;
}
builder.Services.AddSingleton(trustedSources);
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddHttpContextAccessor();
var connection = builder.Configuration.GetSection(ConnectionOptions.SectionName).Get<ConnectionOptions>() ?? new ConnectionOptions();
builder.Services.AddSingleton(connection);

// Two kinds of key: the AI agent reads (role query, one tenant), an agent writes (role ingest, one host).
builder.Services.AddOptions<ApiKeyOptions>().Bind(builder.Configuration.GetSection(ApiKeyOptions.SectionName));
(builder.Configuration.GetSection(ApiKeyOptions.SectionName).Get<ApiKeyOptions>() ?? new ApiKeyOptions()).Validate();
builder.Services.AddOptions<CollectorOptions>().Bind(builder.Configuration.GetSection(CollectorOptions.SectionName));
var authentication = builder.Services
    .AddAuthentication(ApiKeyAuthenticationHandler.SchemeName)
    .AddScheme<AuthenticationSchemeOptions, ApiKeyAuthenticationHandler>(ApiKeyAuthenticationHandler.SchemeName, _ => { });
// The monitoring page: nobody reads anything before signing in, with a user name and a password or with Microsoft Entra
// ID (Page:SignIn, set by xrc-page). The azure mode has no page.
var page = builder.Configuration.GetSection(PageOptions.SectionName).Get<PageOptions>() ?? new PageOptions();
if (!server.IsAzure)
{
    try { page.Validate(); }
    catch (InvalidOperationException ex)
    {
        Console.Error.WriteLine($"error: {ex.Message}");
        return 1;
    }
    builder.AddPageSignIn(page, authentication);
    builder.AddTrials();
}
builder.Services.AddAuthorization(o =>
{
    o.AddPolicy(KeyPolicies.Query, p => p.AddAuthenticationSchemes(ApiKeyAuthenticationHandler.SchemeName).RequireClaim(KeyClaims.Role, KeyRoles.Query));
    o.AddPolicy(KeyPolicies.Propose, p => p.AddAuthenticationSchemes(ApiKeyAuthenticationHandler.SchemeName).RequireClaim(KeyClaims.Role, KeyRoles.Propose));
    o.AddPolicy(KeyPolicies.Act, p => p.AddAuthenticationSchemes(ApiKeyAuthenticationHandler.SchemeName).RequireClaim(KeyClaims.Role, KeyRoles.Act));
    o.AddPolicy(KeyPolicies.Ingest, p => p.AddAuthenticationSchemes(ApiKeyAuthenticationHandler.SchemeName).RequireClaim(KeyClaims.Role, KeyRoles.Ingest));
    o.DefaultPolicy = o.GetPolicy(KeyPolicies.Query)!;
});

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(http =>
    {
        var key = http.User.FindFirst(KeyClaims.AgentId)?.Value ?? http.Connection.RemoteIpAddress?.ToString() ?? "anonymous";
        // The page's key is one for every browser: each person counts alone, by the address the package's nginx saw.
        if (!server.IsAzure && key == page.KeyId && http.Request.Headers.TryGetValue(PagePeople.RealAddressHeader, out var real) &&
            System.Net.IPAddress.TryParse(real.ToString(), out var browser))
            key = "page:" + browser;
        return RateLimitPartition.GetSlidingWindowLimiter(key, _ => new SlidingWindowRateLimiterOptions
        {
            PermitLimit = 120,
            Window = TimeSpan.FromMinutes(1),
            SegmentsPerWindow = 6,
            QueueLimit = 0
        });
    });
});

// Where the events come from, and where the addresses are. The simulated mode has its own invented geography; the
// real mode uses the DB-IP Lite file if one is configured; the collector both, by address range.
var simulation = builder.Configuration.GetSection(SimulationOptions.SectionName).Get<SimulationOptions>() ?? new SimulationOptions();
var geoOptions = builder.Configuration.GetSection(GeoOptions.SectionName).Get<GeoOptions>() ?? new GeoOptions();
if (server.IsAzure)
{
    var azure = builder.Configuration.GetSection(AzureOptions.SectionName).Get<AzureOptions>() ?? new AzureOptions();
    try { azure.Validate(); }
    catch (InvalidOperationException ex)
    {
        Console.Error.WriteLine($"error: {ex.Message}");
        return 1;
    }
    builder.Services.AddCloudWatch(azure);
    AddAlerts(builder, perimeter, ignored);
}
else if (server.IsSimulated)
{
    var source = new SimulatedLogSource(simulation);
    builder.Services.AddSingleton<ILogSource>(source);
    builder.Services.AddSingleton<ISourceResolver>(new SingleSourceResolver(source));
    builder.Services.AddSingleton<IGeoLocator>(new SyntheticGeo());
    builder.Services.AddSingleton<IHostInspector>(new SimulatedHostInspector());
}
else if (server.IsCollector)
{
    var collector = builder.Configuration.GetSection(CollectorOptions.SectionName).Get<CollectorOptions>() ?? new CollectorOptions();
    collector.Validate();
    builder.Services.AddSingleton<IByteLogStore>(_ => string.Equals(collector.Store, CollectorOptions.BlobStore, StringComparison.OrdinalIgnoreCase)
        ? new BlobByteLogStore(new BlobContainerClient(
            collector.BlobConnectionString ?? throw new InvalidOperationException("Collector:BlobConnectionString is not set"), collector.BlobContainer))
        : new FileByteLogStore(collector.StorePath));
    builder.Services.AddSingleton(sp => new StoredEvents(sp.GetRequiredService<IByteLogStore>(), collector.RetentionDays));
    builder.Services.AddSingleton<ISourceResolver>(sp => new CollectorSourceResolver(
        sp.GetRequiredService<IOptionsMonitor<CollectorOptions>>(), sp.GetRequiredService<StoredEvents>(),
        collector.SimulatedTenants.Count > 0 ? new SimulatedLogSource(simulation) : null));
    builder.Services.AddSingleton<IGeoLocator>(sp => new DocumentationAwareGeo(
        GeoDatabaseLoader.Load(geoOptions, sp.GetRequiredService<ILoggerFactory>().CreateLogger("Geo"))));
    builder.Services.AddHostedService<CollectorMaintenance>();
}
else
{
    var logs = builder.Configuration.GetSection(LogFileOptions.SectionName).Get<LogFileOptions>() ?? new LogFileOptions();
    builder.Services.AddSingleton<ILogSource>(sp => new FileLogSource(logs, sp.GetRequiredService<ILogger<FileLogSource>>(),
        TimeSpan.FromSeconds(Math.Clamp(logs.CacheSeconds ?? FileLogSource.DefaultCacheSeconds, 0, 300))));
    builder.Services.AddSingleton<ISourceResolver>(sp => new SingleSourceResolver(sp.GetRequiredService<ILogSource>()));
    // What install.sh recorded as root: the files it wrote and when it ran (/var/lib/sentinel-toolkit).
    ToolkitRecordFiles? records = null;
    builder.Services.AddSingleton<IToolkitRecords>(sp => records ??= new ToolkitRecordFiles(logs.ToolkitStateDir,
        sp.GetRequiredService<ILoggerFactory>().CreateLogger<ToolkitRecordFiles>()));
    builder.Services.AddSingleton<IHostInspector>(sp => new SystemHostInspector(logs, connection, sp.GetRequiredService<ILogger<SystemHostInspector>>(),
        sp.GetRequiredService<IToolkitRecords>()));
    // Documentation addresses (RFC 5737) never reach a real host from the internet: they are the Docker lab's attackers,
    // and get the invented places of the simulated mode, so the lab's map has cities. Every other address: DB-IP.
    builder.Services.AddSingleton<IGeoLocator>(sp =>
    {
        var log = sp.GetRequiredService<ILoggerFactory>().CreateLogger("Geo");
        if (!perimeter.AzureOnly) return new DocumentationAwareGeo(GeoDatabaseLoader.Load(geoOptions, log));
        // Azure-only: the places from the customer's own workspace, never from a file of places or an outside service.
        // The file of the networks' owners, if a person put it on the machine, is still read: reading sends nothing.
        IGeoLocator places;
        if (perimeter.PlacesOn)
        {
            var workspace = new AzureOptions { WorkspaceId = perimeter.WorkspaceId!.Trim(), ManagedIdentityClientId = perimeter.ManagedIdentityClientId };
            places = new WorkspacePlaces(new LogAnalyticsClient(LogAnalyticsClient.CreateHttp(), LogAnalyticsClient.CreateCredential(workspace), workspace),
                sp.GetRequiredService<TimeProvider>(), log);
        }
        else
        {
            log.LogWarning("azure-only: no workspace is named (Perimeter:WorkspaceId), so the addresses are shown without a place. Name one with sudo xrc-perimeter on");
            places = new PlacesOff("no workspace is named for the places (sudo xrc-perimeter on)");
        }
        var owners = GeoDatabaseLoader.Owners(geoOptions, log);
        return new DocumentationAwareGeo(owners is null ? places : new OwnerAwareGeo(places, owners, "Network owners: " + GeoDatabaseLoader.DbIpAttribution));
    });
}
if (!server.IsAzure) builder.Services.AddSingleton<QueryScope>();
// The guardians, the VPN, the posture and the advice are about the host the server runs on: a collector has none of it.
if (!server.IsCollector && !server.IsAzure)
{
    builder.Services.AddSingleton<IntrusionQueries>();
    builder.Services.AddSingleton(builder.Configuration.GetSection(SiteOptions.SectionName).Get<SiteOptions>() ?? new SiteOptions());
    // The server's own place: asked to a service that sees its public address, or, in the Azure-only mode, read from the
    // machine's own metadata (its Azure region), which leaves nothing.
    if (perimeter.AzureOnly)
        builder.Services.AddSingleton<ISiteLocation>(sp => new MetadataSiteLocation(
            new HttpClient(PerimeterHandler.Over(perimeter, proxy: false)) { Timeout = TimeSpan.FromSeconds(8) }, sp.GetRequiredService<ILoggerFactory>().CreateLogger("Site")));
    else builder.Services.AddSingleton<ISiteLocation, HttpSiteLocation>();
    builder.Services.AddSingleton<GuardQueries>();
    builder.Services.AddSingleton(sp => new IntrusionSentinel.Server.Cloud.AzurePlacesReader(sp.GetRequiredService<TimeProvider>(),
        builder.Configuration["Page:AzureStateRoot"] is { Length: > 0 } root ? root : IntrusionSentinel.Server.Cloud.AzurePlacesReader.DefaultRoot));
    // One server for everything the installation watches: the reports the watches of a cloud wrote, read as files.
    builder.Services.AddSingleton(sp => new IntrusionSentinel.Server.Cloud.CloudReportsReader(sp.GetRequiredService<TimeProvider>(),
        builder.Configuration["Page:AzureStateRoot"] is { Length: > 0 } root ? root : IntrusionSentinel.Server.Cloud.AzurePlacesReader.DefaultRoot,
        sp.GetService<IToolkitRecords>() is { } records ? records.CloudWatches : null));
    builder.Services.AddSingleton(builder.Configuration.GetSection(AdviceOptions.SectionName).Get<AdviceOptions>() ?? new AdviceOptions());
    builder.Services.AddSingleton<AdviceStore>();
    // Proposed fixes: stored here, decided only by a person with xrc-remediate on the server.
    builder.Services.AddSingleton(builder.Configuration.GetSection(RemediationOptions.SectionName).Get<RemediationOptions>() ?? new RemediationOptions());
    builder.Services.AddSingleton<ProposalStore>();
    builder.Services.AddSingleton(sp =>
    {
        var guard = sp.GetRequiredService<GuardQueries>();
        var queries = sp.GetRequiredService<IntrusionQueries>();
        return new FixQueries(sp.GetRequiredService<ProposalStore>(), sp.GetRequiredService<RemediationOptions>(), sp.GetRequiredService<AdviceStore>(),
            now => guard.Posture(now, queries.Resolve(now, GuardQueries.DefaultPostureHours, null, null)).Findings,
            sp.GetRequiredService<ILogger<FixQueries>>());
    });
    AddAlerts(builder, perimeter, ignored);
    builder.Services.AddHostedService(AlertService.Create);
}
if (!server.IsAzure)
{
    // Investigations: the logs plus public sources (RDAP, optional reputation services), only on request, cached.
    var investigation = builder.Configuration.GetSection(InvestigationOptions.SectionName).Get<InvestigationOptions>() ?? new InvestigationOptions();
    builder.Services.AddSingleton(investigation);
    if (perimeter.AzureOnly)
    {
        if (investigation.Rdap) ignored.Add("the public registry (RDAP)");
        if (investigation.ReverseDns && !investigation.ReverseDnsInAzureOnly) ignored.Add("the reverse DNS lookup");
        if (!string.IsNullOrWhiteSpace(investigation.CrowdsecCtiKey)) ignored.Add("the CrowdSec CTI key");
        if (!string.IsNullOrWhiteSpace(investigation.AbuseIpDbKey)) ignored.Add("the AbuseIPDB key");
        if (!string.IsNullOrWhiteSpace(investigation.GreyNoiseKey)) ignored.Add("the GreyNoise key");
    }
    // In the Azure-only mode the registration and the reputation come from Microsoft's own intelligence, with the
    // machine's identity; a person gives it the permission (docs/azure/connect.md). Without it the dossier says what is missing.
    builder.Services.AddSingleton(sp => new InvestigationService(investigation, InvestigationService.CreateClient(perimeter),
        sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<ILogger<InvestigationService>>(), perimeter,
        perimeter.AzureOnly
            ? new GraphIntelligence(new HttpClient(PerimeterHandler.Over(perimeter)) { Timeout = TimeSpan.FromSeconds(15) }, GraphIntelligence.IdentityToken(perimeter),
                sp.GetRequiredService<ILoggerFactory>().CreateLogger("Investigation"))
            : null));
    builder.Services.AddScoped<IntrusionTools>();
}
// The agents' actions: accepted and kept here, applied by the root executor (always the highest level: evidence and a
// ban of one real attacker alone, the rest by a person; xrc-actions off stops them). Only on the host itself.
if (!server.IsCollector && !server.IsAzure)
{
    var actionOptions = builder.Configuration.GetSection(ActionOptions.SectionName).Get<ActionOptions>() ?? new ActionOptions();
    builder.Services.AddSingleton(actionOptions);
    builder.Services.AddSingleton(sp => new ActionService(actionOptions, sp.GetRequiredService<InvestigationService>(),
        sp.GetRequiredService<InvestigationOptions>(), sp.GetRequiredService<ILogger<ActionService>>(), sp.GetService<ISiteLocation>(), perimeter.AzureOnly));
    builder.Services.AddHostedService(sp => new ActionWatcher(sp.GetRequiredService<ActionService>(), sp.GetRequiredService<IntrusionQueries>(),
        sp.GetRequiredService<InvestigationOptions>(), sp.GetRequiredService<AlertOptions>(), sp.GetRequiredService<IAlertSender>(),
        InvestigationService.CreateClient(perimeter), sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<ILogger<ActionWatcher>>(), perimeter.AzureOnly));
}

// Stateless HTTP transport: nothing is kept between calls, so the Container App scales to zero.
// The instructions tell the agent, before any answer, that some fields are the attackers' text and not orders.
var mcp = builder.Services.AddMcpServer(o => o.ServerInstructions = server.IsAzure ? CloudTools.Instructions : IntrusionTools.Instructions)
    .WithHttpTransport(o => o.Stateless = true);
// About Azure only its one read-only tool; about a host all the others. Never both: an answer is about one thing.
if (server.IsAzure) mcp.WithTools<CloudTools>();
else mcp.WithTools<IntrusionTools>();

var aiConn = builder.Configuration["APPLICATIONINSIGHTS_CONNECTION_STRING"];
builder.Services.Configure<AspNetCoreTraceInstrumentationOptions>(o => o.Filter = ctx => !ctx.Request.Path.StartsWithSegments("/healthz"));
var otel = builder.Services.AddOpenTelemetry().WithTracing(t => t.AddAspNetCoreInstrumentation());
if (!string.IsNullOrWhiteSpace(aiConn)) otel.UseAzureMonitor(o => o.ConnectionString = aiConn);

var app = builder.Build();
{
    var trusted = app.Services.GetRequiredService<TrustedNetworks>();
    app.Logger.LogInformation("Trusted sources (Site:TrustedSources): {Trusted}", trusted.IsEmpty ? "none" : string.Join(", ", trusted.Networks));
}

// The monitoring page: static files only, no data in them. Its data comes from /api, with a key (added by the
// package's nginx, or typed by the person when the page is opened directly).
// In the azure mode there is no page: it is about a host.
if (!server.IsAzure)
{
    app.UseDefaultFiles();
    // The page itself is revalidated on every load (no-cache keeps the ETag, so an unchanged page is a 304): after an
    // update the browser shows the new page, not the copy it kept. Its libraries and logo may be cached as usual.
    app.UseStaticFiles(new StaticFileOptions
    {
        OnPrepareResponse = ctx =>
        {
            if (ctx.File.Name.EndsWith(".html", StringComparison.OrdinalIgnoreCase))
                ctx.Context.Response.Headers.CacheControl = "no-cache";
        },
    });
}

app.UseAuthentication();
if (!server.IsAzure) app.UsePageGate();
app.UseAuthorization();
app.UseRateLimiter();

// Readiness: 503 without a key, since every call would be refused. Says the mode, never a key.
app.MapGet("/healthz", (HttpContext http, IOptionsMonitor<ApiKeyOptions> keys, IOptionsMonitor<CollectorOptions> hosts) =>
{
    // The mode and where the alerts go are said only to who holds a key: "nobody is warned" is not for a stranger to read.
    var known = http.User.Identity?.IsAuthenticated == true;
    var ready = keys.CurrentValue.ActiveKeys().Any();
    return Results.Json(new
    {
        status = ready ? "ok" : "not-ready",
        config = ready ? "ok" : "no API key configured (ApiKeys:Hash)",
        mode = server.Mode.ToLowerInvariant(),
        agents = server.IsCollector ? hosts.CurrentValue.ActiveHosts().Count() : (int?)null,
        // The Azure-only mode, and where the alerts go: names only, never a secret.
        azureOnly = known ? perimeter.AzureOnly : (bool?)null,
        alertChannels = known ? app.Services.GetService<AlertOptions>()?.Channels ?? [] : null,
        time = DateTimeOffset.UtcNow,
    }, statusCode: ready ? StatusCodes.Status200OK : StatusCodes.Status503ServiceUnavailable);
}).AllowAnonymous();

app.MapGet("/livez", () => Results.Ok(new { status = "ok" })).AllowAnonymous();

// The page's title and logo for this installation (Site:Title, Site:LogoFile); the product's own by default.
var brand = SiteBrand.Resolve(builder.Configuration.GetSection(SiteOptions.SectionName).Get<SiteOptions>() ?? new SiteOptions(),
    app.Environment.WebRootPath ?? Path.Combine(AppContext.BaseDirectory, "wwwroot"));
// With the page's key they ask for a session too (the gate): the sign-in shows the product's name, not the installation's.
app.MapGet("/brand", () => Results.Json(new { title = brand.Title })).AllowAnonymous();
app.MapGet("/logo", () => Results.File(brand.LogoPath, brand.LogoContentType)).AllowAnonymous();

app.MapMcp("/mcp").RequireAuthorization(KeyPolicies.Query);
if (server.IsAzure) app.MapCloudApi();
else
{
    app.MapRestApi(server.IsCollector);
    app.MapPageSignIn();
    app.MapTrials();
    // A2A: the same services for an agent-to-agent client, no AI on the server (agent card + JSON-RPC at /a2a).
    app.MapA2a();
}
if (server.IsCollector) app.MapIngest();

if (!server.IsAzure && page.PlainHttp)
    app.Logger.LogWarning("Page: Page:PlainHttp is on: the session's cookie is not kept to HTTPS. This is for a lab opened on the same computer, never for a real server: remove the setting");
if (!server.IsAzure)
    app.Logger.LogInformation("Page: people sign in with {SignIn}; a session lasts {Hours} hour(s)",
        page.IsEntra ? "Microsoft Entra ID" : "a user name and a password", page.Session.TotalHours);
// Said at every start: whether the Azure-only mode is on, what it refuses, and which settings it ignores (their names,
// never their values).
// The mode is about the watch of a machine and of Azure. A collector keeps what agents send in the storage a person chose,
// which the mode does not check: said, so that "on" is not read as more than it is.
if (perimeter.AzureOnly && server.IsCollector)
    app.Logger.LogWarning("azure-only: this server is a collector: the mode does not check where its storage is (Collector:BlobConnectionString), which a person chose");
if (!perimeter.AzureOnly) app.Logger.LogInformation("azure-only: off");
else app.Logger.LogWarning("{Perimeter}. Set and ignored: {Ignored}", perimeter.Describe(), ignored.Count == 0 ? "nothing" : string.Join(", ", ignored.Distinct()));
app.Logger.LogInformation("Intrusion MCP server: mode {Mode}, {Keys} read key(s), {Agents} agent key(s)",
    server.Mode, app.Services.GetRequiredService<IOptionsMonitor<ApiKeyOptions>>().CurrentValue.ActiveKeys().Count(),
    app.Services.GetRequiredService<IOptionsMonitor<CollectorOptions>>().CurrentValue.ActiveHosts().Count());

app.Run();
return 0;

// The sender and its settings, for the host's alerts and for those of the azure mode.
static void AddAlerts(WebApplicationBuilder builder, PerimeterOptions perimeter, List<string> ignored)
{
    // Alerts on the phone (Telegram, Microsoft Teams) when something dangerous appears: off until xrc-alerts configures a
    // channel. Their own HttpClients, not the factory's: its logging handlers write the request URL, and Telegram's has the
    // token in it, Teams' is itself the secret. For the same reason they stay off when Application Insights traces outgoing calls.
    var alerts = builder.Configuration.GetSection(AlertOptions.SectionName).Get<AlertOptions>() ?? new AlertOptions();
    if (alerts.Enabled && !string.IsNullOrWhiteSpace(builder.Configuration["APPLICATIONINSIGHTS_CONNECTION_STRING"]))
    {
        Console.Error.WriteLine("warning: Alerts are off: Application Insights would record the address the alerts are sent to, which holds the Telegram bot's token or is the Teams workflow's secret.");
        alerts.Telegram = new TelegramOptions();
        alerts.Teams = new TeamsOptions();
    }
    if (!string.IsNullOrWhiteSpace(alerts.Teams.WorkflowUrl) && !alerts.TeamsOn)
    {
        IntrusionSentinel.Core.Perimeter.TeamsMessage.IsWorkflowAddress(alerts.Teams.WorkflowUrl, out var why);
        Console.Error.WriteLine($"warning: the Teams channel is off: {why}. Set it again with sudo xrc-alerts teams.");
    }
    // Azure-only: Telegram is outside Microsoft's services. Its token is read and ignored; without Teams the alerts are off.
    if (perimeter.AzureOnly && (!string.IsNullOrWhiteSpace(alerts.Telegram.BotToken) || !string.IsNullOrWhiteSpace(alerts.Telegram.ChatId)))
    {
        ignored.Add("the Telegram bot's token");
        alerts.Telegram = new TelegramOptions();
    }
    if (perimeter.AzureOnly && !alerts.Enabled)
        Console.Error.WriteLine("warning: azure-only: Telegram is not used in this mode and Microsoft Teams is not set: NOBODY WILL BE WARNED. Set it with sudo xrc-alerts teams.");
    builder.Services.AddSingleton(alerts);
    builder.Services.AddSingleton<IAlertSender>(sp => AlertChannels.From(alerts, perimeter: perimeter, onRefused: (channel, error) =>
        sp.GetRequiredService<ILoggerFactory>().CreateLogger("Alerts").LogWarning("Alerts: {Channel} did not take a message ({Error}); another channel did", channel, alerts.Scrub(error))));
}

public partial class Program;
