using IntrusionSentinel.Core.Guard;
using IntrusionSentinel.Server.Sources;
using IntrusionSentinel.Server.Tools;

namespace IntrusionSentinel.Server.LabTests;

/// <summary>
/// The gate of the lab's test report. Only the lab's image carries the marker (<see cref="LabMarker"/>): on every other host the
/// service and the tool are not registered, so no agent is offered the report and the record is never opened.
/// </summary>
public static class LabRegistration
{
    public static bool AddLabTests(this IMcpServerBuilder mcp, ServerOptions server, LogFileOptions logs, LabTestOptions options)
    {
        if (server.IsSimulated || server.IsCollector || server.IsAgent || !HasMarker(logs.LabMarkerFile)) return false;
        mcp.Services.AddSingleton(options);
        mcp.Services.AddSingleton<LabTestStore>();
        mcp.Services.AddSingleton(sp => LabTestService.Create(sp, options));
        mcp.Services.AddHostedService(sp => sp.GetRequiredService<LabTestService>());
        mcp.Services.AddScoped<LabTools>();
        mcp.WithTools<LabTools>();
        return true;
    }

    private static bool HasMarker(string path)
    {
        try { return File.Exists(path) && LabMarker.Parse(File.ReadAllText(path)) is not null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }
}
