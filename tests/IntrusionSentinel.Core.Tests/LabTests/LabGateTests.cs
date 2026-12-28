using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using ModelContextProtocol.Server;
using IntrusionSentinel.Server;
using IntrusionSentinel.Server.LabTests;
using IntrusionSentinel.Server.Sources;
using IntrusionSentinel.Server.Tools;
using Xunit;

namespace IntrusionSentinel.Core.Tests.LabTests;

/// <summary>A real server is never judged by a lab report: without the marker there is no tool and no service, whatever files are there.</summary>
public sealed class LabGateTests : IDisposable
{
    private const string Tool = "intrusion_lab_report";
    private static readonly string Marker = Path.Combine(LabTestKit.RepoRoot(), "lab/server/files/etc/intrusion-sentinel/lab.json");
    private readonly LabServerKit _kit = new();

    public void Dispose() => _kit.Dispose();

    private (bool Added, List<McpServerTool> Tools, bool Service) Register(string marker, string mode = ServerOptions.Logs)
    {
        // A valid record is there in every case.
        _kit.Record(RunRecordTests.Start(), RunRecordTests.End());
        var services = new ServiceCollection();
        services.AddLogging();
        var mcp = services.AddMcpServer().WithTools<IntrusionTools>();
        var added = mcp.AddLabTests(new ServerOptions { Mode = mode }, new LogFileOptions { LabMarkerFile = marker }, _kit.Options);
        using var provider = services.BuildServiceProvider();
        // The same services the MCP server lists its tools from.
        return (added, provider.GetServices<McpServerTool>().ToList(), services.Any(s => s.ServiceType == typeof(IHostedService)) && services.Any(s => s.ServiceType == typeof(LabTestService)));
    }

    [Fact]
    public void With_the_marker_the_tool_is_there_and_read_only()
    {
        var (added, tools, service) = Register(Marker);
        Assert.True(added && service);
        var tool = Assert.Single(tools, t => t.ProtocolTool.Name == Tool);
        Assert.True(tool.ProtocolTool.Annotations?.ReadOnlyHint);
        Assert.Contains("never a change of the server", tool.ProtocolTool.Description);
    }

    [Theory]
    [InlineData(ServerOptions.Simulated)]
    [InlineData(ServerOptions.Collector)]
    [InlineData(ServerOptions.Agent)]
    public void In_the_other_modes_it_is_not(string mode) => IsAbsent(Register(Marker, mode));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("{\"name\":")]
    public void Without_a_valid_marker_it_is_not(string? text)
    {
        var marker = Path.Combine(_kit.Dir, "lab.json");
        if (text is not null) File.WriteAllText(marker, text);
        IsAbsent(Register(marker));
    }

    [Fact]
    public void The_other_tools_do_not_change()
    {
        static IEnumerable<string> Names(List<McpServerTool> tools) => tools.Select(t => t.ProtocolTool.Name).Where(n => n != Tool).Order();
        Assert.Equal(Names(Register(Path.Combine(_kit.Dir, "none.json")).Tools), Names(Register(Marker).Tools));
    }

    [Fact]
    public void Nothing_that_a_customer_installs_carries_the_marker_or_the_expectations()
    {
        string Text(string path) => File.ReadAllText(Path.Combine(LabTestKit.RepoRoot(), path));
        var docker = Text("deploy/docker/Dockerfile");
        var lab = docker.IndexOf("FROM server AS lab", StringComparison.Ordinal);
        Assert.True(lab > 0);
        Assert.Contains("lab-tests.json", docker[lab..]);
        foreach (var text in new[] { docker[..lab], Text("deploy/linux/install.sh"), Text("deploy/package.sh"), Text("deploy/docker/compose.yml") })
        {
            // Instructions only: a comment may name the lab.
            var code = string.Join('\n', text.Split('\n').Where(l => !l.TrimStart().StartsWith('#')));
            foreach (var name in new[] { "lab-tests.json", "expectations.json", "lab-runs", "intrusion-sentinel/lab.json", "lab/server/files" }) Assert.DoesNotContain(name, code);
        }
    }

    private static void IsAbsent((bool Added, List<McpServerTool> Tools, bool Service) r)
    {
        Assert.False(r.Added);
        Assert.False(r.Service);
        Assert.NotEmpty(r.Tools);
        Assert.DoesNotContain(r.Tools, t => t.ProtocolTool.Name == Tool);
    }
}
