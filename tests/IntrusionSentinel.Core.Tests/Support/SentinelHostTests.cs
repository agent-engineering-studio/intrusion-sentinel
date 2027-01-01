using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using IntrusionSentinel.Core.Guard;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Support;

/// <summary>No test calls out: every test server is the shared one, and the shared one asks nobody where it is.</summary>
public sealed class SentinelHostTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("xrc-host-");

    public void Dispose() => _dir.Delete(true);

    /// <summary>Stands in only when the shared host has no fixed place, so that a failing run never builds the real lookup.</summary>
    private sealed class Guard : ISiteLocation
    {
        public SiteLocation Current => new();
    }

    [Fact]
    public void No_test_file_but_the_shared_host_builds_a_plain_test_server()
    {
        const string Factory = @"(?:[\w.]+\.)?WebApplicationFactory\s*<\s*(?:global::)?Program\s*>";
        // A direct construction, a target-typed one, a subclass, or a fixture that xunit constructs.
        var plain = new Regex($@"new\s+{Factory}|{Factory}\??\s+\w+\s*=\s*new\s*\(|\bclass\s[^{{;]*:\s*{Factory}|IClassFixture\s*<\s*{Factory}");
        var root = TestSources();
        string[] allowed = ["Support/SentinelHost.cs", "Support/SentinelHostTests.cs"];
        var files = Directory.EnumerateFiles(root, "*.cs", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(root, f).Replace('\\', '/'))
            .Where(f => !f.StartsWith("bin/", StringComparison.Ordinal) && !f.StartsWith("obj/", StringComparison.Ordinal))
            .ToArray();
        Assert.Contains(allowed[0], files);

        var offenders = files.Except(allowed).Where(f => plain.IsMatch(File.ReadAllText(Path.Combine(root, f)))).Order(StringComparer.Ordinal).ToArray();

        Assert.True(offenders.Length == 0, $"These build their own test server instead of SentinelHost, and can call out: {string.Join(", ", offenders)}");
    }

    [Fact]
    public void The_shared_host_in_simulated_mode_has_a_fixed_place_and_never_looks_itself_up()
    {
        using var shared = new SentinelHost();
        using var app = shared.WithWebHostBuilder(b =>
        {
            b.UseSetting("Server:Mode", "simulated");
            b.UseSetting("Page:AccountsFile", Path.Combine(_dir.FullName, "page-users"));
            b.UseSetting("Page:AzureStateRoot", Path.Combine(_dir.FullName, "azure"));
            b.UseSetting("Actions:Path", Path.Combine(_dir.FullName, "actions.json"));
            b.UseSetting("Advice:Path", Path.Combine(_dir.FullName, "advice.json"));
            b.UseSetting("Remediation:StateDir", Path.Combine(_dir.FullName, "remediation"));
            b.UseSetting("Alerts:StatePath", Path.Combine(_dir.FullName, "alerts-state.json"));
            // Runs after the shared host's own registrations and before anything is built.
            b.ConfigureServices(services =>
            {
                if (services.Last(s => s.ServiceType == typeof(ISiteLocation)).ImplementationInstance is not SentinelHost.NoSite)
                    services.AddSingleton<ISiteLocation>(new Guard());
            });
        });

        var site = app.Services.GetRequiredService<ISiteLocation>();

        Assert.IsType<SentinelHost.NoSite>(site);
    }

    private static string TestSources()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var sources = Path.Combine(dir.FullName, "tests", "IntrusionSentinel.Core.Tests");
            if (Directory.Exists(sources)) return sources;
        }
        throw new DirectoryNotFoundException($"The test sources are not in any parent of {AppContext.BaseDirectory}");
    }
}
