using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using IntrusionSentinel.Core.Guard;

namespace IntrusionSentinel.Core.Tests.Support;

/// <summary>
/// The one way a test starts the real <c>Program</c>. The server's own place is fixed and empty: left to itself it would
/// be asked to services outside the machine, and no test calls out. Each test adds its settings with
/// <c>WithWebHostBuilder</c>.
/// </summary>
public sealed class SentinelHost : WebApplicationFactory<Program>
{
    public sealed class NoSite : ISiteLocation
    {
        public SiteLocation Current => new();
    }

    // Runs after the server's own registrations, so this one wins.
    protected override void ConfigureWebHost(IWebHostBuilder builder) =>
        builder.ConfigureServices(services => services.AddSingleton<ISiteLocation>(new NoSite()));
}
