using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using IntrusionSentinel.Core.Page;
using IntrusionSentinel.Core.Tests.Remediation;
using IntrusionSentinel.Server.Page;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

/// <summary>The reading of a person's role on the machine, with Azure's answers stored here: nothing is asked to Azure.</summary>
public sealed class MachineRolesTests
{
    private const string Machine = "/subscriptions/00000000-0000-0000-0000-0000000000aa/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-example";
    private const string Person = "11111111-2222-3333-4444-555555555555";
    private const string Token = "test-only-token-never-logged";
    private static readonly string Administrator =
        "{\"value\":[{\"properties\":{\"roleDefinitionId\":\"/providers/Microsoft.Authorization/roleDefinitions/" + MachineRole.AdministratorLogin +
        "\",\"scope\":\"" + Machine + "\"}}]}";
    private const string Nothing = "{\"value\":[]}";

    private readonly ManualClock _clock = new(new DateTimeOffset(2026, 12, 30, 9, 0, 0, TimeSpan.Zero));
    private readonly Answers _azure = new();

    private MachineRoles Roles(Func<CancellationToken, Task<string>>? token = null) =>
        new(new PageEntraOptions { MachineId = Machine, RoleCheckMinutes = 30 }, new HttpClient(_azure), token ?? (_ => Task.FromResult(Token)), _clock,
            NullLogger<MachineRoles>.Instance);

    private sealed class Answers : HttpMessageHandler
    {
        public Queue<(HttpStatusCode Status, string Body)> Next { get; } = new();
        public List<HttpRequestMessage> Asked { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Asked.Add(request);
            var (status, body) = Next.Dequeue();
            return Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body) });
        }
    }

    [Fact]
    public async Task The_role_is_asked_to_Azure_with_the_machine_s_identity_and_then_remembered()
    {
        _azure.Next.Enqueue((HttpStatusCode.OK, Administrator));
        var roles = Roles();

        Assert.True(await roles.IsAdministratorAsync(Person, fresh: false, default));
        Assert.True(await roles.IsAdministratorAsync(Person.ToUpperInvariant(), fresh: false, default));

        var asked = Assert.Single(_azure.Asked);
        Assert.Equal(HttpMethod.Get, asked.Method);
        Assert.Equal("management.azure.com", asked.RequestUri!.Host);
        Assert.Equal("Bearer " + Token, asked.Headers.Authorization!.ToString());
    }

    [Fact]
    public async Task A_role_taken_away_stops_counting_when_the_answer_is_too_old()
    {
        _azure.Next.Enqueue((HttpStatusCode.OK, Administrator));
        _azure.Next.Enqueue((HttpStatusCode.OK, Nothing));
        var roles = Roles();

        Assert.True(await roles.IsAdministratorAsync(Person, fresh: false, default));
        _clock.Now += TimeSpan.FromMinutes(29);
        Assert.True(await roles.IsAdministratorAsync(Person, fresh: false, default));
        _clock.Now += TimeSpan.FromMinutes(2);
        Assert.False(await roles.IsAdministratorAsync(Person, fresh: false, default));
        Assert.Equal(2, _azure.Asked.Count);
    }

    [Fact]
    public async Task At_the_sign_in_the_role_is_asked_again_whatever_is_remembered()
    {
        _azure.Next.Enqueue((HttpStatusCode.OK, Administrator));
        _azure.Next.Enqueue((HttpStatusCode.OK, Nothing));
        var roles = Roles();

        Assert.True(await roles.IsAdministratorAsync(Person, fresh: false, default));
        Assert.False(await roles.IsAdministratorAsync(Person, fresh: true, default));
        Assert.False(await roles.IsAdministratorAsync(Person, fresh: false, default));
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, "{\"error\":{\"code\":\"AuthorizationFailed\"}}")]
    [InlineData(HttpStatusCode.InternalServerError, "")]
    [InlineData(HttpStatusCode.OK, "<html>sign in</html>")]
    [InlineData(HttpStatusCode.Found, "")]
    public async Task An_answer_that_is_missing_or_refused_is_a_viewer_and_is_asked_again_soon(HttpStatusCode status, string body)
    {
        _azure.Next.Enqueue((status, body));
        _azure.Next.Enqueue((HttpStatusCode.OK, Administrator));
        var roles = Roles();

        Assert.False(await roles.IsAdministratorAsync(Person, fresh: false, default));
        Assert.False(await roles.IsAdministratorAsync(Person, fresh: false, default));
        Assert.Single(_azure.Asked);
        _clock.Now += TimeSpan.FromSeconds(61);
        Assert.True(await roles.IsAdministratorAsync(Person, fresh: false, default));
    }

    [Fact]
    public async Task An_administrator_becomes_a_viewer_when_Azure_stops_answering()
    {
        _azure.Next.Enqueue((HttpStatusCode.OK, Administrator));
        _azure.Next.Enqueue((HttpStatusCode.ServiceUnavailable, ""));
        var roles = Roles();

        Assert.True(await roles.IsAdministratorAsync(Person, fresh: false, default));
        _clock.Now += TimeSpan.FromMinutes(31);
        Assert.False(await roles.IsAdministratorAsync(Person, fresh: false, default));
    }

    [Fact]
    public async Task With_no_token_for_the_identity_nobody_is_an_administrator_and_Azure_is_not_asked()
    {
        var roles = Roles(_ => throw new Azure.Identity.CredentialUnavailableException("no identity on this machine"));

        Assert.False(await roles.IsAdministratorAsync(Person, fresh: true, default));
        Assert.Empty(_azure.Asked);
    }

    [Fact]
    public async Task What_is_not_the_id_of_an_account_is_never_asked_about()
    {
        var roles = Roles();

        Assert.False(await roles.IsAdministratorAsync("anna@example.org", fresh: true, default));
        Assert.False(await roles.IsAdministratorAsync(Person + "') or ('1'='1", fresh: true, default));
        Assert.Empty(_azure.Asked);
    }

    [Fact]
    public async Task A_long_answer_is_followed_to_its_end_but_not_for_ever()
    {
        const string more = "{\"value\":[],\"nextLink\":\"https://management.azure.com/next\"}";
        _azure.Next.Enqueue((HttpStatusCode.OK, more));
        _azure.Next.Enqueue((HttpStatusCode.OK, Administrator));
        Assert.True(await Roles().IsAdministratorAsync(Person, fresh: true, default));
        Assert.Equal("Bearer " + Token, _azure.Asked[1].Headers.Authorization!.ToString());

        _azure.Asked.Clear();
        for (var i = 0; i < 10; i++) _azure.Next.Enqueue((HttpStatusCode.OK, more));
        Assert.False(await Roles().IsAdministratorAsync(Person, fresh: true, default));
        Assert.Equal(5, _azure.Asked.Count);
    }
}
