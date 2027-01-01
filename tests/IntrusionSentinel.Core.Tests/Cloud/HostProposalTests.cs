using IntrusionSentinel.Core.Cloud;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>Placing the hosts an application called against the organisation's resources (specs/007-azure-guided-setup).</summary>
public sealed class HostProposalTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 29, 12, 0, 0, TimeSpan.Zero);

    private static readonly ResourceHost[] Inventory =
    [
        new("app-shop-prod-01.azurewebsites.net", "app-shop-prod-01", "Microsoft.Web/sites", "rg-shop-prod", "Production", Now.AddDays(-400)),
        new("https://kv-shop-prod-01.vault.azure.net/", "kv-shop-prod-01", "Microsoft.KeyVault/vaults", "rg-shop-prod", "Production", Now.AddDays(-400)),
        new("shop.example.com", "app-shop-prod-01", "Microsoft.Web/sites", "rg-shop-prod", "Production", Now.AddDays(-400)),
        new("stshopprod.blob.core.windows.net", "stshopprod", "Microsoft.Storage/storageAccounts", "rg-shop-prod", "Production", Now.AddDays(-5)),
    ];

    private static HostPlacement One(string host, params string[] approved) =>
        Assert.Single(HostProposal.Place([new CalledHost(host, 10)], Inventory, approved, Now));

    [Fact]
    public void A_host_that_is_exactly_a_resources_host_name_is_yours_and_says_which_resource()
    {
        var p = One("app-shop-prod-01.azurewebsites.net");

        Assert.Equal((HostProposal.Yours, true, false), (p.Group, p.Proposed, p.New));
        Assert.Equal(("app-shop-prod-01", "Microsoft.Web/sites", "rg-shop-prod", "Production"), (p.Resource, p.Type, p.ResourceGroup, p.Subscription));
    }

    [Theory]
    [InlineData("APP-SHOP-PROD-01.azurewebsites.net")]      // case does not matter
    [InlineData("app-shop-prod-01.azurewebsites.net.")]     // nor a trailing dot
    [InlineData("app-shop-prod-01.azurewebsites.net:443")]  // nor the port
    [InlineData("kv-shop-prod-01.vault.azure.net")]         // the inventory gave it as an address
    public void The_same_host_written_another_way_is_still_yours(string host)
    {
        Assert.Equal(HostProposal.Yours, One(host).Group);
    }

    [Theory]
    [InlineData("app-shop-prod-01.azurewebsites.net.evil.example")]   // ends differently
    [InlineData("evil-app-shop-prod-01.azurewebsites.net")]           // another name that contains it
    [InlineData("app-shop-prod-02.azurewebsites.net")]                // the next number: nobody of yours made it
    [InlineData("app-shop-prod-01.azurewebsites.com")]                // another ending
    [InlineData("app-sh0p-prod-01.azurewebsites.net")]                // a look-alike
    [InlineData("anything.azurewebsites.net")]                        // the service's own domain proves nothing
    [InlineData("kv-shop-prod-01.vault.azure.net.example.org")]
    public void A_host_that_only_resembles_one_of_yours_is_not_placed_and_not_proposed(string host)
    {
        var p = One(host);

        Assert.Equal((HostProposal.NotPlaced, false), (p.Group, p.Proposed));
        Assert.Null(p.Resource);
    }

    [Fact]
    public void A_name_someone_chose_on_a_resource_is_shown_with_it_and_never_proposed()
    {
        // A custom domain of the web app: whoever may change the site may add one, an attacker with that right too. When
        // it was added is not known, so it is not "new" either: it is simply not under the yes that approves the rest.
        var p = One("shop.example.com");

        Assert.Equal((HostProposal.Named, false, false), (p.Group, p.Proposed, p.New));
        Assert.Equal("app-shop-prod-01", p.Resource);
    }

    [Fact]
    public void A_called_host_that_is_no_host_name_is_still_shown_and_can_never_be_placed()
    {
        var placed = HostProposal.Place([new CalledHost("203.0.113.7", 5), new CalledHost("odd_name$(id)", 1), new CalledHost("intranet", 2)], Inventory, [], Now);

        Assert.Equal(["203.0.113.7", "intranet", "odd_name??id?"], placed.Select(p => p.Host));
        Assert.All(placed, p => Assert.Equal((HostProposal.NotPlaced, false), (p.Group, p.Proposed)));
    }

    [Fact]
    public void Microsofts_platform_hosts_are_proposed_by_their_exact_names_only()
    {
        Assert.Equal((HostProposal.Platform, true), (One("login.microsoftonline.com").Group, One("login.microsoftonline.com").Proposed));
        Assert.Equal(HostProposal.Platform, One("graph.microsoft.com").Group);
        // Anyone can have a name under Microsoft's services: only the fixed ones count.
        Assert.Equal(HostProposal.NotPlaced, One("evil.microsoftonline.com").Group);
        Assert.Equal(HostProposal.NotPlaced, One("login.microsoftonline.com.evil.example").Group);
        Assert.Equal(HostProposal.NotPlaced, One("something.blob.core.windows.net").Group);
    }

    [Fact]
    public void A_resource_created_in_the_last_30_days_is_marked_new()
    {
        Assert.True(One("stshopprod.blob.core.windows.net").New);
        Assert.Equal(Now.AddDays(-5), One("stshopprod.blob.core.windows.net").Created);
        Assert.False(One("app-shop-prod-01.azurewebsites.net").New);
    }

    [Fact]
    public void An_internal_or_metadata_address_is_never_proposed_even_when_it_is_already_approved()
    {
        var placed = HostProposal.Place([new CalledHost("localhost.internal", 3, Internal: true)], Inventory, ["localhost.internal"], Now);

        var p = Assert.Single(placed);
        Assert.Equal((HostProposal.Internal, false, true), (p.Group, p.Proposed, p.Approved));
    }

    [Fact]
    public void What_is_already_approved_is_said_and_nothing_is_approved_by_being_placed()
    {
        Assert.True(One("app-shop-prod-01.azurewebsites.net", "APP-SHOP-PROD-01.azurewebsites.net").Approved);
        Assert.False(One("app-shop-prod-01.azurewebsites.net").Approved);
        Assert.True(One("unknown.example.org", "unknown.example.org").Approved);
    }

    [Fact]
    public void The_groups_come_in_order_and_the_most_called_first_and_a_host_called_twice_is_one_line()
    {
        var placed = HostProposal.Place(
        [
            new CalledHost("unknown.example.org", 900),
            new CalledHost("graph.microsoft.com", 4),
            new CalledHost("kv-shop-prod-01.vault.azure.net", 100),
            new CalledHost("app-shop-prod-01.azurewebsites.net", 40),
            new CalledHost("App-Shop-Prod-01.azurewebsites.net:443", 2),
            new CalledHost("gateway.internal.example", 7, Internal: true),
        ], Inventory, [], Now);

        Assert.Equal(["kv-shop-prod-01.vault.azure.net", "app-shop-prod-01.azurewebsites.net", "graph.microsoft.com", "unknown.example.org", "gateway.internal.example"],
            placed.Select(p => p.Host));
        Assert.Equal(42, placed[1].Calls);
    }

    [Theory]
    [InlineData("*.azurewebsites.net")]
    [InlineData("203.0.113.7")]
    [InlineData("2001:db8::1")]
    [InlineData("user@app-shop-prod-01.azurewebsites.net")]
    [InlineData("app shop.example.com")]
    [InlineData("localhost")]
    [InlineData("-bad.example.com")]
    [InlineData("")]
    public void What_is_not_a_host_name_is_no_host(string value)
    {
        Assert.Null(HostProposal.Normalize(value));
    }

    [Fact]
    public void The_list_of_resources_is_read_as_data_and_a_line_that_is_not_one_is_skipped()
    {
        var inventory = HostProposal.ReadInventory(
        [
            "app-shop-prod-01.azurewebsites.net\tapp-shop-prod-01\tMicrosoft.Web/sites\trg-shop-prod\tProduction\t2025-11-24T10:00:00Z",
            "https://kv-shop-prod-01.vault.azure.net/\tkv-shop-prod-01\tMicrosoft.KeyVault/vaults\trg-shop-prod\tProduction\t",
            "*.example.org\tpattern\tx\ty\tz\t",              // a pattern is not a host name
            "not a line of the list",
            "evil.example.org\tname\u0007with a bell\tx\ty\tz",
            "",
        ]);

        Assert.Equal(["app-shop-prod-01.azurewebsites.net", "kv-shop-prod-01.vault.azure.net", "evil.example.org"], inventory.Select(r => r.Host));
        Assert.Equal(new DateTimeOffset(2025, 11, 24, 10, 0, 0, TimeSpan.Zero), inventory[0].Created);
        Assert.Null(inventory[1].Created);
        Assert.DoesNotContain('\u0007', inventory[2].Resource);
    }

    // ---- every name of a resource (specification 016) ----

    private static ResourceHost Of(string host, string resource, string type) => new(host, resource, type, "rg-shop-prod", "Production", Now.AddDays(-400));

    private static readonly ResourceHost[] Names =
    [
        Of("https://cosmos-shop.documents.azure.com:443/", "cosmos-shop", "microsoft.documentdb/databaseaccounts"),
        Of("https://cosmos-shop-westeurope.documents.azure.com:443/", "cosmos-shop", "microsoft.documentdb/databaseaccounts"),
        Of("https://cosmos-shop-northeurope.documents.azure.com:443/", "cosmos-shop", "microsoft.documentdb/databaseaccounts"),
        Of("cosmos-shop.gremlin.cosmos.azure.com", "cosmos-shop", "microsoft.documentdb/databaseaccounts"),
        Of("cosmos-shop.gremlin.cosmosdb.azure.com", "cosmos-shop", "microsoft.documentdb/databaseaccounts"),
        Of("https://ai-shop.openai.azure.com/", "ai-shop", "microsoft.cognitiveservices/accounts"),
        Of("https://ai-shop.services.ai.azure.com", "ai-shop", "microsoft.cognitiveservices/accounts"),
        Of("https://ai-shop.cognitiveservices.azure.com", "ai-shop", "microsoft.cognitiveservices/accounts"),
        Of("https://westeurope-1.in.applicationinsights.azure.com", "appi-shop", "microsoft.insights/components"),
    ];

    [Theory]
    [InlineData("cosmos-shop-westeurope.documents.azure.com", "cosmos-shop")]
    [InlineData("cosmos-shop-northeurope.documents.azure.com:443", "cosmos-shop")]
    [InlineData("cosmos-shop.gremlin.cosmos.azure.com", "cosmos-shop")]
    [InlineData("cosmos-shop.gremlin.cosmosdb.azure.com", "cosmos-shop")]
    [InlineData("ai-shop.openai.azure.com", "ai-shop")]
    [InlineData("ai-shop.services.ai.azure.com", "ai-shop")]
    [InlineData("ai-shop.cognitiveservices.azure.com", "ai-shop")]
    public void A_regional_name_the_graph_interface_and_every_endpoint_of_an_ai_account_are_yours(string host, string resource)
    {
        var p = Assert.Single(HostProposal.Place([new CalledHost(host, 10)], Names, [], Now));
        Assert.Equal((HostProposal.Yours, true, resource), (p.Group, p.Proposed, p.Resource));
    }

    [Theory]
    [InlineData("cosmos-shop-westeurope2.documents.azure.com")]   // a region the account does not have
    [InlineData("cosmos-shops-westeurope.documents.azure.com")]   // one character more
    [InlineData("cosmos-shop.gremlin.cosmos.azure.com.evil.example")]
    [InlineData("ai-shop2.services.ai.azure.com")]
    [InlineData("ai-sh0p.openai.azure.com")]
    [InlineData("westeurope-2.in.applicationinsights.azure.com")] // another region's telemetry: no resource of yours names it
    public void A_name_that_only_resembles_a_resources_is_not_placed(string host)
    {
        var p = Assert.Single(HostProposal.Place([new CalledHost(host, 10)], Names, [], Now));
        Assert.Equal((HostProposal.NotPlaced, false), (p.Group, p.Proposed));
    }

    [Fact]
    public void Where_telemetry_is_sent_is_the_platforms_and_never_yours()
    {
        var p = Assert.Single(HostProposal.Place([new CalledHost("westeurope-1.in.applicationinsights.azure.com", 10)], Names, [], Now));
        Assert.Equal((HostProposal.Platform, true, false, "appi-shop"), (p.Group, p.Proposed, p.New, p.Resource));

        // A resource made this week, perhaps by someone else, in a region you do not use: it deserves the second look.
        ResourceHost[] recent = [new("westeurope-9.in.applicationinsights.azure.com", "appi-new", "microsoft.insights/components", "rg", "Production", Now.AddDays(-2))];
        Assert.True(Assert.Single(HostProposal.Place([new CalledHost("westeurope-9.in.applicationinsights.azure.com", 1)], recent, [], Now)).New);
    }
}
