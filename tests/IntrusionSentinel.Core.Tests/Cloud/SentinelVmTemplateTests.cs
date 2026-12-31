using System.Text.RegularExpressions;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>deploy/azure/sentinel-vm.bicep, the machine's template, read as text: what the private way in
/// (<c>privateLink</c>) may add, and what it must never add. No test deploys or compiles anything.</summary>
public sealed class SentinelVmTemplateTests
{
    private static readonly string Template = File.ReadAllText(RepoFile("deploy", "azure", "sentinel-vm.bicep"));

    [Fact]
    public void The_private_way_is_off_unless_a_person_asks()
    {
        Assert.Contains("param privateLink bool = false\n", Template);
        // The two new resources exist only with the switch; the two changed ones get their extra part only with it.
        Assert.Contains("resource balancer 'Microsoft.Network/loadBalancers@2024-05-01' = if (privateLink) {", Template);
        Assert.Contains("resource privateService 'Microsoft.Network/privateLinkServices@2024-05-01' = if (privateLink) {", Template);
        Assert.Contains("      ], privateLink ? [\n        privateLinkPrefix\n      ] : [])", Template);
        Assert.Contains("    ], privateLink ? [\n      {", Template);
        Assert.Contains("        }, privateLink ? {\n", Template);
        Assert.Contains("        } : {})\n", Template);
        // Off, the three outputs are empty.
        Assert.Contains("output privateLinkServiceId string = privateLink ? privateService.id : ''", Template);
        Assert.Contains("output privateLinkAlias string = privateLink ? privateService!.properties.alias : ''", Template);
        Assert.Contains("output privateLinkRange string = privateLink ? privateLinkPrefix : ''", Template);
    }

    [Fact]
    public void The_private_way_takes_port_443_only_and_its_health_check_is_a_bare_connection()
    {
        var balancer = Resource("balancer");
        Assert.Contains("    name: 'Standard'\n", balancer);
        // Internal: its front end is in a subnet, and it names no public address.
        Assert.Contains("            id: '${network.id}/subnets/${privateSubnetName}'", balancer);
        Assert.DoesNotContain("publicIPAddress", balancer);
        Assert.Single(Regex.Matches(balancer, @"\n      \{\n        name: 'https'\n        properties: \{\n          frontendIPConfiguration:"));
        Assert.Contains("          protocol: 'Tcp'\n          frontendPort: 443\n          backendPort: 443\n", balancer);
        Assert.Contains("          protocol: 'Tcp'\n          port: 443\n", balancer);
        // Every port named in the balancer is 443, and no probe asks for a page.
        Assert.All(Regex.Matches(balancer, @"[Pp]ort: (\d+)"), m => Assert.Equal("443", m.Groups[1].Value));
        Assert.DoesNotContain("requestPath", balancer);
        Assert.DoesNotContain("'Http", balancer);
        Assert.DoesNotContain("inboundNatRules", balancer);
        Assert.DoesNotContain("outboundRules", balancer);
        Assert.Contains("          enableTcpReset: true\n", balancer);
        Assert.Contains("          idleTimeoutInMinutes: 4\n", balancer);
    }

    [Fact]
    public void Nobody_finds_the_service_without_a_role_and_no_connection_is_approved_by_itself()
    {
        var service = Resource("privateService");
        Assert.Contains("    visibility: {\n      subscriptions: []\n    }\n", service);
        Assert.Contains("    autoApproval: {\n      subscriptions: []\n    }\n", service);
        Assert.Contains("    enableProxyProtocol: false\n", service);
        Assert.DoesNotContain("'*'", service);
        // Its addresses come from the range of its own, which is the one a person gives to the install.
        Assert.Contains("            id: '${network.id}/subnets/${privateSubnetName}'", service);
        Assert.Contains("          privateLinkServiceNetworkPolicies: 'Disabled'\n", Template);
    }

    [Fact]
    public void The_private_way_opens_nothing_to_the_internet_and_gives_no_role()
    {
        // One public address, the machine's own, as before; it stays on the card with the private way too.
        Assert.Single(Regex.Matches(Template, @"'Microsoft\.Network/publicIPAddresses@"));
        var card = Resource("card");
        Assert.Contains("          publicIPAddress: {\n            id: publicAddress.id\n          }\n", card);
        // The firewall's rules are the ones it had: one optional rule for 443 from named addresses, three for going out.
        Assert.Equal(4, Regex.Matches(Template, @"\n    name: '(AllowHttpsFromApprovedSources|AllowWebOut|AllowClockOut|DenyOtherInternetOut)'\n").Count);
        Assert.Equal(4, Regex.Matches(Template, @"\n      priority: \d+\n").Count);
        Assert.Single(Regex.Matches(Template, "direction: 'Inbound'"));
        Assert.DoesNotContain("roleAssignments", Template);
        Assert.DoesNotContain("Microsoft.Network/privateEndpoints", Template);
        Assert.DoesNotContain("privateDnsZones", Template);
    }

    [Fact]
    public void The_machine_itself_is_not_touched_by_the_private_way()
    {
        // Turning the switch on must not replace the machine: nothing in its resource reads the switch.
        var machine = Resource("machine");
        Assert.DoesNotContain("privateLink", machine);
        Assert.DoesNotContain("balancer", machine);
        Assert.Contains("          id: card.id\n", machine);
    }

    /// <summary>The text of one resource, from its declaration to the closing brace at the start of a line.</summary>
    private static string Resource(string symbol)
    {
        var start = Template.IndexOf($"resource {symbol} '", StringComparison.Ordinal);
        Assert.True(start >= 0, $"resource {symbol} not found");
        var end = Template.IndexOf("\n}\n", start, StringComparison.Ordinal);
        Assert.True(end > start);
        return Template[start..(end + 3)];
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
