// A small Azure virtual machine for Intrusion Sentinel and its azure mode (docs/azure/machine.md). It creates, in one resource
// group: a network of its own, a firewall (network security group), a fixed public address, the machine and, if you give
// an e-mail address, an alert when the machine stops. It gives no role to anyone: a person does that (docs/azure/connect.md, step 3).
//
// Nothing is open to the internet unless you ask: HTTPS only from the addresses in allowedHttpsSources. There is no rule for
// SSH: Azure's own rules let it in only from inside the virtual network (where Azure Bastion connects from) and from the
// networks you connect to it later, never from the internet.
//
// With privateLink (off by default) it also creates the machine's side of Azure Private Link for port 443: an internal
// load balancer and a Private Link service in a small range of their own. No public address, no rule in the firewall and
// no role come with it; nobody connects until a person approves their request (docs/azure/architecture.md).
// Experimental: checked by a person with `az deployment group what-if` before it creates anything.

@description('Name of the virtual machine, also its host name.')
@minLength(1)
@maxLength(63)
param vmName string = 'sentinel-01'

@description('Azure region. Default: the resource group\'s.')
param location string = resourceGroup().location

@description('Size. 2 vCPU and 4 GB of memory are enough without Suricata.')
param vmSize string = 'Standard_B2s'

@description('The administrator\'s user name on the machine.')
param adminUsername string = 'sentinel'

@description('The administrator\'s SSH public key (the line that starts with ssh-ed25519 or ssh-rsa). Never the private key.')
param adminPublicKey string

@description('Resource id of an existing user-assigned managed identity that may read the logs. Empty: the machine gets a system-assigned identity.')
param identityId string = ''

@description('Address range of the machine\'s own network. It must not overlap a network you will connect it to.')
param addressPrefix string = '10.90.0.0/24'

@description('Public addresses or ranges that may reach HTTPS (port 443): your office, your VPN. Empty: nobody. Whatever you write is let in: never a range wider than you need.')
param allowedHttpsSources array = []

@description('Create the machine\'s side of Azure Private Link, so that an application in another network of yours reaches HTTPS (port 443) without any port open to the internet: an internal Standard load balancer and a Private Link service. The service is found only by who has a role on it, and a connection waits until a person with the right on the service approves it.')
param privateLink bool = false

@description('With privateLink: an address range added to the machine\'s network for the load balancer and for the addresses the calls arrive from. It must not overlap addressPrefix or a network you connect. Give the same range to the install as MCP_ALLOW.')
param privateLinkPrefix string = '10.90.1.0/27'

@description('E-mail addresses warned when the machine stops, for example ["security@example.com"]. Empty: no alert, and nobody is told that the watch has stopped.')
param alertEmails array = []

@description('Let people sign in to the machine with their Microsoft Entra ID account, through Azure Bastion or `az ssh`. It installs Microsoft\'s extension AADSSHLoginForLinux and gives the machine a system-assigned identity, which the extension needs. Nobody gets in until a person gives them the role Virtual Machine Administrator Login or Virtual Machine User Login on the machine.')
param entraLogin bool = false

@description('Size of the system disk, in GB.')
@minValue(30)
param osDiskSizeGb int = 64

var subnetName = 'sentinel'
var privateSubnetName = 'private-link'
var balancerName = '${vmName}-lb'
var frontEndName = 'private'
var poolName = 'machine'
var probeName = 'https'
var alertName = '${vmName}-stopped'

var httpsRules = empty(allowedHttpsSources) ? [] : [
  {
    name: 'AllowHttpsFromApprovedSources'
    properties: {
      priority: 100
      direction: 'Inbound'
      access: 'Allow'
      protocol: 'Tcp'
      sourceAddressPrefixes: allowedHttpsSources
      sourcePortRange: '*'
      destinationAddressPrefix: '*'
      destinationPortRange: '443'
    }
  }
]

var fixedRules = [
  // Going out: the web (Microsoft Entra, the Log Analytics API, Telegram, the package repositories) and the clock. Nothing else.
  {
    name: 'AllowWebOut'
    properties: {
      priority: 100
      direction: 'Outbound'
      access: 'Allow'
      protocol: 'Tcp'
      sourceAddressPrefix: '*'
      sourcePortRange: '*'
      destinationAddressPrefix: 'Internet'
      destinationPortRanges: [
        '80'
        '443'
      ]
    }
  }
  {
    name: 'AllowClockOut'
    properties: {
      priority: 110
      direction: 'Outbound'
      access: 'Allow'
      protocol: 'Udp'
      sourceAddressPrefix: '*'
      sourcePortRange: '*'
      destinationAddressPrefix: 'Internet'
      destinationPortRange: '123'
    }
  }
  {
    name: 'DenyOtherInternetOut'
    properties: {
      priority: 4096
      direction: 'Outbound'
      access: 'Deny'
      protocol: '*'
      sourceAddressPrefix: '*'
      sourcePortRange: '*'
      destinationAddressPrefix: 'Internet'
      destinationPortRange: '*'
    }
  }
]

resource firewall 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: '${vmName}-nsg'
  location: location
  properties: {
    securityRules: concat(httpsRules, fixedRules)
  }
}

resource network 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: '${vmName}-vnet'
  location: location
  properties: {
    addressSpace: {
      addressPrefixes: concat([
        addressPrefix
      ], privateLink ? [
        privateLinkPrefix
      ] : [])
    }
    subnets: concat([
      {
        name: subnetName
        properties: {
          addressPrefix: addressPrefix
          // No address lent by Azure for going out: the machine uses its own, below.
          defaultOutboundAccess: false
          networkSecurityGroup: {
            id: firewall.id
          }
        }
      }
    ], privateLink ? [
      {
        // The private way in: the load balancer's front end and the addresses the Private Link service gives to the
        // calls. Nothing else lives here, so this range is all that nginx on the machine has to let in.
        name: privateSubnetName
        properties: {
          addressPrefix: privateLinkPrefix
          defaultOutboundAccess: false
          networkSecurityGroup: {
            id: firewall.id
          }
          // Asked by Azure of the subnet that gives a Private Link service its addresses.
          privateLinkServiceNetworkPolicies: 'Disabled'
        }
      }
    ] : [])
  }
}

resource publicAddress 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: '${vmName}-ip'
  location: location
  sku: {
    name: 'Standard'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
    publicIPAddressVersion: 'IPv4'
  }
}

resource card 'Microsoft.Network/networkInterfaces@2024-05-01' = {
  name: '${vmName}-nic'
  location: location
  dependsOn: [
    balancer
  ]
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: union({
          privateIPAllocationMethod: 'Dynamic'
          subnet: {
            id: '${network.id}/subnets/${subnetName}'
          }
          // Kept with the private way too: behind an internal load balancer it is the machine's only way out.
          publicIPAddress: {
            id: publicAddress.id
          }
        }, privateLink ? {
          // Private Link needs a pool made of network cards, not of addresses.
          loadBalancerBackendAddressPools: [
            {
              id: resourceId('Microsoft.Network/loadBalancers/backendAddressPools', balancerName, poolName)
            }
          ]
        } : {})
      }
    ]
  }
}

// The private way in, only with privateLink. An internal load balancer: it has no public address and takes port 443 only.
resource balancer 'Microsoft.Network/loadBalancers@2024-05-01' = if (privateLink) {
  name: balancerName
  location: location
  sku: {
    name: 'Standard'
  }
  properties: {
    frontendIPConfigurations: [
      {
        name: frontEndName
        properties: {
          privateIPAllocationMethod: 'Dynamic'
          subnet: {
            id: '${network.id}/subnets/${privateSubnetName}'
          }
        }
      }
    ]
    backendAddressPools: [
      {
        name: poolName
      }
    ]
    probes: [
      {
        // A TCP probe only opens a connection: it needs no key, asks for no page and receives nothing of the server.
        name: probeName
        properties: {
          protocol: 'Tcp'
          port: 443
          intervalInSeconds: 15
        }
      }
    ]
    loadBalancingRules: [
      {
        name: 'https'
        properties: {
          frontendIPConfiguration: {
            id: resourceId('Microsoft.Network/loadBalancers/frontendIPConfigurations', balancerName, frontEndName)
          }
          backendAddressPool: {
            id: resourceId('Microsoft.Network/loadBalancers/backendAddressPools', balancerName, poolName)
          }
          probe: {
            id: resourceId('Microsoft.Network/loadBalancers/probes', balancerName, probeName)
          }
          protocol: 'Tcp'
          frontendPort: 443
          backendPort: 443
          // An idle connection is closed with a reset, in the open, before Private Link drops it without a word.
          idleTimeoutInMinutes: 4
          enableTcpReset: true
          enableFloatingIP: false
        }
      }
    ]
  }
}

// Empty lists, on purpose. visibility: found only by who has a role on the service. autoApproval: every connection
// waits for a person. Without the proxy protocol the machine sees an address of the range above, never the caller's:
// the key says who calls.
resource privateService 'Microsoft.Network/privateLinkServices@2024-05-01' = if (privateLink) {
  name: '${vmName}-pls'
  location: location
  // After the card joined the pool: two changes of the same load balancer at once may be refused.
  dependsOn: [
    card
  ]
  properties: {
    enableProxyProtocol: false
    visibility: {
      subscriptions: []
    }
    autoApproval: {
      subscriptions: []
    }
    loadBalancerFrontendIpConfigurations: [
      {
        id: '${balancer.id}/frontendIPConfigurations/${frontEndName}'
      }
    ]
    ipConfigurations: [
      {
        name: 'nat'
        properties: {
          primary: true
          privateIPAllocationMethod: 'Dynamic'
          privateIPAddressVersion: 'IPv4'
          subnet: {
            id: '${network.id}/subnets/${privateSubnetName}'
          }
        }
      }
    ]
  }
}

resource machine 'Microsoft.Compute/virtualMachines@2024-07-01' = {
  name: vmName
  location: location
  identity: empty(identityId)
    ? {
        type: 'SystemAssigned'
      }
    : {
        // The sign-in extension works only with a system-assigned identity: with entraLogin the machine has both.
        type: entraLogin ? 'SystemAssigned, UserAssigned' : 'UserAssigned'
        userAssignedIdentities: {
          '${identityId}': {}
        }
      }
  properties: {
    hardwareProfile: {
      vmSize: vmSize
    }
    osProfile: {
      computerName: vmName
      adminUsername: adminUsername
      linuxConfiguration: {
        // Keys only: there is no password to guess.
        disablePasswordAuthentication: true
        ssh: {
          publicKeys: [
            {
              path: '/home/${adminUsername}/.ssh/authorized_keys'
              keyData: adminPublicKey
            }
          ]
        }
      }
    }
    storageProfile: {
      imageReference: {
        publisher: 'Canonical'
        offer: 'ubuntu-24_04-lts'
        sku: 'server'
        version: 'latest'
      }
      osDisk: {
        createOption: 'FromImage'
        diskSizeGB: osDiskSizeGb
        deleteOption: 'Delete'
        managedDisk: {
          storageAccountType: 'StandardSSD_LRS'
        }
      }
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: card.id
        }
      ]
    }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: {
        secureBootEnabled: true
        vTpmEnabled: true
      }
    }
    diagnosticsProfile: {
      bootDiagnostics: {
        enabled: true
      }
    }
  }
}

// Sign-in with a Microsoft Entra ID account. The extension lets in only who has one of the two login roles on the machine.
resource entraSignIn 'Microsoft.Compute/virtualMachines/extensions@2024-07-01' = if (entraLogin) {
  parent: machine
  name: 'AADSSHLoginForLinux'
  location: location
  properties: {
    publisher: 'Microsoft.Azure.ActiveDirectory'
    type: 'AADSSHLoginForLinux'
    typeHandlerVersion: '1.0'
    autoUpgradeMinorVersion: true
  }
}

// If this machine stops, the watch of Azure stops with it and Intrusion Sentinel cannot say so: Azure does.
resource contact 'Microsoft.Insights/actionGroups@2023-01-01' = if (!empty(alertEmails)) {
  name: alertName
  location: 'Global'
  properties: {
    groupShortName: 'sentinel'
    enabled: true
    emailReceivers: [for (address, i) in alertEmails: {
      name: 'owner-${i + 1}'
      emailAddress: address
      useCommonAlertSchema: true
    }]
  }
}

resource stopped 'Microsoft.Insights/metricAlerts@2018-03-01' = if (!empty(alertEmails)) {
  name: alertName
  location: 'global'
  dependsOn: [
    contact
  ]
  properties: {
    description: 'The machine that watches Azure with Intrusion Sentinel is not running: nobody is watching the logs.'
    severity: 1
    enabled: true
    scopes: [
      machine.id
    ]
    evaluationFrequency: 'PT1M'
    windowSize: 'PT5M'
    criteria: {
      'odata.type': 'Microsoft.Azure.Monitor.SingleResourceMultipleMetricCriteria'
      allOf: [
        {
          name: 'availability'
          criterionType: 'StaticThresholdCriterion'
          metricNamespace: 'Microsoft.Compute/virtualMachines'
          metricName: 'VmAvailabilityMetric'
          operator: 'LessThan'
          threshold: 1
          timeAggregation: 'Average'
        }
      ]
    }
    actions: [
      {
        actionGroupId: resourceId('Microsoft.Insights/actionGroups', alertName)
      }
    ]
  }
}

@description('The fixed public address: for the DNS name, and the address other firewalls will see when the machine goes out.')
output publicAddress string = publicAddress.properties.ipAddress

@description('The address inside the machine\'s network.')
output privateAddress string = card.properties.ipConfigurations[0].properties.privateIPAddress

@description('With a system-assigned identity: the id to give the role Log Analytics Data Reader to. Empty with your own identity.')
output principalId string = empty(identityId) ? machine.identity.principalId : ''

@description('With privateLink: the id of the Private Link service, for the private endpoint of an application. Empty without.')
output privateLinkServiceId string = privateLink ? privateService.id : ''

@description('With privateLink: the alias of the Private Link service, another way to name it for a private endpoint. Empty without.')
output privateLinkAlias string = privateLink ? privateService!.properties.alias : ''

@description('With privateLink: the range the calls arrive from, to give to the install as MCP_ALLOW. Empty without.')
output privateLinkRange string = privateLink ? privateLinkPrefix : ''
