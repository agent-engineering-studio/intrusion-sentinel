// A small Azure virtual machine for Intrusion Sentinel and its azure mode (docs/azure/machine.md). It creates, in one resource
// group: a network of its own, a firewall (network security group), a fixed public address, the machine and, if you give
// an e-mail address, an alert when the machine stops. It gives no role to anyone: a person does that (docs/azure/connect.md, step 3).
//
// Nothing is open to the internet unless you ask: HTTPS only from the addresses in allowedHttpsSources. There is no rule for
// SSH: Azure's own rules let it in only from inside the virtual network (where Azure Bastion connects from) and from the
// networks you connect to it later, never from the internet.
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

@description('E-mail addresses warned when the machine stops, for example ["security@example.com"]. Empty: no alert, and nobody is told that the watch has stopped.')
param alertEmails array = []

@description('Let people sign in to the machine with their Microsoft Entra ID account, through Azure Bastion or `az ssh`. It installs Microsoft\'s extension AADSSHLoginForLinux and gives the machine a system-assigned identity, which the extension needs. Nobody gets in until a person gives them the role Virtual Machine Administrator Login or Virtual Machine User Login on the machine.')
param entraLogin bool = false

@description('Size of the system disk, in GB.')
@minValue(30)
param osDiskSizeGb int = 64

var subnetName = 'sentinel'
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
      addressPrefixes: [
        addressPrefix
      ]
    }
    subnets: [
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
    ]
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
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          privateIPAllocationMethod: 'Dynamic'
          subnet: {
            id: '${network.id}/subnets/${subnetName}'
          }
          publicIPAddress: {
            id: publicAddress.id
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
