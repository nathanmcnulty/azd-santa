param location string
@minLength(40)
param sshPublicKey string
param tags object
param adminUsername string = 'santalab'
param operatorIdentity bool = false
param policyIdentity bool = false
param enableBackupStorageEndpoint bool = false
param existingHostServiceEndpoints array = []

// New canonical networks only unless a current existing-network plan is reviewed.
// This template is create-or-update, not an ETag-conditional network updater.
var endpointServices = [for endpoint in existingHostServiceEndpoints: toLower(endpoint.service)]
var hostServiceEndpoints = enableBackupStorageEndpoint && !contains(endpointServices, 'microsoft.storage')
  ? concat(existingHostServiceEndpoints, [{ service: 'Microsoft.Storage', locations: [location] }])
  : existingHostServiceEndpoints

resource nsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'nsg-santa-lab'
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'deny-all-inbound'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourcePortRange: '*'
          destinationPortRange: '*'
          sourceAddressPrefix: '*'
          destinationAddressPrefix: '*'
        }
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: 'vnet-santa-lab'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: ['10.247.0.0/24'] }
    subnets: [
      {
        name: 'host'
        properties: {
          addressPrefix: '10.247.0.0/27'
          defaultOutboundAccess: false
          networkSecurityGroup: { id: nsg.id }
          serviceEndpoints: hostServiceEndpoints
        }
      }
    ]
  }
}

// Explicit egress for the Azure agent and OS updates, not public ingress.
// A Standard IPv4 address is cheaper here than a dedicated NAT gateway.
// Stable Azure-managed DNS on this same PIP; no ingress rule or extra IP.
// Do not add creation-only preview domainNameLabelScope to an existing PIP.
resource egress 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: 'pip-santa-lab-egress'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: {
    publicIPAllocationMethod: 'Static'
    publicIPAddressVersion: 'IPv4'
    dnsSettings: {
      domainNameLabel: 'santa-${take(replace(subscription().subscriptionId, '-', ''), 16)}-${tags['azd-env-name']}-vm'
    }
  }
}

resource nic 'Microsoft.Network/networkInterfaces@2024-05-01' = {
  name: 'nic-santa-lab'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'primary'
        properties: {
          privateIPAllocationMethod: 'Dynamic'
          subnet: { id: '${vnet.id}/subnets/host' }
          publicIPAddress: { id: egress.id }
        }
      }
    ]
  }
}

resource operator 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = if (operatorIdentity) {
  name: 'id-santa-operator'
  location: location
  tags: tags
}

resource vm 'Microsoft.Compute/virtualMachines@2024-11-01' = {
  name: 'vm-santa-lab'
  identity: operatorIdentity ? {
    type: policyIdentity ? 'SystemAssigned, UserAssigned' : 'UserAssigned'
    userAssignedIdentities: { '${operator.id}': {} }
  } : (policyIdentity ? { type: 'SystemAssigned' } : null)
  location: location
  tags: tags
  properties: {
    hardwareProfile: { vmSize: 'Standard_B2als_v2' }
    storageProfile: {
      imageReference: {
        publisher: 'Canonical'
        offer: 'ubuntu-24_04-lts'
        sku: 'server'
        version: '24.04.202610160'
      }
      osDisk: {
        name: 'os-santa-lab'
        createOption: 'FromImage'
        diskSizeGB: 32
        deleteOption: 'Delete'
        managedDisk: { storageAccountType: 'StandardSSD_LRS' }
      }
    }
    osProfile: {
      computerName: 'santa-lab'
      adminUsername: adminUsername
      linuxConfiguration: {
        disablePasswordAuthentication: true
        provisionVMAgent: true
        ssh: {
          publicKeys: [
            { path: '/home/${adminUsername}/.ssh/authorized_keys', keyData: sshPublicKey }
          ]
        }
        patchSettings: {
          patchMode: 'AutomaticByPlatform'
          assessmentMode: 'AutomaticByPlatform'
        }
      }
    }
    securityProfile: {
      securityType: 'TrustedLaunch'
      uefiSettings: { secureBootEnabled: true, vTpmEnabled: true }
    }
    networkProfile: {
      networkInterfaces: [
        { id: nic.id, properties: { primary: true, deleteOption: 'Delete' } }
      ]
    }
    diagnosticsProfile: { bootDiagnostics: { enabled: true } }
  }
}

output vmName string = vm.name
output vmResourceId string = vm.id
output vmInstanceId string = vm.properties.vmId
