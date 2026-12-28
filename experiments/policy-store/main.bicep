// Deliberately independent from the VM deployment and azd down.
targetScope = 'subscription'

param location string
param sourceEnvironment string
param vmEnvironment string

resource vm 'Microsoft.Compute/virtualMachines@2024-11-01' existing = {
  scope: resourceGroup('rg-azd-santa-vm-${vmEnvironment}')
  name: 'vm-santa-lab'
}
resource subnet 'Microsoft.Network/virtualNetworks/subnets@2024-05-01' existing = {
  scope: resourceGroup('rg-azd-santa-vm-${vmEnvironment}')
  name: 'vnet-santa-lab/host'
}
resource group 'Microsoft.Resources/resourceGroups@2025-04-01' = {
  name: 'rg-azd-santa-policy-${sourceEnvironment}'
  location: location
  tags: { 'azd-santa-policy': sourceEnvironment }
}
module store './store.bicep' = {
  name: 'santa-policy'
  scope: group
  params: {
    location: location
    sourceEnvironment: sourceEnvironment
    vmPrincipalId: vm.identity!.principalId!
    subnetId: subnet.id
  }
}

output storageAccount string = store.outputs.storageAccount
