// Deploy only in the separate, dedicated recovery resource group.
param location string
param sourceEnvironment string
param vmPrincipalId string
param subnetId string

var tags = {
  'azd-santa-policy': sourceEnvironment
}
var name = 'stsp${uniqueString(resourceGroup().id)}'

resource account 'Microsoft.Storage/storageAccounts@2025-06-01' = {
  name: name
  tags: tags
  location: location
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    accessTier: 'Hot'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    publicNetworkAccess: 'Enabled'
    networkAcls: {
      bypass: 'None'
      defaultAction: 'Deny'
      ipRules: []
      virtualNetworkRules: [{ id: subnetId, action: 'Allow' }]
    }
  }
}
resource service 'Microsoft.Storage/storageAccounts/blobServices@2025-06-01' = {
  name: 'default'
  parent: account
  properties: {
    deleteRetentionPolicy: { enabled: true, days: 7 }
    containerDeleteRetentionPolicy: { enabled: true, days: 7 }
  }
}
resource container 'Microsoft.Storage/storageAccounts/blobServices/containers@2025-06-01' = {
  name: 'santa-policy'
  parent: service
  properties: { publicAccess: 'None' }
}

resource role 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(resourceGroup().id, 'santa-policy-archive-v1')
  properties: {
    roleName: 'Santa policy snapshots ${name}'
    description: 'Create and verify encrypted Santa policy archives'
    type: 'CustomRole'
    assignableScopes: [resourceGroup().id]
    permissions: [
      {
        actions: []
        notActions: []
        dataActions: [
          'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action'
          'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read'
        ]
        notDataActions: []
      }
    ]
  }
}

resource assignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: container
  name: guid(container.id, vmPrincipalId, role.id)
  properties: {
    principalId: vmPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: role.id
  }
}

output storageAccount string = account.name
