const tenantId = 'de000000-0000-4000-8000-000000000001';
const evaluated = '2026-11-01T10:00:00Z';
const captured = '2026-11-01T10:15:00Z';
const managementGroup = '/providers/Microsoft.Management/managementGroups/demo-platform';
const assignment = managementGroup + '/providers/Microsoft.Authorization/policyAssignments/storage-access';
const definition = managementGroup + '/providers/Microsoft.Authorization/policyDefinitions/restrict-public-access';
const storageType = 'Microsoft.Storage/storageAccounts';
const condition = { field: storageType + '/publicNetworkAccess', equals: 'Enabled' };
const subscriptions = [
  { id:'de000000-0000-4000-8000-000000000010', label:'Demo Production', suffix:'prod', prefix:'10.10.0.0/16' },
  { id:'de000000-0000-4000-8000-000000000020', label:'Demo Development', suffix:'dev', prefix:'10.20.0.0/16' },
];

function scopeOf(sub) { return '/subscriptions/' + sub.id; }
function groupOf(sub) { return scopeOf(sub) + '/resourceGroups/rg-ledger-' + sub.suffix; }
function vnetId(sub) { return groupOf(sub) + '/providers/Microsoft.Network/virtualNetworks/vnet-ledger-' + sub.suffix; }
function exemptionId(storage) { return storage.id + '/providers/Microsoft.Authorization/policyExemptions/temporary-ledger-waiver'; }

function demoAccount(sub, remote) {
  const group = groupOf(sub), name = 'st' + sub.suffix + 'ledger';
  const storage = { id:group + '/providers/' + storageType + '/' + name, name, type:storageType,
    properties:{ publicNetworkAccess:'Enabled', supportsHttpsTrafficOnly:true, privateEndpointConnections:[] } };
  const vnet = { id:vnetId(sub), name:'vnet-ledger-' + sub.suffix, type:'Microsoft.Network/virtualNetworks',
    properties:{ addressSpace:{ addressPrefixes:[sub.prefix] }, subnets:[], virtualNetworkPeerings:[{
      id:vnetId(sub) + '/virtualNetworkPeerings/to-' + remote.suffix,
      properties:{ remoteVirtualNetwork:{ id:vnetId(remote) }, peeringState:'Connected' },
    }] } };
  const textareas = { in_rgs:[{ id:group, name:'rg-ledger-' + sub.suffix, type:'Microsoft.Resources/resourceGroups' }],
    in_storage:[storage], in_vnets:[vnet] };
  return { id:sub.id, label:sub.label, tenantId, cloud:'AzureCloud', textareas };
}

function addProductionRelationships(account) {
  const sub = subscriptions[0], group = groupOf(sub), storage = account.textareas.in_storage[0];
  const endpoint = group + '/providers/Microsoft.Network/privateEndpoints/pe-ledger';
  const connection = storage.id + '/privateEndpointConnections/ledger';
  storage.properties.privateEndpointConnections.push({ id:connection,
    properties:{ privateEndpoint:{ id:endpoint }, privateLinkServiceConnectionState:{ status:'Approved' } } });
  account.textareas.in_pvteps = [{ id:endpoint, name:'pe-ledger', type:'Microsoft.Network/privateEndpoints' }];
  const role = 'de000000-0000-4000-8000-000000000032';
  account.textareas.in_rbac = [{ id:group + '/providers/Microsoft.Authorization/roleAssignments/' + role,
    name:role, type:'Microsoft.Authorization/roleAssignments', properties:{
      scope:group, principalId:'de000000-0000-4000-8000-000000000031', principalName:'Ledger readers', principalType:'Group',
      roleDefinitionId:scopeOf(sub) + '/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7',
    } }];
}

function policyRecord(storage, verdict) {
  return { resourceId:storage.id, resourceType:storageType, complianceState:verdict, timestamp:evaluated,
    policyAssignmentId:assignment, policyAssignmentScope:managementGroup, policyAssignmentParameters:{},
    policyDefinitionId:definition, policyDefinitionVersion:'1.0.0', policyDefinitionAction:'audit',
    policyExemptionIds:verdict === 'Exempt' ? [exemptionId(storage)] : [],
    policyEvaluationDetails:{ publicNetworkAccess:storage.properties.publicNetworkAccess } };
}

function defenderRecord(storage) {
  const control = 'de000000-0000-4000-8000-000000000051';
  return { id:storage.id + '/providers/Microsoft.Security/assessments/' + control, name:control,
    properties:{ displayName:'Secure transfer should be required for storage',
      resourceDetails:{ id:storage.id }, status:{ code:'Healthy', statusChangeDate:evaluated,
        description:'The sample account requires HTTPS for storage requests.' } } };
}

function capture(subscriptionId, tenant, evaluations, defenderStatus) {
  const scope = '/subscriptions/' + subscriptionId;
  const read = (source,records) => ({ source, scope, records, status:'complete', time:captured });
  const exemptions = evaluations.filter(([,verdict]) => verdict === 'Exempt').map(([storage]) => ({
    id:exemptionId(storage), properties:{ policyAssignmentId:assignment, exemptionCategory:'Waiver', expiresOn:'2027-01-01T00:00:00Z' },
  }));
  const defender = read('defender',[]);
  if (defenderStatus === 'denied') Object.assign(defender,{ status:'denied', reason:'Demo collector lacks permission to read Defender assessments.' });
  else defender.records = evaluations.filter(([storage]) => storage.properties.supportsHttpsTrafficOnly)
    .map(([storage]) => defenderRecord(storage));
  return { format:'azure-assessment', version:1, id:'demo-capture-' + subscriptionId, cloud:'AzureCloud',
    tenantId:tenant, scope, capturedAt:captured, reads:[
      read('policy',evaluations.map(([storage,verdict]) => policyRecord(storage,verdict))),
      read('storage',evaluations.map(([storage]) => storage)), defender,
      read('assignments',[{ id:assignment, properties:{ scope:managementGroup, policyDefinitionId:definition } }]),
      read('definitions',[{ id:definition, properties:{ policyRule:{ if:condition, then:{ effect:'audit' } } } }]),
      read('exemptions',exemptions), read('ancestry',[{ id:scope, ancestors:[{ name:'demo-platform' }] }]),
    ] };
}

function tenantReport(tenant) {
  return { format:'scuba-results', version:1, metadata:{ TenantId:tenant, DisplayName:'Synthetic demo tenant',
    Tool:'ScubaGear', TimestampZulu:captured, ReportUUID:'de000000-0000-4000-8000-000000000041' },
    rows:[{ product:'EXO', 'Control ID':'DEMO.EXO.1', Result:'Pass', Details:'Illustrative tenant-review result for the demo project.' }] };
}

export function createAssessmentDemo() {
  const [prod,dev] = subscriptions;
  const accounts = [demoAccount(prod,dev),demoAccount(dev,prod)];
  addProductionRelationships(accounts[0]);
  return { _format:'azuremap', _version:'2.0', layout:'subscription', accountLabel:'Subscription assessment demo',
    accounts, multiViewMode:true, textareas:accounts[0].textareas, assessmentEvidence:[
      capture(prod.id,tenantId,[[accounts[0].textareas.in_storage[0],'NonCompliant']],'complete'),
      capture(dev.id,tenantId,[[accounts[1].textareas.in_storage[0],'Exempt']],'denied'), tenantReport(tenantId),
    ] };
}

export function topologyDemoEvidence(inventory) {
  const evaluations = inventory.storageAccounts.filter(storage => storage.properties.publicNetworkAccess)
    .map(storage => [storage,storage.properties.publicNetworkAccess === 'Disabled' ? 'Compliant' :
      storage.name === 'stdevlegacy001' ? 'Exempt' : 'NonCompliant']);
  return [capture(inventory.subscriptionId,inventory.tenantId,evaluations,'complete'),tenantReport(inventory.tenantId)];
}
