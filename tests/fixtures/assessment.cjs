const tenant='12345678-1234-4321-8123-123456789abc';
const subs=['10000000-0000-4000-8000-000000000001','20000000-0000-4000-8000-000000000002'];
const scope=i=>'/subscriptions/'+subs[i];
const group=i=>scope(i)+'/resourceGroups/rg-ledger';
const id=i=>group(i)+'/providers/Microsoft.Storage/storageAccounts/'+['stprodledger','stdevledger'][i];
const mg='/providers/Microsoft.Management/managementGroups/finance';
const assignment=mg+'/providers/Microsoft.Authorization/policyAssignments/public-access';
const control='/providers/Microsoft.Authorization/policyDefinitions/restrict-public-access';
const day='2026-11-01T', when=day+'10:00:00Z';
const waiver=id(1)+'/providers/Microsoft.Authorization/policyExemptions/dev-waiver';
const vnet=i=>group(i)+'/providers/Microsoft.Network/virtualNetworks/vnet-'+i;
const account=i=>({id:subs[i],label:i?'Development':'Production',textareas:{
  in_rgs:[{id:group(i),type:'Microsoft.Resources/resourceGroups',name:'rg-ledger'}],
  in_storage:[{id:id(i),name:id(i).split('/').pop(),type:'Microsoft.Storage/storageAccounts'}],
  in_vnets:[{id:vnet(i),name:'vnet-'+i,type:'Microsoft.Network/virtualNetworks',properties:{addressSpace:{addressPrefixes:[]},
    virtualNetworkPeerings:[{id:vnet(i)+'/virtualNetworkPeerings/peer',properties:{remoteVirtualNetwork:{id:vnet(1-i)}}}]}}]
}});
const read=(i,source,records,status='complete')=>({source,scope:scope(i),status,records,time:day+'10:15:00Z'});
function capture(i) {
  const target=id(i);
  const policy={resourceId:target,resourceType:'Microsoft.Storage/storageAccounts',policyAssignmentId:assignment,
    policyDefinitionId:control,policyDefinitionVersion:'1',policyAssignmentParameters:'{}',policyDefinitionReferenceId:'member',
    policyAssignmentScope:mg,policyExemptionIds:i?[waiver]:[],complianceState:i?'Exempt':'NonCompliant',timestamp:when};
  const storage={id:target,properties:{publicNetworkAccess:'Enabled',privateEndpointConnections:[{id:target+'/privateEndpointConnections/1',
    properties:{privateEndpoint:{id:group(i)+'/providers/Microsoft.Network/privateEndpoints/pe'},privateLinkServiceConnectionState:{status:'Approved'}}}]}};
  return {format:'azure-assessment',version:1,id:'capture-'+i,tenantId:tenant,cloud:'AzureCloud',scope:scope(i),capturedAt:day+'10:15:00Z',
    reads:[read(i,'policy',[policy]),read(i,'storage',[storage]),read(i,'defender',[],'denied'),
      read(i,'assignments',[{id:assignment,properties:{scope:mg}}]),read(i,'ancestry',[{id:scope(i),ancestors:[{name:'finance'}]}]),
      read(i,'exemptions',i?[{id:waiver,properties:{policyAssignmentId:assignment,expiresOn:'2027-01-01T00:00:00Z'}}]:[])]};
}
const project=()=>({_format:'azuremap',_version:'2.0',layout:'subscription',textareas:account(0).textareas,
  multiViewMode:true,accounts:[account(0),account(1)],assessmentEvidence:[capture(0),capture(1)]});
const report={MetaData:{TenantId:tenant,ReportUUID:'offline-report',Tool:'ScubaGear',TimestampZulu:when},
  Results:{EXO:[{Controls:[{'Control ID':'MS.EXO.1.1v1',Result:'Pass',OriginalResult:'Fail',Details:'Mailbox test'}]}]},
  Raw:{example:'raw-only-sentinel'}};
module.exports={tenant,scope,group,id,control,waiver,account,capture,project,report,when};
