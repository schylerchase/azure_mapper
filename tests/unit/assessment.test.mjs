import test from 'node:test';
import assert from 'node:assert/strict';
import { observations, suggestPeers, verifyLater, compare } from '../../src/modules/assessment/evidence.js';
import portable from '../../src/modules/assessment/portable.cjs';

const tenant='11111111-1111-4111-8111-111111111111';
const sub='/subscriptions/22222222-2222-4222-8222-222222222222';
const assignment=sub+'/providers/Microsoft.Authorization/policyAssignments/a';
const definition=sub+'/providers/Microsoft.Authorization/policyDefinitions/d';
const at=h=>'2026-10-01T'+h+':00:00Z';
const id=n=>sub+'/resourceGroups/rg-ledger/providers/Microsoft.Storage/storageAccounts/'+n;
const row=(n,state,time)=>({resourceId:id(n),resourceType:'Microsoft.Storage/storageAccounts',
  policyDefinitionId:definition,policyAssignmentId:assignment,policyDefinitionVersion:'1.0.0',
  policyAssignmentParameters:'{}',policyDefinitionReferenceId:'member',complianceState:state,timestamp:at(time)});
const capture={format:'azure-assessment',version:1,id:'capture1',cloud:'AzureCloud',tenantId:tenant,
  scope:sub,capturedAt:at('12'),reads:[{source:'policy',scope:sub,status:'partial',time:at('12'),reason:'page failed',
  records:[row('prod','NonCompliant','10'),row('dev','Exempt','10'),row('prod','Compliant','12')]}]};
test('preserve partial observations and require an explicitly selected comparable peer',()=>{
  const {observations:rows}=observations([capture]);
  const [origin,peer]=rows;
  assert.deepEqual(suggestPeers(origin,rows).map(r=>r.target),[id('dev')]);
  assert.match(compare(origin,peer,[capture]).explanation,/unknown|unavailable/i);
  assert.equal(verifyLater(origin,rows).verified,true);
  assert.equal(verifyLater(origin,[origin,{...rows[2],member:'other'}]).verified,false);
  assert.equal(verifyLater(origin,[origin,{...rows[2],parameters:'{"threshold":2}'}]).verified,false);
});
test('project SCuBA metadata and reported results at first import',()=>{
  const file={MetaData:{TenantId:tenant,ReportUUID:'report-1',TimestampZulu:at('12')},
    Results:{Exchange:[{Controls:[{'Control ID':'MS.EXO.1.1v1',Result:'Pass',OriginalResult:'Fail'}]}]},
    Raw:{tenantConfiguration:'raw-only-sentinel'}};
  const report=portable.recognize('renamed.json','\uFEFF'+JSON.stringify(file));
  assert.equal(report.rows[0].Result,'Pass');
  assert.equal(report.rows[0].OriginalResult,'Fail');
  assert.equal(report.tenantId,tenant);
  assert.deepEqual(portable.recognize('saved.json',report),report);
  assert.ok(!JSON.stringify(report).includes('raw-only-sentinel'));
});
