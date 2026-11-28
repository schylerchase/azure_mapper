import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {observations,compare,sourceDetails,suggestPeers,verifyLater,settingHistory} from '../../src/modules/assessment/evidence.js';
import {buildOwnership} from '../../src/modules/assessment/ownership.js';
import {createEvidenceStore} from '../../src/modules/assessment/project.js';
import folder from '../../src/modules/assessment/folder.cjs';
import fixture from '../fixtures/assessment.cjs';

test('explains only a scoped active exemption and preserves identical resource settings',()=>{
  const caps=[fixture.capture(0),fixture.capture(1)], [prod,dev]=observations(caps).observations;
  const peers=suggestPeers(prod,[dev,{...dev,member:'unrelated'},{...dev,tenant:'another'}]);
  assert.equal(peers.length,1);
  const result=compare(prod,dev,caps);
  assert.equal(result.waiver.id,fixture.waiver);
  assert.equal(result.left.setting,result.right.setting);
  assert.deepEqual(sourceDetails(dev,caps).trail,[dev.assignmentScope,fixture.scope(1),fixture.id(1)]);
  const waiver=caps[1].reads.find(r=>r.source==='exemptions').records[0];
  waiver.properties.policyDefinitionReferenceIds=['another-member'];
  assert.equal(compare(prod,dev,caps).waiver,null);
  waiver.properties.policyDefinitionReferenceIds=[];
  waiver.properties.expiresOn='2020-01-01T00:00:00Z';
  assert.equal(compare(prod,dev,caps).waiver,null);
  assert.match(compare(prod,{...dev,assignment:'different'},caps).explanation,/Different.*assignments/);
});

test('a setting change and a denied query preserve pending verification',()=>{
  const original=fixture.capture(0),later=structuredClone(original);
  later.id='second';
  const storage=later.reads.find(r=>r.source==='storage');
  storage.records[0].properties.publicNetworkAccess='Disabled';
  const read=later.reads[0];
  const failure=read.records[0];
  const pass={...failure,complianceState:'Compliant',timestamp:'2026-11-01T12:00:00Z'};
  read.status='denied';read.records=[];
  let caps=[original,later],rows=observations(caps).observations;
  assert.deepEqual(settingHistory(rows[0],caps).map(r=>r.value),['Enabled','Disabled']);
  assert.equal(verifyLater(rows[0],rows,caps).verified,false);
  read.status='partial';read.records=[pass];
  rows=observations(caps).observations;
  assert.equal(verifyLater(rows[0],rows,caps).time,pass.timestamp);
  assert.equal(verifyLater(rows[0],[rows[0],{...rows[1],version:''}],caps).verified,false);
});

test('ownership survives duplicate group names, empty groups and reciprocal peering',()=>{
  const c=fixture.capture(0),ctx=fixture.account(0),other=fixture.account(1);
  ctx.textareas.in_rgs.push({id:fixture.scope(0)+'/resourceGroups/empty',name:'empty'});
  ctx.textareas.in_vms=[{name:'legacy'}];
  const graph=buildOwnership([ctx,other],[c,fixture.capture(1)],[]);
  assert.equal([...graph.nodes.values()].filter(n=>n.name==='rg-ledger').length,2);
  assert.ok([...graph.nodes.values()].some(n=>n.name==='empty'));
  const peerings=graph.links.filter(e=>e.kind==='VNet peering');
  assert.equal(peerings.length,1);
  assert.equal(peerings[0].ids.length,2);
  assert.deepEqual(graph.unknown,['legacy']);
});

test('desktop reader isolates invalid evidence, strips BOM, and removes raw report data before IPC',()=>{
  const path=mkdtempSync(join(tmpdir(),'azuremap-assessment-'));
  writeFileSync(join(path,'renamed.json'),'\uFEFF'+JSON.stringify(fixture.report));
  writeFileSync(join(path,'assessment-evidence.json'),'{"version":400}');
  writeFileSync(join(path,'storage.json'),'[]');
  const files=folder.readJsonFolder(path);
  assert.equal(files.storage,'[]');
  assert.equal(JSON.parse(files.renamed).format,'scuba-results');
  assert.ok(!JSON.stringify(files).includes('raw-only-sentinel'));
  const errors=[],store=createEvidenceStore(()=>{},e=>errors.push(e));
  store.extractFolder(files);
  assert.deepEqual(Object.keys(files),['storage']);
  assert.equal(errors.length,1);
  assert.equal(store.ingest('policy.json',{...fixture.report,Results:[]}),true);
  assert.match(errors.at(-1),/Malformed SCuBA/);
  const project={textareas:{in_policyassign:fixture.report},assessmentEvidence:store.all(),accounts:[]};
  store.restore(project);
  assert.equal(store.all().length,1);
  assert.deepEqual(project.textareas,{});
  store.ingest('',{...fixture.report,Results:{EXO:[{Controls:[{'Control ID':'MS.EXO.1.1v1',Result:'Changed'}]}]}});
  assert.match(errors.at(-1),/Conflicting/);
});
