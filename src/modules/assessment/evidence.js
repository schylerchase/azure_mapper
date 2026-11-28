export const norm = id => typeof id === 'string' ? id.toLowerCase().replace(/\/$/, '') : '';
const native = id => /^\/(subscriptions|providers|tenants)\//i.test(id || '') ? id : '';
const key = fields => JSON.stringify(fields);
const props = item => item?.properties || item || {};
const same = (a,b) => !!a && !!b && norm(a) === norm(b);
const within = (target,scope) => same(target,scope) || (!!scope && norm(target).startsWith(norm(scope)+'/'));
const date = value => Date.parse(value || '');
const absent = value => value === null || value === undefined || value === '';

function base(c,r) {
  return {cloud:c.cloud,tenant:c.tenantId,scope:r.scope,capture:c.id,capturedAt:c.capturedAt,readAt:r.time,
    authority:r.source,assignment:'',member:'',version:'',parameters:null,expected:'',observed:'',benchmark:''};
}
function policy(c,r,v) {
  return {...base(c,r),target:native(v.resourceId),type:v.resourceType || '',control:v.policyDefinitionId || '',
    assignment:v.policyAssignmentId || '',member:v.policyDefinitionReferenceId || '',version:v.policyDefinitionVersion || '',
    parameters:v.policyAssignmentParameters ?? null, verdict:v.complianceState || 'Unknown',time:v.timestamp || '',
    expected:v.policyDefinitionAction || '', details:v.policyEvaluationDetails || null,
    assignmentScope:v.policyAssignmentScope || '',exemptionIds:Array.isArray(v.policyExemptionIds)?v.policyExemptionIds:[]};
}
function defender(c,r,v) {
  const p=props(v), target=native(p.resourceDetails?.id || p.resourceDetails?.Id);
  return {...base(c,r),target,type:target.split('/providers/').pop()?.split('/').slice(0,2).join('/') || '',
    control:v.name || '',recordId:v.id || '',verdict:p.status?.code || 'Unknown',
    time:p.status?.statusChangeDate || '',timeKind:'Provider status change',expected:p.displayName || '',observed:p.status?.description || '',
    benchmark:p.metadata?.policyDefinitionId || ''};
}

export function identity(row) {
  return key([norm(row.cloud),norm(row.tenant),norm(row.target),row.authority,norm(row.assignment),norm(row.control),row.member]);
}
export function observations(captures) {
  const unique=new Map(),coverage=[];
  for (const capture of captures) for (const read of capture.reads) {
    coverage.push({...base(capture,read),subscriptionScope:capture.scope,status:read.status,reason:read.reason || '',count:read.records.length});
    if (!['policy','defender'].includes(read.source)) continue;
    for (const record of read.records) {
      const row=(read.source==='policy'?policy:defender)(capture,read,record);
      const id=key([identity(row),row.version,row.parameters,row.time,row.verdict,row.recordId,row.details,row.exemptionIds]);
      if (!unique.has(id)) unique.set(id,row);
    }
  }
  return {observations:[...unique.values()],coverage};
}
export function latestEvaluations(rows) {
  const latest=new Map();
  for(const row of rows) {
    const id=identity(row), previous=latest.get(id);
    if(!previous || (date(row.time)||0)>=(date(previous.time)||0))latest.set(id,row);
  }
  return [...latest.values()];
}
export function suggestPeers(origin,rows) {
  if (!origin.target || !origin.assignment || !origin.control || !origin.type) return [];
  const peers=new Map();
  for (const row of rows) {
    if (!row.target || same(row.target,origin.target) || !same(row.tenant,origin.tenant) || !same(row.cloud,origin.cloud) ||
        row.authority!==origin.authority || !same(row.type,origin.type) || !same(row.control,origin.control) ||
        !same(row.assignment,origin.assignment) || row.member!==origin.member) continue;
    const id=norm(row.target), previous=peers.get(id);
    if (!previous || date(row.time)>date(previous.time)) peers.set(id,row);
  }
  const different=r=>!['unknown','notevaluated',''].includes(norm(r.verdict)) && norm(r.verdict)!==norm(origin.verdict);
  return [...peers.values()].sort((a,b)=>Number(different(b))-Number(different(a)) || norm(a.target).localeCompare(norm(b.target)));
}
function scopedRecords(row,captures,source) {
  return captures.filter(c=>c.id===row.capture && same(c.cloud,row.cloud) && same(c.tenantId,row.tenant))
    .flatMap(c=>c.reads.filter(r=>r.source===source).flatMap(r=>r.records.map(v=>({v,read:r}))));
}
export function sourceDetails(row,captures) {
  const storage=scopedRecords(row,captures,'storage').filter(({v})=>same(v.id,row.target))
    .sort((a,b)=>date(b.read.time)-date(a.read.time))[0];
  const assignment=scopedRecords(row,captures,'assignments').find(({v})=>same(v.id,row.assignment));
  const p=props(assignment?.v);
  const scope=p.scope || row.assignmentScope || '';
  const ancestry=scopedRecords(row,captures,'ancestry').find(({v})=>within(row.target,v.id));
  const parents=(ancestry?.v.ancestors || []).filter(m=>typeof m?.name==='string').map(m=>'/providers/Microsoft.Management/managementGroups/'+m.name);
  const trail=within(row.target,scope) ? [scope,row.target] : parents.some(id=>same(id,scope))
    ? [scope,ancestry.v.id,row.target] : 'Scope ancestry unavailable';
  const definition=scopedRecords(row,captures,'definitions').find(({v})=>same(v.id,row.control));
  const expected=props(definition?.v).policyRule?.if;
  const exclusion=(p.notScopes || []).find(s=>within(row.target,s)) || '';
  return {scope,trail,expected,exclusion,selectors:p.resourceSelectors || [],setting:storage ? props(storage.v).publicNetworkAccess ?? 'Unknown' : 'Unknown',
    settingTime:storage?.read.time || '',assignmentTime:assignment?.read.time || '',details:row.details || null,
    endpoints:storage && Array.isArray(props(storage.v).privateEndpointConnections)
      ? props(storage.v).privateEndpointConnections.map(item=>props(item).privateEndpoint?.id).filter(Boolean) : 'Unknown'};
}
function waiver(row,captures) {
  if (norm(row.verdict)!=='exempt' || !row.time) return null;
  return scopedRecords(row,captures,'exemptions').map(({v})=>v).find(v=>{
    const p=props(v), at=date(row.time), scope=v.id?.replace(/\/providers\/microsoft.authorization\/policyexemptions\/[^/]+$/i,'');
    const named=row.exemptionIds?.some(id=>same(id,v.id));
    const created=date(v.systemData?.createdAt), changed=date(v.systemData?.lastModifiedAt);
    const existed=named || (Number.isFinite(created) && created<=at && (!Number.isFinite(changed) || changed<=at));
    const parents=scopedRecords(row,captures,'ancestry').filter(({v})=>within(row.target,v.id))
      .flatMap(({v})=>v.ancestors || []).map(m=>'/providers/Microsoft.Management/managementGroups/'+m?.name);
    return existed && same(p.policyAssignmentId,row.assignment) && (within(row.target,scope) || parents.some(id=>same(id,scope))) &&
      (!p.policyDefinitionReferenceIds?.length || p.policyDefinitionReferenceIds.includes(row.member)) &&
      (!Number.isFinite(created) || created<=at) && (!p.expiresOn || date(p.expiresOn)>at) && (!p.resourceSelectors?.length || named);
  });
}
export function compare(left,right,captures) {
  let explanation='Cause unknown from the available evidence.';
  const comparable=same(left.cloud,right.cloud)&&same(left.tenant,right.tenant)&&left.authority===right.authority &&
    same(left.control,right.control)&&left.member===right.member;
  const a=sourceDetails(left,captures), b=sourceDetails(right,captures);
  let decidingWaiver=null;
  const w=comparable && same(left.assignment,right.assignment) && (waiver(left,captures)||waiver(right,captures));
  if (!comparable) explanation='Different control, authority or tenant, or missing evaluation.';
  else if (!same(left.assignment,right.assignment)) explanation='Different or unavailable assignments. Inspect both scopes before interpreting the verdicts.';
  else if ((left.version && right.version && left.version!==right.version) ||
      (!absent(left.parameters) && !absent(right.parameters) && key(parametersKey(left.parameters))!==key(parametersKey(right.parameters))))
    explanation='Rule version or assignment parameters differ. Cause unknown across these evaluations.';
  else if (w && norm(left.verdict)!==norm(right.verdict)) {
    decidingWaiver=w;
    explanation='The recorded exemption applies to the exempt resource at evaluation time.';
  }
  return {left:a,right:b,explanation,waiver:decidingWaiver};
}
function parametersKey(value) {
  if (typeof value==='string') {try {value=JSON.parse(value);} catch {return value;}}
  if (Array.isArray(value)) return value.map(parametersKey);
  if (value && typeof value==='object') return Object.fromEntries(Object.keys(value).sort().map(k=>[k,parametersKey(value[k])]));
  return value;
}
export function settingHistory(origin,captures) {
  return captures.filter(c=>same(c.cloud,origin.cloud) && same(c.tenantId,origin.tenant))
    .flatMap(c=>c.reads.filter(r=>r.source==='storage').flatMap(r=>r.records.filter(v=>same(v.id,origin.target))
      .map(v=>({time:r.time,value:props(v).publicNetworkAccess ?? 'Unknown',created:props(v).creationTime || ''}))))
    .sort((a,b)=>date(a.time)-date(b.time));
}
export function verifyLater(origin,rows,captures=[]) {
  const pending={verified:false,time:'',message:'Pending a later comparable passing evaluation.'};
  if (!origin.target || !origin.control || !origin.time || !['noncompliant','unhealthy'].includes(norm(origin.verdict))) return pending;
  if (origin.authority==='policy' && (!origin.assignment || !origin.version || absent(origin.parameters))) return pending;
  const later=rows.filter(row=>identity(row)===identity(origin) && date(row.time)>date(origin.time))
    .sort((a,b)=>date(b.time)-date(a.time));
  const latest=later[0];
  if (later.some(other=>other.time===latest?.time && norm(other.verdict)!==norm(latest.verdict))) return pending;
  if (!latest || latest.version!==origin.version || key(parametersKey(origin.parameters))!==key(parametersKey(latest.parameters))) return pending;
  const creation=settingHistory(origin,captures).filter(s=>date(s.time)<=date(latest.time)).map(s=>date(s.created));
  if (creation.some(at=>at>date(origin.time))) return {...pending,message:'Resource was recreated after the original evaluation.'};
  return ['compliant','healthy'].includes(norm(latest.verdict)) ?
    {verified:true,time:latest.time,message:'Verified by the later evaluation at '+latest.time} : pending;
}
