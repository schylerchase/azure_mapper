import {element,button,drawMap} from './map.js';
import {norm,observations,suggestPeers,compare,verifyLater,sourceDetails,settingHistory,latestEvaluations} from './evidence.js';
import {buildOwnership,domain,objectKey} from './ownership.js';
import {value,field,copyId,verdictBadge} from './fields.js';
import {renderCoverage,reportSummary} from './evidence-panels.js';

const label=id=>id?.split('/').pop() || 'Unresolved target';

function updateTotals(graph) {
  const counts=document.getElementById('assessmentTotals');
  counts.replaceChildren();
  if (!graph.nodes.size) return;
  const totals={subscription:0,group:0,resource:0};
  for (const node of graph.nodes.values()) if(Object.hasOwn(totals,node.kind)) totals[node.kind]++;
  for (const [kind,label] of [['subscription','subscription'],['group','group'],['resource','resource']]) {
    const stat=element('span');stat.append(element('b',String(totals[kind])), ' '+label+(totals[kind]===1?'':'s'));
    counts.append(stat);
  }
}
export function createInvestigation(store,contexts,getLocal) {
  let origin,peer,active,edge,mode='findings',manual=false,activeTenant='',graph,rows,coverage,captures,lookup;
  const collapsed=new Set();
  const host=()=>document.getElementById('assessmentView');
  const targetKey=r=>objectKey(domain(r.cloud,r.tenant),r.target);
  function reset() {origin=peer=active=edge=null;manual=false;activeTenant='';mode='findings';collapsed.clear();}
  function localRows(findings) {
    const index=new Map();
    for(const node of graph.nodes.values()) {
      const id=norm(node.id);
      if(!index.has(id))index.set(id,[]);
      index.get(id).push(node);
    }
    return findings.map(f=>{
      const matches=index.get(norm(f.resourceId)) || [];
      const node=matches.length===1?matches[0]:null;
      const [cloud,tenant]=node?JSON.parse(node.zone):['',''];
      return {authority:'mapper',control:f.control || f.id,verdict:'NonCompliant',target:node?.id || '',cloud,tenant,
        type:f.resourceType,expected:f.remediation,observed:f.observation || f.message,assignment:'',time:'',member:'',version:'',benchmark:f.framework,name:f.title};
    });
  }
  function refresh() {
    const accounts=contexts();
    const visible=accounts.filter(ctx=>ctx.visible!==false);
    captures=store.all().filter(v=>v.format==='azure-assessment');
    if(accounts.some(ctx=>ctx.merged)) {
      const inventory=buildOwnership(visible,[],[]);
      const ids=new Set([...inventory.nodes.values()].filter(n=>n.kind==='subscription').map(n=>norm(n.id)));
      visible.forEach(ctx=>ids.add('/subscriptions/'+norm(ctx.accountId)));
      captures=captures.filter(c=>ids.has(norm(c.scope)) && visible.some(ctx=>!ctx.tenantId || norm(ctx.tenantId)===norm(c.tenantId)));
    }
    const data=observations(captures); coverage=data.coverage;
    graph=buildOwnership(visible,captures,data.observations);
    const hasInventory=visible.some(ctx=>Object.keys(ctx.textareas || {}).length);
    rows=hasInventory?data.observations.concat(localRows(getLocal())):data.observations;
    lookup=new Map();
    for(const r of rows) {
      const k=targetKey(r);
      if (!lookup.has(k)) lookup.set(k,[]);
      lookup.get(k).push(r);
    }
    if(origin && !rows.some(r=>r.target===origin.target && r.tenant===origin.tenant && r.control===origin.control))reset();
  }
  function selectFinding(r) {
    origin=r;peer=null;edge=null;active=null;manual=false;mode='investigate';render(true);
  }
  function choose(n,failed=false) {
    const failures=latestEvaluations(lookup.get(n.key)||[]).filter(row=>['noncompliant','unhealthy'].includes(norm(row.verdict)));
    if(failed && !manual && failures.length===1){selectFinding(failures[0]);return;}
    if (manual && origin) {
      if(n.key===targetKey(origin))return;
      const candidates=(lookup.get(n.key)||[]).filter(r=>r.authority===origin.authority && norm(r.control)===norm(origin.control) && r.member===origin.member);
      if(candidates.length>1) {
        active=n;mode='chooseEvaluation';render(true);return;
      }
      const [cloud,tenant]=JSON.parse(n.zone);
      peer=candidates[0] || {target:n.id,cloud,tenant,authority:'Unknown',control:'',verdict:'Unevaluated',type:n.record?.type,time:''};
      manual=false;active=null;mode='investigate';
    } else {active=n;edge=null;mode='object';}
    render(true);
  }
  function outcome(p,r) {
    const details=sourceDetails(r,captures);
    field(p,'Authority and verdict',r.authority+' · '+r.verdict);
    copyId(p,'Resource or scope ID',r.target);copyId(p,'Control',r.control);
    copyId(p,'Assignment ID',r.assignment);if (r.recordId) copyId(p,'Assessment ID',r.recordId);
    if (r.member) field(p,'Initiative member',r.member);
    field(p,'Version',r.version);field(p,'Expected condition or effect',details.expected || r.expected);
    field(p,'Recorded observation',r.details || r.observed);field(p,r.timeKind || 'Evaluation time',r.time);
    field(p,'Scope evidence collected',details.assignmentTime);field(p,'Assignment scope',details.scope);field(p,'Excluded scope',details.exclusion || 'No recorded exclusion');
    field(p,'Scope trail',details.trail);if(details.selectors.length) field(p,'Resource selectors',details.selectors);
    if(r.benchmark) field(p,'Benchmark or mapping',r.benchmark);
    for(const setting of settingHistory(r,captures))field(p,'Public network access · '+setting.time,setting.value);
    field(p,'Source coverage',coverageFor(r));
    field(p,'Later verification',verifyLater(r,rows,captures).message);
  }
  function renderComparison(p) {
    const result=compare(origin,peer,captures);
    p.append(element('h4',result.explanation,'assessment-explanation'));const table=element('table',undefined,'comp-table assessment-compare');
    const header=element('tr');for(const name of ['Evidence',label(origin.target),label(peer.target)]) header.append(element('th',name));
    table.createTHead().append(header);
    const body=table.createTBody();
    const pairs=[['Verdict',origin.verdict,peer.verdict],['Public network access',result.left.setting,result.right.setting],
      ['Private endpoints',result.left.endpoints,result.right.endpoints],['Assignment scope',result.left.scope,result.right.scope],
      ['Expected',result.left.expected || origin.expected,result.right.expected || peer.expected],['Evaluation detail',origin.details || origin.observed,peer.details || peer.observed],
      ['Authority',origin.authority,peer.authority],['Evaluated',origin.time,peer.time],['Setting observed',result.left.settingTime,result.right.settingTime],
      ['Target ID',origin.target,peer.target],['Assignment ID',origin.assignment,peer.assignment],['Source coverage',coverageFor(origin),coverageFor(peer)]];
    for(const [name,left,right] of pairs) {
      const tr=element('tr'),rowHeader=element('th',name);rowHeader.scope='row';tr.append(rowHeader);
      for(const v of [left,right]) {
        const td=element('td');
        td.append(name==='Verdict'?verdictBadge(v):value(v));tr.append(td);
      }
      body.append(tr);
    }
    p.append(table);
    if(result.waiver) {copyId(p,'Deciding exemption ID',result.waiver.id);field(p,'Expires',result.waiver.properties?.expiresOn);}
  }
  function investigation(p) {
    p.append(element('h3','Pinned · '+label(origin.target)));
    if(origin.target) {
      const suggestions=suggestPeers(origin,rows);
      const peers=element('section',undefined,'assessment-peers');
      peers.append(element('h4','Suggested peers'));
      if(!suggestions.length)peers.append(element('p','No same-type peer with this recorded assignment and control.'));
      for(const s of suggestions) {
        const b=button('',()=>{peer=s;manual=false;render(true);},'assessment-peer');
        b.setAttribute('aria-label',label(s.target)+' · '+s.verdict);
        b.append(element('strong',label(s.target)),verdictBadge(s.verdict),element('small','Same type and assignment · '+s.target));
        peers.append(b);
      }
      peers.append(button(manual?'Cancel map selection':'Choose peer on map',()=>{manual=!manual;render(true);},'assessment-action'));
      if(manual)peers.append(element('p','Select a resource on the map. The originating finding stays pinned.'));
      p.append(peers);
    }
    if(peer) renderComparison(p);else outcome(p,origin);
  }
  function findingButton(p,r) {
    const control=label(r.control), title=r.name || (r.authority==='defender' && r.expected) || control;
    const context=label(r.target)+(r.time?' · '+r.time:'');
    const row=button('',()=>selectFinding(r),'assessment-finding');
    row.setAttribute('aria-label',[title,r.verdict,context].join(' · '));
    row.append(element('strong',title));
    if(r.authority==='defender' && title!==control)row.append(element('code',control,'assessment-guid'));
    const meta=element('span',undefined,'assessment-finding-meta');
    meta.append(verdictBadge(r.verdict),element('small',label(r.target)));
    if(r.time){const time=element('time',r.time);time.dateTime=r.time;meta.append(time);}
    row.append(meta);p.append(row);
  }
  function recordedControls(p) {
    p.append(element('h3','Recorded controls'));
    if(!rows.length)p.append(element('p','No recorded evaluations. Inspect collection coverage for this project.'));
    const sources=new Map();
    const names={policy:'Azure Policy',defender:'Defender for Cloud',mapper:'Azure-Mapper'};
    for(const r of rows){
      if(!sources.has(r.authority)){
        const section=element('section',undefined,'assessment-source');
        section.append(element('h4',names[r.authority] || r.authority));p.append(section);sources.set(r.authority,section);
      }
      findingButton(sources.get(r.authority),r);
    }
  }
  function objectDetail(p) {
    p.append(element('h3',active.name));
    const principal=active.kind==='principal';
    copyId(p,principal?'Principal GUID':'ARM ID',active.id);
    if(!principal && (active.record?.principalId || active.record?.properties?.principalId))
      copyId(p,'Principal GUID',active.record.principalId || active.record.properties.principalId);
    if(active.kind==='subscription')copyId(p,'Subscription GUID',active.id.split('/')[2]);
    const own=lookup.get(active.key)||[];
    for(const r of own) findingButton(p,r);
    if (!own.length)p.append(element('p','No evaluation recorded at this scope.'));
    if (active.kind==='subscription' || active.kind==='group') {
      const prefix=norm(active.id)+'/';
      const below=rows.filter(r=>targetKey(r)!==active.key && domain(r.cloud,r.tenant)===active.zone && norm(r.target).startsWith(prefix));
      if(below.length)p.append(element('h4','Findings on contained objects'));
      below.forEach(r=>findingButton(p,r));
    }
  }
  function connection(p) {
    p.append(element('h3',edge.kind));copyId(p,'From',edge.from);copyId(p,'To',edge.to);
    for (const id of edge.ids) copyId(p,'Connection ID',id);
    for(const [side,id] of [['From',edge.from],['To',edge.to]]) {
      if(!graph.nodes.has(objectKey(edge.zone,id)))field(p,side+' endpoint coverage','Referenced ID only · inventory unavailable');
    }
    if(edge.label) field(p,'Recorded status or role',edge.label);
    if(edge.kind==='Private endpoint')field(p,'Service settings belong to',edge.to);
    p.append(element('p','This is a configured relationship. Reachability and delivery require separate evidence.'));
  }
  function coverageFor(row) {
    const capturesForSource=coverage.filter(r=>norm(r.tenant)===norm(row.tenant) && norm(r.cloud)===norm(row.cloud) &&
      (norm(row.target)===norm(r.scope) || norm(row.target).startsWith(norm(r.scope)+'/')));
    return ['policy','defender','storage'].map(source=>{
      const latest=capturesForSource.filter(r=>r.authority===source).sort((a,b)=>Date.parse(b.readAt)-Date.parse(a.readAt))[0];
      return source+' · '+(latest?latest.status+' · '+latest.readAt:'Unknown');
    }).join('\n');
  }
  function showReports(p) {
    const tenants=[...new Set([...captures.map(c=>norm(c.tenantId)),...contexts().map(c=>norm(c.tenantId)).filter(Boolean)])];
    const reports=store.all().filter(v=>v.format==='scuba-results');
    for(const r of reports)if(r.associatedTenant && !tenants.includes(norm(r.associatedTenant)))tenants.push(norm(r.associatedTenant));
    if(!tenants.includes(activeTenant))activeTenant=tenants[0] || '';
    p.append(element('h3','Tenant review'));
    for(const t of tenants){
      const tenant=button(t,()=>{activeTenant=t;render(true);},'udash-acct-btn'+(t===activeTenant?' active':''));
      tenant.setAttribute('aria-pressed',String(t===activeTenant));p.append(tenant);
    }
    for(const r of reports) {
      const bound=norm(r.associatedTenant || (tenants.includes(norm(r.tenantId))?r.tenantId:''));
      if(bound && bound!==activeTenant)continue;
      if(!bound) {
        const input=element('input');input.placeholder='Tenant GUID';input.setAttribute('aria-label','Tenant GUID');input.value=activeTenant;
        p.append(element('p','Unassociated report · '+value(r.metadata.ReportUUID)),input,button('Associate report',()=>{
          try{store.associate(r,input.value.trim());activeTenant=norm(input.value);render(true);}catch(err){input.setCustomValidity(err.message);input.reportValidity();}
        }));continue;
      }
      p.append(reportSummary(r,bound));for(const row of r.rows) {
        const d=element('details'),summary=element('summary',row.product+' · '+row['Control ID']+' · ');
        summary.append(verdictBadge(row.Result));d.append(summary);
        for(const [k,v] of Object.entries(row))field(d,k,v);p.append(d);
      }
    }
    if(!reports.length)p.append(element('p','No SCuBA report imported.'));
  }
  function panel(p) {
    if (mode==='coverage') renderCoverage(p,coverage,graph);
    else if(mode==='reports')showReports(p);
    else if(mode==='edge')connection(p);
    else if(mode==='object')objectDetail(p);
    else if(mode==='investigate' && origin) investigation(p);
    else if(mode==='chooseEvaluation') {
      p.append(element('h3','Choose the peer evaluation'));
      for(const r of lookup.get(active.key)||[]) if(r.authority===origin.authority && norm(r.control)===norm(origin.control) && r.member===origin.member)
        p.append(button(value(r.assignment)+' · '+value(r.time)+' · '+r.verdict,()=>{peer=r;manual=false;mode='investigate';render(true);}));
    } else recordedControls(p);
    if(origin && mode!=='investigate')p.append(button('Return to pinned finding',()=>{mode='investigate';render(true);}));
  }
  function navigation() {
    const nav=element('nav',undefined,'udash-tabs assessment-nav');
    nav.setAttribute('aria-label','Assessment evidence');
    const current=['coverage','reports'].includes(mode)?mode:'findings';
    for(const [key,name] of [['findings','Controls'],['coverage','Coverage'],['reports','Tenant review']]) {
      const tab = button(name, () => { mode = key; render(true); }, 'udash-tab');
      if(key===current) {tab.classList.add('active');tab.setAttribute('aria-current','page');}
      nav.append(tab);
    }
    return nav;
  }
  function render(focus=false) {
    const h=host();h.hidden=false;if(!focus || !graph)refresh();
    const workspace=element('div',undefined,'assessment-workspace');
    const map=element('section',undefined,'assessment-map');map.setAttribute('aria-label','Subscription topology');map.tabIndex=-1;
    const inspector=element('section',undefined,'assessment-inspector');
    const p=element('div',undefined,'assessment-panel');p.tabIndex=-1;panel(p);
    inspector.append(navigation(),p);workspace.append(map,inspector);
    workspace.classList.toggle('comparing',!!peer && mode==='investigate');
    updateTotals(graph);h.replaceChildren(workspace);
    const counts=new Map();
    latestEvaluations(rows).filter(r=>['noncompliant','unhealthy'].includes(norm(r.verdict))).forEach(r=>counts.set(targetKey(r),(counts.get(targetKey(r))||0)+1));
    const affected=new Set(origin?rows.filter(r=>r.authority===origin.authority && norm(r.control)===norm(origin.control) &&
      r.member===origin.member && norm(r.assignment)===norm(origin.assignment) && r.verdict===origin.verdict).map(targetKey):[]);
    drawMap(map,graph,counts,origin?targetKey(origin):'',affected,choose,e=>{edge=e;mode='edge';render(true);},collapsed,peer?targetKey(peer):'');
    if(focus)(manual && mode==='investigate'?map:p).focus();
  }
  function openFinding(record) {
    refresh();
    selectFinding(record.authority ? record : localRows([record])[0]);
  }
  return {render,reset,openFinding};
}
