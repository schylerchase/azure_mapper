import {norm} from './evidence.js';

const subPattern=/^(\/subscriptions\/[^/]+)(?:\/|$)/i;
const groupPattern=/^(\/subscriptions\/[^/]+\/resourceGroups\/[^/]+)(?:\/|$)/i;
const properties=r=>r.properties || r;

function records(value) {
  if (typeof value==='string') {try {value=JSON.parse(value);} catch {return [];}}
  if (Array.isArray(value)) return value;
  if (Array.isArray(value?.value)) return value.value;
  if (value?.id) return [value];
  return Object.values(value || {}).filter(Array.isArray).flat();
}
function domainsFor(captures,scope) {
  return [...new Set(captures.filter(c=>norm(c.scope)===norm(scope)).map(c=>domain(c.cloud,c.tenantId)))];
}
export const domain=(cloud,tenant)=>JSON.stringify([norm(cloud),norm(tenant)]);
export const objectKey=(zone,id)=>JSON.stringify([zone,norm(id)]);

export function buildOwnership(contexts,captures,rows) {
  const nodes=new Map(), links=new Map(), unknown=[];
  function add(zone,id,kind,name,parent='',record={}) {
    const key=objectKey(zone,id);
    if (!nodes.has(key)) nodes.set(key,{key,id,zone,kind,name:name || id.split('/').pop(),parent,record});
    return nodes.get(key);
  }
  function insert(zone,id,record={},label='') {
    const sub=id.match(subPattern)?.[1], group=id.match(groupPattern)?.[1];
    if (!sub) return add(zone,id,'scope',record.name);
    const owner=add(zone,sub,'subscription',label || sub.split('/')[2]);
    if (norm(sub)===norm(id)) return owner;
    const parent=group ? add(zone,group,'group','',owner.key) : owner;
    if (norm(group)===norm(id)) return parent;
    return add(zone,id,'resource',record.name,parent.key,record);
  }
  function link(zone,kind,from,to,id,label) {
    if (!from || !to) return;
    const endpoints=[norm(from),norm(to)];
    const key=JSON.stringify([zone,kind,...(kind==='VNet peering'?endpoints.slice().sort():endpoints)]);
    const edges=links.get(key) || [];
    if (id && edges.some(edge=>edge.ids.some(saved=>norm(saved)===norm(id))))return;
    const reciprocal=edges.find(e=>kind==='VNet peering' && e.ids.length===1 && norm(e.from)===norm(to));
    const edge=reciprocal || {zone,kind,from,to,ids:[],label};
    if(id)edge.ids.push(id);
    if(!reciprocal)edges.push(edge);
    links.set(key,edges);
  }
  function connections(zone,r) {
    const p=properties(r), id=r.id;
    for (const peer of p.virtualNetworkPeerings || []) link(zone,'VNet peering',id,properties(peer).remoteVirtualNetwork?.id,peer.id);
    if (/\/virtualNetworkPeerings\//i.test(id)) link(zone,'VNet peering',id.replace(/\/virtualNetworkPeerings\/.*$/i,''),p.remoteVirtualNetwork?.id,id);
    for (const c of [...(p.privateLinkServiceConnections || []),...(p.manualPrivateLinkServiceConnections || [])])
      link(zone,'Private endpoint',id,properties(c).privateLinkServiceId,c.id,properties(c).privateLinkServiceConnectionState?.status);
    for (const c of p.privateEndpointConnections || []) link(zone,'Private endpoint',properties(c).privateEndpoint?.id,id,c.id,properties(c).privateLinkServiceConnectionState?.status);
    if (typeof p.principalId==='string' && typeof p.scope==='string') {
      add(zone,p.principalId,'principal',p.principalName || p.principalId);
      insert(zone,p.scope);
      link(zone,'IAM assignment',p.principalId,p.scope,id,p.roleDefinitionId);
    }
  }
  for (const ctx of contexts) for (const [input,value] of Object.entries(ctx.textareas || {})) {
    if (!input.startsWith('in_')) continue;
    for (const r of records(value)) {
      if (!r || typeof r!=='object') continue;
      if (typeof r.id!=='string' || !r.id.startsWith('/')) {if (r.name) unknown.push(r.name);continue;}
      const sub=r.id.match(subPattern)?.[1] || '', domains=domainsFor(captures,sub);
      const zone=ctx.tenantId ? domain(ctx.cloud || 'AzureCloud',ctx.tenantId) : domains.length===1?domains[0]:domain('','');
      insert(zone,r.id,r,ctx.label);
      connections(zone,r);
    }
  }
  for (const c of captures) {
    const zone=domain(c.cloud,c.tenantId);
    insert(zone,c.scope);
    for (const r of c.reads.filter(r=>r.source==='storage').flatMap(r=>r.records)) {
      if (typeof r.id==='string') {insert(zone,r.id,r);connections(zone,r);}
    }
  }
  for (const row of rows) if (row.target) insert(domain(row.cloud,row.tenant),row.target);
  return {nodes,links:[...links.values()].flat(),unknown};
}
