import {objectKey} from './ownership.js';
export function element(tag,text,cls) {
  const el=document.createElement(tag);
  if (text!==undefined) el.textContent=text;
  if (cls) el.className=cls;
  return el;
}
export function button(label,fn,cls) {
  const el=element('button',label,cls);el.type='button';el.onclick=fn;return el;
}
const svgNS='http://www.w3.org/2000/svg';
let observer;
const kindLabel={subscription:'Subscription', group:'Resource group', principal:'IAM principal', scope:'Scope', resource:'Resource'};
const linkStyles={'VNet peering':'peering','Private endpoint':'private','IAM assignment':'iam'};
const iconPaths={
  subscription:'M14 3a6 6 0 1 1-2 11.7L8 19H5v2H2v-4l6.3-6.3A6 6 0 0 1 14 3z M16 7h.01',
  group:'M3 8V5h6l2 2h8v3 M3 10h18l-2 10H4z',
  principal:'M9 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8z M2 21v-2a7 7 0 0 1 14 0v2 M17 6a3 3 0 0 1 0 6 M18 15a5 5 0 0 1 4 5',
  resource:'M12 2 3 7v10l9 5 9-5V7z M3 7l9 5 9-5 M12 12v10',
  'microsoft.storage/storageaccounts':'M3 6a9 3 0 1 0 18 0 9 3 0 1 0-18 0z M3 6v12a9 3 0 0 0 18 0V6 M3 12a9 3 0 0 0 18 0',
  'microsoft.network/virtualnetworks':'M9 3h6v5H9z M2 16h6v5H2z M16 16h6v5h-6z M12 8v4 M5 16v-4h14v4',
  'microsoft.network/privateendpoints':'M5 9h14v2a7 7 0 0 1-14 0z M8 3v6 M16 3v6 M12 18v4',
  'microsoft.authorization/roleassignments':'M12 2 4 5v6c0 5 4 8.5 8 11 4-2.5 8-6 8-11V5z M8 12l3 3 5-6',
};

function nodeIcon(node) {
  const icon=document.createElementNS(svgNS,'svg');
  icon.setAttribute('viewBox','0 0 24 24');
  icon.setAttribute('aria-hidden','true');
  icon.classList.add('assessment-node-icon');
  const path=document.createElementNS(svgNS,'path');
  const type=typeof node.record?.type==='string' ? node.record.type.toLowerCase() : '';
  path.setAttribute('d',(Object.hasOwn(iconPaths,type) && iconPaths[type]) || iconPaths[node.kind] || iconPaths.resource);
  icon.append(path);
  return icon;
}

function wireRoute(from,to,bounds) {
  const y1=from.top+from.height/2-bounds.top, y2=to.top+to.height/2-bounds.top;
  const runsRight=from.right<=to.left, runsLeft=to.right<=from.left;
  const facing=runsRight || runsLeft;
  const gap=Math.max(to.left-from.right,from.left-to.right);
  const offset=facing?Math.min(5,gap/4):5;
  const x1=(runsRight?from.right+offset:from.left-offset)-bounds.left;
  const x2=(runsLeft?to.right+offset:to.left-offset)-bounds.left;
  const start=`M ${x1} ${y1}`;
  if(facing){
    const mid=(x1+x2)/2;
    return {d:`${start} C ${mid} ${y1} ${mid} ${y2} ${x2} ${y2}`,x1,y1,x2,y2};
  }
  const outside=Math.max(2,Math.min(x1,x2)-16);
  const radius=Math.max(0,Math.min(6,x1-outside,x2-outside,Math.abs(y2-y1)/2));
  const turn=Math.sign(y2-y1)*radius;
  const d=`${start} H ${outside+radius} Q ${outside} ${y1} ${outside} ${y1+turn} V ${y2-turn} Q ${outside} ${y2} ${outside+radius} ${y2} H ${x2}`;
  return {d,x1,y1,x2,y2};
}

function wirePort(kind,x,y) {
  const port=document.createElementNS(svgNS,'circle');
  port.dataset.kind=kind;
  port.setAttribute('cx',x);port.setAttribute('cy',y);port.setAttribute('r','2.25');
  return port;
}

function connections(host,links,onEdge) {
  if (!links.length) return;
  const section=element('section',undefined,'assessment-connections');
  section.append(element('h3','Connections'));
  for(const edge of links) {
    const entry=button('',()=>onEdge(edge),'assessment-link');
    entry.dataset.kind=linkStyles[edge.kind];
    entry.append(element('span',edge.kind,'assessment-link-kind'),
      element('span',edge.from.split('/').pop()+' → '+edge.to.split('/').pop(),'assessment-endpoints'));
    entry.setAttribute('aria-label',edge.kind+' · '+entry.lastChild.textContent);
    section.append(entry);
  }
  host.append(section);
}

export function drawMap(host,graph,counts,selected,affected,onObject,onEdge,collapsed,peerKey) {
  observer?.disconnect();
  host.replaceChildren();
  if (!graph.nodes.size) {
    const empty=element('div',undefined,'assessment-empty');
    const intro=element('div',undefined,'assessment-empty-intro'),text=element('div');
    text.append(element('h3','No subscriptions loaded'),element('p','Compare two sample subscriptions or open an Azure-Mapper project.'));
    intro.append(nodeIcon({kind:'subscription'}),text);
    const actions=element('div',undefined,'assessment-empty-actions');
    actions.append(button('Explore assessment demo',()=>document.getElementById('loadDemo').click(),'assessment-action primary'),
      button('Load project',()=>document.getElementById('loadProjectBtn').click(),'assessment-action'));
    empty.append(intro,actions);
    host.append(empty);
    if (graph.unknown.length) host.append(element('p','Unresolved ownership · '+graph.unknown.join(', ')));
    return;
  }
  const canvas=element('div',undefined,'assessment-canvas'), anchors=new Map();
  const children=new Map();
  for (const node of graph.nodes.values()) {
    if(!children.has(node.parent))children.set(node.parent,[]);
    children.get(node.parent).push(node);
  }
  const below=new Map();
  for(const [id,count] of counts) {
    let parent=graph.nodes.get(id)?.parent;
    while(parent){below.set(parent,(below.get(parent)||0)+count);parent=graph.nodes.get(parent)?.parent;}
  }
  const wires=document.createElementNS(svgNS,'svg');wires.setAttribute('aria-hidden','true');
  wires.classList.add('assessment-wires');canvas.append(wires);
  function draw(node,parent) {
    const block=element('section',undefined,'assessment-box '+node.kind);
    const head=element('div',undefined,'assessment-head');
    const descendants=children.get(node.key) || [];
    const folded=collapsed.has(node.key), count=counts.get(node.key);
    if (descendants.length) {
      const toggle=button(folded?'▸':'▾',()=>{
        if(folded) collapsed.delete(node.key);else collapsed.add(node.key);
        render();anchors.get(node.key).querySelector('.assessment-fold').focus({preventScroll:true});
      },'assessment-fold');
      toggle.setAttribute('aria-label',(folded?'Expand ':'Collapse ')+node.name);
      toggle.setAttribute('aria-expanded',String(!folded));head.append(toggle);
    }
    const identity=element('div',undefined,'assessment-identity');
    const rawType=node.record?.type;
    const type=typeof rawType==='string' && rawType ? rawType.split('/').pop().replace(/([a-z])([A-Z])/g,'$1 $2') : kindLabel[node.kind];
    identity.append(nodeIcon(node),element('span',type,'assessment-type'),button(node.name,()=>onObject(node),'assessment-object'));
    const guid=node.kind==='subscription'?node.id.split('/')[2]:node.kind==='principal'?node.id:'';
    if (guid && node.name!==guid) identity.append(element('code',guid,'assessment-guid'));
    head.prepend(identity);
    if (count) head.append(button(count+' failed',()=>onObject(node,true),'assessment-failed'));
    if(folded && below.has(node.key))head.append(button(below.get(node.key)+' contained failures',()=>onObject(node),'assessment-failed'));
    if(node.key===selected || node.key===peerKey) head.append(element('span',node.key===selected?'Pinned':'Peer','assessment-pin'));
    block.dataset.selected=String(node.key===selected);
    block.dataset.affected=String(affected.has(node.key));
    block.append(head);parent.append(block);anchors.set(node.key,head);
    if (!folded) for (const child of descendants) draw(child,block);
    else if(descendants.length) block.append(element('small',descendants.length+' contained objects'));
  }
  function anchor(zone,id) {
    let n=graph.nodes.get(objectKey(zone,id));
    while(n && !anchors.has(n.key)) n=graph.nodes.get(n.parent);
    return n && anchors.get(n.key);
  }
  function lines() {
    wires.replaceChildren();
    const bounds=canvas.getBoundingClientRect();
    for (const edge of graph.links) {
      const a=anchor(edge.zone,edge.from),b=anchor(edge.zone,edge.to);
      if (!a || !b || a===b) continue;
      const kind=linkStyles[edge.kind];
      const route=wireRoute(a.getBoundingClientRect(),b.getBoundingClientRect(),bounds);
      const line=document.createElementNS(svgNS,'path');
      line.setAttribute('d',route.d);
      line.dataset.kind=kind;
      wires.append(line,wirePort(kind,route.x1,route.y1),wirePort(kind,route.x2,route.y2));
    }
  }
  function render() {
    anchors.clear();canvas.replaceChildren(wires);
    const principals=element('div',undefined,'assessment-principals');
    for(const node of children.get('') || []) draw(node,node.kind==='principal'?principals:canvas);
    if(principals.childElementCount)canvas.append(principals);
    requestAnimationFrame(lines);
  }
  host.append(canvas);render();
  observer=new ResizeObserver(lines);observer.observe(canvas);
  if (graph.unknown.length) host.append(element('p','Unresolved ownership · '+graph.unknown.join(', ')));
  connections(host,graph.links,onEdge);
}
