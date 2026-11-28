import {element,button} from './map.js';
import {norm} from './evidence.js';
export const value=v=>v==null || v==='' ? 'Unknown' : typeof v==='object'?JSON.stringify(v):String(v);
export function field(parent,name,v) {
  const box=element('dl',undefined,'assessment-field');
  box.append(element('dt',name),element('dd',value(v)));parent.append(box);
}
export function copyId(parent,name,id) {
  if (!id) return field(parent,name,'Unknown');
  const code=element('code',id), group=element('dl',undefined,'assessment-field assessment-id');
  const term=element('dt',name), detail=element('dd');
  const copy=button('Copy',async()=>{try {await navigator.clipboard.writeText(id);} catch {
    const range=document.createRange();range.selectNodeContents(code);
    const sel=window.getSelection();sel.removeAllRanges();sel.addRange(range);
  }},'assessment-copy');
  copy.setAttribute('aria-label','Copy '+name);detail.append(code,copy);
  group.append(term,detail);parent.append(group);
}
export function verdictBadge(verdict) {
  const badge=element('span',value(verdict),'assessment-verdict');
  badge.dataset.verdict=norm(verdict);
  return badge;
}
