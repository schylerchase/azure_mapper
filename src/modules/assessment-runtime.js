const _assessmentErrors=new Set();
const _assessmentStore=AzureAssessment.createEvidenceStore(()=>{_sessionDirty=true;},msg=>{
  _assessmentErrors.add(msg);AppNotifications.show(msg,'error');
});
function _assessmentContexts(){
  if(_multiViewMode)return _loadedContexts.map(c=>({...c,label:c.accountLabel,merged:true}));
  const inputs={};
  document.querySelectorAll('.ji').forEach(el=>{if(el.value.trim())inputs[el.id]=el.value});
  return [{label:document.getElementById('accountLabel')?.value||'',textareas:inputs}];
}
const _assessmentInvestigation=AzureAssessment.createInvestigation(_assessmentStore,_assessmentContexts,
  ()=>{const ctx=AppRenderContext.createRenderContext().rlCtx;return ctx?topologyComplianceFindings(ctx):[];});
function _appendAssessmentActions(toolbar){
  const button=document.createElement('button');
  button.className='udash-action';button.type='button';
  button.textContent='Investigate on map';button.onclick=_openAssessment;toolbar.append(button);
  const captures=_assessmentStore.all().filter(item=>item.format==='azure-assessment');
  const native=AzureAssessment.latestEvaluations(AzureAssessment.observations(captures).observations).filter(row=>['noncompliant','unhealthy'].includes(row.verdict.toLowerCase()));
  if(!native.length)return;
  const picker=document.createElement('select');picker.className='assessment-picker';picker.setAttribute('aria-label','Open failed Azure control');
  picker.add(new Option('Open failed Azure control',''));
  native.forEach((row,i)=>picker.add(new Option(row.authority+' · '+row.control.split('/').pop()+' · '+(row.target||'Unresolved target'),String(i))));
  picker.onchange=()=>{if(picker.value!=='')_openAssessment(native[Number(picker.value)]);};
  toolbar.append(picker);
}
function _openAssessment(record){
  closeUnifiedDash();
  document.getElementById('layoutMode').value='subscription';
  renderMap(()=>{if(record?.id || record?.authority)_assessmentInvestigation.openFinding(record);});
}
document.getElementById('openAssessment').addEventListener('click',_openAssessment);
function selectMapLayout(mode){
  const layout=document.getElementById('layoutMode');
  layout.value=mode;
  layout.dispatchEvent(new Event('change'));
}
document.getElementById('mapAssessmentsBtn').addEventListener('click',()=>selectMapLayout('subscription'));
document.getElementById('assessmentBackToMap').addEventListener('click',()=>selectMapLayout('grid'));
document.addEventListener('input',event=>{
  const ta=event.target;
  if(ta.matches?.('textarea.ji') && _assessmentStore.ingest('',ta.value)){
    ta.value='';_dirtyInputs.add(ta.id);_openAssessment();
  }
},true);
