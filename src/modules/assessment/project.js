import portable from './portable.cjs';

export function createEvidenceStore(onChange, onError) {
  const entries = new Map();
  function put(item) {
    const capture=item.format==='azure-assessment';
    const metadata=item.metadata || {};
    const id=capture ? [item.cloud,item.tenantId,item.scope,item.id] :
      [item.tenantId || item.associatedTenant,metadata.Tool, metadata.ReportUUID || [metadata.TimestampZulu,item.rows]];
    const key=JSON.stringify([item.format,...id]);
    const sameSource=report=>report.format===item.format && report.metadata?.ReportUUID &&
      report.metadata.ReportUUID===metadata.ReportUUID && report.metadata.Tool===metadata.Tool &&
      report.tenantId===item.tenantId;
    const old=entries.get(key) || (!capture && [...entries.values()].find(sameSource));
    if(old && !capture && !item.associatedTenant &&
      JSON.stringify({...old,associatedTenant:''})===JSON.stringify(item))return true;
    if (old && JSON.stringify(old)!==JSON.stringify(item)) throw Error('Conflicting evidence with the same report or capture ID');
    if (!old) {entries.set(key,item); onChange();}
    return true;
  }
  function ingest(name, value) {
    try {
      const obj=portable.recognize(name,value);
      return obj ? put(obj) : false;
    } catch(error) {onError(error.message);return true;}
  }
  function extract(values) {
    if (!values || typeof values!=='object') return;
    for (const [name, value] of Object.entries(values)) {
      if (ingest(name,value)) delete values[name];
    }
  }
  function restore(project, replace=true) {
    if (replace) entries.clear();
    if (Array.isArray(project.assessmentEvidence)) project.assessmentEvidence.forEach(v=>ingest('assessment-evidence',v));
    extract(project.textareas || project.json_data);
    for (const account of Array.isArray(project.accounts)?project.accounts:[]) {
      extract(account.textareas);
      for (const v of account.assessmentEvidence || []) ingest('assessment-evidence',v);
    }
  }
  function associate(report,tenant) {
    if (!portable.guid.test(tenant)) throw Error('Select a tenant GUID');
    const next={...report,associatedTenant:tenant};
    const oldKey=[...entries].find(([,v])=>v===report)?.[0];
    if (oldKey===undefined) return;
    entries.delete(oldKey);
    try {put(next);} catch(error) {entries.set(oldKey,report);onError(error.message);}
  }
  function extractFolder(folder) {
    if (!folder || typeof folder!=='object') return;
    if (!folder._structure && !folder.files && !folder.regions && !folder.profiles) return extract(folder);
    extract(folder.files);
    Object.values(folder.regions || {}).forEach(extract);
    Object.values(folder.profiles || {}).forEach(extractFolder);
  }
  return {ingest,restore,extract,extractFolder,associate,all:()=>[...entries.values()],clear:()=>entries.clear()};
}
