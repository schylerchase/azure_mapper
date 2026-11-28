'use strict';

const sources = new Set(['policy', 'defender', 'storage', 'assignments', 'definitions', 'initiatives', 'exemptions', 'ancestry']);
const statuses = new Set(['complete', 'partial', 'denied', 'unavailable', 'unknown']);
const guid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
const metaFields = ['TenantId','DisplayName','DomainName','ProductSuite','ProductsAssessed','Tool','ToolVersion','TimestampZulu','ReportUUID','BaselineVersion'];
const controlFields = ['Control ID','Requirement','Result','Criticality','Details','OmittedEvaluationResult','OmittedEvaluationDetails','IncorrectResult','IncorrectResultDetails','OriginalResult','OriginalDetails','Comments','ResolutionDate','TimestampZulu','BaselineVersion'];
const groupFields = ['GroupName','GroupNumber','GroupReferenceURL','BaselineVersion'];

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function selectFields(value, keys) {
  const result = {};
  for (const key of keys) {
    const item = value?.[key];
    if (['string','number','boolean'].includes(typeof item)) result[key] = item;
    else if (Array.isArray(item) && item.every(i => typeof i === 'string')) result[key] = item.slice();
  }
  return result;
}

function projectReport(meta, rows, association) {
  const metadata = selectFields(meta, metaFields);
  const tenantId = guid.test(metadata.TenantId) ? metadata.TenantId : '';
  return {format:'scuba-results', version:1, metadata, rows, tenantId,
    associatedTenant: guid.test(association) ? association : ''};
}

function flattenReport(report) {
  const rows = [];
  for (const [product, groups] of Object.entries(report.Results)) {
    if (!Array.isArray(groups)) throw Error('Invalid SCuBA product groups');
    for (const group of groups) {
      if (!Array.isArray(group?.Controls)) throw Error('Invalid SCuBA controls');
      for (const control of group.Controls) {
        if (typeof control?.['Control ID'] !== 'string') throw Error('Missing SCuBA control ID');
        rows.push({product, ...selectFields(group, groupFields), ...selectFields(control, controlFields)});
      }
    }
  }
  return projectReport(report.MetaData, rows, '');
}

function restoreReport(value) {
  if (value.version !== 1 || !isObject(value.metadata) || !Array.isArray(value.rows)) throw Error('Unsupported SCuBA result format');
  const rows = value.rows.map(row => {
    if (typeof row?.product !== 'string' || typeof row['Control ID'] !== 'string') throw Error('Invalid saved SCuBA row');
    return selectFields(row, ['product', ...groupFields, ...controlFields]);
  });
  return projectReport(value.metadata, rows, value.associatedTenant);
}

function validateRecord(source, record) {
  if (!isObject(record)) return false;
  const scalarKeys=source==='policy' ? ['resourceId','resourceType','policyDefinitionId','policyAssignmentId',
    'policyDefinitionReferenceId','policyDefinitionVersion','complianceState','timestamp','policyAssignmentScope'] : ['id','name'];
  if(scalarKeys.some(k=>record[k]!=null && typeof record[k]!=='string'))return false;
  if(record.properties!=null && !isObject(record.properties))return false;
  const p=record.properties || record;
  if(source==='policy' && record.policyExemptionIds!=null &&
    !(Array.isArray(record.policyExemptionIds) && record.policyExemptionIds.every(v=>typeof v==='string')))return false;
  if(source==='ancestry' && record.ancestors!=null && !Array.isArray(record.ancestors))return false;
  for(const k of ['notScopes','resourceSelectors','privateEndpointConnections','policyDefinitionReferenceIds'])
    if(p[k]!=null && !Array.isArray(p[k]))return false;
  return true;
}
function validateRead(read) {
  if (!sources.has(read?.source) || !statuses.has(read.status) || typeof read.scope !== 'string' ||
      !read.scope.startsWith('/') || !Number.isFinite(Date.parse(read.time)) || !Array.isArray(read.records) ||
      !read.records.every(v=>validateRecord(read.source,v))) throw Error('Invalid assessment source records or coverage');
  if (!['complete','partial'].includes(read.status) && read.records.length) throw Error('Unavailable reads cannot contain records');
  if (read.reason !== undefined && typeof read.reason !== 'string') throw Error('Invalid coverage reason');
  return {...selectFields(read, ['source','scope','status','time','reason']), records:read.records};
}

function validateCapture(v) {
  if (JSON.stringify(v).length>50*1024*1024) throw Error('Assessment evidence exceeds 50 MB');
  if (v.version !== 1) throw Error('Unsupported assessment evidence version');
  if (!guid.test(v.tenantId) || !v.cloud || typeof v.cloud !== 'string' || typeof v.id !== 'string' || !v.id ||
      !/^\/subscriptions\/[0-9a-f-]+$/i.test(v.scope) || !guid.test(v.scope.split('/')[2]) ||
      !Number.isFinite(Date.parse(v.capturedAt)) || !Array.isArray(v.reads)) throw Error('Invalid assessment identity or time');
  return {...selectFields(v,['format','version','id','cloud','tenantId','scope','capturedAt']), reads:v.reads.map(validateRead)};
}

function recognize(name, input) {
  if (typeof input==='string' && input.length>50*1024*1024) throw Error('Import exceeds 50 MB');
  const reserved = /(?:^|\/)assessment-evidence(?:\.json)?$/i.test(name);
  let value = input;
  if (typeof input === 'string') {
    const text = input.trimStart();
    if (!reserved && text[0] !== '{') return null;
    try { value = JSON.parse(text); }
    catch (error) { if (reserved) throw Error('Malformed assessment JSON'); return null; }
  }
  if (value?.format === 'assessment-import-error') throw Error(String(value.reason || 'Invalid evidence').slice(0,180));
  if (value?.format === 'azure-assessment') return validateCapture(value);
  if (value?.format === 'scuba-results') return restoreReport(value);
  if (isObject(value) && ('MetaData' in value || 'Raw' in value) && 'Results' in value) {
    if (!isObject(value.MetaData) || !isObject(value.Results)) throw Error('Malformed SCuBA report metadata or results');
    return flattenReport(value);
  }
  if (reserved) throw Error('Unrecognized assessment evidence format');
  return null;
}

module.exports = {recognize, guid};
