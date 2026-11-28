import {element} from './map.js';
import {norm} from './evidence.js';
import {domain,objectKey} from './ownership.js';
import {copyId,field,verdictBadge} from './fields.js';

const sources={policy:'Azure Policy',defender:'Defender for Cloud',storage:'Storage',assignments:'Policy assignments',
  definitions:'Policy definitions',initiatives:'Policy initiatives',exemptions:'Exemptions',ancestry:'Management group ancestry'};
const metadataLabels={DisplayName:'Tenant',TenantId:'Tenant GUID',DomainName:'Domain',Tool:'Tool',ToolVersion:'Tool version',
  TimestampZulu:'Collected (UTC)',ReportUUID:'Report GUID',ProductSuite:'Product suite',ProductsAssessed:'Products assessed',BaselineVersion:'Baseline version'};

function coverageRead(read){
  const row=element('li'),head=element('div',undefined,'assessment-read-head');
  const status=read.status[0].toUpperCase()+read.status.slice(1);
  head.append(element('strong',sources[read.authority] || read.authority),verdictBadge(status));
  const time=element('time',read.readAt);time.dateTime=read.readAt;
  const meta=element('small');
  meta.append(read.count+' record'+(read.count===1?'':'s')+' · ',time);
  row.append(head,meta);
  if(norm(read.scope)!==norm(read.subscriptionScope))copyId(row,'Read scope',read.scope);
  if(read.reason)row.append(element('p',read.reason));
  return row;
}

export function renderCoverage(panel,coverage,graph){
  panel.append(element('h3','Collection coverage'));
  if(!coverage.length)panel.append(element('p','Unknown · no assessment capture imported.'));
  const groups=new Map();
  for(const read of coverage){
    const key=objectKey(domain(read.cloud,read.tenant),read.subscriptionScope);
    if(!groups.has(key)){
      const section=element('section',undefined,'assessment-evidence-group');
      const head=element('header'),guid=read.subscriptionScope.split('/')[2];
      const name=graph.nodes.get(key)?.name;
      head.append(element('h4',name && norm(name)!==norm(guid)?name:'Subscription'));
      copyId(head,'Subscription GUID',guid);
      const list=element('ul',undefined,'assessment-reads');
      section.append(head,list);panel.append(section);groups.set(key,list);
    }
    groups.get(key).append(coverageRead(read));
  }
}

export function reportSummary(report,tenant){
  const section=element('section',undefined,'assessment-evidence-group assessment-report');
  section.append(element('h4','SCuBA report'));
  for(const [key,label] of Object.entries(metadataLabels)){
    const val=key==='TenantId' ? report.metadata.TenantId || tenant : report.metadata[key];
    if(val===undefined)continue;
    if(key==='TenantId' || key==='ReportUUID')copyId(section,label,val);
    else field(section,label,Array.isArray(val)?val.join(', '):val);
  }
  return section;
}
