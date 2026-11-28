var AppBundle=(()=>{var yi=Object.create;var Xt=Object.defineProperty;var bi=Object.getOwnPropertyDescriptor;var vi=Object.getOwnPropertyNames;var Si=Object.getPrototypeOf,wi=Object.prototype.hasOwnProperty;var Ii=(e,o)=>()=>(o||e((o={exports:{}}).exports,o),o.exports),qe=(e,o)=>{for(var n in o)Xt(e,n,{get:o[n],enumerable:!0})},Ci=(e,o,n,t)=>{if(o&&typeof o=="object"||typeof o=="function")for(let r of vi(o))!wi.call(e,r)&&r!==n&&Xt(e,r,{get:()=>o[r],enumerable:!(t=bi(o,r))||t.enumerable});return e};var _i=(e,o,n)=>(n=e!=null?yi(Si(e)):{},Ci(o||!e||!e.__esModule?Xt(n,"default",{value:e,enumerable:!0}):n,e));var is=Ii((Il,ss)=>{"use strict";var Wi=new Set(["policy","defender","storage","assignments","definitions","initiatives","exemptions","ancestry"]),qi=new Set(["complete","partial","denied","unavailable","unknown"]),ot=/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i,Ki=["TenantId","DisplayName","DomainName","ProductSuite","ProductsAssessed","Tool","ToolVersion","TimestampZulu","ReportUUID","BaselineVersion"],os=["Control ID","Requirement","Result","Criticality","Details","OmittedEvaluationResult","OmittedEvaluationDetails","IncorrectResult","IncorrectResultDetails","OriginalResult","OriginalDetails","Comments","ResolutionDate","TimestampZulu","BaselineVersion"],ns=["GroupName","GroupNumber","GroupReferenceURL","BaselineVersion"];function ze(e){return e!==null&&typeof e=="object"&&!Array.isArray(e)}function Fe(e,o){let n={};for(let t of o){let r=e?.[t];["string","number","boolean"].includes(typeof r)?n[t]=r:Array.isArray(r)&&r.every(s=>typeof s=="string")&&(n[t]=r.slice())}return n}function rs(e,o,n){let t=Fe(e,Ki),r=ot.test(t.TenantId)?t.TenantId:"";return{format:"scuba-results",version:1,metadata:t,rows:o,tenantId:r,associatedTenant:ot.test(n)?n:""}}function Zi(e){let o=[];for(let[n,t]of Object.entries(e.Results)){if(!Array.isArray(t))throw Error("Invalid SCuBA product groups");for(let r of t){if(!Array.isArray(r?.Controls))throw Error("Invalid SCuBA controls");for(let s of r.Controls){if(typeof s?.["Control ID"]!="string")throw Error("Missing SCuBA control ID");o.push({product:n,...Fe(r,ns),...Fe(s,os)})}}}return rs(e.MetaData,o,"")}function Yi(e){if(e.version!==1||!ze(e.metadata)||!Array.isArray(e.rows))throw Error("Unsupported SCuBA result format");let o=e.rows.map(n=>{if(typeof n?.product!="string"||typeof n["Control ID"]!="string")throw Error("Invalid saved SCuBA row");return Fe(n,["product",...ns,...os])});return rs(e.metadata,o,e.associatedTenant)}function Ji(e,o){if(!ze(o)||(e==="policy"?["resourceId","resourceType","policyDefinitionId","policyAssignmentId","policyDefinitionReferenceId","policyDefinitionVersion","complianceState","timestamp","policyAssignmentScope"]:["id","name"]).some(r=>o[r]!=null&&typeof o[r]!="string")||o.properties!=null&&!ze(o.properties))return!1;let t=o.properties||o;if(e==="policy"&&o.policyExemptionIds!=null&&!(Array.isArray(o.policyExemptionIds)&&o.policyExemptionIds.every(r=>typeof r=="string"))||e==="ancestry"&&o.ancestors!=null&&!Array.isArray(o.ancestors))return!1;for(let r of["notScopes","resourceSelectors","privateEndpointConnections","policyDefinitionReferenceIds"])if(t[r]!=null&&!Array.isArray(t[r]))return!1;return!0}function Xi(e){if(!Wi.has(e?.source)||!qi.has(e.status)||typeof e.scope!="string"||!e.scope.startsWith("/")||!Number.isFinite(Date.parse(e.time))||!Array.isArray(e.records)||!e.records.every(o=>Ji(e.source,o)))throw Error("Invalid assessment source records or coverage");if(!["complete","partial"].includes(e.status)&&e.records.length)throw Error("Unavailable reads cannot contain records");if(e.reason!==void 0&&typeof e.reason!="string")throw Error("Invalid coverage reason");return{...Fe(e,["source","scope","status","time","reason"]),records:e.records}}function Qi(e){if(JSON.stringify(e).length>50*1024*1024)throw Error("Assessment evidence exceeds 50 MB");if(e.version!==1)throw Error("Unsupported assessment evidence version");if(!ot.test(e.tenantId)||!e.cloud||typeof e.cloud!="string"||typeof e.id!="string"||!e.id||!/^\/subscriptions\/[0-9a-f-]+$/i.test(e.scope)||!ot.test(e.scope.split("/")[2])||!Number.isFinite(Date.parse(e.capturedAt))||!Array.isArray(e.reads))throw Error("Invalid assessment identity or time");return{...Fe(e,["format","version","id","cloud","tenantId","scope","capturedAt"]),reads:e.reads.map(Xi)}}function ea(e,o){if(typeof o=="string"&&o.length>50*1024*1024)throw Error("Import exceeds 50 MB");let n=/(?:^|\/)assessment-evidence(?:\.json)?$/i.test(e),t=o;if(typeof o=="string"){let r=o.trimStart();if(!n&&r[0]!=="{")return null;try{t=JSON.parse(r)}catch{if(n)throw Error("Malformed assessment JSON");return null}}if(t?.format==="assessment-import-error")throw Error(String(t.reason||"Invalid evidence").slice(0,180));if(t?.format==="azure-assessment")return Qi(t);if(t?.format==="scuba-results")return Yi(t);if(ze(t)&&("MetaData"in t||"Raw"in t)&&"Results"in t){if(!ze(t.MetaData)||!ze(t.Results))throw Error("Malformed SCuBA report metadata or results");return Zi(t)}if(n)throw Error("Unrecognized assessment evidence format");return null}ss.exports={recognize:ea,guid:ot}});var Qt={CRITICAL:1,HIGH:2,MEDIUM:3,LOW:4},eo={CIS:"CIS Azure Foundations 3.0",WAF:"Azure CAF (Cloud Adoption Framework)",RBAC:"RBAC (Role-Based Access Control)",ARCH:"Azure Architecture",SOC2:"SOC 2",PCI:"PCI DSS 4.0",BUDR:"Backup & DR (Azure Backup / Recovery Services)",FEDRAMP_MOD:"FedRAMP Moderate",FEDRAMP_HIGH:"FedRAMP High",NIST_800_171:"NIST SP 800-171",CMMC:"CMMC Level 2",DOD_IL5:"DoD Impact Level 5"},xn=new Set(["node|14","node|16","python|3.8","python|3.9","dotnet|6","java|8"]),zn={low:"Low",med:"Med",high:"High"},Fn={low:"~5 min",med:"~1-2 hrs",high:"~1+ days"},to={crit:{name:"Critical",color:"#ef4444",bg:"rgba(239,68,68,.08)",border:"rgba(239,68,68,.3)"},high:{name:"High",color:"#f97316",bg:"rgba(249,115,22,.08)",border:"rgba(249,115,22,.3)"},med:{name:"Medium",color:"#f59e0b",bg:"rgba(245,158,11,.08)",border:"rgba(245,158,11,.3)"},low:{name:"Low",color:"#3b82f6",bg:"rgba(59,130,246,.08)",border:"rgba(59,130,246,.3)"}},Un=to,Bn={crit:1,high:2,med:3,low:4},jn=["crit","high","med","low"],Vn="azureMapper_muted_findings",Hn="azureMapper_annotations",Wn="azureMapper_snapshots",qn="azureMapper_session",Kn=30,Zn=3e4,Yn=["owner","status","incident","todo","info","warning"];function pt(e){if(!e||!e.trim())return null;if(e.length>52428800)return console.warn(`safeParse: input exceeds ${52428800/1024/1024} MB limit (${(e.length/1024/1024).toFixed(1)} MB): rejected`),null;try{return JSON.parse(e.trim())}catch{let n=[],t=0,r=-1;for(let s=0;s<e.length;s++)e[s]==="{"&&(t===0&&(r=s),t++),e[s]==="}"&&(t--,t===0&&r>=0&&(n.push(e.substring(r,s+1)),r=-1));return n.length?n.map(s=>{try{return JSON.parse(s)}catch{return null}}).filter(Boolean):null}}function V(e,o){if(!e)return[];let n=Array.isArray(e)?e:[e],t=[];for(let r of n)for(let s of o)r[s]&&(t=t.concat(r[s]));return!t.length&&Array.isArray(e)&&e.length&&typeof e[0]=="object"&&e[0]!==null&&(e[0].id||e[0].name||e[0].type)?e:t}function Ke(e){return String(e??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;")}function dt(e){let o=e.name||e.id?.split("/").pop()||"";return Ke(o)}function $e(e){if(!e)return"";let o=e.split("/").filter(Boolean);return o[o.length-1]||""}function ft(e){if(!e)return"GW";let o=e.toLowerCase();return o==="microsoft.network/azurefirewalls"?"fw":o==="microsoft.network/bastionhosts"?"bastion":o==="microsoft.network/natgateways"?"nat":o==="microsoft.network/virtualnetworkgateways"?"vpn":o==="microsoft.network/applicationgateways"?"appgw":o==="microsoft.network/privatelinkservices"?"pe":"GW"}function Jn(e){if(!e)return!1;let o=e.toLowerCase();return o==="fw"||o==="bastion"||o==="vpn"||o==="nat"||o==="microsoft.network/azurefirewalls"||o==="microsoft.network/bastionhosts"||o==="microsoft.network/virtualnetworkgateways"||o==="microsoft.network/natgateways"}function Xn(e){let o=String(e||"").toLowerCase();return{fw:"var(--fw-color)",igw:"var(--igw-color)",bastion:"var(--bastion-color)",nat:"var(--nat-color)",vpn:"var(--vpn-color)",vgw:"var(--vgw-color)",appgw:"var(--alb-color)",pe:"var(--pe-color)",vpce:"var(--vpce-color)",vwan:"var(--vhub-color)",tgw:"var(--tgw-color)",peer:"var(--pcx-color)"}[o]||"var(--text-muted)"}function Qn(e){let o=String(e||"").toLowerCase();return{fw:"#ef4444",igw:"#10b981",bastion:"#10b981",nat:"#f59e0b",vpn:"#3b82f6",vgw:"#ef4444",appgw:"#8b5cf6",pe:"#a78bfa",vpce:"#a78bfa",vwan:"#ec4899",tgw:"#ec4899",peer:"#fb923c"}[o]||"#4a5e80"}function er(e){return(document.getElementById(e)||{}).value||""}function tr(e){let o={subscriptionId:"",resourceGroup:"",provider:"",resourceType:"",name:"",subType:"",subName:"",raw:e||""};if(!e)return o;let n=e.replace(/^\//,"").split("/");return n.length<8||n[0].toLowerCase()!=="subscriptions"?o:{subscriptionId:n[1]||"",resourceGroup:n[3]||"",provider:n[5]||"",resourceType:n[6]||"",name:n[7]||"",subType:n[8]||"",subName:n[9]||"",raw:e}}function Ze(e){return e?e.tenantId?e.tenantId:e.identity?.tenantId?e.identity.tenantId:e.extendedProperties?.tenantId?e.extendedProperties.tenantId:"":""}var Re=null,or=null;function nr(e,o=3e3){Re||(Re=document.createElement("div"),Re.style.cssText=`
      position:fixed;bottom:60px;left:50%;transform:translateX(-50%);z-index:300;
      background:var(--accent-green);color:#000;padding:8px 20px;border-radius:6px;
      font-family:Segoe UI,system-ui,sans-serif;font-size:12px;font-weight:600;
      box-shadow:0 4px 12px rgba(0,0,0,.4);transition:opacity .3s
    `,document.body.appendChild(Re)),clearTimeout(or),Re.textContent=e,Re.style.opacity="1",or=setTimeout(()=>{Re.style.opacity="0"},o)}function rr(e,o){let n=typeof e=="string"?document.getElementById(e):e;if(!n)return!1;let t=n.classList.contains(o);return n.classList.toggle(o),!t}function sr(e,o){let n=typeof e=="string"?document.getElementById(e):e;n&&(n.style.display=o?"":"none")}function ir(e){return document.getElementById(e)}function ar(e,o=document){return o.querySelector(e)}function cr(e,o=document){return Array.from(o.querySelectorAll(e))}var lr="azureNetMapPrefs";function oo(){try{let e=localStorage.getItem(lr);return e?JSON.parse(e):{}}catch{return{}}}var mt=Object.assign(Object.create(null),oo());function ur(e){for(let o of Object.keys(e))Object.hasOwn(e,o)&&(mt[o]=e[o]);try{localStorage.setItem(lr,JSON.stringify(mt))}catch{}}function no(e){return e||(typeof window<"u"?window:globalThis)}function pr(e,o,n,t){var r=e.document;if(!r||!r.head){t();return}var s=r.createElement("script");s.src=o,s.onload=n,s.onerror=t,r.head.appendChild(s)}function Ri(e,o){return new Promise(function(n){if(e.generateDemo)return n(e.generateDemo);pr(e,o,function(){e.generateDemo=e.DemoDataModule&&e.DemoDataModule.generateDemo,n(e.generateDemo)},function(){console.error("Failed to load "+o),n(null)})})}function Ai(e,o){return new Promise(function(n){if(e.IacGeneratorModule)return n(e.IacGeneratorModule);pr(e,o,function(){e.IacGenerator=e.IacGeneratorModule,e.AppModules&&(e.AppModules.IacGenerator=e.IacGeneratorModule),n(e.IacGeneratorModule)},function(){console.error("Failed to load "+o),n(null)})})}function dr(e,o){var n=no(o&&o.root);return n.AppModules=e,Object.assign(n,e),e}function fr(e){var o=no(e&&e.root);return o._complianceFindings||(o._complianceFindings=[]),o._complianceFindings}function mr(e){var o=e||{},n=no(o.root),t="ec44c2e6",r="d219d9af",s=o.demoSrc||"dist/demo-data.bundle.js"+(t?"?v="+t:""),i=o.iacSrc||"dist/iac-generator.bundle.js"+(r?"?v="+r:"");return n._loadDemoData=function(){return Ri(n,s)},n._loadIacGenerator=function(){return Ai(n,i)},{loadDemoData:n._loadDemoData,loadIacGenerator:n._loadIacGenerator}}var Pe={COMMERCIAL:"commercial",GCC:"gcc",GCC_HIGH:"gcc-high",DOD:"dod"},gr=new Set(Object.values(Pe)),Ni={commercial:{name:"Azure Commercial",azCloudName:"AzureCloud",managementEndpoint:"https://management.azure.com",aadEndpoint:"https://login.microsoftonline.com",portalUrl:"https://portal.azure.com",complianceFrameworks:["CIS","CAF","SOC2","PCI","BUDR","RBAC"]},gcc:{name:"Azure Government (GCC)",azCloudName:"AzureCloud",managementEndpoint:"https://management.azure.com",aadEndpoint:"https://login.microsoftonline.com",portalUrl:"https://portal.azure.com",complianceFrameworks:["CIS","CAF","SOC2","PCI","BUDR","RBAC","FEDRAMP_MOD"]},"gcc-high":{name:"Azure Government (GCC High)",azCloudName:"AzureUSGovernment",managementEndpoint:"https://management.usgovcloudapi.net",aadEndpoint:"https://login.microsoftonline.us",portalUrl:"https://portal.azure.us",complianceFrameworks:["CIS","CAF","SOC2","PCI","BUDR","RBAC","FEDRAMP_HIGH","NIST_800_171","CMMC"]},dod:{name:"Azure Government (DoD)",azCloudName:"AzureUSGovernment",managementEndpoint:"https://management.usgovcloudapi.net",aadEndpoint:"https://login.microsoftonline.us",portalUrl:"https://portal.azure.us",complianceFrameworks:["CIS","CAF","SOC2","PCI","BUDR","RBAC","FEDRAMP_HIGH","NIST_800_171","CMMC","DOD_IL5"]}},ki={"gcc-high":new Set(["Microsoft.Cdn/profiles","Microsoft.BotService/botServices","Microsoft.Maps/accounts","Microsoft.CognitiveServices/accounts","Microsoft.HealthcareApis/services"]),dod:new Set(["Microsoft.Cdn/profiles","Microsoft.BotService/botServices","Microsoft.Maps/accounts","Microsoft.CognitiveServices/accounts","Microsoft.HealthcareApis/services","Microsoft.Synapse/workspaces","Microsoft.MachineLearningServices/workspaces","Microsoft.DataFactory/factories"])},Ei=[{pattern:"management.usgovcloudapi.net",cloud:Pe.GCC_HIGH},{pattern:"management.azure.com",cloud:Pe.COMMERCIAL}],De=Pe.COMMERCIAL;function gt(){return De}function hr(e){if(!gr.has(e))throw new Error(`Invalid cloud environment "${e}". Valid values: ${[...gr].join(", ")}`);De=e}function ht(e=De){let o=Ni[e];if(!o)throw new Error(`No configuration found for cloud "${e}"`);return o}function yt(e=De){return ht(e).complianceFrameworks.slice()}function yr(e,o=De){let n=ki[o];return n?!n.has(e):!0}function br(e,o=De){let{portalUrl:n}=ht(o),t=encodeURIComponent(e);return`${n}/#@/resource${t}`}function vr(e){if(typeof e!="string")return null;let o=e.toLowerCase();for(let{pattern:n,cloud:t}of Ei)if(o.includes(n))return t;return null}var Ye=e=>{if(!e||typeof e!="string")return null;let o=e.split(".");if(o.length!==4)return null;let n=0;for(let t=0;t<4;t++){let r=parseInt(o[t],10);if(isNaN(r)||r<0||r>255||o[t]!==String(r))return null;n=n*256+r}return n>>>0},ro=e=>(e=e>>>0,`${e>>>24&255}.${e>>>16&255}.${e>>>8&255}.${e&255}`),ce=e=>{if(!e||typeof e!="string")return null;let o=e.trim().split("/");if(o.length!==2)return null;let n=Ye(o[0]),t=parseInt(o[1],10);if(n===null||isNaN(t)||t<0||t>32||o[1]!==String(t))return null;let r=t===0?0:4294967295<<32-t>>>0;if((n&r)>>>0!==n)return null;let s=t===32?1:1<<32-t>>>0;return{network:n,prefix:t,mask:r,size:s}},bt=(e,o)=>`${ro(e)}/${o}`,wr=e=>{let o=ce(e);if(!o||o.prefix>=32)return null;let n=o.prefix+1,t=o.size>>>1;return[bt(o.network,n),bt(o.network+t>>>0,n)]},Ir=(e,o)=>{let n=ce(e),t=ce(o);return!n||!t||t.prefix<n.prefix?!1:(t.network&n.mask)>>>0===n.network},Cr=(e,o)=>{let n=ce(e),t=ce(o);if(!n||!t)return!1;let r=n.prefix<=t.prefix?n:t;return((n.prefix<=t.prefix?t:n).network&r.mask)>>>0===r.network};function Sr(e){if(typeof e!="string"||!e.includes(":"))return null;let o=e;if(o.includes(".")){let a=o.lastIndexOf(":"),l=Ye(o.slice(a+1));if(l===null)return null;o=o.slice(0,a+1)+(l>>>16).toString(16)+":"+(l&65535).toString(16)}let n=o.split("::");if(n.length>2)return null;let t=n[0]?n[0].split(":"):[],r=n.length===2&&n[1]?n[1].split(":"):[],s=t.concat(r);return s.some(a=>!/^[0-9a-f]{1,4}$/i.test(a))||(n.length===1?s.length!==8:s.length>=8)?null:(n.length===2?t.concat(Array(8-s.length).fill("0"),r):t).reduce((a,l)=>a<<16n|BigInt(parseInt(l,16)),0n)}var le=(e,o)=>{if(typeof o!="string"||typeof e!="string")return!1;if(e.includes(":")||o.includes(":")){let r=o.trim().split("/");if(r.length!==2||!/^(0|[1-9][0-9]*)$/.test(r[1]))return!1;let s=Number(r[1]);if(s>128)return!1;let i=Sr(e.trim()),a=Sr(r[0]);if(i===null||a===null)return!1;let l=BigInt(128-s);return a>>l<<l!==a?!1:i>>l===a>>l}let n=Ye(e),t=ce(o);return n===null||!t?!1:(n&t.mask)>>>0===t.network};function $i(e){return typeof GovernanceClassification<"u"?GovernanceClassification.ensure(e):[]}var _r={hot:"Hot",warm:"Warm",pilot:"Pilot Light",cold:"Cold"},Rr={hot:0,warm:1,pilot:2,cold:3},Ar=[{k:"critical",label:"Critical (Hot)",color:"#ef4444",icon:"",desc:"Active-active: full replica running at all times. Near-zero RTO & RPO."},{k:"high",label:"High (Warm)",color:"#f59e0b",icon:"",desc:"Scaled-down replica running. Scale up on failover. Minutes to recover."},{k:"medium",label:"Medium (Pilot Light)",color:"#6366f1",icon:"",desc:"Data replicated continuously, compute stopped. Spin up on failover. ~10-30 min."},{k:"low",label:"Low (Cold)",color:"#64748b",icon:"",desc:"Backups only, no standby. Rebuild from scratch. Hours to recover."}],H={sql_zone_redundant:{rto:"~5 min",rpo:"~1 min",tier:"protected",strategy:"warm"},sql_single_backup:{rto:"~30 min",rpo:"~24 hr",tier:"partial",strategy:"pilot"},sql_no_backup:{rto:"~8 hr",rpo:"total loss",tier:"at_risk",strategy:"cold"},sql_unknown:{rto:"Unknown",rpo:"Unknown",tier:"unknown",strategy:"unknown"},vm_vmss:{rto:"~3 min",rpo:"0 (stateless)",tier:"protected",strategy:"warm"},vm_disk_snap:{rto:"~15 min",rpo:"~7 days",tier:"partial",strategy:"pilot"},vm_standalone:{rto:"~8 hr",rpo:"total loss",tier:"at_risk",strategy:"cold"},container_multi:{rto:"~1 min",rpo:"0 (stateless)",tier:"protected",strategy:"hot"},container_single:{rto:"~5 min",rpo:"0 (stateless)",tier:"partial",strategy:"warm"},container_unknown:{rto:"Unknown",rpo:"Unknown",tier:"unknown",strategy:"unknown"},function_app:{rto:"0 (managed)",rpo:"0 (stateless)",tier:"protected",strategy:"hot"},redis_zone_redundant:{rto:"~2 min",rpo:"~seconds",tier:"protected",strategy:"warm"},redis_single:{rto:"~15 min",rpo:"~7 days",tier:"partial",strategy:"pilot"},redis_no_snap:{rto:"~15 min",rpo:"total loss",tier:"at_risk",strategy:"cold"},redis_unknown:{rto:"Unknown",rpo:"Unknown",tier:"unknown",strategy:"unknown"},synapse_snap:{rto:"~30 min",rpo:"~8 hr",tier:"partial",strategy:"pilot"},synapse_multi:{rto:"~15 min",rpo:"~5 min",tier:"protected",strategy:"warm"},synapse_none:{rto:"~8 hr",rpo:"total loss",tier:"at_risk",strategy:"cold"},synapse_unknown:{rto:"Unknown",rpo:"Unknown",tier:"unknown",strategy:"unknown"},agw_zone_redundant:{rto:"0 (managed)",rpo:"N/A",tier:"protected",strategy:"hot"},agw_single_zone:{rto:"~5 min",rpo:"N/A",tier:"partial",strategy:"warm"},agw_unknown:{rto:"Unknown",rpo:"Unknown",tier:"unknown",strategy:"unknown"},storage_grs:{rto:"0 (managed)",rpo:"0 (geo-replicated)",tier:"protected",strategy:"hot"},storage_ra_grs:{rto:"0 (managed)",rpo:"0 (read-access geo)",tier:"protected",strategy:"hot"},storage_lrs:{rto:"0 (managed)",rpo:"total loss on region failure",tier:"at_risk",strategy:"cold"},disk_snapshot:{rto:"~15 min",rpo:"~7 days",tier:"partial",strategy:"pilot"},disk_no_snap:{rto:"~8 hr",rpo:"total loss",tier:"at_risk",strategy:"cold"}},so={sql_zone_redundant:{rto:5,rpo:1,rtoWhy:"Zone-redundant failover completes in 1-2 min; DNS propagation adds ~3 min",rpoWhy:"Synchronous replication across zones: data loss limited to in-flight transactions (~seconds)"},sql_single_backup:{rto:30,rpo:1440,rtoWhy:"Restore from automated backup requires server provisioning + data load (~20-30 min)",rpoWhy:"Automated backups run daily: worst case RPO is 24 hours since last backup window"},sql_no_backup:{rto:480,rpo:1/0,rtoWhy:"No backups: requires manual rebuild from application layer or external source",rpoWhy:"No backup mechanism configured: all data since creation is unrecoverable"},vm_vmss:{rto:3,rpo:0,rtoWhy:"VMSS health probe detects failure (1-2 min) and launches replacement from image (~1-2 min)",rpoWhy:"Stateless compute: no persistent data on instance; state lives in external stores"},vm_disk_snap:{rto:15,rpo:10080,rtoWhy:"New VM creation + managed disk restore from snapshot (~10-15 min depending on disk size)",rpoWhy:"Snapshot frequency is typically weekly: worst case RPO is 7 days since last snapshot"},vm_standalone:{rto:480,rpo:1/0,rtoWhy:"No snapshot: requires full OS install, config, and application deployment from scratch",rpoWhy:"No backup mechanism: managed disk data is unrecoverable if VM or disk is lost"},container_multi:{rto:1,rpo:0,rtoWhy:"Container group scheduler replaces failed containers in ~30-60 sec from registry image",rpoWhy:"Stateless containers: no persistent data; state lives in external stores (SQL, Storage, etc.)"},container_single:{rto:5,rpo:0,rtoWhy:"Single container replacement takes ~2-5 min including image pull and health check",rpoWhy:"Stateless containers: no persistent data; state lives in external stores"},function_app:{rto:0,rpo:0,rtoWhy:"Fully managed: Azure handles all availability; cold start adds <1 sec latency",rpoWhy:"Stateless execution: no persistent data; code stored in Storage Account"},redis_zone_redundant:{rto:2,rpo:.1,rtoWhy:"Zone-redundant replica promotion takes 1-2 min; DNS endpoint updates automatically",rpoWhy:"Async replication lag is typically <100ms: data loss limited to replication lag"},redis_single:{rto:15,rpo:10080,rtoWhy:"Restore from RDB snapshot requires new cache provisioning + data load (~10-15 min)",rpoWhy:"Snapshot frequency is typically daily/weekly: worst case RPO equals snapshot interval"},redis_no_snap:{rto:15,rpo:1/0,rtoWhy:"New cache provisioning takes ~10-15 min but cache starts cold (empty)",rpoWhy:"No snapshots: entire cache contents are lost; must be rebuilt from source of truth"},synapse_snap:{rto:30,rpo:1440,rtoWhy:"Restore from snapshot creates new workspace (~20-30 min depending on data size)",rpoWhy:"Automated snapshots run periodically by default: worst case RPO is snapshot interval"},synapse_multi:{rto:15,rpo:5,rtoWhy:"Zone-redundant workspace redistributes work to surviving zones (~10-15 min recovery)",rpoWhy:"Synchronous replication across zones: RPO limited to in-flight queries (~minutes)"},synapse_none:{rto:480,rpo:1/0,rtoWhy:"No snapshots: requires full data reload from Storage Account/source systems (hours to days)",rpoWhy:"No backup mechanism: all warehouse data is unrecoverable"},agw_zone_redundant:{rto:0,rpo:0,rtoWhy:"Fully managed zone-redundant: Azure handles node replacement transparently",rpoWhy:"Stateless gateway: no data to lose; config stored in Azure control plane"},agw_single_zone:{rto:5,rpo:0,rtoWhy:"Single-zone App Gateway may need DNS failover if zone goes down (~3-5 min)",rpoWhy:"Stateless gateway: no data to lose"},storage_grs:{rto:0,rpo:0,rtoWhy:"Geo-redundant storage replicates across paired regions: always available",rpoWhy:"Objects replicated synchronously within region and asynchronously to paired region"},storage_ra_grs:{rto:0,rpo:0,rtoWhy:"Read-access geo-redundant storage provides secondary read endpoint",rpoWhy:"Full GRS replication with additional read availability in secondary region"},storage_lrs:{rto:0,rpo:1/0,rtoWhy:"Locally redundant storage is always available within a region but not across regions",rpoWhy:"No geo-replication: data loss possible if entire region is lost"},disk_snapshot:{rto:15,rpo:10080,rtoWhy:"Create new managed disk from snapshot + attach to VM (~10-15 min)",rpoWhy:"Snapshot frequency is typically weekly: worst case RPO is 7 days since last snapshot"},disk_no_snap:{rto:480,rpo:1/0,rtoWhy:"No snapshots: disk data is unrecoverable if disk fails",rpoWhy:"No backup mechanism: all disk data is permanently lost on failure"}},io={critical:{rto:240,rpo:60,rtoLabel:"2-4 hours",rpoLabel:"Hourly"},high:{rto:480,rpo:360,rtoLabel:"4-8 hours",rpoLabel:"6 hours"},medium:{rto:720,rpo:1440,rtoLabel:"12 hours",rpoLabel:"Daily"},low:{rto:1440,rpo:10080,rtoLabel:"24 hours",rpoLabel:"Weekly"}};function ao(e,o){if(!e||!o)return{status:"unknown",issues:[]};var n=so[e],t=io[o];if(!n||!t)return{status:"unknown",issues:[]};var r=[];n.rpo===1/0?r.push({field:"RPO",severity:"critical",msg:"No backup: RPO unrecoverable (target: "+t.rpoLabel+")"}):n.rpo>t.rpo&&r.push({field:"RPO",severity:"warning",msg:"Est. RPO ~"+vt(n.rpo)+" exceeds "+o+" target of "+t.rpoLabel}),n.rto>t.rto&&r.push({field:"RTO",severity:"warning",msg:"Est. RTO ~"+vt(n.rto)+" exceeds "+o+" target of "+t.rtoLabel});var s=r.some(function(i){return i.severity==="critical"})?"fail":r.length?"warn":"pass";return{status:s,issues:r,estRto:n.rto,estRpo:n.rpo,targetRto:t.rto,targetRpo:t.rpo,rtoWhy:n.rtoWhy||"",rpoWhy:n.rpoWhy||""}}function vt(e){return e===0?"0":e===1/0?"\u221E":e<60?Math.round(e)+" min":e<1440?Math.round(e/60*10)/10+" hr":Math.round(e/1440*10)/10+" days"}var St=[],ye=[],Je={};function Nr(e){St=e}function kr(e){ye=e}function Er(e){Je=e}function wt(e){let o=[],n=[],t=c=>c.name||c.id||"unknown";(e.sqlServers||[]).forEach(c=>{let f=c.id,y=t(c),v=!!(c.properties&&c.properties.zoneRedundant),b=c.properties&&c.properties.backupRetentionDays,m=b!=null&&b!==""&&Number.isFinite(Number(b)),h=m?Number(b):null,g=m?h>0:null,I=(c.properties&&c.properties.geoRedundantBackup)==="Enabled",$=!!(c.properties&&c.properties.storageEncrypted),P;m?v&&g?P=H.sql_zone_redundant:g?(P=H.sql_single_backup,o.push({severity:"MEDIUM",control:"BUDR-HA-1",framework:"BUDR",resource:f,resourceName:y,message:"SQL Server not zone-redundant: single point of failure",remediation:"Enable zone-redundant deployment for automatic failover"})):(P=H.sql_no_backup,o.push({severity:"CRITICAL",control:"BUDR-BAK-1",framework:"BUDR",resource:f,resourceName:y,message:"SQL Server has no automated backups (retention=0)",remediation:"Set backupRetentionDays to at least 7"})):(P=H.sql_unknown,e.assessmentGaps||(e.assessmentGaps={}),e.assessmentGaps.sqlBackupRetention="SQL database backup retention not collected"),!v&&g&&o.push({severity:"HIGH",control:"BUDR-DR-1",framework:"BUDR",resource:f,resourceName:y,message:"SQL Server single-zone with backups only: extended RTO on zone failure",remediation:"Enable zone-redundant deployment or configure geo-replication"}),n.push({type:"SQL Server",id:f,name:y,profile:P,signals:{ZoneRedundant:v,Backup:m?g:"Unknown",BackupDays:m?h:"Unknown",Encrypted:$,GeoRedundant:I}})});let r=e.snapByDisk||e.snapByVol||{},s=new Set;(e.vms||[]).forEach(c=>{let f=c.tags||{};(f["vmss-name"]||f["scale-set-name"]||f["aks-managed-clustername"])&&s.add(c.id)}),(e.vms||[]).forEach(c=>{let f=c.id,y=t(c),v=s.has(f),b=(c.properties&&c.properties.storageProfile&&c.properties.storageProfile.dataDisks||[]).map(T=>T.managedDisk&&T.managedDisk.id).filter(Boolean),m=c.properties&&c.properties.storageProfile&&c.properties.storageProfile.osDisk&&c.properties.storageProfile.osDisk.managedDisk&&c.properties.storageProfile.osDisk.managedDisk.id;m&&b.push(m);let h=b.some(T=>{let w=r[T];return w&&w.length>0}),g=null;b.forEach(T=>{(r[T]||[]).forEach(L=>{let G=new Date(L.properties&&L.properties.timeCreated||0);(!g||G>g)&&(g=G)})});let I=g?Math.floor((Date.now()-g.getTime())/864e5):null;h&&I!==null&&I>7&&o.push({severity:"MEDIUM",control:"BUDR-AGE-1",framework:"BUDR",resource:f,resourceName:y,message:"Newest disk snapshot is "+I+" days old (>7 days)",remediation:"Configure Azure Backup to take disk snapshots at least weekly"});let $=b.some(T=>{let w=(e.disks||[]).filter(L=>L.id===T);return w.length&&w[0].properties&&w[0].properties.encryption&&w[0].properties.encryption.type}),P;v?P=H.vm_vmss:h?(P=H.vm_disk_snap,o.push({severity:"LOW",control:"BUDR-HA-2",framework:"BUDR",resource:f,resourceName:y,message:"VM not in a VM Scale Set: manual recovery required",remediation:"Deploy behind VMSS or configure Azure Backup for quick recovery"})):(P=H.vm_standalone,o.push({severity:"HIGH",control:"BUDR-BAK-2",framework:"BUDR",resource:f,resourceName:y,message:"VM standalone with no disk snapshots: unrecoverable on failure",remediation:"Create regular disk snapshots via Azure Backup; consider VMSS"}),v||o.push({severity:"MEDIUM",control:"BUDR-DR-2",framework:"BUDR",resource:f,resourceName:y,message:"VM has no disaster recovery strategy",remediation:"Configure Azure Backup, use VMSS with multiple zones, or take disk snapshots"})),n.push({type:"VM",id:f,name:y,profile:P,signals:{VMSS:v,Snapshots:h,SnapAgeDays:I,Encrypted:$}})}),(e.containerInstances||[]).forEach(c=>{let f=c.id,y=t(c),v=c.properties||c;e.assessmentGaps||(e.assessmentGaps={}),e.assessmentGaps.containerGroupRecovery="Independent container groups, failover, and persistent-state protection not collected",n.push({type:"Container Instance",id:f,name:y,profile:H.container_unknown,signals:{ContainerCount:Array.isArray(v.containers)?v.containers.length:"Unknown",IndependentGroups:"Unknown",DR:"Unknown"}})}),(e.functionApps||[]).forEach(c=>{n.push({type:"Function App",id:c.id,name:t(c),profile:H.function_app,signals:{Managed:!0}})}),(e.redisCaches||[]).forEach(c=>{let f=c.id,y=t(c),v=c.properties||c,b=v.replicasPerMaster||0,m=T=>typeof T=="boolean"?T:typeof T=="string"&&/^(true|false)$/i.test(T.trim())?T.trim().toLowerCase()==="true":null,h=m(v.redisConfiguration?.["rdb-backup-enabled"]??v.rdbBackupEnabled),g=m(v.redisConfiguration?.["aof-backup-enabled"]??v.aofBackupEnabled),I=h===!0||g===!0?!0:h===!1&&g===!1?!1:null;I===null&&(e.assessmentGaps||(e.assessmentGaps={}),e.assessmentGaps.redisPersistence="Redis RDB/AOF persistence settings not collected");let $=v.replicasPerPrimary>0,P;$||b>0?P=H.redis_zone_redundant:I?(P=H.redis_single,o.push({severity:"MEDIUM",control:"BUDR-HA-4",framework:"BUDR",resource:f,resourceName:y,message:"Redis Cache single node: failover requires manual intervention",remediation:"Add replicas or enable zone-redundant configuration for automatic failover"})):I===!1?(P=H.redis_no_snap,o.push({severity:"HIGH",control:"BUDR-BAK-3",framework:"BUDR",resource:f,resourceName:y,message:"Redis Cache single node with no persistence: data loss risk",remediation:"Enable RDB/AOF persistence and add read replicas"})):P=H.redis_unknown,n.push({type:"Redis Cache",id:f,name:y,profile:P,signals:{Replicas:b,Snapshots:I===null?"Unknown":I,ZoneRedundant:$}})}),(e.synapseWorkspaces||[]).forEach(c=>{let f=c.id,y=t(c);e.assessmentGaps||(e.assessmentGaps={}),e.assessmentGaps.synapseProtection="Synapse SQL pool backup, restore-point, and replication evidence not collected",n.push({type:"Synapse Workspace",id:f,name:y,profile:H.synapse_unknown,signals:{Backup:"Unknown",DR:"Unknown"}})}),(e.appGateways||[]).forEach(c=>{let f=c.id,y=t(c),v=(c.zones||[]).length,b=c.properties?.sku||c.sku||{},m=/^(Standard_v2|WAF_v2)$/i.test(b.tier||b.name||""),h;v>=2?h=H.agw_zone_redundant:m&&v===0?(h=H.agw_unknown,e.assessmentGaps||(e.assessmentGaps={}),e.assessmentGaps.appGatewayZones="Application Gateway v2 regional zone support not collected; omitted zones can use the regional default"):(h=H.agw_single_zone,o.push({severity:"MEDIUM",control:"BUDR-HA-6",framework:"BUDR",resource:f,resourceName:y,message:"App Gateway in single zone only: no failover",remediation:"Deploy across 2+ availability zones"})),n.push({type:"App Gateway",id:f,name:y,profile:h,signals:{ZoneCount:m&&v===0?"Unknown":v}})}),(e.disks||[]).forEach(c=>{if((c.properties&&c.properties.diskState)!=="Attached")return;let f=c.id,y=t(c);((e.snapByDisk||{})[f]||[]).length===0&&o.push({severity:"MEDIUM",control:"BUDR-BAK-5",framework:"BUDR",resource:f,resourceName:y,message:"Attached managed disk has no snapshots",remediation:"Create snapshot schedule via Azure Backup or disk snapshot policy"})}),(e.storageAccounts||[]).forEach(c=>{let f=c.id,y=t(c),v=c.properties&&c.properties.sku&&c.properties.sku.name||c.sku&&c.sku.name||"LRS",b=v.includes("GRS")||v.includes("GZRS"),m=v.includes("RA-GRS")||v.includes("RA-GZRS"),h;m?h=H.storage_ra_grs:b?h=H.storage_grs:(h=H.storage_lrs,o.push({severity:"HIGH",control:"BUDR-STG-1",framework:"BUDR",resource:f,resourceName:y,message:"Storage Account uses LRS: no geo-redundancy, data loss risk on region failure",remediation:"Upgrade to GRS or RA-GRS to protect against regional outages"})),n.push({type:"Storage Account",id:f,name:y,profile:h,signals:{SKU:v,GeoRedundant:b,ReadAccess:m}})});var i={},a={};(e.subnets||[]).forEach(function(c){c.id&&(a[c.id]=c.properties&&c.properties.vnetId||"")}),(e.sqlServers||[]).forEach(function(c){i["SQL Server:"+c.id]={a:c._accountId||"",r:c.location||c._region||"",v:c.properties&&c.properties.vnetId||""}}),(e.vms||[]).forEach(function(c){i["VM:"+c.id]={a:c._accountId||"",r:c.location||c._region||"",v:c.properties&&c.properties.vnetId||a[c.properties&&c.properties.subnetId]||""}}),(e.containerInstances||[]).forEach(function(c){var f=c.properties&&c.properties.subnetId;i["Container Instance:"+c.id]={a:c._accountId||"",r:c.location||c._region||"",v:f&&a[f]||""}}),(e.functionApps||[]).forEach(function(c){i["Function App:"+c.id]={a:c._accountId||"",r:c.location||c._region||"",v:c.properties&&c.properties.vnetId||""}}),(e.redisCaches||[]).forEach(function(c){i["Redis Cache:"+c.id]={a:c._accountId||"",r:c.location||c._region||"",v:c.properties&&c.properties.vnetId||""}}),(e.synapseWorkspaces||[]).forEach(function(c){i["Synapse Workspace:"+c.id]={a:c._accountId||"",r:c.location||c._region||"",v:""}}),(e.appGateways||[]).forEach(function(c){i["App Gateway:"+c.id]={a:c._accountId||"",r:c.location||c._region||"",v:c.properties&&c.properties.vnetId||""}}),(e.storageAccounts||[]).forEach(function(c){i["Storage Account:"+c.id]={a:c._accountId||"",r:c.location||c._region||"",v:""}}),(e.disks||[]).forEach(function(c){i["Managed Disk:"+c.id]={a:c._accountId||"",r:c.location||c._region||"",v:""}}),(e.snapshots||[]).forEach(function(c){i["Snapshot:"+c.id]={a:c._accountId||"",r:c.location||c._region||"",v:""}}),n.forEach(function(c){var f=i[c.type+":"+c.id];f&&(c.account=f.a,c.region=f.r,c.vnetId=f.v)});var l=new Set;if((e.vnets||[]).forEach(function(c){c._accountId&&c._accountId!=="default"&&l.add(c._accountId)}),l.size>=1){var u=[...l][0];n.forEach(function(c){c.account||(c.account=u)})}var p={};if(Object.keys(i).forEach(function(c){var f=c.split(":").slice(1).join(":");p[f]=i[c]}),o.forEach(function(c){var f=p[c.resource];f&&(c._accountId=f.a,c._region=f.r,c._vnetId=f.v)}),l.size>=1){var d=[...l][0];o.forEach(function(c){c._accountId||(c._accountId=d)})}return St=o,ye=n,co(e,o),o}function co(e,o){var n=$i(e),t={},r={};n.forEach(function(s){t[s.id]=s,t[s.name]=s,r[s.type+"|"+s.id]=s,r[s.type+"|"+s.name]=s}),ye.forEach(function(s){var i=r[s.type+"|"+s.id]||r[s.type+"|"+s.name]||t[s.id]||t[s.name];s.classTier=i?i.tier:"low",s.classVnetName=i?i.vnetName:"";var a=null;for(var l in H)if(H[l]===s.profile){a=l;break}s.profileKey=a,s.compliance=ao(a,s.classTier),s.compliance.issues.length>0&&s.compliance.issues.forEach(function(c){var f=c.severity==="critical"?"CRITICAL":"HIGH";o.push({severity:f,control:"BUDR-TIER-"+c.field,framework:"BUDR",resource:s.id,resourceName:s.name,message:c.msg+" ["+s.classTier+" tier]",remediation:c.field==="RPO"?"Configure automated backups to meet "+s.classTier+" RPO target":"Improve HA/DR strategy to meet "+s.classTier+" RTO target"})});var u=Je[s.id];if(u){if(s.overridden=!0,s.autoProfile={strategy:s.profile.strategy,rto:s.profile.rto,rpo:s.profile.rpo,tier:s.profile.tier},u.strategy){s.profile=Object.assign({},s.profile);var p={critical:"hot",high:"warm",medium:"pilot",low:"cold"},d={critical:"protected",high:"protected",medium:"partial",low:"at_risk"};s.profile.strategy=p[u.strategy]||u.strategy,s.profile.tier=d[u.strategy]||s.profile.tier}u.rto&&(s.profile.rto=u.rto),u.rpo&&(s.profile.rpo=u.rpo)}})}function $r(){ye.forEach(function(e){e.autoProfile&&(e.profile=Object.assign({},e.profile),e.profile.strategy=e.autoProfile.strategy,e.profile.rto=e.autoProfile.rto,e.profile.rpo=e.autoProfile.rpo,e.profile.tier=e.autoProfile.tier,e.overridden=!1);var o=Je[e.id];if(o){if(e.overridden=!0,e.autoProfile||(e.autoProfile={strategy:e.profile.strategy,rto:e.profile.rto,rpo:e.profile.rpo,tier:e.profile.tier}),e.profile=Object.assign({},e.profile),o.strategy){var n={critical:"hot",high:"warm",medium:"pilot",low:"cold"},t={critical:"protected",high:"protected",medium:"partial",low:"at_risk"};e.profile.strategy=n[o.strategy]||o.strategy,e.profile.tier=t[o.strategy]||e.profile.tier}o.rto&&(e.profile.rto=o.rto),o.rpo&&(e.profile.rpo=o.rpo)}})}function Pr(){let e={protected:0,partial:0,at_risk:0};return ye.forEach(o=>{o.profile&&(e[o.profile.tier]=(e[o.profile.tier]||0)+1)}),e}function Dr(){var e={pass:0,warn:0,fail:0,unknown:0};return ye.forEach(function(o){var n=o.compliance?o.compliance.status:"unknown";e[n]=(e[n]||0)+1}),e}var Pi=null;function Mr(){return Pi}var lo={"acdd72a7-3385-48ef-bd42-f606fba81ae7":"Reader","b24988ac-6180-42a0-ab88-20f7382dd24c":"Contributor","8e3af657-a8ff-443c-a75c-2fe8c4bcb635":"Owner","18d7d88d-d35e-4fb5-a5c3-7773c20a72d9":"User Access Administrator","f58310d9-a9f6-439a-9e8d-f62e7b41a168":"Role Based Access Control Administrator","fb1c8493-542b-48eb-b624-b4c8fea62acd":"Security Admin","39bc4728-0917-49c7-9d2c-d95423bc2eb4":"Security Reader","4a9ae827-6dc8-4573-8ac7-8239d42aa03f":"Tag Contributor","9980e02c-c2be-4d73-94e8-173b1dc7cf3c":"Virtual Machine Contributor","de139f84-1756-47ae-9be6-808fbbe84772":"Website Contributor","b7e6dc6d-f1e8-4753-8033-0f276bb0955b":"Storage Blob Data Owner"},Or=["Owner","User Access Administrator","Role Based Access Control Administrator"],Di=["Contributor","Owner","User Access Administrator","Role Based Access Control Administrator"];function Oe(e){if(!e)return"resource";let o=e.toLowerCase();if(o.startsWith("/providers/microsoft.management/managementgroups/"))return"managementGroup";let n=o.replace(/^\//,"").split("/");return n[0]==="subscriptions"&&n.length===2?"subscription":n[0]==="subscriptions"&&n[2]==="resourcegroups"&&n.length===4?"resourceGroup":(n[0]==="subscriptions"&&n.length>4,"resource")}function It(e){if(!e)return"";let o=e.match(/\/subscriptions\/([^/]+)/i);return o?o[1]:""}function ue(e){let o=e.properties||e,n=o.scope||e.scope||"";return{resourceId:e.id||"",assignmentId:e.id||"",scope:n,principalId:o.principalId||"",_subscriptionId:It(n||e.id||"")}}function Xe(e){if(!e)return"read";let o=e.toLowerCase();return o==="*"||o.endsWith("/*")?"admin":o.endsWith("/delete")||o.includes("/delete/")?"delete":o.endsWith("/write")||o.includes("/write/")||o.endsWith("/action")||o.includes("/action/")||o.endsWith("/start/action")||o.endsWith("/restart/action")||o.endsWith("/deallocate/action")?"write":o.endsWith("/read")||o.includes("/read/")||o.endsWith("/listkeys/action")||o.endsWith("/list/action")?"read":"write"}function Qe(e){return e?(e.properties?.permissions||e.permissions||[]).some(n=>(n.actions||[]).includes("*")):!1}function Me(e,o){if(!e)return"Unknown";let n=e.split("/"),t=n[n.length-1]||"";if(lo[t])return lo[t];let r=(o||[]).find(s=>s.id===e||s.name===t||s.properties?.roleName===t);return r?r.properties?.roleName||r.name||"Unknown":t.length>12?t.substring(0,8)+"...":t}function Ct(e,o){if(!e||!o)return null;let n=e.split("/"),t=n[n.length-1]||"";return o.find(r=>r.id===e||r.name===t)||null}function et(e,o){let n=[];if(!e||!e.length)return n;let t=new Map;(o||[]).forEach(p=>{p.id&&t.set(p.id,p),p.name&&t.set(p.name,p)}),uo(e,o).forEach(p=>n.push(p)),po(e).forEach(p=>n.push(p)),fo(e).forEach(p=>n.push(p)),mo(e,o).forEach(p=>n.push(p)),go(e,o).forEach(p=>n.push(p)),e.forEach(p=>{let d=p.properties||p,c=Me(d.roleDefinitionId,o);(c==="CoAdministrator"||c==="ServiceAdministrator")&&n.push({severity:"HIGH",control:"RBAC-6",...ue(p),framework:"RBAC",resource:d.principalId||"",resourceName:d.principalDisplayName||d.principalId||"",message:'Classic administrator role "'+c+'" still in use',remediation:"Migrate to Azure RBAC roles and remove classic administrator assignments"})}),e.forEach(p=>{let d=p.properties||p,c=d.scope||p.scope||"";if(Oe(c)==="managementGroup"){let f=Me(d.roleDefinitionId,o);Or.includes(f)&&n.push({severity:"HIGH",control:"RBAC-7",...ue(p),framework:"RBAC",resource:d.principalId||"",resourceName:d.principalDisplayName||d.principalId||"",message:f+" assigned at management group scope: broad blast radius",remediation:"Assign roles at the most restrictive scope needed (subscription or resource group)"})}}),(o||[]).forEach(p=>{let d=p.properties?.type||"";(d==="CustomRole"||d==="customRole")&&Qe(p)&&n.push({severity:"HIGH",control:"RBAC-8",resourceId:p.id||"",framework:"RBAC",resource:p.id||"",resourceName:p.properties?.roleName||p.name||"",message:'Custom role "'+(p.properties?.roleName||"")+'" has wildcard (*) actions',remediation:"Scope custom role actions to specific resource provider operations"})});let u={};return e.forEach(p=>{let d=(p.properties||p).principalId||"";d&&(u[d]||(u[d]=[]),u[d].push(p))}),Object.entries(u).forEach(([p,d])=>{if(d.length>10){let c=d[0].properties||d[0];n.push({severity:"LOW",control:"RBAC-9",framework:"RBAC",resource:p,resourceName:c.principalDisplayName||p,message:"Principal has "+d.length+" direct role assignments: consider using groups",remediation:"Use Azure AD groups to consolidate role assignments"})}}),n.forEach(p=>{if(p._subscriptionId)return;let d=It(p.resource||"");if(d){p._subscriptionId=d;return}let c=new Set(e.filter(f=>(f.properties||f).principalId===p.resource).map(f=>It((f.properties||f).scope||f.scope||f.id||"")).filter(Boolean));c.size===1&&(p._subscriptionId=[...c][0])}),n}function uo(e,o){let n=[];return(e||[]).forEach(t=>{let r=t.properties||t,s=Me(r.roleDefinitionId,o),i=r.scope||t.scope||"",a=Oe(i),l=r.principalDisplayName||r.principalId||"";s==="Owner"&&(a==="subscription"||a==="managementGroup")&&n.push({severity:"CRITICAL",control:"RBAC-1",...ue(t),framework:"RBAC",resource:r.principalId||"",resourceName:l,message:"Owner role at "+a+' scope for "'+l+'"',remediation:"Apply least-privilege: use Contributor or more specific roles; restrict Owner to break-glass accounts only"}),s==="User Access Administrator"&&a==="subscription"&&n.push({severity:"HIGH",control:"RBAC-1",...ue(t),framework:"RBAC",resource:r.principalId||"",resourceName:l,message:'User Access Administrator at subscription scope for "'+l+'"',remediation:"Restrict to resource group scope or use Conditional Access for just-in-time access"});let u=Ct(r.roleDefinitionId,o);u&&Qe(u)&&s!=="Owner"&&s!=="Contributor"&&n.push({severity:"HIGH",control:"RBAC-1",...ue(t),framework:"RBAC",resource:r.principalId||"",resourceName:l,message:'Role "'+s+'" has wildcard (*) actions assigned to "'+l+'"',remediation:"Replace with a scoped role definition that lists specific actions"})}),n}function po(e){let o=[];return(e||[]).forEach(n=>{let t=n.properties||n,r=t.principalType||"";(r==="Unknown"||r==="")&&o.push({severity:"MEDIUM",control:"RBAC-2",...ue(n),framework:"RBAC",resource:t.principalId||n.id||"",resourceName:t.principalId||"Unknown Principal",message:"Orphaned role assignment: principal no longer exists in Azure AD",remediation:"Remove the orphaned assignment: az role assignment delete --ids "+(n.id||"$ASSIGNMENT_ID")})}),o}function fo(e){let o=[],n={};return(e||[]).forEach(t=>{let r=t.properties||t,i=(r.roleDefinitionId||"").split("/").pop();if(i==="8e3af657-a8ff-443c-a75c-2fe8c4bcb635"||lo[i]==="Owner"){let a=r.scope||t.scope||"";n[a]||(n[a]=[]),n[a].push(r.principalId||"")}}),Object.entries(n).forEach(([t,r])=>{if(r.length>3){let s=Oe(t);o.push({severity:"MEDIUM",control:"RBAC-3",resourceId:t,framework:"RBAC",resource:t,resourceName:t.split("/").pop()||t,message:r.length+" Owner assignments at "+s+" scope (recommended max: 3)",remediation:"Reduce Owner count; use Contributor for day-to-day operations"})}}),o}function mo(e,o){let n=[];return(e||[]).forEach(t=>{let r=t.properties||t;if(r.principalType!=="Guest"&&r.principalType!=="ForeignGroup")return;let s=Me(r.roleDefinitionId,o),i=r.principalDisplayName||r.principalId||"";if(Di.includes(s)){n.push({severity:"HIGH",control:"RBAC-4",...ue(t),framework:"RBAC",resource:r.principalId||"",resourceName:i,message:'Guest user "'+i+'" has "'+s+'" role',remediation:"Restrict guest users to Reader role or remove access; use Conditional Access policies for guest accounts"});return}let a=Ct(r.roleDefinitionId,o);a&&(a.properties?.permissions||a.permissions||[]).some(p=>(p.actions||[]).some(d=>Xe(d)==="write"||Xe(d)==="delete"||Xe(d)==="admin"))&&n.push({severity:"MEDIUM",control:"RBAC-4",...ue(t),framework:"RBAC",resource:r.principalId||"",resourceName:i,message:'Guest user "'+i+'" has custom role "'+s+'" with write/delete permissions',remediation:"Review guest user access and restrict to read-only roles"})}),n}function go(e,o){let n=[];return(e||[]).forEach(t=>{let r=t.properties||t;if(r.principalType!=="ServicePrincipal")return;let s=Me(r.roleDefinitionId,o),i=r.scope||t.scope||"",a=Oe(i),l=r.principalDisplayName||r.principalId||"";s==="Owner"&&(a==="subscription"||a==="managementGroup")?n.push({severity:"CRITICAL",control:"RBAC-5",...ue(t),framework:"RBAC",resource:r.principalId||"",resourceName:l,message:'Service principal "'+l+'" has Owner at '+a+" scope",remediation:"Use Contributor or a custom role with specific permissions; implement credential rotation and monitoring"}):s==="Contributor"&&a==="subscription"&&n.push({severity:"HIGH",control:"RBAC-5",...ue(t),framework:"RBAC",resource:r.principalId||"",resourceName:l,message:'Service principal "'+l+'" has Contributor at subscription scope',remediation:"Scope to resource group level; use specific roles matching the workload needs"});let u=Ct(r.roleDefinitionId,o);u&&Qe(u)&&s!=="Owner"&&s!=="Contributor"&&n.push({severity:"HIGH",control:"RBAC-5",...ue(t),framework:"RBAC",resource:r.principalId||"",resourceName:l,message:'Service principal "'+l+'" has custom wildcard role "'+s+'"',remediation:"Replace with scoped permissions; service principals should have minimal required access"})}),n}function Tr(e){if(!e)return null;let o={roleAssignments:[],roleDefinitions:[],customRoles:[]};return Array.isArray(e)?o.roleAssignments=e:e.roleAssignments?o.roleAssignments=Array.isArray(e.roleAssignments)?e.roleAssignments:e.roleAssignments.value||[]:Array.isArray(e.value)&&(o.roleAssignments=e.value),e.roleDefinitions&&(o.roleDefinitions=Array.isArray(e.roleDefinitions)?e.roleDefinitions:e.roleDefinitions.value||[]),o.customRoles=o.roleDefinitions.filter(n=>{let t=n.properties?.type||"";return t==="CustomRole"||t==="customRole"}),o.findings=et(o.roleAssignments,o.roleDefinitions),o.principals=o.roleAssignments.map(n=>{let t=n.properties||n,r=t.scope||n.scope||"",s=t.roleDefinitionName||Me(t.roleDefinitionId,o.roleDefinitions),i=Ct(t.roleDefinitionId,o.roleDefinitions);return{id:n.id||"",principalId:t.principalId||"",name:t.principalDisplayName||t.principalName||t.principalId||"Unknown principal",principalType:t.principalType||"Unknown",scope:r,roleName:s,subscriptionId:It(r||n.id||""),isAdmin:Or.includes(s)||Qe(i),hasWildcard:Qe(i),assignment:n}}),o.findings.forEach(n=>{if(n._subscriptionId)return;let t=o.principals.filter(s=>s.principalId===n.resource||s.id===n.resource),r=new Set(t.map(s=>s.subscriptionId).filter(Boolean));r.size===1&&(n._subscriptionId=[...r][0])}),o}function Gr(e,o){if(!e||!o)return[];let n=o.toLowerCase();return(e.findings||[]).filter(t=>t.resource?t.resource.toLowerCase().includes(n)||n.includes(t.resource.toLowerCase()):!1)}function ne(e,o){let n=Array.isArray(e[o])&&e.collectionStatus?.[o]!=="failed";return n||(e.assessmentGaps||(e.assessmentGaps={}),e.assessmentGaps[o]="Not collected or collection failed"),n}var _t={"CIS-9":"CKV_AZURE_9","CIS-10":"CKV_AZURE_10","CIS-12":"CKV_AZURE_12","CIS-34":"CKV_AZURE_34","CIS-44":"CKV_AZURE_44","CIS-SQL-1":"CKV_AZURE_28","CIS-REDIS":"CKV_AZURE_88","CIS-AKS":"CKV_AZURE_5","CIS-DDOS":"CKV_AZURE_57","CAF-NSG":"CKV_AZURE_160","CAF-UDR":"CKV_AZURE_161","SOC2-TLS":"CKV_AZURE_44","SOC2-DISK":"CKV_AZURE_93","PCI-WAF":"CKV_AZURE_120","PE-PENDING":"CKV_AZURE_PE_1","PE-NO-DNS":"CKV_AZURE_PE_2","PE-DNS-UNLINKED":"CKV_AZURE_PE_3","PE-NSG-POLICY":"CKV_AZURE_PE_4","PE-ORPHAN":"CKV_AZURE_PE_5"};function Rt(e){if(!e)return[];let o=e.properties||e;return o.securityRules||o.SecurityRules||[]}function be(e){return e.properties||e}function Lr(e){if(!e)return!1;let o=String(e).trim();return o==="*"||o==="0.0.0.0/0"||o==="Internet"||o==="Any"||o==="::/0"}function At(e){let o=be(e);return Lr(o.sourceAddressPrefix)?!0:(o.sourceAddressPrefixes||[]).some(t=>Lr(t))}function Nt(e,o){let n=be(e);return Mi(n).some(r=>Oi(r,o))}function Mi(e){let o=[];return e.destinationPortRange&&o.push(e.destinationPortRange),e.destinationPortRanges&&o.push(...e.destinationPortRanges),o}function Oi(e,o){if(!e)return!1;let n=String(e).trim();if(n==="*")return!0;if(n.includes("-")){let[t,r]=n.split("-").map(Number);return o>=t&&o<=r}return Number(n)===o}function tt(e){let o=be(e);return o.destinationPortRange==="*"||(o.destinationPortRanges||[]).includes("*")}function Te(e){return(be(e).protocol||"").trim()==="*"}function R(e,o){return e?e.name||$e(e.id)||o||"":o||""}function M(e){return{id:e.id||"",framework:e.framework||"",severity:e.severity||"MEDIUM",title:e.title||"",message:e.message||"",resource:e.resource||"",resourceId:e.resourceId||"",resourceType:e.resourceType||"",...e.observation?{observation:e.observation}:{},remediation:e.remediation||"",checkovId:_t[e.id]||e.checkovId||"",control:e.id||"",resourceName:e.resource||""}}function Ti(e){return e?e.tags||e.Tags||(e.properties||{}).tags||{}:{}}function xr(e){let o=Ti(e);return Object.keys(o).length>0}function zr(e){return e?(e.properties||e).subnets||[]:[]}function Ae(e){return e.properties||e}function Fr(e){let o=[],n=e.nsgs||[],t=e.storageAccounts||[],r=e.sqlServers||[],s=e.redisCaches||[],i=e.aksClusters||[],a=e.vnets||[],l=e.bastionHosts||[],u=e.networkWatchers||[],p=e._regions||[],d=[{port:1433,name:"SQL Server"},{port:3306,name:"MySQL"},{port:5432,name:"PostgreSQL"}];n.forEach(m=>{Rt(m).forEach(g=>{let I=be(g);if(I.direction!=="Inbound"||I.access!=="Allow"||!At(g))return;Nt(g,3389)&&o.push(M({id:"CIS-9",framework:"CIS_AZURE",severity:"HIGH",title:"NSG allows RDP from 0.0.0.0/0",message:`NSG "${R(m)}" rule "${I.name||R(g)}" allows RDP (3389) from any source`,resource:R(m),resourceId:m.id||"",resourceType:"Microsoft.Network/networkSecurityGroups",remediation:"Restrict RDP access to specific CIDR ranges or use Azure Bastion"})),Nt(g,22)&&((I.protocol||"").trim().toLowerCase()==="tcp"||Te(g))&&o.push(M({id:"CIS-10",framework:"CIS_AZURE",severity:"HIGH",title:"NSG allows SSH from 0.0.0.0/0",message:`NSG "${R(m)}" rule "${I.name||R(g)}" allows SSH (22) from any source`,resource:R(m),resourceId:m.id||"",resourceType:"Microsoft.Network/networkSecurityGroups",remediation:"Restrict SSH access to specific CIDR ranges or use Azure Bastion"})),Te(g)&&tt(g)&&o.push(M({id:"CIS-12",framework:"CIS_AZURE",severity:"CRITICAL",title:"NSG allows all inbound traffic",message:`NSG "${R(m)}" rule "${I.name||R(g)}" allows all traffic from any source`,resource:R(m),resourceId:m.id||"",resourceType:"Microsoft.Network/networkSecurityGroups",remediation:"Remove or restrict rule to specific ports and source addresses"})),d.forEach(T=>{Nt(g,T.port)&&((I.protocol||"").trim().toLowerCase()==="tcp"||Te(g))&&o.push(M({id:"CIS-DB-"+T.port,framework:"CIS_AZURE",severity:"HIGH",title:`NSG allows ${T.name} port from 0.0.0.0/0`,message:`NSG "${R(m)}" rule "${I.name||R(g)}" allows ${T.name} (${T.port}) from any source`,resource:R(m),resourceId:m.id||"",resourceType:"Microsoft.Network/networkSecurityGroups",remediation:`Restrict ${T.name} access to application subnets only`}))}),(I.protocol||"").toLowerCase()==="udp"&&tt(g)&&o.push(M({id:"CIS-UDP",framework:"CIS_AZURE",severity:"HIGH",title:"NSG allows all UDP from 0.0.0.0/0",message:`NSG "${R(m)}" rule "${I.name||R(g)}" allows all UDP traffic from any source`,resource:R(m),resourceId:m.id||"",resourceType:"Microsoft.Network/networkSecurityGroups",remediation:"Restrict UDP access to specific ports and source addresses"}))})}),t.forEach(m=>{let h=m.properties||m,g=h.allowBlobPublicAccess??h.AllowBlobPublicAccess;g===!0&&o.push(M({id:"CIS-34",framework:"CIS_AZURE",severity:"HIGH",title:"Storage account allows public blob access",observation:{field:"allowBlobPublicAccess",value:g},message:`Storage account "${R(m)}" allows anonymous public read access to blobs`,resource:R(m),resourceId:m.id||"",resourceType:"Microsoft.Storage/storageAccounts",remediation:"Set allowBlobPublicAccess to false on the storage account"}))}),t.forEach(m=>{let h=m.properties||m,g=h.minimumTlsVersion||h.MinimumTlsVersion||"";g&&g!=="TLS1_2"&&g!=="TLS1_3"&&o.push(M({id:"CIS-44",framework:"CIS_AZURE",severity:"HIGH",title:"Storage account minimum TLS < 1.2",observation:{field:"minimumTlsVersion",value:g},message:`Storage account "${R(m)}" uses ${g}: TLS 1.2 is the minimum secure version`,resource:R(m),resourceId:m.id||"",resourceType:"Microsoft.Storage/storageAccounts",remediation:"Set minimumTlsVersion to TLS1_2 on the storage account"}))}),r.forEach(m=>{let h=m.properties||m,I=(h.firewallRules||[]).some(P=>{let T=P.properties||P;return T.startIpAddress==="0.0.0.0"&&T.endIpAddress==="255.255.255.255"}),$=h.publicNetworkAccess||"";(I||$.toLowerCase()==="enabled")&&o.push(M({id:"CIS-SQL-1",framework:"CIS_AZURE",severity:"CRITICAL",title:"SQL server publicly accessible",message:`SQL server "${R(m)}" is accessible from the public internet`,resource:R(m),resourceId:m.id||"",resourceType:"Microsoft.Sql/servers",remediation:"Disable public network access; use private endpoints and restrict firewall rules"}))}),s.forEach(m=>{let h=m.properties||m,g=h.enableNonSslPort??h.EnableNonSslPort,I=h.minimumTlsVersion||h.MinimumTlsVersion||"";(g===!0||I&&I!=="1.2"&&I!=="1.3")&&o.push(M({id:"CIS-REDIS",framework:"CIS_AZURE",severity:"HIGH",title:"Redis cache not enforcing TLS",message:`Redis cache "${R(m)}" ${g?"has non-SSL port enabled":"uses TLS version < 1.2"}`,resource:R(m),resourceId:m.id||"",resourceType:"Microsoft.Cache/Redis",remediation:"Disable non-SSL port and set minimumTlsVersion to 1.2"}))}),i.forEach(m=>{let h=m.properties||m,g=h.enableRBAC??(h.aadProfile&&h.aadProfile.enableAzureRBAC);(g===!1||g===void 0)&&o.push(M({id:"CIS-AKS",framework:"CIS_AZURE",severity:"HIGH",title:"AKS cluster RBAC not enabled",message:`AKS cluster "${R(m)}" does not have Kubernetes RBAC enabled`,resource:R(m),resourceId:m.id||"",resourceType:"Microsoft.ContainerService/managedClusters",remediation:"Enable RBAC on the AKS cluster and integrate with Azure AD"}))}),a.forEach(m=>{let h=m.properties||m;h.enableDdosProtection||h.ddosProtectionPlan||o.push(M({id:"CIS-DDOS",framework:"CIS_AZURE",severity:"MEDIUM",title:"VNet without DDoS protection plan",message:`VNet "${R(m)}" does not have DDoS Protection Standard enabled`,resource:R(m),resourceId:m.id||"",resourceType:"Microsoft.Network/virtualNetworks",remediation:"Enable Azure DDoS Protection Standard on the VNet"}))});let c=a.filter(m=>{let h=(R(m)||"").toLowerCase();return h.includes("hub")||h.includes("shared")||h.includes("core")||h.includes("connectivity")});if(c.length>0&&l.length===0&&c.forEach(m=>{o.push(M({id:"CIS-BASTION",framework:"CIS_AZURE",severity:"HIGH",title:"Bastion not deployed in hub VNet",message:`Hub VNet "${R(m)}" has no Azure Bastion host deployed: RDP/SSH jump host missing`,resource:R(m),resourceId:m.id||"",resourceType:"Microsoft.Network/virtualNetworks",remediation:"Deploy Azure Bastion in the hub VNet for secure remote access without public IPs"}))}),p.length>0){let m=new Set(u.map(h=>(h.location||"").toLowerCase()));p.forEach(h=>{let g=h.toLowerCase();m.has(g)||o.push(M({id:"CIS-NW",framework:"CIS_AZURE",severity:"MEDIUM",title:"Network Watcher not deployed in region",message:`Region "${h}" does not have a Network Watcher deployed`,resource:h,resourceId:"",resourceType:"Microsoft.Network/networkWatchers",remediation:"Deploy Network Watcher in each active region for network monitoring and diagnostics"}))})}let f=e.privateEndpoints||e.vpces||[],y=e.dnsZones||e.zones||[],v={sqlServer:"privatelink.database.windows.net",blob:"privatelink.blob.core.windows.net",table:"privatelink.table.core.windows.net",queue:"privatelink.queue.core.windows.net",file:"privatelink.file.core.windows.net",web:"privatelink.web.core.windows.net",dfs:"privatelink.dfs.core.windows.net",vault:"privatelink.vaultcore.azure.net",redisCache:"privatelink.redis.cache.windows.net",namespace:"privatelink.servicebus.windows.net",cosmosdb:"privatelink.documents.azure.com",registry:"privatelink.azurecr.io",sites:"privatelink.azurewebsites.net",mysqlServer:"privatelink.mysql.database.azure.com",postgresqlServer:"privatelink.postgres.database.azure.com",Sql:"privatelink.sql.azuresynapse.net",Dev:"privatelink.dev.azuresynapse.net",searchService:"privatelink.search.windows.net",account:"privatelink.cognitiveservices.azure.com"},b={};return y.forEach(m=>{let h=m.properties||m._azure?.properties||{},g=m.name||m.Name||"";g&&(b[g.toLowerCase()]={zone:m,links:h.virtualNetworkLinks||[]})}),f.forEach(m=>{let h=m.properties||m._azure?.properties||{},I=[...h.privateLinkServiceConnections||[],...h.manualPrivateLinkServiceConnections||[]].map(F=>F.properties||F),$=new Set(I.map(F=>F.privateLinkServiceConnectionState?.status||"")),P=[...$].find(F=>["Rejected","Disconnected","Failed"].includes(F)),T=new Set(I.flatMap(F=>F.groupIds||[])),w=h.subnet?.id||"",L=w?w.split("/subnets/")[0]:"",G=R(m);if($.has("Pending")&&o.push(M({id:"PE-PENDING",framework:"CIS_AZURE",severity:"HIGH",title:"Private Endpoint connection pending approval",message:`PE "${G}" has a pending connection: traffic will not flow until approved`,resource:G,resourceId:m.id||"",resourceType:"Microsoft.Network/privateEndpoints",remediation:"Approve the private endpoint connection on the target resource or remove the PE if not needed"})),P&&o.push(M({id:"PE-ORPHAN",framework:"CIS_AZURE",severity:"MEDIUM",title:"Private Endpoint connection "+P.toLowerCase(),message:`PE "${G}" has a ${P.toLowerCase()} connection: endpoint is orphaned and should be cleaned up`,resource:G,resourceId:m.id||"",resourceType:"Microsoft.Network/privateEndpoints",remediation:"Remove the orphaned private endpoint or re-create the connection to the target service"})),T.forEach(F=>{let z=v[F];if(z&&!b[z.toLowerCase()]&&o.push(M({id:"PE-NO-DNS",framework:"CIS_AZURE",severity:"HIGH",title:"No private DNS zone for Private Endpoint",message:`PE "${G}" (${F}) requires DNS zone "${z}" but none exists: DNS resolution will fail`,resource:G,resourceId:m.id||"",resourceType:"Microsoft.Network/privateEndpoints",remediation:'Create private DNS zone "'+z+`" and link it to the PE's VNet`})),z&&L){let Z=b[z.toLowerCase()];Z&&(Z.links.some(ie=>(ie.properties?.virtualNetwork?.id||ie.id||"").toLowerCase()===L.toLowerCase())||o.push(M({id:"PE-DNS-UNLINKED",framework:"CIS_AZURE",severity:"HIGH",title:"Private DNS zone not linked to PE VNet",message:`PE "${G}" is in VNet "${L.split("/").pop()}" but DNS zone "${z}" is not linked to that VNet: resolution will use public DNS`,resource:G,resourceId:m.id||"",resourceType:"Microsoft.Network/privateEndpoints",remediation:'Add a virtual network link from "'+z+'" to VNet "'+L.split("/").pop()+'"'})))}}),w){let F=(e.subnets||[]).find(z=>(z.id||z.SubnetId||"")===w);if(F){let z=F.properties||{},Z=!!z.networkSecurityGroup,J=z.privateEndpointNetworkPolicies==="Disabled"||!z.privateEndpointNetworkPolicies;Z&&J&&o.push(M({id:"PE-NSG-POLICY",framework:"CIS_AZURE",severity:"MEDIUM",title:"NSG cannot filter Private Endpoint traffic",message:`Subnet "${R(F)}" has an NSG but PE network policies are disabled: NSG rules will not apply to PE "${G}"`,resource:G,resourceId:m.id||"",resourceType:"Microsoft.Network/privateEndpoints",remediation:"Enable privateEndpointNetworkPolicies on the subnet to allow NSG filtering of PE traffic"}))}}}),o}function Ur(e){let o=[],n=e.vnets||[],t=e.subnets||[],r=e.nsgs||[],s=e.routeTables||[],i=e.peerings||[],a=e.firewalls||[],l=e.privateDnsZones||[],u=e.vms||[],p=e.publicIps||[],d=e.loadBalancers||[],c=e.appGateways||[],f=e.diagnosticSettings||[],y=e.resourceLocks||[],v=e.allResources||[],b=new Map;t.forEach(w=>{let G=Ae(w).networkSecurityGroup;G&&G.id&&b.set(w.id||w.name,G.id)});let m=new Map;t.forEach(w=>{let G=Ae(w).routeTable;G&&G.id&&m.set(w.id||w.name,G.id)}),t.forEach(w=>{let L=w.name||sid(w.id)||"",G=L.toLowerCase();if(G==="gatewaysubnet"||G==="azurebastionsubnet"||G==="azurefirewallsubnet"||G==="azurefirewallmanagementsubnet"||G==="routeserversubnet")return;let z=Ae(w).networkSecurityGroup;(!z||!z.id)&&o.push(M({id:"CAF-NSG",framework:"CAF",severity:"HIGH",title:"Subnet without NSG",message:`Subnet "${L}" has no Network Security Group associated`,resource:L,resourceId:w.id||"",resourceType:"Microsoft.Network/virtualNetworks/subnets",remediation:"Associate an NSG with this subnet to enforce network access controls"}))}),t.forEach(w=>{let L=w.name||sid(w.id)||"",G=L.toLowerCase();if(G==="gatewaysubnet"||G==="azurebastionsubnet"||G==="routeserversubnet")return;let z=Ae(w).routeTable;(!z||!z.id)&&o.push(M({id:"CAF-UDR",framework:"CAF",severity:"MEDIUM",title:"Subnet without route table",message:`Subnet "${L}" has no User Defined Route (UDR) table: uses default system routes`,resource:L,resourceId:w.id||"",resourceType:"Microsoft.Network/virtualNetworks/subnets",remediation:"Associate a route table for traffic control; route Internet traffic through a firewall"}))}),n.forEach(w=>{zr(w).length===0&&o.push(M({id:"CAF-EMPTY",framework:"CAF",severity:"LOW",title:"VNet without subnets",message:`VNet "${R(w)}" has no subnets configured: unused VNet`,resource:R(w),resourceId:w.id||"",resourceType:"Microsoft.Network/virtualNetworks",remediation:"Add subnets for workload segmentation or remove the unused VNet"}))});let h=n.some(w=>{let L=(R(w)||"").toLowerCase();return L.includes("hub")||L.includes("core")||L.includes("connectivity")});n.length>2&&!h&&(i.length>0||n.length>3)&&o.push(M({id:"CAF-HUB",framework:"CAF",severity:"MEDIUM",title:"No hub-spoke topology detected",message:`${n.length} VNets found but no hub VNet identified: consider hub-spoke architecture`,resource:"Topology",resourceId:"",resourceType:"Microsoft.Network/virtualNetworks",remediation:"Implement hub-spoke topology with centralized firewall, DNS, and shared services"})),i.forEach(w=>{(w.properties||w).allowForwardedTraffic===!1&&o.push(M({id:"CAF-PEER",framework:"CAF",severity:"MEDIUM",title:"Peering without forwarded traffic",message:`Peering "${R(w)}" does not allow forwarded traffic: spoke-to-spoke routing via hub will fail`,resource:R(w),resourceId:w.id||"",resourceType:"Microsoft.Network/virtualNetworks/virtualNetworkPeerings",remediation:"Enable allowForwardedTraffic on peering to support transitive routing via hub firewall"}))}),h&&a.length===0&&o.push(M({id:"CAF-FW",framework:"CAF",severity:"HIGH",title:"Missing Azure Firewall in hub",message:"Hub VNet detected but no Azure Firewall deployed: no centralized traffic inspection",resource:"Hub VNet",resourceId:"",resourceType:"Microsoft.Network/azureFirewalls",remediation:"Deploy Azure Firewall (or NVA) in the hub VNet for centralized traffic control"})),l.length===0&&n.length>0&&o.push(M({id:"CAF-DNS",framework:"CAF",severity:"LOW",title:"No private DNS zones configured",message:"No Azure Private DNS zones found: PaaS private endpoints require private DNS for resolution",resource:"DNS",resourceId:"",resourceType:"Microsoft.Network/privateDnsZones",remediation:"Create private DNS zones for Azure services (e.g., privatelink.blob.core.windows.net)"}));let g=new Set;p.forEach(w=>{let G=(w.properties||w).ipConfiguration;G&&G.id&&G.id.toLowerCase().includes("/networkinterfaces/")&&g.add(sid(G.id))}),u.forEach(w=>{(((w.properties||w).networkProfile||{}).networkInterfaces||[]).forEach(F=>{let z=sid(F.id);g.has(z)&&o.push(M({id:"CAF-PIP",framework:"CAF",severity:"MEDIUM",title:"VM using public IP directly",message:`VM "${R(w)}" has a public IP assigned: use Azure Bastion or Load Balancer instead`,resource:R(w),resourceId:w.id||"",resourceType:"Microsoft.Compute/virtualMachines",remediation:"Remove public IP; access VMs via Azure Bastion, VPN, or Load Balancer"}))})}),d.forEach(w=>{let L=w.properties||w,G=L.probes||[];(L.loadBalancingRules||[]).length>0&&G.length===0&&o.push(M({id:"CAF-PROBE",framework:"CAF",severity:"HIGH",title:"Load balancer without health probes",message:`Load balancer "${R(w)}" has rules but no health probes configured`,resource:R(w),resourceId:w.id||"",resourceType:"Microsoft.Network/loadBalancers",remediation:"Add health probes to detect unhealthy backends and prevent routing traffic to failed instances"}))}),c.forEach(w=>{(w.properties||w).autoscaleConfiguration||o.push(M({id:"CAF-AGSCALE",framework:"CAF",severity:"LOW",title:"Application Gateway without autoscaling",message:`Application Gateway "${R(w)}" does not have autoscaling configured`,resource:R(w),resourceId:w.id||"",resourceType:"Microsoft.Network/applicationGateways",remediation:"Enable autoscaling on Application Gateway v2 for dynamic capacity management"}))});let I=new Set(r.map(w=>(w.id||"").toLowerCase())),$=new Set(f.map(w=>((w.properties||w).resourceId||w.resourceId||"").toLowerCase()));r.forEach(w=>{let L=(w.id||"").toLowerCase();L&&!$.has(L)&&o.push(M({id:"CAF-DIAG",framework:"CAF",severity:"MEDIUM",title:"NSG without diagnostic settings",message:`NSG "${R(w)}" has no diagnostic settings: flow logs and events not captured`,resource:R(w),resourceId:w.id||"",resourceType:"Microsoft.Network/networkSecurityGroups",remediation:"Enable diagnostic settings to send NSG flow logs to Log Analytics or Storage"}))}),y.length===0&&v.length>10&&o.push(M({id:"CAF-LOCK",framework:"CAF",severity:"MEDIUM",title:"No resource locks detected",message:"No resource locks found: production resources can be accidentally deleted",resource:"Subscription",resourceId:"",resourceType:"Microsoft.Authorization/locks",remediation:"Apply CanNotDelete locks on critical resources (VNets, firewalls, databases)"}));let P=[];[...n,...u,...e.storageAccounts||[],...r].forEach(w=>{!xr(w)&&w.id&&P.push(R(w))}),P.length>0&&o.push(M({id:"CAF-TAG",framework:"CAF",severity:"LOW",title:"Resources without tags",message:`${P.length} resource(s) missing tags: cost tracking and ownership unclear`,resource:"Multiple",resourceId:"",resourceType:"Various",remediation:"Apply tagging policy (Environment, Owner, CostCenter, Application)"}));let T=[];return[...n,...r].forEach(w=>{let L=R(w)||"";L&&!/^[a-z]/.test(L)&&L.length>0&&T.push(L)}),T.length>3&&o.push(M({id:"CAF-NAME",framework:"CAF",severity:"LOW",title:"Naming convention non-compliance",message:`${T.length} resources do not follow lowercase naming convention`,resource:"Multiple",resourceId:"",resourceType:"Various",remediation:"Adopt CAF naming convention: {resource-type}-{workload}-{environment}-{region}-{instance}"})),n.forEach(w=>{((w.properties||w).addressSpace?.addressPrefixes||[]).forEach(F=>{let z=parseInt((F||"").split("/")[1],10);z&&z<16&&o.push(M({id:"CAF-CIDR",framework:"CAF",severity:"LOW",title:"VNet address space too large",message:`VNet "${R(w)}" uses ${F} (/${z}): larger than /16 wastes IP space`,resource:R(w),resourceId:w.id||"",resourceType:"Microsoft.Network/virtualNetworks",remediation:"Use /16 or smaller address spaces; plan CIDR allocation to avoid overlap"}))})}),o}function Br(e){let o=[],n=e.storageAccounts||[],t=e.managedDisks||[],r=e.nsgs||[],s=e.monitorConfig||{},i=e.keyVaults||[],a=e.diagnosticSettings||[];n.forEach(f=>{let v=(f.properties||f).minimumTlsVersion||"";(!v||v!=="TLS1_2"&&v!=="TLS1_3")&&o.push(M({id:"SOC2-TLS",framework:"SOC2",severity:"HIGH",title:"Storage account TLS < 1.2",message:`Storage account "${R(f)}" does not enforce TLS 1.2 minimum: data in transit at risk`,resource:R(f),resourceId:f.id||"",resourceType:"Microsoft.Storage/storageAccounts",remediation:"Set minimumTlsVersion to TLS1_2 on all storage accounts"}))}),t.forEach(f=>{let y=f.properties||f;!((y.encryption||{}).type||y.encryptionSettingsCollection?.enabled)&&!y.encryptionSettingsCollection&&o.push(M({id:"SOC2-DISK",framework:"SOC2",severity:"HIGH",title:"Managed disk without encryption",message:`Managed disk "${R(f)}" may not have encryption at rest configured`,resource:R(f),resourceId:f.id||"",resourceType:"Microsoft.Compute/disks",remediation:"Enable server-side encryption with platform-managed or customer-managed keys"}))});let l=e.nsgFlowLogs||[],u=new Set(l.map(f=>((f.properties||f).targetResourceId||"").toLowerCase()));ne(e,"nsgFlowLogs")&&r.forEach(f=>{let y=(f.id||"").toLowerCase();y&&!u.has(y)&&o.push(M({id:"SOC2-FLOWLOG",framework:"SOC2",severity:"HIGH",title:"NSG flow logs not enabled",message:`NSG "${R(f)}" does not have flow logs enabled: insufficient audit trail`,resource:R(f),resourceId:f.id||"",resourceType:"Microsoft.Network/networkSecurityGroups",remediation:"Enable NSG flow logs (v2) and send to Log Analytics for retention and analysis"}))});let p=e.logAnalyticsWorkspaces||[],d=ne(e,"logAnalyticsWorkspaces"),c=ne(e,"diagnosticSettings");return p.length===0&&a.length===0&&d&&c&&o.push(M({id:"SOC2-MONITOR",framework:"SOC2",severity:"HIGH",title:"No Azure Monitor / Log Analytics configured",message:"No Log Analytics workspaces or diagnostic settings found: insufficient monitoring",resource:"Subscription",resourceId:"",resourceType:"Microsoft.OperationalInsights/workspaces",remediation:"Deploy Log Analytics workspace and enable diagnostic settings on all resources"})),i.forEach(f=>{(f.properties||f).enableRbacAuthorization!==!0&&o.push(M({id:"SOC2-KV-RBAC",framework:"SOC2",severity:"MEDIUM",title:"Key Vault not using RBAC authorization",message:`Key Vault "${R(f)}" uses access policies instead of RBAC: less auditable`,resource:R(f),resourceId:f.id||"",resourceType:"Microsoft.KeyVault/vaults",remediation:"Enable RBAC authorization mode for centralized access management and audit logging"}))}),n.forEach(f=>{let v=(f.properties||f).encryption||{};!v.requireInfrastructureEncryption&&!v.services&&o.push(M({id:"SOC2-SA-ENC",framework:"SOC2",severity:"MEDIUM",title:"Storage account without explicit encryption settings",message:`Storage account "${R(f)}" has no explicit encryption configuration`,resource:R(f),resourceId:f.id||"",resourceType:"Microsoft.Storage/storageAccounts",remediation:"Enable infrastructure encryption and customer-managed keys for enhanced protection"}))}),o}function jr(e){let o=[],n=e.nsgs||[],t=e.sqlServers||[],r=e.sqlDatabases||[],s=e.managedDisks||[],i=e.appGateways||[],a=e.storageAccounts||[],l=e.securityCenter||{},u=e.nsgFlowLogs||[],p=e.logAnalyticsWorkspaces||[];(e.subnets||[]).filter(m=>{let h=(m.name||"").toLowerCase();return h.includes("pci")||h.includes("payment")||h.includes("cardholder")}).forEach(m=>{let g=Ae(m).networkSecurityGroup;(!g||!g.id)&&o.push(M({id:"PCI-SEG",framework:"PCI",severity:"CRITICAL",title:"PCI subnet without NSG",message:`PCI-scoped subnet "${m.name||sid(m.id)}" has no NSG: network segmentation violation`,resource:m.name||sid(m.id),resourceId:m.id||"",resourceType:"Microsoft.Network/virtualNetworks/subnets",remediation:"Apply strict NSG rules isolating cardholder data environment from other subnets"}))}),t.forEach(m=>{((m.properties||m).publicNetworkAccess||"").toLowerCase()==="enabled"&&o.push(M({id:"PCI-SQL",framework:"PCI",severity:"CRITICAL",title:"SQL server publicly accessible",message:`SQL server "${R(m)}" has public network access enabled: CDE exposure`,resource:R(m),resourceId:m.id||"",resourceType:"Microsoft.Sql/servers",remediation:"Disable public access; use private endpoints for database connectivity"}))}),s.forEach(m=>{let g=(m.properties||m).encryption||{};(g.type==="EncryptionAtRestWithPlatformKey"||!g.type)&&(g.diskEncryptionSetId||o.push(M({id:"PCI-ENCRYPT",framework:"PCI",severity:"HIGH",title:"Disk without customer-managed encryption",message:`Managed disk "${R(m)}" uses platform-managed keys: CMK required for PCI`,resource:R(m),resourceId:m.id||"",resourceType:"Microsoft.Compute/disks",remediation:"Enable encryption with customer-managed keys via Disk Encryption Set"})))}),i.forEach(m=>{let g=(m.properties||m).sku||{};(g.tier||g.name||"").toLowerCase().includes("waf")||o.push(M({id:"PCI-WAF",framework:"PCI",severity:"HIGH",title:"Application Gateway without WAF",message:`Application Gateway "${R(m)}" uses "${g.tier||g.name||"Standard"}" tier: WAF required for PCI`,resource:R(m),resourceId:m.id||"",resourceType:"Microsoft.Network/applicationGateways",remediation:"Upgrade to WAF_v2 SKU and enable OWASP rule sets for web application protection",checkovId:"CKV_AZURE_120"}))}),(e.defenderPlans||[]).length===0&&ne(e,"defenderPlans")&&o.push(M({id:"PCI-IDS",framework:"PCI",severity:"HIGH",title:"No Microsoft Defender plans enabled",message:"No Microsoft Defender for Cloud plans found: intrusion detection requirement unmet",resource:"Subscription",resourceId:"",resourceType:"Microsoft.Security/pricings",remediation:"Enable Microsoft Defender for Cloud on all resource types (servers, SQL, storage, etc.)"})),a.forEach(m=>{let g=(m.properties||m).encryption||{};!g.keySource&&!g.services&&o.push(M({id:"PCI-STORAGE",framework:"PCI",severity:"CRITICAL",title:"Storage account without encryption configuration",message:`Storage account "${R(m)}" has no explicit encryption: data at rest violation`,resource:R(m),resourceId:m.id||"",resourceType:"Microsoft.Storage/storageAccounts",remediation:"Enable encryption with customer-managed keys for cardholder data storage"}))}),(e.accessReviews||[]).length===0&&ne(e,"accessReviews")&&o.push(M({id:"PCI-REVIEW",framework:"PCI",severity:"MEDIUM",title:"No access reviews configured",message:"No Azure AD access reviews found: periodic access review required for PCI",resource:"Subscription",resourceId:"",resourceType:"Microsoft.Authorization/accessReviewScheduleDefinitions",remediation:"Configure quarterly access reviews for privileged roles via Azure AD PIM"}));let v=ne(e,"logAnalyticsWorkspaces"),b=ne(e,"nsgFlowLogs");return p.length===0&&u.length===0&&v&&b&&o.push(M({id:"PCI-LOG",framework:"PCI",severity:"HIGH",title:"Insufficient logging for PCI compliance",message:"No Log Analytics workspace or NSG flow logs: audit trail requirement unmet",resource:"Subscription",resourceId:"",resourceType:"Microsoft.OperationalInsights/workspaces",remediation:"Deploy Log Analytics and enable diagnostic settings with 1-year retention"})),o}function Vr(e){let o=[],n=e.vms||[],t=e.sqlServers||[],r=e.sqlDatabases||[],s=e.recoveryVaults||[],i=e.vnets||[],a=e.availabilitySets||[],l=e.managedDisks||[],u=e.storageAccounts||[],p=e.aksClusters||[],d=e.functionApps||[],c=e.redisCaches||[],f=e.backupPolicies||[],y=e.backupItems||[],v=new Set;y.forEach(g=>{let I=g.properties||g,$=(I.sourceResourceId||I.virtualMachineId||"").toLowerCase();$&&v.add($)}),ne(e,"backupItems")&&n.forEach(g=>{let I=(g.id||"").toLowerCase();v.has(I)||o.push(M({id:"BUDR-VM-BAK",framework:"BUDR",severity:"HIGH",title:"VM without backup policy",message:`VM "${R(g)}" is not protected by Azure Backup`,resource:R(g),resourceId:g.id||"",resourceType:"Microsoft.Compute/virtualMachines",remediation:"Enable Azure Backup for the VM via Recovery Services Vault"}))}),r.forEach(g=>{let I=g.properties||g,$=I.longTermRetentionPolicy||I.longTermRetention;$&&($.weeklyRetention||$.monthlyRetention||$.yearlyRetention)||o.push(M({id:"BUDR-SQL-RET",framework:"BUDR",severity:"MEDIUM",title:"SQL database without long-term retention",message:`SQL database "${R(g)}" has no long-term backup retention configured`,resource:R(g),resourceId:g.id||"",resourceType:"Microsoft.Sql/servers/databases",remediation:"Configure long-term retention (LTR) policy for weekly/monthly/yearly backups"}))}),s.length===0&&n.length>0&&ne(e,"recoveryVaults")&&o.push(M({id:"BUDR-RSV",framework:"BUDR",severity:"HIGH",title:"No Recovery Services Vault",message:`${n.length} VM(s) found but no Recovery Services Vault: no centralized backup infrastructure`,resource:"Subscription",resourceId:"",resourceType:"Microsoft.RecoveryServices/vaults",remediation:"Create a Recovery Services Vault and configure backup policies for all VMs"}));let b=new Set;if([...n,...i,...t].forEach(g=>{g.location&&b.add(g.location.toLowerCase())}),b.size===1&&n.length>3){let g=[...b][0];o.push(M({id:"BUDR-REGION",framework:"BUDR",severity:"HIGH",title:"Single-region deployment",message:`All resources deployed in "${g}": no geographic disaster recovery capability`,resource:g,resourceId:"",resourceType:"Various",remediation:"Implement cross-region DR strategy using Azure Site Recovery or geo-replication"}))}n.forEach(g=>{let I=g.properties||g,$=I.availabilitySet&&I.availabilitySet.id,P=(g.zones||[]).length>0;!$&&!P&&o.push(M({id:"BUDR-AVAIL",framework:"BUDR",severity:"MEDIUM",title:"VM without availability set or zone",message:`VM "${R(g)}" has no availability set or availability zone: single point of failure`,resource:R(g),resourceId:g.id||"",resourceType:"Microsoft.Compute/virtualMachines",remediation:"Deploy VMs in availability zones or availability sets for HA"}))});let m=e.snapshots||[],h=new Set(m.map(g=>((g.properties||g).creationData?.sourceResourceId||"").toLowerCase()).filter(Boolean));return l.forEach(g=>{let I=(g.id||"").toLowerCase();(g.properties||g).diskState==="Attached"&&!h.has(I)&&o.push(M({id:"BUDR-SNAP",framework:"BUDR",severity:"MEDIUM",title:"Managed disk without snapshots",message:`Attached disk "${R(g)}" has no snapshots: point-in-time recovery unavailable`,resource:R(g),resourceId:g.id||"",resourceType:"Microsoft.Compute/disks",remediation:"Create a snapshot policy or use Azure Backup for automatic disk snapshots"}))}),u.forEach(g=>{let I=g.properties||g,$=g.sku||{},P=($.name||$.tier||"").toUpperCase();/(?:^|_)(?:LRS|ZRS)$/.test(P)&&o.push(M({id:"BUDR-GEO",framework:"BUDR",severity:"MEDIUM",title:"Storage account without geo-redundancy",message:`Storage account "${R(g)}" uses ${P}: no geographic redundancy`,resource:R(g),resourceId:g.id||"",resourceType:"Microsoft.Storage/storageAccounts",remediation:"Use GRS or RA-GRS replication for critical data; GZRS for zone + geo redundancy"}))}),p.forEach(g=>{((g.properties||g).agentPoolProfiles||[]).every(T=>(T.count||1)<=1)&&o.push(M({id:"BUDR-AKS-PDB",framework:"BUDR",severity:"MEDIUM",title:"AKS cluster with single-node pools",message:`AKS cluster "${R(g)}" has single-node agent pools: no pod disruption budget effective`,resource:R(g),resourceId:g.id||"",resourceType:"Microsoft.ContainerService/managedClusters",remediation:"Scale agent pools to 2+ nodes and configure PodDisruptionBudgets for workloads"}))}),d.forEach(g=>{let $=(g.properties||g).siteConfig?.numberOfWorkers||0;(e.deploymentSlots||[]).filter(w=>{let L=(w.id||"").toLowerCase(),G=(g.id||"").toLowerCase();return L.includes(G)}).length===0&&o.push(M({id:"BUDR-FUNC",framework:"BUDR",severity:"LOW",title:"Function app without deployment slots",message:`Function app "${R(g)}" has no deployment slots: no zero-downtime deployment`,resource:R(g),resourceId:g.id||"",resourceType:"Microsoft.Web/sites",remediation:"Create staging deployment slot for blue-green deployments and rollback capability"}))}),c.forEach(g=>{let I=g.properties||g,$=g.sku||I.sku||{},P=($.name||$.family||"").toLowerCase(),T=I.redisConfiguration?.["rdb-backup-enabled"]==="true",w=I.redisConfiguration?.["aof-backup-enabled"]==="true";P.includes("premium")&&!T&&!w&&o.push(M({id:"BUDR-REDIS",framework:"BUDR",severity:"MEDIUM",title:"Redis cache without data persistence",message:`Premium Redis cache "${R(g)}" has no RDB or AOF persistence: data loss on restart`,resource:R(g),resourceId:g.id||"",resourceType:"Microsoft.Cache/Redis",remediation:"Enable RDB snapshots or AOF persistence for durable caching"}))}),o}function Hr(e,o){let n=[],t=e.roleAssignments||[],r=e.logAnalyticsWorkspaces||[],s=e.nsgs||[],i=e.nsgFlowLogs||[],a=e.storageAccounts||[],l=e.keyVaults||[],u=e.vms||[],p=e.mfaConfig||{},d=e.conditionalAccessPolicies||[],c=e.managedDisks||[],f=e.firewalls||[],y=e.defenderPlans||[],v=t.length;v>100&&n.push(M({id:"FEDRAMP-AC2",framework:o,severity:"MEDIUM",title:"AC-2: Large number of role assignments",message:`${v} role assignments found: review for inactive or excessive access`,resource:"Subscription",resourceId:"",resourceType:"Microsoft.Authorization/roleAssignments",remediation:"Conduct quarterly access reviews; remove stale assignments; use PIM for JIT access"}));let b=t.filter(I=>{let P=((I.properties||I).roleDefinitionId||"").toLowerCase();return P.includes("owner")||P.endsWith("/8e3af657-a8ff-443c-a75c-2fe8c4bcb635")});b.length>5&&n.push(M({id:"FEDRAMP-AC6",framework:o,severity:"HIGH",title:"AC-6: Excessive Owner role assignments",message:`${b.length} Owner role assignments: violates least privilege principle`,resource:"Subscription",resourceId:"",resourceType:"Microsoft.Authorization/roleAssignments",remediation:"Reduce Owner assignments; use Contributor or custom roles with scoped permissions"})),ne(e,"logAnalyticsWorkspaces")&&r.length===0&&n.push(M({id:"FEDRAMP-AU2",framework:o,severity:"CRITICAL",title:"AU-2: No audit logging infrastructure",message:"No Log Analytics workspace found: audit event collection requirement unmet",resource:"Subscription",resourceId:"",resourceType:"Microsoft.OperationalInsights/workspaces",remediation:"Deploy Log Analytics workspace; enable Azure Activity Log and resource diagnostic settings"}));let m=0;s.forEach(I=>{Rt(I).forEach(P=>{let T=be(P);T.direction==="Inbound"&&T.access==="Allow"&&Te(P)&&tt(P)&&At(P)&&m++})}),m>0&&n.push(M({id:"FEDRAMP-CM7",framework:o,severity:"HIGH",title:"CM-7: Overly permissive network rules",message:`${m} NSG rule(s) allow all inbound traffic: least functionality violated`,resource:"NSGs",resourceId:"",resourceType:"Microsoft.Network/networkSecurityGroups",remediation:'Remove or restrict all "allow any" inbound rules to specific required ports and sources'})),!d.some(I=>(((I.properties||I).grantControls||{}).builtInControls||[]).includes("mfa"))&&d.length>0&&n.push(M({id:"FEDRAMP-IA2",framework:o,severity:"CRITICAL",title:"IA-2: No MFA conditional access policy",message:"No conditional access policy enforcing MFA found: identification/authentication gap",resource:"Azure AD",resourceId:"",resourceType:"Microsoft.Authorization/conditionalAccessPolicies",remediation:"Create conditional access policy requiring MFA for all users on sensitive operations"})),f.length===0&&s.length>0&&n.push(M({id:"FEDRAMP-SC7",framework:o,severity:"HIGH",title:"SC-7: No centralized boundary protection",message:"No Azure Firewall deployed: boundary protection relies only on NSGs",resource:"Network",resourceId:"",resourceType:"Microsoft.Network/azureFirewalls",remediation:"Deploy Azure Firewall for centralized boundary protection and traffic inspection"}));let g=c.filter(I=>{let P=(I.properties||I).encryption||{};return!P.type&&!P.diskEncryptionSetId});return g.length>0&&n.push(M({id:"FEDRAMP-SC28",framework:o,severity:"HIGH",title:"SC-28: Unprotected data at rest",message:`${g.length} managed disk(s) without explicit encryption: data at rest protection gap`,resource:"Multiple",resourceId:"",resourceType:"Microsoft.Compute/disks",remediation:"Enable encryption with customer-managed keys for all managed disks"})),ne(e,"defenderPlans")&&y.length===0&&n.push(M({id:"FEDRAMP-SI4",framework:o,severity:"HIGH",title:"SI-4: No system monitoring",message:"No Microsoft Defender for Cloud plans enabled: continuous monitoring requirement unmet",resource:"Subscription",resourceId:"",resourceType:"Microsoft.Security/pricings",remediation:"Enable Microsoft Defender for Cloud on all resource types for continuous monitoring"})),n}var Ge=[],ho=null,yo=null;function Gi(){ho=null,yo=null,Ge=[]}function Wr(){Gi()}function Li(e,o){let n=[];o.includes("CIS")&&n.push(...Fr(e)),o.includes("CAF")&&n.push(...Ur(e)),o.includes("SOC2")&&n.push(...Br(e)),o.includes("PCI")&&n.push(...jr(e)),o.includes("BUDR")&&n.push(...Vr(e));let t=["FEDRAMP_MOD","FEDRAMP_HIGH","NIST_800_171","CMMC"];for(let r of t)o.includes(r)&&n.push(...Hr(e,r));return n}function xi(e,o){try{let n=wt(e);n&&n.length>0&&o.push(...n)}catch(n){console.warn("BUDR engine checks failed:",n)}}function zi(e,o){try{let n=Object.prototype.hasOwnProperty.call(e,"rbac")?e.rbac:Mr();if(!n)return;let t=n.roleAssignments||n,r=n.roleDefinitions||[];Array.isArray(t)&&t.length&&o.push(...et(t,r))}catch(n){console.warn("IAM compliance checks failed:",n)}}function Fi(e){!e.checkovId&&_t[e.id]&&(e.checkovId=_t[e.id]),e.control||(e.control=e.id),e.resourceName||(e.resourceName=e.resource)}function Ui(e){return Ge=e,typeof window<"u"&&(window._complianceFindings=Ge),Ge}function qr(e,o){let n=o||gt();if(ho===e&&yo===n&&Ge.length>0)return Ge;ho=e,yo=n,e.assessmentGaps={};let t=yt(n),r=Li(e,t);return xi(e,r),zi(e,r),r.forEach(Fi),Ui(r)}var bo=[{name:"AllowVNetInBound",priority:65e3,direction:"Inbound",access:"Allow",protocol:"*",sourceAddressPrefix:"VirtualNetwork",sourcePortRange:"*",destinationAddressPrefix:"VirtualNetwork",destinationPortRange:"*"},{name:"AllowAzureLoadBalancerInBound",priority:65001,direction:"Inbound",access:"Allow",protocol:"*",sourceAddressPrefix:"AzureLoadBalancer",sourcePortRange:"*",destinationAddressPrefix:"*",destinationPortRange:"*"},{name:"DenyAllInBound",priority:65500,direction:"Inbound",access:"Deny",protocol:"*",sourceAddressPrefix:"*",sourcePortRange:"*",destinationAddressPrefix:"*",destinationPortRange:"*"}],vo=[{name:"AllowVNetOutBound",priority:65e3,direction:"Outbound",access:"Allow",protocol:"*",sourceAddressPrefix:"VirtualNetwork",sourcePortRange:"*",destinationAddressPrefix:"VirtualNetwork",destinationPortRange:"*"},{name:"AllowInternetOutBound",priority:65001,direction:"Outbound",access:"Allow",protocol:"*",sourceAddressPrefix:"*",sourcePortRange:"*",destinationAddressPrefix:"Internet",destinationPortRange:"*"},{name:"DenyAllOutBound",priority:65500,direction:"Outbound",access:"Deny",protocol:"*",sourceAddressPrefix:"*",sourcePortRange:"*",destinationAddressPrefix:"*",destinationPortRange:"*"}],Bi=["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"];function wo(e,o){if(!e||!o)return!1;let n=String(e).toLowerCase(),t=String(o).toLowerCase();return n==="*"||t==="*"?!0:n===t}function Xr(e){let o=e.trim();if(o==="*")return{low:0,high:65535};if(o.includes("-")){let[t,r]=o.split("-").map(Number);return{low:t,high:r}}let n=Number(o);return{low:n,high:n}}function kt(e,o){if(e==null)return!0;let n=String(e).trim();if(n==="*"||n==="")return!0;let t=Number(o);if(isNaN(t))return!1;let r=n.split(",");for(let s of r){let{low:i,high:a}=Xr(s);if(t>=i&&t<=a)return!0}return!1}function Kr(e){for(let o of Bi)if(le(e,o))return!0;return!1}function Et(e,o,n){if(!e||!o)return!1;let t=e.trim(),r=o.trim();if(t==="*")return!0;if(t==="VirtualNetwork"){if(Array.isArray(n)&&n.length>0){for(let s of n)if(le(r,s))return!0;return!1}return Kr(r)}if(t==="AzureLoadBalancer")return r==="168.63.129.16";if(t==="Internet"){if(Array.isArray(n)&&n.length>0){for(let s of n)if(le(r,s))return!1;return!0}return!Kr(r)}return t.includes("/")?le(r,t):t.includes(":")?le(r,t+"/128"):t===r}function Zr(e,o,n){let t=[];if(e[o]&&t.push(e[o]),Array.isArray(e[n]))for(let r of e[n])t.push(r);return t}function So(e,o,n){let t=[];if(e[o]!==void 0&&e[o]!==null&&t.push(String(e[o])),Array.isArray(e[n]))for(let r of e[n])t.push(String(r));return t.length>0?t:["*"]}function ji(e,o,n,t,r,s,i,a,l){if(e=e.properties||e,(e.direction||"").toLowerCase()!==o.toLowerCase()||!wo(e.protocol,n))return!1;for(let b of["source","destination"]){let m=e[b+"ApplicationSecurityGroups"]||[];if(m.length&&!m.some(h=>(l&&l[b+"AsgIds"]||[]).includes(h.id)))return!1}let p=Zr(e,"sourceAddressPrefix","sourceAddressPrefixes");if(p.length>0){let b=!1;for(let m of p)if(Et(m,t,a)){b=!0;break}if(!b)return!1}let d=Zr(e,"destinationAddressPrefix","destinationAddressPrefixes");if(d.length>0){let b=!1;for(let m of d)if(Et(m,s,a)){b=!0;break}if(!b)return!1}let c=So(e,"sourcePortRange","sourcePortRanges"),f=!1;for(let b of c)if(kt(b,r)){f=!0;break}if(!f)return!1;let y=So(e,"destinationPortRange","destinationPortRanges"),v=!1;for(let b of y)if(kt(b,i)){v=!0;break}return!!v}var Yr=new WeakMap;function Vi(e,o){let n=o.toLowerCase()==="inbound"?"in":"out";if(e&&typeof e=="object"){let r=e.properties||e,s=r.securityRules||[],i=r.defaultSecurityRules&&r.defaultSecurityRules.length?r.defaultSecurityRules:n==="in"?bo:vo,a=JSON.stringify([s,i]),l=Yr.get(e);if(l&&l[n]&&l[n+"Fingerprint"]===a)return l[n];let u=[...s,...i].map(p=>p.properties||p);return u.sort((p,d)=>p.priority-d.priority),l||(l={},Yr.set(e,l)),l[n]=u,l[n+"Fingerprint"]=a,u}return[...n==="in"?bo:vo].sort((r,s)=>r.priority-s.priority)}function Le(e,o,n,t,r,s,i,a){let l=a&&a.vnetPrefixes||[],u=Vi(e,o);function p(d){for(let f of u)if(ji(f,o,n,t,d,s,i,l,a))return{action:f.access,rule:f,priority:f.priority};return{action:"Deny",rule:o.toLowerCase()==="inbound"?bo[2]:vo[2],priority:65500}}if(r==="*"||r===void 0||r===null){let d=new Set([0]);for(let y of u)for(let v of So(y,"sourcePortRange","sourcePortRanges"))for(let b of v.split(",")){let{low:m,high:h}=Xr(b);Number.isInteger(m)&&m>=0&&m<=65535&&d.add(m),Number.isInteger(h)&&h>=0&&h<65535&&d.add(h+1)}let c=[...d].sort((y,v)=>y-v).map(p),f=c.find(y=>y.action==="Deny");return{...f||c[0],sourcePortRequired:!!f&&c.some(y=>y.action==="Allow")}}return p(r)}function Qr(e,o,n,t,r,s,i,a,l){let u={action:"Allow",rule:{name:"NoNsgAttached"},priority:0},p=e?Le(e,n,t,r,s,i,a,l):u,d=o?Le(o,n,t,r,s,i,a,l):u;return n.toLowerCase()==="inbound"?{allowed:d.action==="Allow"&&p.action==="Allow",subnetResult:d,nicResult:p}:{allowed:p.action==="Allow"&&d.action==="Allow",nicResult:p,subnetResult:d}}function Hi(e){let o=[];if(Array.isArray(e))for(let t of e)o.push({name:"System-VNetLocal-"+t,addressPrefix:t,nextHopType:"VNetLocal",nextHopIpAddress:null,isSystem:!0});o.push({name:"System-DefaultToInternet",addressPrefix:"0.0.0.0/0",nextHopType:"Internet",nextHopIpAddress:null,isSystem:!0});let n=["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","100.64.0.0/10"];for(let t of n){let r=!1;if(Array.isArray(e))for(let s of e){let i=ce(s),a=ce(t);if(i&&a&&(le(Jr(a.network),s)||le(Jr(i.network),t))){r=!0;break}}r||o.push({name:"System-Null-"+t.replace(/[/.]/g,"_"),addressPrefix:t,nextHopType:"None",nextHopIpAddress:null,isSystem:!0})}return o}function Jr(e){return e=e>>>0,`${e>>>24&255}.${e>>>16&255}.${e>>>8&255}.${e&255}`}function xe(e,o){if(!o)return{nextHopType:"None",nextHopIpAddress:null,route:null};let n=o.trim(),t=e&&e.vnetPrefixes||[],r=e&&e.routes||[],s=Hi(t),a=[...r.map(d=>({...d,isSystem:!1})),...s],l=null,u=-1,p=!0;for(let d of a){let c=d.addressPrefix;if(!c)continue;let f=!1;if(c==="0.0.0.0/0"?f=!0:c.includes("/")?f=le(n,c):f=n===c,!f)continue;let y=c.includes("/")?parseInt(c.split("/")[1],10):32;(y>u||y===u&&!d.isSystem&&p)&&(u=y,l=d,p=!!d.isSystem)}return l?{nextHopType:l.nextHopType||"None",nextHopIpAddress:l.nextHopIpAddress||null,route:l}:{nextHopType:"None",nextHopIpAddress:null,route:null}}function es(e,o){let n=xe(o||{},"8.8.8.8");return n.nextHopType==="Internet"?{classification:"public",reason:n.route&&n.route.isSystem?"Default system route sends 0.0.0.0/0 to Internet":"UDR explicitly routes 0.0.0.0/0 to Internet"}:n.nextHopType==="VirtualAppliance"?{classification:"private",reason:"UDR routes 0.0.0.0/0 through VirtualAppliance ("+(n.nextHopIpAddress||"NVA")+")"}:n.nextHopType==="VirtualNetworkGateway"?{classification:"private",reason:"UDR routes 0.0.0.0/0 through VirtualNetworkGateway (forced tunneling)"}:n.nextHopType==="None"?{classification:"private",reason:"UDR drops traffic to 0.0.0.0/0 (nextHopType: None)"}:n.nextHopType==="VNetLocal"?{classification:"private",reason:"Traffic routes to VNetLocal, no Internet egress"}:{classification:"private",reason:"No route to Internet found (nextHopType: "+n.nextHopType+")"}}function ts(e,o){if(o.hasPublicIp)return!0;let n=(i,a)=>!!i&&!!a&&String(i).toLowerCase()===String(a).toLowerCase(),t=(e.subnets||[]).find(i=>n(i.id||i.SubnetId,o.subnetId));if(t&&(t.properties||t).natGateway?.id||(e.natGateways||e.nats||[]).some(i=>n(i.SubnetId,o.subnetId)||((i.properties||i).subnets||[]).some(a=>n(a.id,o.subnetId))))return!0;let r=(e.nics||e.enis||[]).find(i=>n(i.id||i.NetworkInterfaceId,o.nicId)),s=new Set(((r?.properties||r)?.ipConfigurations||[]).flatMap(i=>((i.properties||i).loadBalancerBackendAddressPools||[]).map(a=>String(a.id).toLowerCase())));return(e.tgs||[]).some(i=>{let a=i.properties||i,l=(a.backendAddressPools||[]).filter(p=>s.has(String(p.id).toLowerCase())||((p.properties||p).backendIPConfigurations||[]).some(d=>o.nicId&&String(d.id).toLowerCase().startsWith(String(o.nicId).toLowerCase()+"/"))||((p.properties||p).loadBalancerBackendAddresses||[]).some(d=>(d.properties||d).ipAddress===o.ip)),u=new Set((a.frontendIPConfigurations||[]).filter(p=>(p.properties||p).publicIPAddress?.id).map(p=>String(p.id).toLowerCase()));return!l.length||!u.size?!1:String(i.sku?.name).toLowerCase()==="basic"?!0:(a.outboundRules||[]).some(p=>{let d=p.properties||p;return l.some(c=>n(c.id,d.backendAddressPool?.id))&&(d.frontendIPConfigurations||[]).some(c=>u.has(String(c.id).toLowerCase()))})})}var Io=_i(is());function as(e,o){let n=new Map;function t(u){let p=u.format==="azure-assessment",d=u.metadata||{},c=p?[u.cloud,u.tenantId,u.scope,u.id]:[u.tenantId||u.associatedTenant,d.Tool,d.ReportUUID||[d.TimestampZulu,u.rows]],f=JSON.stringify([u.format,...c]),y=b=>b.format===u.format&&b.metadata?.ReportUUID&&b.metadata.ReportUUID===d.ReportUUID&&b.metadata.Tool===d.Tool&&b.tenantId===u.tenantId,v=n.get(f)||!p&&[...n.values()].find(y);if(v&&!p&&!u.associatedTenant&&JSON.stringify({...v,associatedTenant:""})===JSON.stringify(u))return!0;if(v&&JSON.stringify(v)!==JSON.stringify(u))throw Error("Conflicting evidence with the same report or capture ID");return v||(n.set(f,u),e()),!0}function r(u,p){try{let d=Io.default.recognize(u,p);return d?t(d):!1}catch(d){return o(d.message),!0}}function s(u){if(!(!u||typeof u!="object"))for(let[p,d]of Object.entries(u))r(p,d)&&delete u[p]}function i(u,p=!0){p&&n.clear(),Array.isArray(u.assessmentEvidence)&&u.assessmentEvidence.forEach(d=>r("assessment-evidence",d)),s(u.textareas||u.json_data);for(let d of Array.isArray(u.accounts)?u.accounts:[]){s(d.textareas);for(let c of d.assessmentEvidence||[])r("assessment-evidence",c)}}function a(u,p){if(!Io.default.guid.test(p))throw Error("Select a tenant GUID");let d={...u,associatedTenant:p},c=[...n].find(([,f])=>f===u)?.[0];if(c!==void 0){n.delete(c);try{t(d)}catch(f){n.set(c,u),o(f.message)}}}function l(u){if(!(!u||typeof u!="object")){if(!u._structure&&!u.files&&!u.regions&&!u.profiles)return s(u);s(u.files),Object.values(u.regions||{}).forEach(s),Object.values(u.profiles||{}).forEach(l)}}return{ingest:r,restore:i,extract:s,extractFolder:l,associate:a,all:()=>[...n.values()],clear:()=>n.clear()}}var $t="de000000-0000-4000-8000-000000000001",ls="2026-11-01T10:00:00Z",_o="2026-11-01T10:15:00Z",Dt="/providers/Microsoft.Management/managementGroups/demo-platform",Ro=Dt+"/providers/Microsoft.Authorization/policyAssignments/storage-access",Ao=Dt+"/providers/Microsoft.Authorization/policyDefinitions/restrict-public-access",Pt="Microsoft.Storage/storageAccounts",ta={field:Pt+"/publicNetworkAccess",equals:"Enabled"},us=[{id:"de000000-0000-4000-8000-000000000010",label:"Demo Production",suffix:"prod",prefix:"10.10.0.0/16"},{id:"de000000-0000-4000-8000-000000000020",label:"Demo Development",suffix:"dev",prefix:"10.20.0.0/16"}];function ps(e){return"/subscriptions/"+e.id}function ko(e){return ps(e)+"/resourceGroups/rg-ledger-"+e.suffix}function Co(e){return ko(e)+"/providers/Microsoft.Network/virtualNetworks/vnet-ledger-"+e.suffix}function ds(e){return e.id+"/providers/Microsoft.Authorization/policyExemptions/temporary-ledger-waiver"}function cs(e,o){let n=ko(e),t="st"+e.suffix+"ledger",r={id:n+"/providers/"+Pt+"/"+t,name:t,type:Pt,properties:{publicNetworkAccess:"Enabled",supportsHttpsTrafficOnly:!0,privateEndpointConnections:[]}},s={id:Co(e),name:"vnet-ledger-"+e.suffix,type:"Microsoft.Network/virtualNetworks",properties:{addressSpace:{addressPrefixes:[e.prefix]},subnets:[],virtualNetworkPeerings:[{id:Co(e)+"/virtualNetworkPeerings/to-"+o.suffix,properties:{remoteVirtualNetwork:{id:Co(o)},peeringState:"Connected"}}]}},i={in_rgs:[{id:n,name:"rg-ledger-"+e.suffix,type:"Microsoft.Resources/resourceGroups"}],in_storage:[r],in_vnets:[s]};return{id:e.id,label:e.label,tenantId:$t,cloud:"AzureCloud",textareas:i}}function oa(e){let o=us[0],n=ko(o),t=e.textareas.in_storage[0],r=n+"/providers/Microsoft.Network/privateEndpoints/pe-ledger",s=t.id+"/privateEndpointConnections/ledger";t.properties.privateEndpointConnections.push({id:s,properties:{privateEndpoint:{id:r},privateLinkServiceConnectionState:{status:"Approved"}}}),e.textareas.in_pvteps=[{id:r,name:"pe-ledger",type:"Microsoft.Network/privateEndpoints"}];let i="de000000-0000-4000-8000-000000000032";e.textareas.in_rbac=[{id:n+"/providers/Microsoft.Authorization/roleAssignments/"+i,name:i,type:"Microsoft.Authorization/roleAssignments",properties:{scope:n,principalId:"de000000-0000-4000-8000-000000000031",principalName:"Ledger readers",principalType:"Group",roleDefinitionId:ps(o)+"/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7"}}]}function na(e,o){return{resourceId:e.id,resourceType:Pt,complianceState:o,timestamp:ls,policyAssignmentId:Ro,policyAssignmentScope:Dt,policyAssignmentParameters:{},policyDefinitionId:Ao,policyDefinitionVersion:"1.0.0",policyDefinitionAction:"audit",policyExemptionIds:o==="Exempt"?[ds(e)]:[],policyEvaluationDetails:{publicNetworkAccess:e.properties.publicNetworkAccess}}}function ra(e){let o="de000000-0000-4000-8000-000000000051";return{id:e.id+"/providers/Microsoft.Security/assessments/"+o,name:o,properties:{displayName:"Secure transfer should be required for storage",resourceDetails:{id:e.id},status:{code:"Healthy",statusChangeDate:ls,description:"The sample account requires HTTPS for storage requests."}}}}function No(e,o,n,t){let r="/subscriptions/"+e,s=(l,u)=>({source:l,scope:r,records:u,status:"complete",time:_o}),i=n.filter(([,l])=>l==="Exempt").map(([l])=>({id:ds(l),properties:{policyAssignmentId:Ro,exemptionCategory:"Waiver",expiresOn:"2027-01-01T00:00:00Z"}})),a=s("defender",[]);return t==="denied"?Object.assign(a,{status:"denied",reason:"Demo collector lacks permission to read Defender assessments."}):a.records=n.filter(([l])=>l.properties.supportsHttpsTrafficOnly).map(([l])=>ra(l)),{format:"azure-assessment",version:1,id:"demo-capture-"+e,cloud:"AzureCloud",tenantId:o,scope:r,capturedAt:_o,reads:[s("policy",n.map(([l,u])=>na(l,u))),s("storage",n.map(([l])=>l)),a,s("assignments",[{id:Ro,properties:{scope:Dt,policyDefinitionId:Ao}}]),s("definitions",[{id:Ao,properties:{policyRule:{if:ta,then:{effect:"audit"}}}}]),s("exemptions",i),s("ancestry",[{id:r,ancestors:[{name:"demo-platform"}]}])]}}function fs(e){return{format:"scuba-results",version:1,metadata:{TenantId:e,DisplayName:"Synthetic demo tenant",Tool:"ScubaGear",TimestampZulu:_o,ReportUUID:"de000000-0000-4000-8000-000000000041"},rows:[{product:"EXO","Control ID":"DEMO.EXO.1",Result:"Pass",Details:"Illustrative tenant-review result for the demo project."}]}}function ms(){let[e,o]=us,n=[cs(e,o),cs(o,e)];return oa(n[0]),{_format:"azuremap",_version:"2.0",layout:"subscription",accountLabel:"Subscription assessment demo",accounts:n,multiViewMode:!0,textareas:n[0].textareas,assessmentEvidence:[No(e.id,$t,[[n[0].textareas.in_storage[0],"NonCompliant"]],"complete"),No(o.id,$t,[[n[1].textareas.in_storage[0],"Exempt"]],"denied"),fs($t)]}}function gs(e){let o=e.storageAccounts.filter(n=>n.properties.publicNetworkAccess).map(n=>[n,n.properties.publicNetworkAccess==="Disabled"?"Compliant":n.name==="stdevlegacy001"?"Exempt":"NonCompliant"]);return[No(e.subscriptionId,e.tenantId,o,"complete"),fs(e.tenantId)]}var k=e=>typeof e=="string"?e.toLowerCase().replace(/\/$/,""):"",ys=e=>/^\/(subscriptions|providers|tenants)\//i.test(e||"")?e:"",Be=e=>JSON.stringify(e),me=e=>e?.properties||e||{},W=(e,o)=>!!e&&!!o&&k(e)===k(o),nt=(e,o)=>W(e,o)||!!o&&k(e).startsWith(k(o)+"/"),X=e=>Date.parse(e||""),Eo=e=>e==null||e==="";function $o(e,o){return{cloud:e.cloud,tenant:e.tenantId,scope:o.scope,capture:e.id,capturedAt:e.capturedAt,readAt:o.time,authority:o.source,assignment:"",member:"",version:"",parameters:null,expected:"",observed:"",benchmark:""}}function sa(e,o,n){return{...$o(e,o),target:ys(n.resourceId),type:n.resourceType||"",control:n.policyDefinitionId||"",assignment:n.policyAssignmentId||"",member:n.policyDefinitionReferenceId||"",version:n.policyDefinitionVersion||"",parameters:n.policyAssignmentParameters??null,verdict:n.complianceState||"Unknown",time:n.timestamp||"",expected:n.policyDefinitionAction||"",details:n.policyEvaluationDetails||null,assignmentScope:n.policyAssignmentScope||"",exemptionIds:Array.isArray(n.policyExemptionIds)?n.policyExemptionIds:[]}}function ia(e,o,n){let t=me(n),r=ys(t.resourceDetails?.id||t.resourceDetails?.Id);return{...$o(e,o),target:r,type:r.split("/providers/").pop()?.split("/").slice(0,2).join("/")||"",control:n.name||"",recordId:n.id||"",verdict:t.status?.code||"Unknown",time:t.status?.statusChangeDate||"",timeKind:"Provider status change",expected:t.displayName||"",observed:t.status?.description||"",benchmark:t.metadata?.policyDefinitionId||""}}function Mt(e){return Be([k(e.cloud),k(e.tenant),k(e.target),e.authority,k(e.assignment),k(e.control),e.member])}function Tt(e){let o=new Map,n=[];for(let t of e)for(let r of t.reads)if(n.push({...$o(t,r),subscriptionScope:t.scope,status:r.status,reason:r.reason||"",count:r.records.length}),!!["policy","defender"].includes(r.source))for(let s of r.records){let i=(r.source==="policy"?sa:ia)(t,r,s),a=Be([Mt(i),i.version,i.parameters,i.time,i.verdict,i.recordId,i.details,i.exemptionIds]);o.has(a)||o.set(a,i)}return{observations:[...o.values()],coverage:n}}function rt(e){let o=new Map;for(let n of e){let t=Mt(n),r=o.get(t);(!r||(X(n.time)||0)>=(X(r.time)||0))&&o.set(t,n)}return[...o.values()]}function bs(e,o){if(!e.target||!e.assignment||!e.control||!e.type)return[];let n=new Map;for(let r of o){if(!r.target||W(r.target,e.target)||!W(r.tenant,e.tenant)||!W(r.cloud,e.cloud)||r.authority!==e.authority||!W(r.type,e.type)||!W(r.control,e.control)||!W(r.assignment,e.assignment)||r.member!==e.member)continue;let s=k(r.target),i=n.get(s);(!i||X(r.time)>X(i.time))&&n.set(s,r)}let t=r=>!["unknown","notevaluated",""].includes(k(r.verdict))&&k(r.verdict)!==k(e.verdict);return[...n.values()].sort((r,s)=>Number(t(s))-Number(t(r))||k(r.target).localeCompare(k(s.target)))}function Ue(e,o,n){return o.filter(t=>t.id===e.capture&&W(t.cloud,e.cloud)&&W(t.tenantId,e.tenant)).flatMap(t=>t.reads.filter(r=>r.source===n).flatMap(r=>r.records.map(s=>({v:s,read:r}))))}function Ot(e,o){let n=Ue(e,o,"storage").filter(({v:c})=>W(c.id,e.target)).sort((c,f)=>X(f.read.time)-X(c.read.time))[0],t=Ue(e,o,"assignments").find(({v:c})=>W(c.id,e.assignment)),r=me(t?.v),s=r.scope||e.assignmentScope||"",i=Ue(e,o,"ancestry").find(({v:c})=>nt(e.target,c.id)),a=(i?.v.ancestors||[]).filter(c=>typeof c?.name=="string").map(c=>"/providers/Microsoft.Management/managementGroups/"+c.name),l=nt(e.target,s)?[s,e.target]:a.some(c=>W(c,s))?[s,i.v.id,e.target]:"Scope ancestry unavailable",u=Ue(e,o,"definitions").find(({v:c})=>W(c.id,e.control)),p=me(u?.v).policyRule?.if,d=(r.notScopes||[]).find(c=>nt(e.target,c))||"";return{scope:s,trail:l,expected:p,exclusion:d,selectors:r.resourceSelectors||[],setting:n?me(n.v).publicNetworkAccess??"Unknown":"Unknown",settingTime:n?.read.time||"",assignmentTime:t?.read.time||"",details:e.details||null,endpoints:n&&Array.isArray(me(n.v).privateEndpointConnections)?me(n.v).privateEndpointConnections.map(c=>me(c).privateEndpoint?.id).filter(Boolean):"Unknown"}}function hs(e,o){return k(e.verdict)!=="exempt"||!e.time?null:Ue(e,o,"exemptions").map(({v:n})=>n).find(n=>{let t=me(n),r=X(e.time),s=n.id?.replace(/\/providers\/microsoft.authorization\/policyexemptions\/[^/]+$/i,""),i=e.exemptionIds?.some(d=>W(d,n.id)),a=X(n.systemData?.createdAt),l=X(n.systemData?.lastModifiedAt),u=i||Number.isFinite(a)&&a<=r&&(!Number.isFinite(l)||l<=r),p=Ue(e,o,"ancestry").filter(({v:d})=>nt(e.target,d.id)).flatMap(({v:d})=>d.ancestors||[]).map(d=>"/providers/Microsoft.Management/managementGroups/"+d?.name);return u&&W(t.policyAssignmentId,e.assignment)&&(nt(e.target,s)||p.some(d=>W(d,s)))&&(!t.policyDefinitionReferenceIds?.length||t.policyDefinitionReferenceIds.includes(e.member))&&(!Number.isFinite(a)||a<=r)&&(!t.expiresOn||X(t.expiresOn)>r)&&(!t.resourceSelectors?.length||i)})}function vs(e,o,n){let t="Cause unknown from the available evidence.",r=W(e.cloud,o.cloud)&&W(e.tenant,o.tenant)&&e.authority===o.authority&&W(e.control,o.control)&&e.member===o.member,s=Ot(e,n),i=Ot(o,n),a=null,l=r&&W(e.assignment,o.assignment)&&(hs(e,n)||hs(o,n));return r?W(e.assignment,o.assignment)?e.version&&o.version&&e.version!==o.version||!Eo(e.parameters)&&!Eo(o.parameters)&&Be(je(e.parameters))!==Be(je(o.parameters))?t="Rule version or assignment parameters differ. Cause unknown across these evaluations.":l&&k(e.verdict)!==k(o.verdict)&&(a=l,t="The recorded exemption applies to the exempt resource at evaluation time."):t="Different or unavailable assignments. Inspect both scopes before interpreting the verdicts.":t="Different control, authority or tenant, or missing evaluation.",{left:s,right:i,explanation:t,waiver:a}}function je(e){if(typeof e=="string")try{e=JSON.parse(e)}catch{return e}return Array.isArray(e)?e.map(je):e&&typeof e=="object"?Object.fromEntries(Object.keys(e).sort().map(o=>[o,je(e[o])])):e}function Po(e,o){return o.filter(n=>W(n.cloud,e.cloud)&&W(n.tenantId,e.tenant)).flatMap(n=>n.reads.filter(t=>t.source==="storage").flatMap(t=>t.records.filter(r=>W(r.id,e.target)).map(r=>({time:t.time,value:me(r).publicNetworkAccess??"Unknown",created:me(r).creationTime||""})))).sort((n,t)=>X(n.time)-X(t.time))}function Ss(e,o,n=[]){let t={verified:!1,time:"",message:"Pending a later comparable passing evaluation."};if(!e.target||!e.control||!e.time||!["noncompliant","unhealthy"].includes(k(e.verdict))||e.authority==="policy"&&(!e.assignment||!e.version||Eo(e.parameters)))return t;let r=o.filter(a=>Mt(a)===Mt(e)&&X(a.time)>X(e.time)).sort((a,l)=>X(l.time)-X(a.time)),s=r[0];return r.some(a=>a.time===s?.time&&k(a.verdict)!==k(s.verdict))||!s||s.version!==e.version||Be(je(e.parameters))!==Be(je(s.parameters))?t:Po(e,n).filter(a=>X(a.time)<=X(s.time)).map(a=>X(a.created)).some(a=>a>X(e.time))?{...t,message:"Resource was recreated after the original evaluation."}:["compliant","healthy"].includes(k(s.verdict))?{verified:!0,time:s.time,message:"Verified by the later evaluation at "+s.time}:t}var ws=/^(\/subscriptions\/[^/]+)(?:\/|$)/i,aa=/^(\/subscriptions\/[^/]+\/resourceGroups\/[^/]+)(?:\/|$)/i,Ve=e=>e.properties||e;function ca(e){if(typeof e=="string")try{e=JSON.parse(e)}catch{return[]}return Array.isArray(e)?e:Array.isArray(e?.value)?e.value:e?.id?[e]:Object.values(e||{}).filter(Array.isArray).flat()}function la(e,o){return[...new Set(e.filter(n=>k(n.scope)===k(o)).map(n=>ge(n.cloud,n.tenantId)))]}var ge=(e,o)=>JSON.stringify([k(e),k(o)]),ve=(e,o)=>JSON.stringify([e,k(o)]);function Do(e,o,n){let t=new Map,r=new Map,s=[];function i(p,d,c,f,y="",v={}){let b=ve(p,d);return t.has(b)||t.set(b,{key:b,id:d,zone:p,kind:c,name:f||d.split("/").pop(),parent:y,record:v}),t.get(b)}function a(p,d,c={},f=""){let y=d.match(ws)?.[1],v=d.match(aa)?.[1];if(!y)return i(p,d,"scope",c.name);let b=i(p,y,"subscription",f||y.split("/")[2]);if(k(y)===k(d))return b;let m=v?i(p,v,"group","",b.key):b;return k(v)===k(d)?m:i(p,d,"resource",c.name,m.key,c)}function l(p,d,c,f,y,v){if(!c||!f)return;let b=[k(c),k(f)],m=JSON.stringify([p,d,...d==="VNet peering"?b.slice().sort():b]),h=r.get(m)||[];if(y&&h.some($=>$.ids.some(P=>k(P)===k(y))))return;let g=h.find($=>d==="VNet peering"&&$.ids.length===1&&k($.from)===k(f)),I=g||{zone:p,kind:d,from:c,to:f,ids:[],label:v};y&&I.ids.push(y),g||h.push(I),r.set(m,h)}function u(p,d){let c=Ve(d),f=d.id;for(let y of c.virtualNetworkPeerings||[])l(p,"VNet peering",f,Ve(y).remoteVirtualNetwork?.id,y.id);/\/virtualNetworkPeerings\//i.test(f)&&l(p,"VNet peering",f.replace(/\/virtualNetworkPeerings\/.*$/i,""),c.remoteVirtualNetwork?.id,f);for(let y of[...c.privateLinkServiceConnections||[],...c.manualPrivateLinkServiceConnections||[]])l(p,"Private endpoint",f,Ve(y).privateLinkServiceId,y.id,Ve(y).privateLinkServiceConnectionState?.status);for(let y of c.privateEndpointConnections||[])l(p,"Private endpoint",Ve(y).privateEndpoint?.id,f,y.id,Ve(y).privateLinkServiceConnectionState?.status);typeof c.principalId=="string"&&typeof c.scope=="string"&&(i(p,c.principalId,"principal",c.principalName||c.principalId),a(p,c.scope),l(p,"IAM assignment",c.principalId,c.scope,f,c.roleDefinitionId))}for(let p of e)for(let[d,c]of Object.entries(p.textareas||{}))if(d.startsWith("in_"))for(let f of ca(c)){if(!f||typeof f!="object")continue;if(typeof f.id!="string"||!f.id.startsWith("/")){f.name&&s.push(f.name);continue}let y=f.id.match(ws)?.[1]||"",v=la(o,y),b=p.tenantId?ge(p.cloud||"AzureCloud",p.tenantId):v.length===1?v[0]:ge("","");a(b,f.id,f,p.label),u(b,f)}for(let p of o){let d=ge(p.cloud,p.tenantId);a(d,p.scope);for(let c of p.reads.filter(f=>f.source==="storage").flatMap(f=>f.records))typeof c.id=="string"&&(a(d,c.id,c),u(d,c))}for(let p of n)p.target&&a(ge(p.cloud,p.tenant),p.target);return{nodes:t,links:[...r.values()].flat(),unknown:s}}function _(e,o,n){let t=document.createElement(e);return o!==void 0&&(t.textContent=o),n&&(t.className=n),t}function te(e,o,n){let t=_("button",e,n);return t.type="button",t.onclick=o,t}var st="http://www.w3.org/2000/svg",Mo,ua={subscription:"Subscription",group:"Resource group",principal:"IAM principal",scope:"Scope",resource:"Resource"},_s={"VNet peering":"peering","Private endpoint":"private","IAM assignment":"iam"},Gt={subscription:"M14 3a6 6 0 1 1-2 11.7L8 19H5v2H2v-4l6.3-6.3A6 6 0 0 1 14 3z M16 7h.01",group:"M3 8V5h6l2 2h8v3 M3 10h18l-2 10H4z",principal:"M9 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8z M2 21v-2a7 7 0 0 1 14 0v2 M17 6a3 3 0 0 1 0 6 M18 15a5 5 0 0 1 4 5",resource:"M12 2 3 7v10l9 5 9-5V7z M3 7l9 5 9-5 M12 12v10","microsoft.storage/storageaccounts":"M3 6a9 3 0 1 0 18 0 9 3 0 1 0-18 0z M3 6v12a9 3 0 0 0 18 0V6 M3 12a9 3 0 0 0 18 0","microsoft.network/virtualnetworks":"M9 3h6v5H9z M2 16h6v5H2z M16 16h6v5h-6z M12 8v4 M5 16v-4h14v4","microsoft.network/privateendpoints":"M5 9h14v2a7 7 0 0 1-14 0z M8 3v6 M16 3v6 M12 18v4","microsoft.authorization/roleassignments":"M12 2 4 5v6c0 5 4 8.5 8 11 4-2.5 8-6 8-11V5z M8 12l3 3 5-6"};function Is(e){let o=document.createElementNS(st,"svg");o.setAttribute("viewBox","0 0 24 24"),o.setAttribute("aria-hidden","true"),o.classList.add("assessment-node-icon");let n=document.createElementNS(st,"path"),t=typeof e.record?.type=="string"?e.record.type.toLowerCase():"";return n.setAttribute("d",Object.hasOwn(Gt,t)&&Gt[t]||Gt[e.kind]||Gt.resource),o.append(n),o}function pa(e,o,n){let t=e.top+e.height/2-n.top,r=o.top+o.height/2-n.top,s=e.right<=o.left,i=o.right<=e.left,a=s||i,l=Math.max(o.left-e.right,e.left-o.right),u=a?Math.min(5,l/4):5,p=(s?e.right+u:e.left-u)-n.left,d=(i?o.right+u:o.left-u)-n.left,c=`M ${p} ${t}`;if(a){let m=(p+d)/2;return{d:`${c} C ${m} ${t} ${m} ${r} ${d} ${r}`,x1:p,y1:t,x2:d,y2:r}}let f=Math.max(2,Math.min(p,d)-16),y=Math.max(0,Math.min(6,p-f,d-f,Math.abs(r-t)/2)),v=Math.sign(r-t)*y;return{d:`${c} H ${f+y} Q ${f} ${t} ${f} ${t+v} V ${r-v} Q ${f} ${r} ${f+y} ${r} H ${d}`,x1:p,y1:t,x2:d,y2:r}}function Cs(e,o,n){let t=document.createElementNS(st,"circle");return t.dataset.kind=e,t.setAttribute("cx",o),t.setAttribute("cy",n),t.setAttribute("r","2.25"),t}function da(e,o,n){if(!o.length)return;let t=_("section",void 0,"assessment-connections");t.append(_("h3","Connections"));for(let r of o){let s=te("",()=>n(r),"assessment-link");s.dataset.kind=_s[r.kind],s.append(_("span",r.kind,"assessment-link-kind"),_("span",r.from.split("/").pop()+" \u2192 "+r.to.split("/").pop(),"assessment-endpoints")),s.setAttribute("aria-label",r.kind+" \xB7 "+s.lastChild.textContent),t.append(s)}e.append(t)}function Rs(e,o,n,t,r,s,i,a,l){if(Mo?.disconnect(),e.replaceChildren(),!o.nodes.size){let h=_("div",void 0,"assessment-empty"),g=_("div",void 0,"assessment-empty-intro"),I=_("div");I.append(_("h3","No subscriptions loaded"),_("p","Compare two sample subscriptions or open an Azure-Mapper project.")),g.append(Is({kind:"subscription"}),I);let $=_("div",void 0,"assessment-empty-actions");$.append(te("Explore assessment demo",()=>document.getElementById("loadDemo").click(),"assessment-action primary"),te("Load project",()=>document.getElementById("loadProjectBtn").click(),"assessment-action")),h.append(g,$),e.append(h),o.unknown.length&&e.append(_("p","Unresolved ownership \xB7 "+o.unknown.join(", ")));return}let u=_("div",void 0,"assessment-canvas"),p=new Map,d=new Map;for(let h of o.nodes.values())d.has(h.parent)||d.set(h.parent,[]),d.get(h.parent).push(h);let c=new Map;for(let[h,g]of n){let I=o.nodes.get(h)?.parent;for(;I;)c.set(I,(c.get(I)||0)+g),I=o.nodes.get(I)?.parent}let f=document.createElementNS(st,"svg");f.setAttribute("aria-hidden","true"),f.classList.add("assessment-wires"),u.append(f);function y(h,g){let I=_("section",void 0,"assessment-box "+h.kind),$=_("div",void 0,"assessment-head"),P=d.get(h.key)||[],T=a.has(h.key),w=n.get(h.key);if(P.length){let Z=te(T?"\u25B8":"\u25BE",()=>{T?a.delete(h.key):a.add(h.key),m(),p.get(h.key).querySelector(".assessment-fold").focus({preventScroll:!0})},"assessment-fold");Z.setAttribute("aria-label",(T?"Expand ":"Collapse ")+h.name),Z.setAttribute("aria-expanded",String(!T)),$.append(Z)}let L=_("div",void 0,"assessment-identity"),G=h.record?.type,F=typeof G=="string"&&G?G.split("/").pop().replace(/([a-z])([A-Z])/g,"$1 $2"):ua[h.kind];L.append(Is(h),_("span",F,"assessment-type"),te(h.name,()=>s(h),"assessment-object"));let z=h.kind==="subscription"?h.id.split("/")[2]:h.kind==="principal"?h.id:"";if(z&&h.name!==z&&L.append(_("code",z,"assessment-guid")),$.prepend(L),w&&$.append(te(w+" failed",()=>s(h,!0),"assessment-failed")),T&&c.has(h.key)&&$.append(te(c.get(h.key)+" contained failures",()=>s(h),"assessment-failed")),(h.key===t||h.key===l)&&$.append(_("span",h.key===t?"Pinned":"Peer","assessment-pin")),I.dataset.selected=String(h.key===t),I.dataset.affected=String(r.has(h.key)),I.append($),g.append(I),p.set(h.key,$),T)P.length&&I.append(_("small",P.length+" contained objects"));else for(let Z of P)y(Z,I)}function v(h,g){let I=o.nodes.get(ve(h,g));for(;I&&!p.has(I.key);)I=o.nodes.get(I.parent);return I&&p.get(I.key)}function b(){f.replaceChildren();let h=u.getBoundingClientRect();for(let g of o.links){let I=v(g.zone,g.from),$=v(g.zone,g.to);if(!I||!$||I===$)continue;let P=_s[g.kind],T=pa(I.getBoundingClientRect(),$.getBoundingClientRect(),h),w=document.createElementNS(st,"path");w.setAttribute("d",T.d),w.dataset.kind=P,f.append(w,Cs(P,T.x1,T.y1),Cs(P,T.x2,T.y2))}}function m(){p.clear(),u.replaceChildren(f);let h=_("div",void 0,"assessment-principals");for(let g of d.get("")||[])y(g,g.kind==="principal"?h:u);h.childElementCount&&u.append(h),requestAnimationFrame(b)}e.append(u),m(),Mo=new ResizeObserver(b),Mo.observe(u),o.unknown.length&&e.append(_("p","Unresolved ownership \xB7 "+o.unknown.join(", "))),da(e,o.links,i)}var Ne=e=>e==null||e===""?"Unknown":typeof e=="object"?JSON.stringify(e):String(e);function q(e,o,n){let t=_("dl",void 0,"assessment-field");t.append(_("dt",o),_("dd",Ne(n))),e.append(t)}function oe(e,o,n){if(!n)return q(e,o,"Unknown");let t=_("code",n),r=_("dl",void 0,"assessment-field assessment-id"),s=_("dt",o),i=_("dd"),a=te("Copy",async()=>{try{await navigator.clipboard.writeText(n)}catch{let l=document.createRange();l.selectNodeContents(t);let u=window.getSelection();u.removeAllRanges(),u.addRange(l)}},"assessment-copy");a.setAttribute("aria-label","Copy "+o),i.append(t,a),r.append(s,i),e.append(r)}function ke(e){let o=_("span",Ne(e),"assessment-verdict");return o.dataset.verdict=k(e),o}var fa={policy:"Azure Policy",defender:"Defender for Cloud",storage:"Storage",assignments:"Policy assignments",definitions:"Policy definitions",initiatives:"Policy initiatives",exemptions:"Exemptions",ancestry:"Management group ancestry"},ma={DisplayName:"Tenant",TenantId:"Tenant GUID",DomainName:"Domain",Tool:"Tool",ToolVersion:"Tool version",TimestampZulu:"Collected (UTC)",ReportUUID:"Report GUID",ProductSuite:"Product suite",ProductsAssessed:"Products assessed",BaselineVersion:"Baseline version"};function ga(e){let o=_("li"),n=_("div",void 0,"assessment-read-head"),t=e.status[0].toUpperCase()+e.status.slice(1);n.append(_("strong",fa[e.authority]||e.authority),ke(t));let r=_("time",e.readAt);r.dateTime=e.readAt;let s=_("small");return s.append(e.count+" record"+(e.count===1?"":"s")+" \xB7 ",r),o.append(n,s),k(e.scope)!==k(e.subscriptionScope)&&oe(o,"Read scope",e.scope),e.reason&&o.append(_("p",e.reason)),o}function As(e,o,n){e.append(_("h3","Collection coverage")),o.length||e.append(_("p","Unknown \xB7 no assessment capture imported."));let t=new Map;for(let r of o){let s=ve(ge(r.cloud,r.tenant),r.subscriptionScope);if(!t.has(s)){let i=_("section",void 0,"assessment-evidence-group"),a=_("header"),l=r.subscriptionScope.split("/")[2],u=n.nodes.get(s)?.name;a.append(_("h4",u&&k(u)!==k(l)?u:"Subscription")),oe(a,"Subscription GUID",l);let p=_("ul",void 0,"assessment-reads");i.append(a,p),e.append(i),t.set(s,p)}t.get(s).append(ga(r))}}function Ns(e,o){let n=_("section",void 0,"assessment-evidence-group assessment-report");n.append(_("h4","SCuBA report"));for(let[t,r]of Object.entries(ma)){let s=t==="TenantId"?e.metadata.TenantId||o:e.metadata[t];s!==void 0&&(t==="TenantId"||t==="ReportUUID"?oe(n,r,s):q(n,r,Array.isArray(s)?s.join(", "):s))}return n}var Se=e=>e?.split("/").pop()||"Unresolved target";function ha(e){let o=document.getElementById("assessmentTotals");if(o.replaceChildren(),!e.nodes.size)return;let n={subscription:0,group:0,resource:0};for(let t of e.nodes.values())Object.hasOwn(n,t.kind)&&n[t.kind]++;for(let[t,r]of[["subscription","subscription"],["group","group"],["resource","resource"]]){let s=_("span");s.append(_("b",String(n[t]))," "+r+(n[t]===1?"":"s")),o.append(s)}}function ks(e,o,n){let t,r,s,i,a="findings",l=!1,u="",p,d,c,f,y,v=new Set,b=()=>document.getElementById("assessmentView"),m=S=>ve(ge(S.cloud,S.tenant),S.target);function h(){t=r=s=i=null,l=!1,u="",a="findings",v.clear()}function g(S){let C=new Map;for(let D of p.nodes.values()){let N=k(D.id);C.has(N)||C.set(N,[]),C.get(N).push(D)}return S.map(D=>{let N=C.get(k(D.resourceId))||[],O=N.length===1?N[0]:null,[x,A]=O?JSON.parse(O.zone):["",""];return{authority:"mapper",control:D.control||D.id,verdict:"NonCompliant",target:O?.id||"",cloud:x,tenant:A,type:D.resourceType,expected:D.remediation,observed:D.observation||D.message,assignment:"",time:"",member:"",version:"",benchmark:D.framework,name:D.title}})}function I(){let S=o(),C=S.filter(O=>O.visible!==!1);if(f=e.all().filter(O=>O.format==="azure-assessment"),S.some(O=>O.merged)){let O=Do(C,[],[]),x=new Set([...O.nodes.values()].filter(A=>A.kind==="subscription").map(A=>k(A.id)));C.forEach(A=>x.add("/subscriptions/"+k(A.accountId))),f=f.filter(A=>x.has(k(A.scope))&&C.some(U=>!U.tenantId||k(U.tenantId)===k(A.tenantId)))}let D=Tt(f);c=D.coverage,p=Do(C,f,D.observations),d=C.some(O=>Object.keys(O.textareas||{}).length)?D.observations.concat(g(n())):D.observations,y=new Map;for(let O of d){let x=m(O);y.has(x)||y.set(x,[]),y.get(x).push(O)}t&&!d.some(O=>O.target===t.target&&O.tenant===t.tenant&&O.control===t.control)&&h()}function $(S){t=S,r=null,i=null,s=null,l=!1,a="investigate",Q(!0)}function P(S,C=!1){let D=rt(y.get(S.key)||[]).filter(N=>["noncompliant","unhealthy"].includes(k(N.verdict)));if(C&&!l&&D.length===1){$(D[0]);return}if(l&&t){if(S.key===m(t))return;let N=(y.get(S.key)||[]).filter(A=>A.authority===t.authority&&k(A.control)===k(t.control)&&A.member===t.member);if(N.length>1){s=S,a="chooseEvaluation",Q(!0);return}let[O,x]=JSON.parse(S.zone);r=N[0]||{target:S.id,cloud:O,tenant:x,authority:"Unknown",control:"",verdict:"Unevaluated",type:S.record?.type,time:""},l=!1,s=null,a="investigate"}else s=S,i=null,a="object";Q(!0)}function T(S,C){let D=Ot(C,f);q(S,"Authority and verdict",C.authority+" \xB7 "+C.verdict),oe(S,"Resource or scope ID",C.target),oe(S,"Control",C.control),oe(S,"Assignment ID",C.assignment),C.recordId&&oe(S,"Assessment ID",C.recordId),C.member&&q(S,"Initiative member",C.member),q(S,"Version",C.version),q(S,"Expected condition or effect",D.expected||C.expected),q(S,"Recorded observation",C.details||C.observed),q(S,C.timeKind||"Evaluation time",C.time),q(S,"Scope evidence collected",D.assignmentTime),q(S,"Assignment scope",D.scope),q(S,"Excluded scope",D.exclusion||"No recorded exclusion"),q(S,"Scope trail",D.trail),D.selectors.length&&q(S,"Resource selectors",D.selectors),C.benchmark&&q(S,"Benchmark or mapping",C.benchmark);for(let N of Po(C,f))q(S,"Public network access \xB7 "+N.time,N.value);q(S,"Source coverage",J(C)),q(S,"Later verification",Ss(C,d,f).message)}function w(S){let C=vs(t,r,f);S.append(_("h4",C.explanation,"assessment-explanation"));let D=_("table",void 0,"comp-table assessment-compare"),N=_("tr");for(let A of["Evidence",Se(t.target),Se(r.target)])N.append(_("th",A));D.createTHead().append(N);let O=D.createTBody(),x=[["Verdict",t.verdict,r.verdict],["Public network access",C.left.setting,C.right.setting],["Private endpoints",C.left.endpoints,C.right.endpoints],["Assignment scope",C.left.scope,C.right.scope],["Expected",C.left.expected||t.expected,C.right.expected||r.expected],["Evaluation detail",t.details||t.observed,r.details||r.observed],["Authority",t.authority,r.authority],["Evaluated",t.time,r.time],["Setting observed",C.left.settingTime,C.right.settingTime],["Target ID",t.target,r.target],["Assignment ID",t.assignment,r.assignment],["Source coverage",J(t),J(r)]];for(let[A,U,Y]of x){let fe=_("tr"),Ce=_("th",A);Ce.scope="row",fe.append(Ce);for(let E of[U,Y]){let j=_("td");j.append(A==="Verdict"?ke(E):Ne(E)),fe.append(j)}O.append(fe)}S.append(D),C.waiver&&(oe(S,"Deciding exemption ID",C.waiver.id),q(S,"Expires",C.waiver.properties?.expiresOn))}function L(S){if(S.append(_("h3","Pinned \xB7 "+Se(t.target))),t.target){let C=bs(t,d),D=_("section",void 0,"assessment-peers");D.append(_("h4","Suggested peers")),C.length||D.append(_("p","No same-type peer with this recorded assignment and control."));for(let N of C){let O=te("",()=>{r=N,l=!1,Q(!0)},"assessment-peer");O.setAttribute("aria-label",Se(N.target)+" \xB7 "+N.verdict),O.append(_("strong",Se(N.target)),ke(N.verdict),_("small","Same type and assignment \xB7 "+N.target)),D.append(O)}D.append(te(l?"Cancel map selection":"Choose peer on map",()=>{l=!l,Q(!0)},"assessment-action")),l&&D.append(_("p","Select a resource on the map. The originating finding stays pinned.")),S.append(D)}r?w(S):T(S,t)}function G(S,C){let D=Se(C.control),N=C.name||C.authority==="defender"&&C.expected||D,O=Se(C.target)+(C.time?" \xB7 "+C.time:""),x=te("",()=>$(C),"assessment-finding");x.setAttribute("aria-label",[N,C.verdict,O].join(" \xB7 ")),x.append(_("strong",N)),C.authority==="defender"&&N!==D&&x.append(_("code",D,"assessment-guid"));let A=_("span",void 0,"assessment-finding-meta");if(A.append(ke(C.verdict),_("small",Se(C.target))),C.time){let U=_("time",C.time);U.dateTime=C.time,A.append(U)}x.append(A),S.append(x)}function F(S){S.append(_("h3","Recorded controls")),d.length||S.append(_("p","No recorded evaluations. Inspect collection coverage for this project."));let C=new Map,D={policy:"Azure Policy",defender:"Defender for Cloud",mapper:"Azure-Mapper"};for(let N of d){if(!C.has(N.authority)){let O=_("section",void 0,"assessment-source");O.append(_("h4",D[N.authority]||N.authority)),S.append(O),C.set(N.authority,O)}G(C.get(N.authority),N)}}function z(S){S.append(_("h3",s.name));let C=s.kind==="principal";oe(S,C?"Principal GUID":"ARM ID",s.id),!C&&(s.record?.principalId||s.record?.properties?.principalId)&&oe(S,"Principal GUID",s.record.principalId||s.record.properties.principalId),s.kind==="subscription"&&oe(S,"Subscription GUID",s.id.split("/")[2]);let D=y.get(s.key)||[];for(let N of D)G(S,N);if(D.length||S.append(_("p","No evaluation recorded at this scope.")),s.kind==="subscription"||s.kind==="group"){let N=k(s.id)+"/",O=d.filter(x=>m(x)!==s.key&&ge(x.cloud,x.tenant)===s.zone&&k(x.target).startsWith(N));O.length&&S.append(_("h4","Findings on contained objects")),O.forEach(x=>G(S,x))}}function Z(S){S.append(_("h3",i.kind)),oe(S,"From",i.from),oe(S,"To",i.to);for(let C of i.ids)oe(S,"Connection ID",C);for(let[C,D]of[["From",i.from],["To",i.to]])p.nodes.has(ve(i.zone,D))||q(S,C+" endpoint coverage","Referenced ID only \xB7 inventory unavailable");i.label&&q(S,"Recorded status or role",i.label),i.kind==="Private endpoint"&&q(S,"Service settings belong to",i.to),S.append(_("p","This is a configured relationship. Reachability and delivery require separate evidence."))}function J(S){let C=c.filter(D=>k(D.tenant)===k(S.tenant)&&k(D.cloud)===k(S.cloud)&&(k(S.target)===k(D.scope)||k(S.target).startsWith(k(D.scope)+"/")));return["policy","defender","storage"].map(D=>{let N=C.filter(O=>O.authority===D).sort((O,x)=>Date.parse(x.readAt)-Date.parse(O.readAt))[0];return D+" \xB7 "+(N?N.status+" \xB7 "+N.readAt:"Unknown")}).join(`
`)}function ie(S){let C=[...new Set([...f.map(N=>k(N.tenantId)),...o().map(N=>k(N.tenantId)).filter(Boolean)])],D=e.all().filter(N=>N.format==="scuba-results");for(let N of D)N.associatedTenant&&!C.includes(k(N.associatedTenant))&&C.push(k(N.associatedTenant));C.includes(u)||(u=C[0]||""),S.append(_("h3","Tenant review"));for(let N of C){let O=te(N,()=>{u=N,Q(!0)},"udash-acct-btn"+(N===u?" active":""));O.setAttribute("aria-pressed",String(N===u)),S.append(O)}for(let N of D){let O=k(N.associatedTenant||(C.includes(k(N.tenantId))?N.tenantId:""));if(!(O&&O!==u)){if(!O){let x=_("input");x.placeholder="Tenant GUID",x.setAttribute("aria-label","Tenant GUID"),x.value=u,S.append(_("p","Unassociated report \xB7 "+Ne(N.metadata.ReportUUID)),x,te("Associate report",()=>{try{e.associate(N,x.value.trim()),u=k(x.value),Q(!0)}catch(A){x.setCustomValidity(A.message),x.reportValidity()}}));continue}S.append(Ns(N,O));for(let x of N.rows){let A=_("details"),U=_("summary",x.product+" \xB7 "+x["Control ID"]+" \xB7 ");U.append(ke(x.Result)),A.append(U);for(let[Y,fe]of Object.entries(x))q(A,Y,fe);S.append(A)}}}D.length||S.append(_("p","No SCuBA report imported."))}function K(S){if(a==="coverage")As(S,c,p);else if(a==="reports")ie(S);else if(a==="edge")Z(S);else if(a==="object")z(S);else if(a==="investigate"&&t)L(S);else if(a==="chooseEvaluation"){S.append(_("h3","Choose the peer evaluation"));for(let C of y.get(s.key)||[])C.authority===t.authority&&k(C.control)===k(t.control)&&C.member===t.member&&S.append(te(Ne(C.assignment)+" \xB7 "+Ne(C.time)+" \xB7 "+C.verdict,()=>{r=C,l=!1,a="investigate",Q(!0)}))}else F(S);t&&a!=="investigate"&&S.append(te("Return to pinned finding",()=>{a="investigate",Q(!0)}))}function de(){let S=_("nav",void 0,"udash-tabs assessment-nav");S.setAttribute("aria-label","Assessment evidence");let C=["coverage","reports"].includes(a)?a:"findings";for(let[D,N]of[["findings","Controls"],["coverage","Coverage"],["reports","Tenant review"]]){let O=te(N,()=>{a=D,Q(!0)},"udash-tab");D===C&&(O.classList.add("active"),O.setAttribute("aria-current","page")),S.append(O)}return S}function Q(S=!1){let C=b();C.hidden=!1,(!S||!p)&&I();let D=_("div",void 0,"assessment-workspace"),N=_("section",void 0,"assessment-map");N.setAttribute("aria-label","Subscription topology"),N.tabIndex=-1;let O=_("section",void 0,"assessment-inspector"),x=_("div",void 0,"assessment-panel");x.tabIndex=-1,K(x),O.append(de(),x),D.append(N,O),D.classList.toggle("comparing",!!r&&a==="investigate"),ha(p),C.replaceChildren(D);let A=new Map;rt(d).filter(Y=>["noncompliant","unhealthy"].includes(k(Y.verdict))).forEach(Y=>A.set(m(Y),(A.get(m(Y))||0)+1));let U=new Set(t?d.filter(Y=>Y.authority===t.authority&&k(Y.control)===k(t.control)&&Y.member===t.member&&k(Y.assignment)===k(t.assignment)&&Y.verdict===t.verdict).map(m):[]);Rs(N,p,A,t?m(t):"",U,P,Y=>{i=Y,a="edge",Q(!0)},v,r?m(r):""),S&&(l&&a==="investigate"?N:x).focus()}function he(S){I(),$(S.authority?S:g([S])[0])}return{render:Q,reset:h,openFinding:he}}var Es=`#!/usr/bin/env bash
# Azure Network Mapper - Data Export Script
# Usage: ./export-azure-data.sh [-s <subscription>] [-g <resource-group>] [-l|-r <location>] [-o <output>] [-a] [-P <subscriptions>]
#
# Exports Azure resource data as JSON files for import into the mapper.
# Supports: Commercial, GCC, GCC High, DoD cloud environments.
# Supports: Azure Lighthouse delegated access (--lighthouse flag).

set -euo pipefail

SUB=""
RG=""
LOC=""
CLOUD=""
TENANT=""
LIGHTHOUSE=false
ALL_LOCATIONS=false
PROFILES=""
OUTDIR_OVERRIDE=""
SKIP_GLOBAL=false
EXPORTED=0
EMPTY=0
SKIPPED=0
EXPORT_LOG="["

usage() {
  cat >&2 <<EOF
Usage: $0 [-s <subscription>] [-g <resource-group>] [-l|-r <location>] [-o <output>] [-a] [-P <subscriptions>]

Options:
  -s  Subscription name or ID (default: current subscription)
  -g  Resource group filter
  -l, -r  Location/region filter (case-insensitive; includes global evidence)
  -o  Output directory
  -a  Export each populated location to its own subfolder
  -P  Comma-separated subscription names or IDs
  -c  Cloud environment: commercial, gcc, gcc-high, dod
  -t  Tenant ID (for cross-tenant / Lighthouse access)
  --lighthouse  Enable Lighthouse delegated access mode
  --help, -h    Show this help
EOF
  exit 1
}

# Parse long options first, collect short options for getopts
ARGS=()
while [[ $# -gt 0 ]]; do
  case $1 in
    --lighthouse) LIGHTHOUSE=true; shift ;;
    --all-locations|-a) ALL_LOCATIONS=true; shift ;;
    --skip-global) SKIP_GLOBAL=true; shift ;;
    --subscriptions|-P)
      if [[ $# -lt 2 || "$2" == -* ]]; then echo "ERROR: subscriptions requires a value" >&2; exit 1; fi
      PROFILES="$2"; shift 2 ;;
    --cloud)
      if [[ $# -lt 2 || "$2" == -* ]]; then
        echo "ERROR: --cloud requires a value" >&2; exit 1
      fi
      CLOUD="$2"; shift 2 ;;
    --tenant)
      if [[ $# -lt 2 || "$2" == -* ]]; then
        echo "ERROR: --tenant requires a value" >&2; exit 1
      fi
      TENANT="$2"; shift 2 ;;
    --help) usage ;;
    *) ARGS+=("$1"); shift ;;
  esac
done

# Reset positional params (bash 3.2-safe: avoids unbound variable on empty array)
if (( \${#ARGS[@]} > 0 )); then
  set -- "\${ARGS[@]}"
else
  set --
fi

while getopts "s:g:l:r:o:c:t:h" opt; do
  case $opt in
    s) SUB="$OPTARG" ;;
    g) RG="$OPTARG" ;;
    l|r) LOC="$OPTARG" ;;
    o) OUTDIR_OVERRIDE="$OPTARG" ;;
    c) CLOUD="$OPTARG" ;;
    t) TENANT="$OPTARG" ;;
    h) usage ;;
    *) usage ;;
  esac
done

# --- Dependency checks ---

if ! command -v az &>/dev/null; then
  echo "ERROR: Azure CLI (az) not found. Install from https://aka.ms/install-az-cli" >&2
  exit 1
fi

if ! command -v python3 &>/dev/null; then
  echo "ERROR: python3 not found (required for JSON processing)." >&2
  exit 1
fi

# --- Cloud environment ---

if [ -n "$CLOUD" ]; then
  case "$CLOUD" in
    commercial|AzureCloud)
      az cloud set --name AzureCloud --only-show-errors
      echo "Cloud: Azure Commercial" ;;
    gcc)
      az cloud set --name AzureCloud --only-show-errors
      echo "Cloud: Azure GCC (Commercial endpoints, policy-restricted)" ;;
    gcc-high|AzureUSGovernment)
      az cloud set --name AzureUSGovernment --only-show-errors
      echo "Cloud: Azure GCC High" ;;
    dod)
      az cloud set --name AzureUSGovernment --only-show-errors
      echo "Cloud: Azure DoD" ;;
    *)
      echo "ERROR: Unknown cloud '$CLOUD'. Use: commercial, gcc, gcc-high, dod" >&2
      exit 1 ;;
  esac
fi

# --- Login / tenant verification ---

if [ -n "$TENANT" ]; then
  echo "Tenant: $TENANT"
  if [ "$LIGHTHOUSE" = true ]; then
    echo "Mode: Azure Lighthouse (delegated access)"
  fi
fi

if ! az account show --only-show-errors &>/dev/null; then
  echo "ERROR: Not logged in. Run 'az login' first." >&2
  if [ -n "$TENANT" ]; then
    echo "  For tenant access: az login --tenant $TENANT" >&2
  fi
  exit 1
fi

if [ -z "$SUB" ] && [ -z "$PROFILES" ]; then
  SUB=$(az account show --query id -o tsv --only-show-errors)
fi

# Sweeps reuse this same collector so region filtering and child-resource commands agree.
if [ -n "$PROFILES" ] || [ "$ALL_LOCATIONS" = true ]; then
  ROOT_OUT="\${OUTDIR_OVERRIDE:-azure-export-multi-$(date +%Y%m%d-%H%M%S)}"
  IFS=',' read -r -a SUB_LIST <<< "\${PROFILES:-$SUB}"
  for sub in "\${SUB_LIST[@]}"; do
    sub=$(printf '%s' "$sub" | xargs)
    sub_safe=$(printf '%s' "$sub" | tr ' /:' '---')
    sub_out="$ROOT_OUT/$sub_safe"
    if [ "$ALL_LOCATIONS" = true ]; then
      locations=$(az resource list --subscription "$sub" --query "[?location!='global'].location" -o tsv --only-show-errors | sort -u)
      first=true
      for loc in $locations; do
        child_args=(-s "$sub" -l "$loc" -o "$sub_out/$loc")
        [ -n "$RG" ] && child_args+=(-g "$RG")
        [ "$first" = false ] && child_args+=(--skip-global)
        bash "$0" "\${child_args[@]}"
        first=false
      done
      if [ "$first" = true ]; then bash "$0" -s "$sub" -o "$sub_out"; fi
    else
      child_args=(-s "$sub" -o "$sub_out")
      [ -n "$LOC" ] && child_args+=(-l "$LOC")
      [ -n "$RG" ] && child_args+=(-g "$RG")
      bash "$0" "\${child_args[@]}"
    fi
  done
  echo "Output directory: $ROOT_OUT"
  exit 0
fi

# --- Set subscription ---

echo "Setting subscription to: $SUB"
az account set --subscription "$SUB" --only-show-errors || {
  echo "ERROR: Could not set subscription '$SUB'" >&2
  echo "  Run 'az account list -o table' to see available subscriptions." >&2
  exit 1
}

# --- Output directory ---

TIMESTAMP=$(date +%Y%m%d-%H%M%S)
SUB_SAFE=$(echo "$SUB" | tr ' /:' '---')
OUTDIR="\${OUTDIR_OVERRIDE:-azure-export-\${SUB_SAFE}-\${TIMESTAMP}}"
ERRLOG="$OUTDIR/.export-errors.log"
mkdir -p "$OUTDIR"
echo "Output directory: $OUTDIR"

# --- Build common args ---
# COMMON: base flags for ALL commands (always non-empty, avoids bash 3.2 empty-array issue)
# COMMON_RG: base flags + resource group filter (for commands that support -g)
COMMON=(--subscription "$SUB" --only-show-errors)
COMMON_RG=("\${COMMON[@]}")
if [ -n "$RG" ]; then
  COMMON_RG+=(-g "$RG")
  echo "Resource Group filter: $RG"
fi
if [ -n "$LOC" ]; then
  echo "Location filter: $LOC"
fi

# --- Helper: log entry for export log ---

log_entry() {
  local entry
  entry=$(python3 -c '
import json, sys
args = sys.argv[1:]
entry = dict(zip(("label", "file", "status"), args[:3]))
for key, value in zip(("bytes", "items"), args[3:5]):
    if value.isdigit():
        entry[key] = int(value)
if len(args) > 5:
    entry["detail"] = args[5][:120]
print(json.dumps(entry))
' "$@")
  EXPORT_LOG="\${EXPORT_LOG}\${entry},"
}

# --- Helper: export az command output with error capture, empty detection, and location filter ---

run_cmd() {
  local desc="$1"
  local outfile="$2"
  shift 2
  printf "  %-40s" "$desc..."

  local tmpfile="$OUTDIR/.$outfile.tmp"
  local errfile="$OUTDIR/.$outfile.err"

  if "$@" > "$tmpfile" 2>"$errfile"; then
    # Apply location filter if specified (case-insensitive)
    if [ -n "$LOC" ] || [ "$SKIP_GLOBAL" = true ]; then
      python3 -c "
import json, sys
with open(sys.argv[1]) as f:
    data = json.load(f)
loc = sys.argv[2].lower()
include_global = sys.argv[4] != 'true'
if isinstance(data, list):
    data = [r for r in data if (include_global if str(r.get('location') or '').lower() in ('', 'global') else not loc or str(r.get('location')).lower() == loc)]
with open(sys.argv[3], 'w') as f:
    json.dump(data, f, indent=2)
" "$tmpfile" "$LOC" "$OUTDIR/$outfile" "$SKIP_GLOBAL" 2>/dev/null || mv "$tmpfile" "$OUTDIR/$outfile"
    else
      mv "$tmpfile" "$OUTDIR/$outfile"
    fi
    rm -f "$errfile"

    local count size
    count=$(python3 -c "
import json, sys
with open(sys.argv[1]) as f:
    d = json.load(f)
print(len(d) if isinstance(d, list) else 1)
" "$OUTDIR/$outfile" 2>/dev/null || echo "?")
    size=$(wc -c < "$OUTDIR/$outfile" | tr -d ' ')

    if [ "$count" = "0" ]; then
      echo "EMPTY (no resources)"
      EMPTY=$((EMPTY + 1))
      log_entry "$desc" "$outfile" "EMPTY"
    else
      echo "OK ($count items, \${size} bytes)"
      EXPORTED=$((EXPORTED + 1))
      log_entry "$desc" "$outfile" "OK" "$size" "$count"
    fi
  else
    local err_detail=""
    if [ -s "$errfile" ]; then
      err_detail=$(head -1 "$errfile")
      echo "--- $desc ($outfile) ---" >> "$ERRLOG"
      cat "$errfile" >> "$ERRLOG"
      echo "" >> "$ERRLOG"
    fi
    echo "SKIP\${err_detail:+ ($err_detail)}"
    echo "[]" > "$OUTDIR/$outfile"
    rm -f "$tmpfile" "$errfile"
    SKIPPED=$((SKIPPED + 1))
    log_entry "$desc" "$outfile" "SKIPPED" "" "" "$err_detail"
  fi
  rm -f "$tmpfile"
}

# --- Helper: merge JSON arrays (used by iteration loops) ---

merge_json() {
  python3 -c "
import json, sys
a = json.loads(sys.argv[1])
b = json.loads(sys.argv[2])
print(json.dumps(a + b))
" "$1" "$2"
}

# --- Helper: iterate-and-merge export (for per-VNet, per-zone, per-server resources) ---

iterate_export() {
  local desc="$1"
  local outfile="$2"
  local list_json="$3"
  shift 3
  # Remaining args: the az command template with __NAME__ and __RG__ placeholders

  printf "  %-40s" "$desc..."
  local merged="[]"
  local item_count=0

  while IFS=$'\\t' read -r iname irg; do
    [ -z "$iname" ] && continue
    irg="\${irg%$'\\r'}"
    # Replace complete placeholder arguments without reinterpreting names as shell code.
    local cmd_args=() arg
    for arg in "$@"; do
      case "$arg" in
        __NAME__) cmd_args+=("$iname") ;;
        __RG__) cmd_args+=("$irg") ;;
        *) cmd_args+=("$arg") ;;
      esac
    done
    local result
    result=$("\${cmd_args[@]}" 2>/dev/null || echo "[]")
    merged=$(merge_json "$merged" "$result" 2>/dev/null || echo "$merged")
    item_count=$((item_count + 1))
  done < <(echo "$list_json" | python3 -c "
import json, sys
data = json.load(sys.stdin)
for r in (data if isinstance(data, list) else []):
    name = r.get('name', '')
    rg = r.get('resourceGroup', '')
    if name and rg:
        print(f'{name}\\t{rg}')
" 2>/dev/null || true)

  echo "$merged" > "$OUTDIR/$outfile"
  local count
  count=$(python3 -c "import json,sys;d=json.loads(sys.argv[1]);print(len(d) if isinstance(d,list) else 0)" "$merged" 2>/dev/null || echo "0")

  if [ "$count" = "0" ]; then
    echo "EMPTY (0 items from $item_count parents)"
    EMPTY=$((EMPTY + 1))
    log_entry "$desc" "$outfile" "EMPTY"
  else
    local size
    size=$(wc -c < "$OUTDIR/$outfile" | tr -d ' ')
    echo "OK ($count items from $item_count parents, \${size} bytes)"
    EXPORTED=$((EXPORTED + 1))
    log_entry "$desc" "$outfile" "OK" "$size" "$count"
  fi
}

# --- Write export log ---

write_export_log() {
  # Remove trailing comma and close the array
  EXPORT_LOG="\${EXPORT_LOG%,}]"
  echo "$EXPORT_LOG" | python3 -m json.tool > "$OUTDIR/_export-log.json" 2>/dev/null \\
    || echo "$EXPORT_LOG" > "$OUTDIR/_export-log.json"
}

# ==========================================
# Export resources
# ==========================================

echo ""
echo "== Network ======================================"
run_cmd "Virtual Networks" "vnets.json" az network vnet list "\${COMMON_RG[@]}" -o json
run_cmd "NSGs" "nsgs.json" az network nsg list "\${COMMON_RG[@]}" -o json
run_cmd "Route Tables" "route-tables.json" az network route-table list "\${COMMON_RG[@]}" -o json
run_cmd "NICs" "nics.json" az network nic list "\${COMMON_RG[@]}" -o json
run_cmd "Public IPs" "public-ips.json" az network public-ip list "\${COMMON_RG[@]}" -o json
run_cmd "ASGs" "asgs.json" az network asg list "\${COMMON_RG[@]}" -o json
run_cmd "CDN Profiles" "cdn-profiles.json" az cdn profile list "\${COMMON_RG[@]}" -o json
run_cmd "Traffic Manager" "traffic-manager.json" az network traffic-manager profile list "\${COMMON_RG[@]}" -o json
run_cmd "Private Link Services" "private-link-services.json" az network private-link-service list "\${COMMON_RG[@]}" -o json
run_cmd "DDoS Protection Plans" "ddos-protection.json" az network ddos-protection list "\${COMMON_RG[@]}" -o json

# Subnets (per VNet \u2014 requires iterating)
VNET_JSON=$(cat "$OUTDIR/vnets.json" 2>/dev/null || echo "[]")
iterate_export "Subnets" "subnets.json" "$VNET_JSON" \\
  az network vnet subnet list --vnet-name __NAME__ -g __RG__ "\${COMMON[@]}" -o json

echo ""
echo "== Gateways ====================================="
run_cmd "NAT Gateways" "nat-gateways.json" az network nat gateway list "\${COMMON_RG[@]}" -o json
run_cmd "Private Endpoints" "private-endpoints.json" az network private-endpoint list "\${COMMON_RG[@]}" -o json
run_cmd "Azure Firewalls" "firewalls.json" az network firewall list "\${COMMON_RG[@]}" -o json
run_cmd "Bastions" "bastions.json" az network bastion list "\${COMMON_RG[@]}" -o json

echo ""
echo "== Compute ======================================"
run_cmd "VMs (with details)" "vms.json" az vm list --show-details "\${COMMON_RG[@]}" -o json
run_cmd "Function Apps" "function-apps.json" az functionapp list "\${COMMON_RG[@]}" -o json
run_cmd "Container Instances" "container-instances.json" az container list "\${COMMON_RG[@]}" -o json
run_cmd "AKS Clusters" "aks-clusters.json" az aks list "\${COMMON_RG[@]}" -o json
run_cmd "App Service Plans" "app-service-plans.json" az appservice plan list "\${COMMON_RG[@]}" -o json
run_cmd "Web Apps" "web-apps.json" az webapp list "\${COMMON_RG[@]}" -o json
run_cmd "Container Registries" "container-registries.json" az acr list "\${COMMON_RG[@]}" -o json
run_cmd "Batch Accounts" "batch-accounts.json" az batch account list "\${COMMON_RG[@]}" -o json
run_cmd "Virtual Desktop Host Pools" "virtual-desktop.json" az desktopvirtualization hostpool list "\${COMMON_RG[@]}" -o json

echo ""
echo "== Load Balancing ==============================="
run_cmd "App Gateways" "app-gateways.json" az network application-gateway list "\${COMMON_RG[@]}" -o json
run_cmd "Load Balancers" "load-balancers.json" az network lb list "\${COMMON_RG[@]}" -o json

echo ""
echo "== Connectivity ================================="

# VNet Peerings (per VNet)
iterate_export "VNet Peerings" "peerings.json" "$VNET_JSON" \\
  az network vnet peering list --vnet-name __NAME__ -g __RG__ "\${COMMON[@]}" -o json

run_cmd "VPN Connections" "vpn-connections.json" az network vpn-connection list "\${COMMON_RG[@]}" -o json
run_cmd "vWANs" "vwans.json" az network vwan list "\${COMMON_RG[@]}" -o json
run_cmd "Virtual Hubs" "vhubs.json" az network vhub list "\${COMMON_RG[@]}" -o json
run_cmd "VNet Gateways" "vnet-gateways.json" az network vnet-gateway list "\${COMMON_RG[@]}" -o json
run_cmd "Express Route Circuits" "express-routes.json" az network express-route list "\${COMMON_RG[@]}" -o json

echo ""
echo "== Storage ======================================"
run_cmd "Disks" "disks.json" az disk list "\${COMMON_RG[@]}" -o json
run_cmd "Snapshots" "snapshots.json" az snapshot list "\${COMMON_RG[@]}" -o json
run_cmd "Storage Accounts" "storage-accounts.json" az storage account list "\${COMMON_RG[@]}" -o json
run_cmd "NetApp Files Accounts" "netapp-accounts.json" az netappfiles account list "\${COMMON_RG[@]}" -o json

echo ""
echo "== DNS =========================================="
run_cmd "DNS Zones" "dns-zones.json" az network dns zone list "\${COMMON_RG[@]}" -o json
run_cmd "Private DNS Zones" "private-dns-zones.json" az network private-dns zone list "\${COMMON_RG[@]}" -o json

# DNS Record Sets (iterate public + private zones)
DNS_ZONE_JSON=$(cat "$OUTDIR/dns-zones.json" 2>/dev/null || echo "[]")
PDNS_ZONE_JSON=$(cat "$OUTDIR/private-dns-zones.json" 2>/dev/null || echo "[]")

printf "  %-40s" "DNS Record Sets..."
DNS_RECORDS="[]"
DNS_REC_PARENTS=0
# Public DNS zones
while IFS=$'\\t' read -r zname zrg; do
  [ -z "$zname" ] && continue
  result=$(az network dns record-set list --zone-name "$zname" -g "$zrg" "\${COMMON[@]}" -o json 2>/dev/null || echo "[]")
  DNS_RECORDS=$(merge_json "$DNS_RECORDS" "$result" 2>/dev/null || echo "$DNS_RECORDS")
  DNS_REC_PARENTS=$((DNS_REC_PARENTS + 1))
done < <(echo "$DNS_ZONE_JSON" | python3 -c "
import json, sys
for r in json.load(sys.stdin):
    print(f'{r.get(\\"name\\",\\"\\")}\\t{r.get(\\"resourceGroup\\",\\"\\")}')
" 2>/dev/null || true)
# Private DNS zones
while IFS=$'\\t' read -r zname zrg; do
  [ -z "$zname" ] && continue
  result=$(az network private-dns record-set list --zone-name "$zname" -g "$zrg" "\${COMMON[@]}" -o json 2>/dev/null || echo "[]")
  DNS_RECORDS=$(merge_json "$DNS_RECORDS" "$result" 2>/dev/null || echo "$DNS_RECORDS")
  DNS_REC_PARENTS=$((DNS_REC_PARENTS + 1))
done < <(echo "$PDNS_ZONE_JSON" | python3 -c "
import json, sys
for r in json.load(sys.stdin):
    print(f'{r.get(\\"name\\",\\"\\")}\\t{r.get(\\"resourceGroup\\",\\"\\")}')
" 2>/dev/null || true)
echo "$DNS_RECORDS" > "$OUTDIR/dns-records.json"
DNS_REC_COUNT=$(python3 -c "import json,sys;d=json.loads(sys.argv[1]);print(len(d) if isinstance(d,list) else 0)" "$DNS_RECORDS" 2>/dev/null || echo "0")
if [ "$DNS_REC_COUNT" = "0" ]; then
  echo "EMPTY (0 records from $DNS_REC_PARENTS zones)"
  EMPTY=$((EMPTY + 1))
  log_entry "DNS Record Sets" "dns-records.json" "EMPTY"
else
  DNS_REC_SIZE=$(wc -c < "$OUTDIR/dns-records.json" | tr -d ' ')
  echo "OK ($DNS_REC_COUNT records from $DNS_REC_PARENTS zones, \${DNS_REC_SIZE} bytes)"
  EXPORTED=$((EXPORTED + 1))
  log_entry "DNS Record Sets" "dns-records.json" "OK" "$DNS_REC_SIZE" "$DNS_REC_COUNT"
fi

# Private DNS Zone VNet Links (iterate private zones)
iterate_export "Private DNS Zone Links" "private-dns-links.json" "$PDNS_ZONE_JSON" \\
  az network private-dns link vnet list --zone-name __NAME__ -g __RG__ "\${COMMON[@]}" -o json

echo ""
echo "== Security & Edge =============================="
run_cmd "Front Doors" "front-doors.json" az network front-door list "\${COMMON_RG[@]}" -o json
run_cmd "WAF Policies" "waf-policies.json" az network application-gateway waf-policy list "\${COMMON_RG[@]}" -o json
run_cmd "Key Vaults" "key-vaults.json" az keyvault list "\${COMMON_RG[@]}" -o json

echo ""
echo "== Database ====================================="
run_cmd "SQL Servers" "sql-servers.json" az sql server list "\${COMMON_RG[@]}" -o json

# SQL Databases (per server)
SQL_SERVER_JSON=$(cat "$OUTDIR/sql-servers.json" 2>/dev/null || echo "[]")
iterate_export "SQL Databases" "sql-databases.json" "$SQL_SERVER_JSON" \\
  az sql db list -s __NAME__ -g __RG__ "\${COMMON[@]}" -o json

run_cmd "Redis Caches" "redis-caches.json" az redis list "\${COMMON_RG[@]}" -o json
run_cmd "Cosmos DB Accounts" "cosmos-accounts.json" az cosmosdb list "\${COMMON_RG[@]}" -o json
run_cmd "Synapse Workspaces" "synapse-workspaces.json" az synapse workspace list "\${COMMON_RG[@]}" -o json
run_cmd "MySQL Flexible Servers" "mysql-servers.json" az mysql flexible-server list "\${COMMON_RG[@]}" -o json
run_cmd "PostgreSQL Flexible Servers" "postgres-servers.json" az postgres flexible-server list "\${COMMON_RG[@]}" -o json

echo ""
echo "== Integration =================================="
run_cmd "Service Bus Namespaces" "service-bus.json" az servicebus namespace list "\${COMMON_RG[@]}" -o json
run_cmd "Event Hub Namespaces" "event-hubs.json" az eventhubs namespace list "\${COMMON_RG[@]}" -o json
run_cmd "API Management" "api-management.json" az apim list "\${COMMON_RG[@]}" -o json
run_cmd "Logic Apps" "logic-apps.json" az logic workflow list "\${COMMON_RG[@]}" -o json
run_cmd "SignalR Services" "signalr.json" az signalr list "\${COMMON_RG[@]}" -o json
run_cmd "Relay Namespaces" "relay-namespaces.json" az relay namespace list "\${COMMON_RG[@]}" -o json
run_cmd "Data Factories" "data-factories.json" az datafactory list "\${COMMON_RG[@]}" -o json
run_cmd "IoT Hubs" "iot-hubs.json" az iot hub list "\${COMMON_RG[@]}" -o json

echo ""
echo "== Observability ================================"
run_cmd "Application Insights" "app-insights.json" az monitor app-insights component list "\${COMMON_RG[@]}" -o json
run_cmd "Log Analytics Workspaces" "log-analytics.json" az monitor log-analytics workspace list "\${COMMON_RG[@]}" -o json
run_cmd "Monitor Action Groups" "action-groups.json" az monitor action-group list "\${COMMON_RG[@]}" -o json
run_cmd "Monitor Metric Alerts" "metric-alerts.json" az monitor metrics alert list "\${COMMON_RG[@]}" -o json
run_cmd "Automation Accounts" "automation-accounts.json" az automation account list "\${COMMON_RG[@]}" -o json

echo ""
echo "== Identity ====================================="
run_cmd "Role Assignments" "role-assignments.json" az role assignment list "\${COMMON[@]}" --all -o json
run_cmd "Role Definitions" "role-definitions.json" az role definition list "\${COMMON[@]}" -o json
run_cmd "Managed Identities" "managed-identities.json" az identity list "\${COMMON_RG[@]}" -o json
run_cmd "Policy Assignments" "policy-assignments.json" az policy assignment list -o json

echo ""
echo "== Azure Resources =============================="
run_cmd "Resource Groups" "resource-groups.json" az group list "\${COMMON[@]}" -o json
run_cmd "Network Watchers" "network-watchers.json" az network watcher list "\${COMMON[@]}" -o json
run_cmd "Azure Arc Machines" "arc-machines.json" az connectedmachine list "\${COMMON_RG[@]}" -o json
run_cmd "Recovery Services Vaults" "recovery-vaults.json" az backup vault list "\${COMMON_RG[@]}" -o json
run_cmd "Managed Applications" "managed-apps.json" az managedapp list "\${COMMON_RG[@]}" -o json
run_cmd "Azure Maps Accounts" "maps-accounts.json" az maps account list "\${COMMON_RG[@]}" -o json

echo ""
echo "== AI & Cognitive ==============================="
run_cmd "Cognitive Services" "cognitive-services.json" az cognitiveservices account list "\${COMMON_RG[@]}" -o json
run_cmd "ML Workspaces" "ml-workspaces.json" az ml workspace list "\${COMMON_RG[@]}" -o json
run_cmd "Purview Accounts" "purview-accounts.json" az purview account list "\${COMMON_RG[@]}" -o json

# ==========================================
# Collect assessment evidence separately so a denied source leaves inventory usable.
if [ "$SKIP_GLOBAL" = false ]; then
  # Embedded from collect-assessment.py by build.js so the download works on its own.
  if ! python3 - "$OUTDIR" "$SUB" <<'AZURE_ASSESSMENT_PY'
"""Read native Azure assessments for one subscription using the signed-in Azure CLI."""
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from urllib.parse import urlsplit


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def az(*args):
    launcher = ["az"]
    if os.name == "nt":
        cli_path = shutil.which("az")
        if not cli_path:
            raise RuntimeError("Azure CLI is unavailable")
        runtime = os.path.join(os.path.dirname(cli_path), "..", "python.exe")
        if not os.path.isfile(runtime):
            raise RuntimeError("Azure CLI Python runtime unavailable")
        launcher = [runtime, "-Im", "azure.cli"]
    command = [*launcher, *args, "--only-show-errors", "--output", "json"]
    for attempt in range(3):
        result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=120)
        if result.returncode == 0:
            return json.loads(result.stdout)
        detail = result.stderr.lower()
        if re.search(r"forbidden|authorizationfailed|unauthorized|accessdenied|\\b40[13]\\b", detail):
            raise RuntimeError("403 denied")
        if not re.search(r"throttl|too many requests|\\b(429|50[0234])\\b", detail):
            raise RuntimeError("Azure CLI request failed")
        if attempt < 2:
            time.sleep(2 ** attempt)
    raise RuntimeError("Transient request failed after three attempts")


def trusted(endpoint, url):
    home, target = urlsplit(endpoint), urlsplit(url)
    return target.scheme == "https" and home.netloc == target.netloc and not target.username and not target.fragment


def read_pages(request, endpoint, scope, source, path, method="GET", body=None, single=False):
    read = {"source": source, "scope": scope, "status": "complete", "records": [], "time": now()}
    url, visited = endpoint + path, set()
    try:
        while url:
            same_query = urlsplit(url).path.casefold() == urlsplit(endpoint + path).path.casefold()
            if not trusted(endpoint, url) or url in visited or (method == "POST" and not same_query):
                raise RuntimeError("Invalid continuation link")
            page = request(method, url, body)
            rows = [page] if single else page.get("value", page.get("data"))
            if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
                raise ValueError("Invalid Azure response")
            read["records"].extend(rows)
            visited.add(url)
            url = None if single else page.get("@odata.nextLink") or page.get("nextLink")
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError, TypeError, AttributeError) as error:
        read["status"] = "partial" if visited else ("denied" if "403" in str(error) else "unavailable")
        read["reason"] = str(error) if isinstance(error, RuntimeError) else type(error).__name__
    read["time"] = now()
    return read


def collect(subscription):
    selection = ["--subscription", subscription] if subscription else []
    account = az("account", "show", *selection)
    sub = str(uuid.UUID(account["id"]))
    tenant = str(uuid.UUID(account["tenantId"]))
    cloud = az("cloud", "show", "--name", account["environmentName"])
    endpoint = cloud["endpoints"]["resourceManager"].rstrip("/")
    if not trusted(endpoint, endpoint):
        raise ValueError("Invalid Resource Manager endpoint")
    scope = "/subscriptions/" + sub
    def request(method, url, body):
        args = ["rest", "--subscription", sub, "--method", method, "--url", url,
                "--resource", cloud["endpoints"].get("activeDirectoryResourceId") or endpoint]
        if body is not None:
            args.extend(["--body", json.dumps(body)])
        return az(*args)
    def fetch(source, path, method="GET", body=None):
        return read_pages(request, endpoint, scope, source, path, method, body)
    policy = fetch("policy", scope + "/providers/Microsoft.PolicyInsights/policyStates/latest/queryResults?api-version=2024-10-01&$expand=PolicyEvaluationDetails", "POST")
    reads = [policy, fetch("defender", scope + "/providers/Microsoft.Security/assessments?api-version=2020-01-01"),
             fetch("storage", scope + "/providers/Microsoft.Storage/storageAccounts?api-version=2023-05-01"),
             fetch("exemptions", scope + "/providers/Microsoft.Authorization/policyExemptions?api-version=2022-07-01-preview")]
    ancestry = {"subscriptions": [sub], "query": "ResourceContainers | where type =~ 'microsoft.resources/subscriptions' | project id, ancestors=properties.managementGroupAncestorsChain"}
    reads.append(fetch("ancestry", "/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01", "POST", ancestry))
    storage = next(read for read in reads if read["source"] == "storage")
    for account_row in storage["records"]:
        resource = account_row.get("id", "")
        if not isinstance(resource, str) or not re.fullmatch(re.escape(scope)+r"/resourceGroups/[^/?#]+/providers/Microsoft.Storage/storageAccounts/[a-z0-9]+",resource,re.I):
            continue
        if "privateEndpointConnections" not in (account_row.get("properties") or {}):
            reads.append(read_pages(request, endpoint, resource, "storage", resource+"?api-version=2023-05-01", single=True))
    reads.extend(read_references(policy, request, endpoint))
    return {"format": "azure-assessment", "version": 1, "id": str(uuid.uuid4()), "capturedAt": now(),
            "tenantId": tenant, "cloud": cloud["name"], "scope": scope, "reads": reads}


def read_references(policy, request, endpoint):
    refs = {}
    fields = [("policyAssignmentId", "assignments", "policyAssignments", "2023-04-01"),
              ("policyDefinitionId", "definitions", "policyDefinitions", "2023-04-01"),
              ("policySetDefinitionId", "initiatives", "policySetDefinitions", "2023-04-01"),
              ("policyExemptionIds", "exemptions", "policyExemptions", "2022-07-01-preview")]
    for row in policy["records"]:
        for field, source, kind, version in fields:
            ids = row.get(field) or []
            for arm_id in ([ids] if isinstance(ids, str) else ids):
                if isinstance(arm_id, str) and re.fullmatch(r"/[\\w./() -]*providers/Microsoft.Authorization/"+kind+r"/[\\w.() -]+", arm_id, re.I):
                    refs[arm_id.lower()] = (source, arm_id, version)
    return [read_pages(request, endpoint, rid, src, rid+"?api-version="+ver, single=True) for src, rid, ver in refs.values()]


def main(directory, subscription=""):
    output = collect(subscription)
    os.makedirs(directory, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf8", dir=directory, delete=False) as handle:
        temporary = handle.name
        try:
            json.dump(output, handle, separators=(",", ":"))
            handle.close()
            os.replace(temporary, os.path.join(directory, "assessment-evidence.json"))
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)


if __name__ == "__main__":
    main(*sys.argv[1:])
AZURE_ASSESSMENT_PY
  then echo "Assessment evidence unavailable" >&2; fi
fi
# Export log + Summary
# ==========================================

write_export_log

echo ""
echo "================================================="
TOTAL=$((EXPORTED + EMPTY + SKIPPED))
echo "  Export complete: $OUTDIR"
echo "  Total: $TOTAL resource types"
echo "    OK:      $EXPORTED (with data)"
echo "    Empty:   $EMPTY (no resources found)"
if [ "$SKIPPED" -gt 0 ]; then
  echo "    Skipped: $SKIPPED (see $ERRLOG)"
fi
echo ""
echo "Files:"
for f in "$OUTDIR"/*.json; do
  [ -f "$f" ] || continue
  fname=$(basename "$f")
  [ "$fname" = "_export-log.json" ] && continue
  size=$(wc -c < "$f" | tr -d ' ')
  echo "  $fname (\${size} bytes)"
done
echo ""
echo "  Export log: $OUTDIR/_export-log.json"
echo ""
echo "To load: Use 'Upload JSON Files' in Azure Network Mapper"
echo "         and select all files from $OUTDIR/"
echo "================================================="
`;var $s=`#Requires -Version 7.0
<#
.SYNOPSIS
    Azure Network Mapper \u2014 Data Export Script (PowerShell)
.DESCRIPTION
    Exports Azure resource data as JSON files for import into the mapper.
    Supports parallel execution, retry on throttling, and all cloud environments.
    Outputs individual JSON files into a timestamped directory.
.PARAMETER Subscription
    Azure subscription name or ID (default: current subscription)
.PARAMETER ResourceGroup
    Filter exports to a single resource group
.PARAMETER Location
    Filter results by Azure region/location (case-insensitive)
.PARAMETER Cloud
    Cloud environment: commercial, gcc, gcc-high, dod
.PARAMETER TenantId
    Tenant ID for cross-tenant / Lighthouse access
.PARAMETER OutputDir
    Output directory (optional, creates timestamped dir)
.PARAMETER Lighthouse
    Enable Azure Lighthouse delegated access mode
.PARAMETER MaxParallel
    Maximum parallel az CLI calls (default: 8)
.PARAMETER AllLocations
    Export each populated location to its own subfolder
.PARAMETER Subscriptions
    Export multiple subscription names or IDs
.EXAMPLE
    ./export-azure-data.ps1 -Subscription "My Sub"
    ./export-azure-data.ps1 -s "sub-id" -g "my-rg" -l eastus
    ./export-azure-data.ps1 -s "sub-id" -Cloud gcc-high -MaxParallel 12
    ./export-azure-data.ps1 -s "sub-id" -TenantId "tenant-guid" -Lighthouse
#>
[CmdletBinding()]
param(
    [Alias("s")][string]$Subscription,
    [Alias("g")][string]$ResourceGroup,
    [Alias("l", "r")][string]$Location,
    [Alias("c")][string]$Cloud,
    [Alias("t")][string]$TenantId,
    [Alias("o")][string]$OutputDir,
    [switch]$Lighthouse,
    [switch]$AllLocations,
    [string[]]$Subscriptions,
    [switch]$SkipGlobal,
    [int]$MaxParallel = 8
)

$ErrorActionPreference = "Stop"
$totalTimer = [Diagnostics.Stopwatch]::StartNew()

# \u2500\u2500\u2500 Validation \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
    Write-Error "Azure CLI (az) not found. Install from https://aka.ms/install-az-cli"
    exit 1
}

if ($Cloud) {
    switch ($Cloud) {
        { $_ -in "commercial", "AzureCloud" } {
            az cloud set --name AzureCloud --only-show-errors 2>$null
            Write-Host "  Cloud: Azure Commercial"
        }
        "gcc" {
            az cloud set --name AzureCloud --only-show-errors 2>$null
            Write-Host "  Cloud: Azure GCC (Commercial endpoints, policy-restricted)"
        }
        { $_ -in "gcc-high", "AzureUSGovernment" } {
            az cloud set --name AzureUSGovernment --only-show-errors 2>$null
            Write-Host "  Cloud: Azure GCC High"
        }
        "dod" {
            az cloud set --name AzureUSGovernment --only-show-errors 2>$null
            Write-Host "  Cloud: Azure DoD"
        }
        default {
            Write-Error "Unknown cloud '$Cloud'. Use: commercial, gcc, gcc-high, dod"
            exit 1
        }
    }
}

if ($TenantId) {
    Write-Host "  Tenant: $TenantId"
    if ($Lighthouse) { Write-Host "  Mode: Azure Lighthouse (delegated access)" }
}

$loginCheck = az account show --only-show-errors 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Error "Not logged in. Run 'az login' first.$(if ($TenantId) { " For tenant access: az login --tenant $TenantId" })"
    exit 1
}

if (-not $Subscription -and -not $Subscriptions) {
    $Subscription = (az account show --query id -o tsv --only-show-errors | Out-String).Trim()
}
if ($Subscriptions -or $AllLocations) {
    if (-not $OutputDir) { $OutputDir = "./azure-export-multi-$(Get-Date -Format 'yyyyMMdd-HHmmss')" }
    $subList = if ($Subscriptions) { @($Subscriptions | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @($Subscription) }
    foreach ($sub in $subList) {
        $subOut = Join-Path $OutputDir ($sub -replace '[^\\w\\-\\.]', '-')
        $child = @{ Subscription=$sub; OutputDir=$subOut; MaxParallel=$MaxParallel }
        if ($ResourceGroup) { $child.ResourceGroup=$ResourceGroup }
        if ($AllLocations) {
            $locations = @(az resource list --subscription $sub --query "[?location!='global'].location" -o tsv --only-show-errors | Where-Object { $_ } | Sort-Object -Unique)
            $first = $true
            foreach ($loc in $locations) {
                $child.Location=$loc
                $child.OutputDir=Join-Path $subOut $loc
                $child.SkipGlobal=-not $first
                & $PSCommandPath @child
                $first=$false
            }
            if ($first) { & $PSCommandPath @child }
        } else {
            if ($Location) { $child.Location=$Location }
            & $PSCommandPath @child
        }
    }
    return
}

Write-Host "  Setting subscription to: $Subscription"
az account set --subscription $Subscription --only-show-errors 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Error "Could not set subscription '$Subscription'. Run 'az account list -o table' to see available subscriptions."
    exit 1
}

# \u2500\u2500\u2500 Output directory \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

if (-not $OutputDir) {
    $ts = Get-Date -Format "yyyyMMdd-HHmmss"
    $subSafe = $Subscription -replace '[^\\w\\-\\.]', '-'
    $OutputDir = "./azure-export-\${subSafe}-\${ts}"
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

# \u2500\u2500\u2500 Common flags \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

$commonFlags = @("--subscription", $Subscription, "--only-show-errors")
$commonRgFlags = @("--subscription", $Subscription, "--only-show-errors")
if ($ResourceGroup) {
    $commonRgFlags += @("-g", $ResourceGroup)
}

# \u2500\u2500\u2500 Banner \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

Write-Host ""
Write-Host "  \u2554\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2557" -ForegroundColor Cyan
Write-Host "  \u2551     Azure Network Mapper \u2014 Data Export (PS)         \u2551" -ForegroundColor Cyan
Write-Host "  \u255A\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u255D" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Subscription : $Subscription"
if ($ResourceGroup) { Write-Host "  Resource Group: $ResourceGroup" }
if ($Location)      { Write-Host "  Location      : $Location" }
Write-Host "  Parallel     : $MaxParallel concurrent calls"
Write-Host "  Output       : $OutputDir"
Write-Host ""

# \u2500\u2500\u2500 Retry helper \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

function Invoke-AzWithRetry {
    param([string[]]$Cmd, [int]$MaxRetry = 3)
    for ($i = 0; $i -lt $MaxRetry; $i++) {
        $result = & az @Cmd 2>&1
        if ($LASTEXITCODE -eq 0) { return $result }
        $errStr = $result | Out-String
        if ($errStr -match '429|Too Many Requests|throttl') {
            $wait = [Math]::Pow(2, $i + 1)
            Start-Sleep -Seconds $wait
            continue
        }
        return $result
    }
    return $result
}

# \u2500\u2500\u2500 Export definitions (simple list commands) \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
# Each: Label, File, Cmd (array of az CLI args), UseRg (bool)

$exports = @(
    # == Network ==
    @{ Label="Virtual Networks";         File="vnets.json";                Cmd=@("network","vnet","list");                              UseRg=$true  },
    @{ Label="NSGs";                     File="nsgs.json";                 Cmd=@("network","nsg","list");                               UseRg=$true  },
    @{ Label="Route Tables";             File="route-tables.json";         Cmd=@("network","route-table","list");                       UseRg=$true  },
    @{ Label="NICs";                     File="nics.json";                 Cmd=@("network","nic","list");                               UseRg=$true  },
    @{ Label="Public IPs";               File="public-ips.json";           Cmd=@("network","public-ip","list");                         UseRg=$true  },
    @{ Label="ASGs";                     File="asgs.json";                 Cmd=@("network","asg","list");                               UseRg=$true  },
    @{ Label="CDN Profiles";             File="cdn-profiles.json";         Cmd=@("cdn","profile","list");                               UseRg=$true  },
    @{ Label="Traffic Manager";          File="traffic-manager.json";      Cmd=@("network","traffic-manager","profile","list");          UseRg=$true  },
    @{ Label="Private Link Services";    File="private-link-services.json";Cmd=@("network","private-link-service","list");              UseRg=$true  },
    @{ Label="DDoS Protection Plans";    File="ddos-protection.json";      Cmd=@("network","ddos-protection","list");                   UseRg=$true  },
    # == Gateways ==
    @{ Label="NAT Gateways";             File="nat-gateways.json";         Cmd=@("network","nat","gateway","list");                     UseRg=$true  },
    @{ Label="Private Endpoints";        File="private-endpoints.json";    Cmd=@("network","private-endpoint","list");                  UseRg=$true  },
    @{ Label="Azure Firewalls";          File="firewalls.json";            Cmd=@("network","firewall","list");                          UseRg=$true  },
    @{ Label="Bastions";                 File="bastions.json";             Cmd=@("network","bastion","list");                           UseRg=$true  },
    # == Compute ==
    @{ Label="VMs";                      File="vms.json";                  Cmd=@("vm","list","--show-details");                         UseRg=$true  },
    @{ Label="Function Apps";            File="function-apps.json";        Cmd=@("functionapp","list");                                 UseRg=$true  },
    @{ Label="Container Instances";      File="container-instances.json";  Cmd=@("container","list");                                   UseRg=$true  },
    @{ Label="AKS Clusters";             File="aks-clusters.json";         Cmd=@("aks","list");                                         UseRg=$true  },
    @{ Label="App Service Plans";        File="app-service-plans.json";    Cmd=@("appservice","plan","list");                           UseRg=$true  },
    @{ Label="Web Apps";                 File="web-apps.json";             Cmd=@("webapp","list");                                      UseRg=$true  },
    @{ Label="Container Registries";     File="container-registries.json"; Cmd=@("acr","list");                                         UseRg=$true  },
    @{ Label="Batch Accounts";           File="batch-accounts.json";       Cmd=@("batch","account","list");                             UseRg=$true  },
    @{ Label="Virtual Desktop";          File="virtual-desktop.json";      Cmd=@("desktopvirtualization","hostpool","list");             UseRg=$true  },
    # == Load Balancing ==
    @{ Label="App Gateways";             File="app-gateways.json";         Cmd=@("network","application-gateway","list");               UseRg=$true  },
    @{ Label="Load Balancers";           File="load-balancers.json";       Cmd=@("network","lb","list");                                UseRg=$true  },
    # == Connectivity ==
    @{ Label="VPN Connections";          File="vpn-connections.json";      Cmd=@("resource","list","--resource-type","Microsoft.Network/connections"); UseRg=$true },
    @{ Label="vWANs";                    File="vwans.json";                Cmd=@("network","vwan","list");                              UseRg=$true  },
    @{ Label="Virtual Hubs";             File="vhubs.json";                Cmd=@("network","vhub","list");                              UseRg=$true  },
    @{ Label="VNet Gateways";            File="vnet-gateways.json";        Cmd=@("resource","list","--resource-type","Microsoft.Network/virtualNetworkGateways"); UseRg=$true },
    @{ Label="Express Route Circuits";   File="express-routes.json";       Cmd=@("network","express-route","list");                     UseRg=$true  },
    # == Storage ==
    @{ Label="Disks";                    File="disks.json";                Cmd=@("resource","list","--resource-type","Microsoft.Compute/disks"); UseRg=$true },
    @{ Label="Snapshots";                File="snapshots.json";            Cmd=@("snapshot","list");                                    UseRg=$true  },
    @{ Label="Storage Accounts";         File="storage-accounts.json";     Cmd=@("storage","account","list");                           UseRg=$true  },
    @{ Label="NetApp Files";             File="netapp-accounts.json";      Cmd=@("netappfiles","account","list");                       UseRg=$true  },
    # == DNS ==
    @{ Label="DNS Zones";                File="dns-zones.json";            Cmd=@("resource","list","--resource-type","Microsoft.Network/dnsZones"); UseRg=$true },
    @{ Label="Private DNS Zones";        File="private-dns-zones.json";    Cmd=@("resource","list","--resource-type","Microsoft.Network/privateDnsZones"); UseRg=$true },
    # == Security & Edge ==
    @{ Label="Front Doors";              File="front-doors.json";          Cmd=@("network","front-door","list");                        UseRg=$true  },
    @{ Label="WAF Policies";             File="waf-policies.json";         Cmd=@("network","application-gateway","waf-policy","list");  UseRg=$true  },
    @{ Label="Key Vaults";               File="key-vaults.json";           Cmd=@("keyvault","list");                                    UseRg=$true  },
    # == Database ==
    @{ Label="SQL Servers";              File="sql-servers.json";          Cmd=@("sql","server","list");                                UseRg=$true  },
    @{ Label="Redis Caches";             File="redis-caches.json";         Cmd=@("redis","list");                                       UseRg=$true  },
    @{ Label="Cosmos DB Accounts";       File="cosmos-accounts.json";      Cmd=@("cosmosdb","list");                                    UseRg=$true  },
    @{ Label="Synapse Workspaces";       File="synapse-workspaces.json";   Cmd=@("synapse","workspace","list");                         UseRg=$true  },
    @{ Label="MySQL Flexible Servers";   File="mysql-servers.json";        Cmd=@("mysql","flexible-server","list");                     UseRg=$true  },
    @{ Label="PostgreSQL Flexible Servers"; File="postgres-servers.json";  Cmd=@("postgres","flexible-server","list");                  UseRg=$true  },
    # == Integration ==
    @{ Label="Service Bus";              File="service-bus.json";          Cmd=@("servicebus","namespace","list");                      UseRg=$true  },
    @{ Label="Event Hubs";               File="event-hubs.json";           Cmd=@("eventhubs","namespace","list");                       UseRg=$true  },
    @{ Label="API Management";           File="api-management.json";       Cmd=@("apim","list");                                        UseRg=$true  },
    @{ Label="Logic Apps";               File="logic-apps.json";           Cmd=@("logic","workflow","list");                             UseRg=$true  },
    @{ Label="SignalR Services";         File="signalr.json";              Cmd=@("signalr","list");                                     UseRg=$true  },
    @{ Label="Relay Namespaces";         File="relay-namespaces.json";     Cmd=@("relay","namespace","list");                           UseRg=$true  },
    @{ Label="Data Factories";           File="data-factories.json";       Cmd=@("datafactory","list");                                 UseRg=$true  },
    @{ Label="IoT Hubs";                 File="iot-hubs.json";             Cmd=@("iot","hub","list");                                   UseRg=$true  },
    # == Observability ==
    @{ Label="Application Insights";     File="app-insights.json";         Cmd=@("resource","list","--resource-type","Microsoft.Insights/components"); UseRg=$true },
    @{ Label="Log Analytics Workspaces"; File="log-analytics.json";        Cmd=@("monitor","log-analytics","workspace","list");         UseRg=$true  },
    @{ Label="Monitor Action Groups";    File="action-groups.json";        Cmd=@("monitor","action-group","list");                      UseRg=$true  },
    @{ Label="Monitor Metric Alerts";    File="metric-alerts.json";        Cmd=@("monitor","metrics","alert","list");                   UseRg=$true  },
    @{ Label="Automation Accounts";      File="automation-accounts.json";  Cmd=@("automation","account","list");                        UseRg=$true  },
    # == AI & Cognitive ==
    @{ Label="Cognitive Services";       File="cognitive-services.json";   Cmd=@("cognitiveservices","account","list");                 UseRg=$true  },
    @{ Label="ML Workspaces";            File="ml-workspaces.json";        Cmd=@("ml","workspace","list");                              UseRg=$true  },
    @{ Label="Purview Accounts";         File="purview-accounts.json";     Cmd=@("purview","account","list");                           UseRg=$true  },
    # == Identity ==
    @{ Label="Role Assignments";         File="role-assignments.json";     Cmd=@("role","assignment","list","--all");                   UseRg=$false },
    @{ Label="Role Definitions";         File="role-definitions.json";     Cmd=@("role","definition","list");                           UseRg=$false },
    @{ Label="Managed Identities";       File="managed-identities.json";   Cmd=@("identity","list");                                   UseRg=$true  },
    @{ Label="Policy Assignments";       File="policy-assignments.json";   Cmd=@("policy","assignment","list");                         UseRg=$false },
    # == Infrastructure ==
    @{ Label="Resource Groups";          File="resource-groups.json";      Cmd=@("group","list");                                       UseRg=$false },
    @{ Label="Network Watchers";         File="network-watchers.json";     Cmd=@("network","watcher","list");                           UseRg=$false },
    @{ Label="Azure Arc Machines";       File="arc-machines.json";         Cmd=@("resource","list","--resource-type","Microsoft.HybridCompute/machines"); UseRg=$true },
    @{ Label="Recovery Services Vaults"; File="recovery-vaults.json";      Cmd=@("backup","vault","list");                              UseRg=$true  },
    @{ Label="Managed Applications";     File="managed-apps.json";         Cmd=@("managedapp","list");                                  UseRg=$true  },
    @{ Label="Azure Maps";               File="maps-accounts.json";        Cmd=@("maps","account","list");                              UseRg=$true  }
)

# \u2500\u2500\u2500 Parallel export runner \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

Write-Host "  Running $($exports.Count) exports (parallel x$MaxParallel)..." -ForegroundColor Cyan
Write-Host ""

$results = $exports | ForEach-Object -ThrottleLimit $MaxParallel -Parallel {
    $export    = $_
    $outDir    = $using:OutputDir
    $subFlags  = $using:commonFlags
    $rgFlags   = $using:commonRgFlags
    $locFilter = $using:Location
    $skipGlobal = $using:SkipGlobal
    $maxRetry  = 3

    $flags = if ($export.UseRg) { $rgFlags } else { $subFlags }
    $fullCmd = @($export.Cmd) + @($flags) + @("-o", "json")
    $filePath = Join-Path $outDir $export.File
    $sw = [Diagnostics.Stopwatch]::StartNew()

    # Retry loop for throttling
    $rawResult = $null
    $succeeded = $false
    for ($i = 0; $i -lt $maxRetry; $i++) {
        $rawResult = & az @fullCmd 2>&1
        if ($LASTEXITCODE -eq 0) { $succeeded = $true; break }
        $errStr = $rawResult | Out-String
        if ($errStr -match '429|Too Many Requests|throttl') {
            Start-Sleep -Seconds ([Math]::Pow(2, $i + 1))
            continue
        }
        break
    }
    $sw.Stop()
    $elapsed = "{0:N1}s" -f $sw.Elapsed.TotalSeconds

    # Robust success check: verify output looks like JSON, not just $LASTEXITCODE
    # ($LASTEXITCODE can be unreliable in -Parallel runspaces on PS 7.0-7.2)
    $jsonStr = ''
    if ($rawResult) {
        $jsonStr = (($rawResult | Where-Object { $_ -is [string] }) -join "\`n").Trim()
    }
    $looksLikeJson = $jsonStr -and ($jsonStr.StartsWith('[') -or $jsonStr.StartsWith('{'))

    if ($succeeded -and $looksLikeJson) {
        try {
            # Handle empty arrays without ConvertFrom-Json (avoids pipeline unrolling null)
            if ($jsonStr -eq '[]') {
                $items = @()
            } else {
                $parsed = $jsonStr | ConvertFrom-Json
                if ($null -eq $parsed) {
                    $items = @()
                } elseif ($parsed -is [System.Array]) {
                    $items = $parsed
                } else {
                    $items = @($parsed)
                }
            }

            # Apply location filter if specified
            if (($locFilter -or $skipGlobal) -and $items.Count -gt 0) {
                $items = @($items | Where-Object {
                    if (-not $_.location -or $_.location -ieq 'global') { -not $skipGlobal }
                    else { -not $locFilter -or $_.location -ieq $locFilter }
                })
            }

            if ($items.Count -eq 0) {
                "[]" | Out-File -FilePath $filePath -Encoding utf8
                @{ Label=$export.Label; File=$export.File; Status="EMPTY"; Items=0; Elapsed=$elapsed }
            } else {
                $items | ConvertTo-Json -Depth 20 -AsArray | Out-File -FilePath $filePath -Encoding utf8
                $size = (Get-Item $filePath).Length
                @{ Label=$export.Label; File=$export.File; Status="OK"; Items=$items.Count; Bytes=$size; Elapsed=$elapsed }
            }
        } catch {
            $rawResult | Out-File -FilePath $filePath -Encoding utf8
            $size = (Get-Item $filePath).Length
            @{ Label=$export.Label; File=$export.File; Status="OK"; Bytes=$size; Elapsed=$elapsed; Items="?" }
        }
    } elseif ($succeeded -and -not $looksLikeJson) {
        # Command "succeeded" but output isn't JSON \u2014 likely a stderr-only response
        "[]" | Out-File -FilePath $filePath -Encoding utf8
        $detail = if ($jsonStr) { $jsonStr.Substring(0, [Math]::Min($jsonStr.Length, 80)) } else { "no output" }
        @{ Label=$export.Label; File=$export.File; Status="SKIP"; Detail=$detail; Elapsed=$elapsed }
    } else {
        "[]" | Out-File -FilePath $filePath -Encoding utf8
        $errMsg = ($rawResult | Out-String).Trim()
        if ($errMsg.Length -gt 80) { $errMsg = $errMsg.Substring(0, 80) }
        @{ Label=$export.Label; File=$export.File; Status="SKIP"; Detail=$errMsg; Elapsed=$elapsed }
    }
}

# Print results sorted by status
$okCount = 0; $emptyCount = 0; $skipCount = 0
if (-not $results -or @($results).Count -eq 0) {
    Write-Host "  WARNING: No results returned from parallel export block!" -ForegroundColor Red
    Write-Host "  This may indicate a PowerShell version issue with ForEach-Object -Parallel." -ForegroundColor Red
    Write-Host "  PowerShell version: $($PSVersionTable.PSVersion)" -ForegroundColor Yellow
} else {
    foreach ($r in $results | Sort-Object { switch($_.Status){ "OK"{0} "EMPTY"{1} "SKIP"{2} } }, Label) {
        $color = switch ($r.Status) { "OK" { "Green" } "EMPTY" { "Yellow" } "SKIP" { "Red" } default { "Gray" } }
        $detail = switch ($r.Status) {
            "OK"    { "$($r.Items) items, $([Math]::Round($r.Bytes/1KB,1))KB" }
            "EMPTY" { "no resources" }
            "SKIP"  { $r.Detail }
        }
        $line = "  {0,-38} {1,-6} ({2})  {3}" -f $r.Label, $r.Status, $detail, $r.Elapsed
        Write-Host $line -ForegroundColor $color
        switch ($r.Status) { "OK" { $okCount++ } "EMPTY" { $emptyCount++ } "SKIP" { $skipCount++ } }
    }
}

# Diagnostic warning if everything was skipped or empty
if ($skipCount -gt 0 -and $okCount -eq 0) {
    Write-Host ""
    Write-Host "  WARNING: All exports were SKIPPED or EMPTY." -ForegroundColor Red
    Write-Host "  Possible causes:" -ForegroundColor Yellow
    Write-Host "    - az CLI auth expired (run: az login)" -ForegroundColor Yellow
    Write-Host "    - Wrong subscription (run: az account show)" -ForegroundColor Yellow
    Write-Host "    - Missing CLI extensions for some resource types" -ForegroundColor Yellow
    Write-Host "    - Permissions issue on the subscription" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  Quick test: az network vnet list --subscription '$Subscription' -o json" -ForegroundColor Yellow
}

# \u2500\u2500\u2500 Multi-step exports (sequential \u2014 depend on prior outputs) \u2500

Write-Host ""
Write-Host "  Multi-step exports:" -ForegroundColor Cyan

function Get-JsonArray([string]$FilePath) {
    if (-not (Test-Path $FilePath)) { return ,@() }
    $raw = (Get-Content $FilePath -Raw)
    if (-not $raw) { return ,@() }
    $trimmed = $raw.Trim()
    if (-not $trimmed -or $trimmed -eq '[]' -or $trimmed -eq 'null') { return ,@() }
    try {
        $parsed = $trimmed | ConvertFrom-Json
        if ($null -eq $parsed) { return ,@() }
        if ($parsed -is [System.Array]) { return ,$parsed }
        return ,@($parsed)
    } catch { return ,@() }
}

function Export-IteratedResource {
    param(
        [string]$Label,
        [string]$OutFile,
        [array]$Parents,
        [scriptblock]$CommandBuilder
    )
    Write-Host "    $Label..." -NoNewline
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $all = @()
    $parentCount = 0
    foreach ($parent in $Parents) {
        if ($null -eq $parent) { continue }
        $name = $parent.name
        $rg = $parent.resourceGroup
        if (-not $name -or -not $rg) { continue }
        $parentCount++
        try {
            $cmd = & $CommandBuilder $name $rg
            $result = Invoke-AzWithRetry -Cmd $cmd
            if ($LASTEXITCODE -eq 0 -and $result) {
                $str = ($result | Out-String).Trim()
                # Skip empty/null JSON to avoid injecting nulls
                if ($str -and $str -ne '[]' -and $str -ne 'null') {
                    $parsed = $str | ConvertFrom-Json
                    if ($null -ne $parsed) {
                        if ($parsed -is [System.Array]) { $all += $parsed } else { $all += @($parsed) }
                    }
                }
            }
        } catch {
            Write-Warning "  $Label - failed for '$name' in '$rg': $_"
        }
    }
    $sw.Stop()
    $elapsed = "{0:N1}s" -f $sw.Elapsed.TotalSeconds
    $filePath = Join-Path $OutputDir $OutFile
    # Write [] explicitly for empty \u2014 piping @() through ConvertTo-Json produces empty file
    if ($all.Count -eq 0) {
        "[]" | Out-File -FilePath $filePath -Encoding utf8
        Write-Host " EMPTY (0 from $parentCount parents) $elapsed" -ForegroundColor Yellow
        $script:emptyCount++
    } else {
        $all | ConvertTo-Json -Depth 20 -AsArray | Out-File -FilePath $filePath -Encoding utf8
        $size = (Get-Item $filePath).Length
        Write-Host " OK ($($all.Count) items from $parentCount parents, $([Math]::Round($size/1KB,1))KB) $elapsed" -ForegroundColor Green
        $script:okCount++
    }
}

# Load parent resources for iteration
$vnets = Get-JsonArray (Join-Path $OutputDir "vnets.json")
$dnsZones = Get-JsonArray (Join-Path $OutputDir "dns-zones.json")
$pdnsZones = Get-JsonArray (Join-Path $OutputDir "private-dns-zones.json")
$sqlServers = Get-JsonArray (Join-Path $OutputDir "sql-servers.json")

# Subnets (per VNet)
Export-IteratedResource -Label "Subnets" -OutFile "subnets.json" -Parents $vnets -CommandBuilder {
    param($name, $rg)
    @("network","vnet","subnet","list","--vnet-name",$name,"-g",$rg) + $commonFlags + @("-o","json")
}

# VNet Peerings (per VNet)
Export-IteratedResource -Label "VNet Peerings" -OutFile "peerings.json" -Parents $vnets -CommandBuilder {
    param($name, $rg)
    @("network","vnet","peering","list","--vnet-name",$name,"-g",$rg) + $commonFlags + @("-o","json")
}

# DNS Record Sets (public zones)
Export-IteratedResource -Label "DNS Records (public)" -OutFile "dns-records-public.json" -Parents $dnsZones -CommandBuilder {
    param($name, $rg)
    @("network","dns","record-set","list","--zone-name",$name,"-g",$rg) + $commonFlags + @("-o","json")
}

# DNS Record Sets (private zones)
Export-IteratedResource -Label "DNS Records (private)" -OutFile "dns-records-private.json" -Parents $pdnsZones -CommandBuilder {
    param($name, $rg)
    @("network","private-dns","record-set","list","--zone-name",$name,"-g",$rg) + $commonFlags + @("-o","json")
}

# Merge public + private DNS records into one file
$pubRecords = Get-JsonArray (Join-Path $OutputDir "dns-records-public.json")
$privRecords = Get-JsonArray (Join-Path $OutputDir "dns-records-private.json")
$allDnsRecords = @($pubRecords) + @($privRecords)
$dnsOutPath = Join-Path $OutputDir "dns-records.json"
if ($allDnsRecords.Count -eq 0) {
    "[]" | Out-File -FilePath $dnsOutPath -Encoding utf8
} else {
    $allDnsRecords | ConvertTo-Json -Depth 20 -AsArray | Out-File -FilePath $dnsOutPath -Encoding utf8
}
Remove-Item (Join-Path $OutputDir "dns-records-public.json") -ErrorAction SilentlyContinue
Remove-Item (Join-Path $OutputDir "dns-records-private.json") -ErrorAction SilentlyContinue

# Private DNS Zone VNet Links (per private zone)
Export-IteratedResource -Label "Private DNS Zone Links" -OutFile "private-dns-links.json" -Parents $pdnsZones -CommandBuilder {
    param($name, $rg)
    @("network","private-dns","link","vnet","list","--zone-name",$name,"-g",$rg) + $commonFlags + @("-o","json")
}

# SQL Databases (per server)
Export-IteratedResource -Label "SQL Databases" -OutFile "sql-databases.json" -Parents $sqlServers -CommandBuilder {
    param($name, $rg)
    @("sql","db","list","-s",$name,"-g",$rg) + $commonFlags + @("-o","json")
}

# \u2500\u2500\u2500 Export log \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

if (-not $SkipGlobal) {
    $assessmentPython = Get-Command python3, python -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($assessmentPython) {
        # Embedded from collect-assessment.py by build.js for standalone downloads.
        $assessmentSource = @'
"""Read native Azure assessments for one subscription using the signed-in Azure CLI."""
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from urllib.parse import urlsplit


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def az(*args):
    launcher = ["az"]
    if os.name == "nt":
        cli_path = shutil.which("az")
        if not cli_path:
            raise RuntimeError("Azure CLI is unavailable")
        runtime = os.path.join(os.path.dirname(cli_path), "..", "python.exe")
        if not os.path.isfile(runtime):
            raise RuntimeError("Azure CLI Python runtime unavailable")
        launcher = [runtime, "-Im", "azure.cli"]
    command = [*launcher, *args, "--only-show-errors", "--output", "json"]
    for attempt in range(3):
        result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=120)
        if result.returncode == 0:
            return json.loads(result.stdout)
        detail = result.stderr.lower()
        if re.search(r"forbidden|authorizationfailed|unauthorized|accessdenied|\\b40[13]\\b", detail):
            raise RuntimeError("403 denied")
        if not re.search(r"throttl|too many requests|\\b(429|50[0234])\\b", detail):
            raise RuntimeError("Azure CLI request failed")
        if attempt < 2:
            time.sleep(2 ** attempt)
    raise RuntimeError("Transient request failed after three attempts")


def trusted(endpoint, url):
    home, target = urlsplit(endpoint), urlsplit(url)
    return target.scheme == "https" and home.netloc == target.netloc and not target.username and not target.fragment


def read_pages(request, endpoint, scope, source, path, method="GET", body=None, single=False):
    read = {"source": source, "scope": scope, "status": "complete", "records": [], "time": now()}
    url, visited = endpoint + path, set()
    try:
        while url:
            same_query = urlsplit(url).path.casefold() == urlsplit(endpoint + path).path.casefold()
            if not trusted(endpoint, url) or url in visited or (method == "POST" and not same_query):
                raise RuntimeError("Invalid continuation link")
            page = request(method, url, body)
            rows = [page] if single else page.get("value", page.get("data"))
            if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
                raise ValueError("Invalid Azure response")
            read["records"].extend(rows)
            visited.add(url)
            url = None if single else page.get("@odata.nextLink") or page.get("nextLink")
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError, TypeError, AttributeError) as error:
        read["status"] = "partial" if visited else ("denied" if "403" in str(error) else "unavailable")
        read["reason"] = str(error) if isinstance(error, RuntimeError) else type(error).__name__
    read["time"] = now()
    return read


def collect(subscription):
    selection = ["--subscription", subscription] if subscription else []
    account = az("account", "show", *selection)
    sub = str(uuid.UUID(account["id"]))
    tenant = str(uuid.UUID(account["tenantId"]))
    cloud = az("cloud", "show", "--name", account["environmentName"])
    endpoint = cloud["endpoints"]["resourceManager"].rstrip("/")
    if not trusted(endpoint, endpoint):
        raise ValueError("Invalid Resource Manager endpoint")
    scope = "/subscriptions/" + sub
    def request(method, url, body):
        args = ["rest", "--subscription", sub, "--method", method, "--url", url,
                "--resource", cloud["endpoints"].get("activeDirectoryResourceId") or endpoint]
        if body is not None:
            args.extend(["--body", json.dumps(body)])
        return az(*args)
    def fetch(source, path, method="GET", body=None):
        return read_pages(request, endpoint, scope, source, path, method, body)
    policy = fetch("policy", scope + "/providers/Microsoft.PolicyInsights/policyStates/latest/queryResults?api-version=2024-10-01&$expand=PolicyEvaluationDetails", "POST")
    reads = [policy, fetch("defender", scope + "/providers/Microsoft.Security/assessments?api-version=2020-01-01"),
             fetch("storage", scope + "/providers/Microsoft.Storage/storageAccounts?api-version=2023-05-01"),
             fetch("exemptions", scope + "/providers/Microsoft.Authorization/policyExemptions?api-version=2022-07-01-preview")]
    ancestry = {"subscriptions": [sub], "query": "ResourceContainers | where type =~ 'microsoft.resources/subscriptions' | project id, ancestors=properties.managementGroupAncestorsChain"}
    reads.append(fetch("ancestry", "/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01", "POST", ancestry))
    storage = next(read for read in reads if read["source"] == "storage")
    for account_row in storage["records"]:
        resource = account_row.get("id", "")
        if not isinstance(resource, str) or not re.fullmatch(re.escape(scope)+r"/resourceGroups/[^/?#]+/providers/Microsoft.Storage/storageAccounts/[a-z0-9]+",resource,re.I):
            continue
        if "privateEndpointConnections" not in (account_row.get("properties") or {}):
            reads.append(read_pages(request, endpoint, resource, "storage", resource+"?api-version=2023-05-01", single=True))
    reads.extend(read_references(policy, request, endpoint))
    return {"format": "azure-assessment", "version": 1, "id": str(uuid.uuid4()), "capturedAt": now(),
            "tenantId": tenant, "cloud": cloud["name"], "scope": scope, "reads": reads}


def read_references(policy, request, endpoint):
    refs = {}
    fields = [("policyAssignmentId", "assignments", "policyAssignments", "2023-04-01"),
              ("policyDefinitionId", "definitions", "policyDefinitions", "2023-04-01"),
              ("policySetDefinitionId", "initiatives", "policySetDefinitions", "2023-04-01"),
              ("policyExemptionIds", "exemptions", "policyExemptions", "2022-07-01-preview")]
    for row in policy["records"]:
        for field, source, kind, version in fields:
            ids = row.get(field) or []
            for arm_id in ([ids] if isinstance(ids, str) else ids):
                if isinstance(arm_id, str) and re.fullmatch(r"/[\\w./() -]*providers/Microsoft.Authorization/"+kind+r"/[\\w.() -]+", arm_id, re.I):
                    refs[arm_id.lower()] = (source, arm_id, version)
    return [read_pages(request, endpoint, rid, src, rid+"?api-version="+ver, single=True) for src, rid, ver in refs.values()]


def main(directory, subscription=""):
    output = collect(subscription)
    os.makedirs(directory, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf8", dir=directory, delete=False) as handle:
        temporary = handle.name
        try:
            json.dump(output, handle, separators=(",", ":"))
            handle.close()
            os.replace(temporary, os.path.join(directory, "assessment-evidence.json"))
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)


if __name__ == "__main__":
    main(*sys.argv[1:])
'@
        $assessmentSource | & $assessmentPython.Source - $OutputDir $Subscription
        if ($LASTEXITCODE -ne 0) { Write-Warning "Assessment evidence unavailable" }
    } else { Write-Warning "Python 3 is required for assessment evidence" }
}

$logEntries = @($results | ForEach-Object {
    $entry = [ordered]@{ label = $_.Label; file = $_.File; status = $_.Status; elapsed = $_.Elapsed }
    if ($_.Bytes)  { $entry.bytes = $_.Bytes }
    if ($_.Items)  { $entry.items = $_.Items }
    if ($_.Detail) { $entry.detail = $_.Detail }
    $entry
})
$logEntries | ConvertTo-Json -Depth 3 |
    Out-File -FilePath (Join-Path $OutputDir "_export-log.json") -Encoding utf8

# \u2500\u2500\u2500 Summary \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

$totalTimer.Stop()
$allFiles = Get-ChildItem -Path $OutputDir -Filter "*.json" -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -ne "_export-log.json" }
$fileCount = ($allFiles | Measure-Object).Count
$totalBytes = ($allFiles | Measure-Object -Property Length -Sum).Sum
$totalSize = if ($totalBytes -gt 1MB) { "{0:N1} MB" -f ($totalBytes / 1MB) }
             elseif ($totalBytes -gt 1KB) { "{0:N0} KB" -f ($totalBytes / 1KB) }
             else { "$totalBytes bytes" }
$totalTime = "{0:N1}s" -f $totalTimer.Elapsed.TotalSeconds

Write-Host ""
Write-Host "  \u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550" -ForegroundColor Cyan
Write-Host "  Export complete in $totalTime (parallel x$MaxParallel)" -ForegroundColor Green
Write-Host "  $fileCount files ($totalSize)" -ForegroundColor Green
Write-Host "    OK:      $okCount" -ForegroundColor Green
Write-Host "    Empty:   $emptyCount" -ForegroundColor Yellow
if ($skipCount -gt 0) {
    Write-Host "    Skipped: $skipCount (extensions not installed or no permissions)" -ForegroundColor Red
}
Write-Host ""
Write-Host "  Output: $OutputDir"
Write-Host "  Log:    $OutputDir/_export-log.json"
Write-Host ""
Write-Host "  To load: Use 'Upload JSON Files' in Azure Network Mapper"
Write-Host "           and select all files from $OutputDir/"
Write-Host "  \u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550" -ForegroundColor Cyan
Write-Host ""
`;var Oo={};qe(Oo,{complianceFindings:()=>Ls,detailLevel:()=>Os,gTxtScale:()=>Gs,gwNames:()=>Ms,mapG:()=>Lt,mapSvg:()=>Ps,mapZoom:()=>Ds,rlCtx:()=>it,sb:()=>xs,setComplianceFindings:()=>Na,setDetailLevel:()=>_a,setGTxtScale:()=>Aa,setGwNames:()=>Ca,setMapG:()=>Ia,setMapSvg:()=>Sa,setMapZoom:()=>wa,setRlCtx:()=>va,setSb:()=>ka,setShowNested:()=>Ra,setSubscriptionId:()=>$a,setTenantId:()=>Ea,showNested:()=>Ts,subscriptionId:()=>Fs,tenantId:()=>zs});var it=null,Ps=null,Ds=null,Lt=null,Ms={},Os=0,Ts=!1,Gs=1,Ls=[],xs=null,zs="",Fs="";function va(e){it=e}function Sa(e){Ps=e}function wa(e){Ds=e}function Ia(e){Lt=e}function Ca(e){Ms=e}function _a(e){Os=e}function Ra(e){Ts=e}function Aa(e){Gs=e}function Na(e){Ls=e}function ka(e){xs=e}function Ea(e){zs=e}function $a(e){Fs=e}function Us(e,o={},n=[]){let t=document.createElement(e);for(let[r,s]of Object.entries(o))r==="class"?t.className=s:r==="style"&&typeof s=="object"?Object.assign(t.style,s):r.startsWith("data-")?t.setAttribute(r,s):t[r]=s;for(let r of n)typeof r=="string"?t.appendChild(document.createTextNode(r)):r instanceof Node&&t.appendChild(r);return t}function To(e,o,n=!1){let t=document.createElement("option");return t.value=e,t.textContent=o,n&&(t.selected=!0),t}function Bs(e,o){let n=document.createElement("select");e&&(n.id=e);for(let t of o)n.appendChild(To(t.value,t.text));return n}function js(e,o,n){let t=document.createElement("button");return t.textContent=e,o&&t.addEventListener("click",o),n&&(t.className=n),t}function Vs(e,o){let n=typeof e=="string"?document.getElementById(e):e;n&&(n.textContent=String(o))}function Hs(e,o=[]){e.textContent="";for(let n of o)e.appendChild(n)}function Ws(e,...o){let n=e[0];for(let t=0;t<o.length;t++)n+=Ke(String(o[t]??""))+e[t+1];return n}var qs=null,Go=!1;function Ks(e){if(!e)return{};let o={},n=(t,r,s,i)=>{o[t]||(o[t]=[]),o[t].push({id:r,rel:s,strength:i})};return(e.vnets||[]).forEach(t=>{let r=t.id;(e.subnets||[]).filter(s=>s.properties&&s.properties.vnetId===r).forEach(s=>n(r,s.id,"contains","hard")),(e.natGateways||[]).filter(s=>s.properties&&s.properties.vnetId===r).forEach(s=>n(r,s.id,"contains","hard")),(e.privateEndpoints||[]).filter(s=>s.properties&&s.properties.vnetId===r).forEach(s=>n(r,s.id,"contains","soft")),(e.udrs||[]).filter(s=>s.properties&&s.properties.vnetId===r).forEach(s=>n(r,s.id,"contains","config")),(e.subnetNsgs||[]).filter(s=>s.properties&&s.properties.vnetId===r).forEach(s=>n(r,s.id,"contains","config")),(e.nsgs||[]).filter(s=>s.properties&&s.properties.vnetId===r).forEach(s=>n(r,s.id,"contains","config")),(e.peerings||[]).filter(s=>s.properties&&(s.properties.localVnetId===r||s.properties.remoteVnetId===r)).forEach(s=>n(r,s.id,"peered_with","soft"))}),(e.subnets||[]).forEach(t=>{let r=t.id;((e.vmsBySub||{})[r]||[]).forEach(l=>n(r,l.id,"contains","hard")),((e.sqlBySub||{})[r]||[]).forEach(l=>n(r,l.id,"contains","hard")),((e.containersBySub||{})[r]||[]).forEach(l=>n(r,l.id,"contains","hard")),((e.funcAppsBySub||{})[r]||[]).forEach(l=>n(r,l.id,"contains","hard")),((e.agwBySub||{})[r]||[]).forEach(l=>n(r,l.id,"contains","hard"));let s=(e.subUdr||{})[r];s&&n(r,s.id,"associated","config");let i=(e.subNsg||{})[r];i&&n(r,i.id,"associated","config"),(e.privateEndpoints||[]).filter(l=>l.properties&&l.properties.subnetId===r).forEach(l=>n(r,l.id,"contains","soft"));let a=(e.subNat||{})[r];a&&n(r,a.id,"associated","config")}),(e.vms||[]).forEach(t=>{let r=t.id;(e.nics||[]).filter(s=>s.properties&&s.properties.virtualMachine&&s.properties.virtualMachine.id===r).forEach(s=>{n(r,s.id,"attached","hard"),s.properties&&s.properties.networkSecurityGroup&&n(s.id,s.properties.networkSecurityGroup.id,"secured_by","soft")}),(e.disks||[]).filter(s=>s.properties&&s.managedBy===r).forEach(s=>n(r,s.id,"attached","hard"))}),(e.sqlServers||[]).forEach(t=>{t.properties&&t.properties.networkSecurityGroupId&&n(t.id,t.properties.networkSecurityGroupId,"secured_by","soft")}),(e.appGateways||[]).forEach(t=>{let r=t.id;t.properties&&t.properties.networkSecurityGroupId&&n(r,t.properties.networkSecurityGroupId,"secured_by","soft")}),(e.nsgs||[]).forEach(t=>{(t.properties&&t.properties.securityRules||[]).forEach(s=>{let i=s.properties&&s.properties.sourceAddressPrefix,a=s.properties&&s.properties.destinationAddressPrefix;i&&i.startsWith("/subscriptions/")&&i!==t.id&&n(t.id,i,"references","config"),a&&a.startsWith("/subscriptions/")&&a!==t.id&&n(t.id,a,"references","config")})}),(e.udrs||[]).forEach(t=>{(t.properties&&t.properties.routes||[]).forEach(s=>{let i=s.properties&&s.properties.nextHopIpAddress;i&&i!=="VirtualNetworkGateway"&&i!=="Internet"&&n(t.id,i,"routes_through","config"),(s.properties&&s.properties.nextHopType)==="VirtualAppliance"&&i&&n(t.id,i,"routes_through","config")})}),(e.peerings||[]).forEach(t=>{t.properties&&t.properties.localVnetId&&n(t.id,t.properties.localVnetId,"connects","soft"),t.properties&&t.properties.remoteVnetId&&n(t.id,t.properties.remoteVnetId,"connects","soft")}),(e.natGateways||[]).forEach(t=>{(t.properties&&t.properties.subnets||[]).forEach(s=>n(t.id,s.id,"attached_to","hard"))}),qs=o,o}function Zs(e,o,n){n=n||5;let t={hard:[],soft:[],config:[],all:[]},r=new Set([e]),s=[{id:e,depth:0}];for(;s.length;){let{id:i,depth:a}=s.shift();if(a>=n)continue;(o[i]||[]).forEach(u=>{if(r.has(u.id))return;r.add(u.id);let p={id:u.id,rel:u.rel,strength:u.strength,depth:a+1,parent:i};t[u.strength]=t[u.strength]||[],t[u.strength].push(p),t.all.push(p),s.push({id:u.id,depth:a+1})})}return t}function Ys(e){if(!e)return"Unknown";let o=e.toLowerCase();if(o.includes("/virtualnetworks/")&&!o.includes("/subnets/"))return"VNet";if(o.includes("/subnets/"))return"Subnet";if(o.includes("/virtualmachines/"))return"VM";if(o.includes("/networkinterfaces/"))return"NIC";if(o.includes("/networksecuritygroups/"))return"NSG";if(o.includes("/routetables/"))return"UDR";if(o.includes("/natgateways/"))return"NAT Gateway";if(o.includes("/privateendpoints/"))return"Private Endpoint";if(o.includes("/applicationgateways/"))return"App Gateway";if(o.includes("/loadbalancers/"))return"Load Balancer";if(o.includes("/disks/"))return"Managed Disk";if(o.includes("/virtualnetworkpeerings/"))return"VNet Peering";if(o.includes("/virtualnetworkgateways/"))return"VPN Gateway";let n=it;if(n){if((n.sqlServers||[]).some(t=>t.id===e))return"SQL Server";if((n.functionApps||[]).some(t=>t.id===e))return"Function App";if((n.containerInstances||[]).some(t=>t.id===e))return"Container Instance";if((n.redisCaches||[]).some(t=>t.id===e))return"Redis Cache";if((n.synapseWorkspaces||[]).some(t=>t.id===e))return"Synapse Workspace"}return e.startsWith("/subscriptions/")?"Azure Resource":"Resource"}function Js(e){let o=it;if(!o)return e;let n=(o.vnets||[]).find(i=>i.id===e);if(n)return n.name||e;let t=(o.subnets||[]).find(i=>i.id===e);if(t)return t.name||e;let r=(o.vms||[]).find(i=>i.id===e);if(r)return r.name||e;let s=(o.nsgs||[]).find(i=>i.id===e);return s&&s.name||e}function Xs(){let e=Lt;!Go||!e||(Go=!1,e.selectAll(".blast-dimmed,.blast-glow-hard,.blast-glow-soft,.blast-glow-config").classed("blast-dimmed",!1).classed("blast-glow-hard",!1).classed("blast-glow-soft",!1).classed("blast-glow-config",!1))}function Qs(){qs=null}function ei(){return Go}var Xo={};qe(Xo,{buildPeRedirectHop:()=>Lo,findAlternatePaths:()=>cc,findPeForTarget:()=>oi,getFlowActiveLeg:()=>Ja,getFlowBlocked:()=>Ua,getFlowConfig:()=>La,getFlowLegs:()=>Za,getFlowMode:()=>Pa,getFlowPath:()=>za,getFlowSelecting:()=>Ha,getFlowSelectingWaypoint:()=>Qa,getFlowSource:()=>Ma,getFlowStepIndex:()=>ja,getFlowSuggestions:()=>tc,getFlowTarget:()=>Ta,getFlowWaypoints:()=>qa,hopTypeLabel:()=>ic,resetFlowState:()=>nc,resolveClickTarget:()=>ac,resolveNetworkPosition:()=>Ee,setFlowActiveLeg:()=>Xa,setFlowBlocked:()=>Ba,setFlowConfig:()=>xa,setFlowLegs:()=>Ya,setFlowMode:()=>Da,setFlowPath:()=>Fa,setFlowSelecting:()=>Wa,setFlowSelectingWaypoint:()=>ec,setFlowSource:()=>Oa,setFlowStepIndex:()=>Va,setFlowSuggestions:()=>oc,setFlowTarget:()=>Ga,setFlowWaypoints:()=>Ka,suggestPort:()=>rc,traceFlow:()=>ni,traceFlowLeg:()=>He,traceInternetToResource:()=>at,traceResourceToInternet:()=>ct});var zo=!1,Fo=null,Uo=null,Bo={protocol:"Tcp",port:443},jo=null,Vo=null,Ho=-1,Wo=null,qo=[],Ko=[],Zo=-1,Yo=-1,Jo=[];function Pa(){return zo}function Da(e){zo=e}function Ma(){return Fo}function Oa(e){Fo=e}function Ta(){return Uo}function Ga(e){Uo=e}function La(){return Bo}function xa(e){Bo=e}function za(){return jo}function Fa(e){jo=e}function Ua(){return Vo}function Ba(e){Vo=e}function ja(){return Ho}function Va(e){Ho=e}function Ha(){return Wo}function Wa(e){Wo=e}function qa(){return qo}function Ka(e){qo=e}function Za(){return Ko}function Ya(e){Ko=e}function Ja(){return Zo}function Xa(e){Zo=e}function Qa(){return Yo}function ec(e){Yo=e}function tc(){return Jo}function oc(e){Jo=e}function nc(){zo=!1,Fo=null,Uo=null,Bo={protocol:"Tcp",port:443},jo=null,Vo=null,Ho=-1,Wo=null,qo=[],Ko=[],Zo=-1,Yo=-1,Jo=[]}function xt(e){return!e||typeof e!="string"?null:e.split("/")[0]}function zt(e,o){if(!e||!o)return[];var n=(o.vnets||[]).find(function(r){return r.id===e});if(!n)return[];var t=n.addressSpace||n.properties?.addressSpace||{};return t.addressPrefixes||[]}function ti(e,o){if(!e||!o)return null;var n=(o.nics||[]).find(function(r){return r.id===e});if(!n)return null;var t=n.networkSecurityGroup||n.properties&&n.properties.networkSecurityGroup;return!t||!t.id?null:(o.nsgs||[]).find(function(r){return r.id===t.id})}function we(e,o){return!e||!o?null:(o.subnetNsgs||{})[e]||null}function Ft(e,o){return!e||!o?null:(o.subRT||{})[e]||null}function B(e,o){return e?e.name||e.Name||o||"unknown":o||"unknown"}function rc(e,o){return e==="sqldb"?1433:e==="mysql"?3306:e==="postgresql"?5432:e==="cosmosdb"?443:e==="redis"?6380:e==="lb"||e==="appgw"?443:e==="vm"?22:443}var sc={source:"Source",target:"Target",udr:"Route Table (UDR)","nic-nsg-outbound":"NIC NSG Outbound","nic-nsg-inbound":"NIC NSG Inbound","subnet-nsg-outbound":"Subnet NSG Outbound","subnet-nsg-inbound":"Subnet NSG Inbound",peering:"VNet Peering","vnet-gateway":"VNet Gateway","cross-vnet":"Cross-VNet",error:"Error","internet-check":"Internet Route Check","pe-redirect":"Private Endpoint"};function ic(e){return sc[e]||e}function Ee(e,o,n){if(!n)return null;if(e==="internet")return{subnetId:null,vnetId:null,cidr:"0.0.0.0/0",nicNsg:null,subnetNsg:null,name:"Internet",ip:"0.0.0.0"};if(e==="subnet"){var t=(n.subnets||[]).find(function(A){return A.id===o});return t?{subnetId:t.id,vnetId:t.vnetId,cidr:t.addressPrefix,nicNsg:null,subnetNsg:we(t.id,n),name:B(t,t.id)}:null}if(e==="vm"){var r=null;if(Object.keys(n.vmsBySub||{}).forEach(function(A){(n.vmsBySub[A]||[]).forEach(function(U){(U.id===o||U.name===o)&&(r=U)})}),!r)return null;var s=r.subnetId||null,i=r.nicId||null,a=ti(i,n),l=we(s,n),u=s?((n.subnets||[]).find(function(A){return A.id===s})||{}).vnetId:null;return{subnetId:s,vnetId:u,cidr:r.privateIpAddress?r.privateIpAddress+"/32":null,nicNsg:a,subnetNsg:l,name:B(r,o),ip:r.privateIpAddress,nicId:i}}if(e==="sqldb"||e==="mysql"||e==="postgresql"||e==="cosmosdb"){var p=null,d=null;if(Object.keys(n.dbBySub||{}).forEach(function(A){(n.dbBySub[A]||[]).forEach(function(U){(U.id===o||U.name===o)&&(p=U,d=A)})}),!p)return null;var c=((n.subnets||[]).find(function(A){return A.id===d})||{}).vnetId,f=we(d,n),y=d?((n.subnets||[]).find(function(A){return A.id===d})||{}).addressPrefix:null;return{subnetId:d,vnetId:c,cidr:y,nicNsg:null,subnetNsg:f,name:B(p,o)}}if(e==="lb"||e==="appgw"){var v=null,b=null;if(Object.keys(n.lbBySub||{}).forEach(function(A){(n.lbBySub[A]||[]).forEach(function(U){(U.id===o||U.name===o)&&(v=U,b=A)})}),!v)return null;var m=((n.subnets||[]).find(function(A){return A.id===b})||{}).vnetId,h=ti(v.nicId,n),g=we(b,n);return{subnetId:b,vnetId:m,cidr:null,nicNsg:h,subnetNsg:g,name:B(v,o)}}if(e==="functionapp"){var I=null,$=null;if(Object.keys(n.funcAppBySub||{}).forEach(function(A){(n.funcAppBySub[A]||[]).forEach(function(U){(U.id===o||U.name===o)&&(I=U,$=A)})}),!I)return null;var P=((n.subnets||[]).find(function(A){return A.id===$})||{}).vnetId,T=we($,n);return{subnetId:$,vnetId:P,cidr:null,nicNsg:null,subnetNsg:T,name:B(I,o)}}if(e==="containerapp"||e==="aks"){var w=null,L=null;if(Object.keys(n.containerBySub||{}).forEach(function(A){(n.containerBySub[A]||[]).forEach(function(U){(U.id===o||U.name===o)&&(w=U,L=A)})}),!w)return null;var G=((n.subnets||[]).find(function(A){return A.id===L})||{}).vnetId,F=we(L,n);return{subnetId:L,vnetId:G,cidr:null,nicNsg:null,subnetNsg:F,name:B(w,o)}}if(e==="redis"){var z=null,Z=null;if((n.redisCaches||[]).forEach(function(A){(A.id===o||A.name===o)&&(z=A)}),!z)return null;var J=n.redisByVnet||{},ie=J instanceof Map?Array.from(J.keys()):Object.keys(J);ie.forEach(function(A){var U=J instanceof Map?J.get(A):J[A];(U||[]).forEach(function(Y){(Y.id===o||Y.name===o)&&(Z=A)})});var K=null;Z&&(n.subnets||[]).forEach(function(A){!K&&A.vnetId===Z&&(K=A.id)});var de=K?((n.subnets||[]).find(function(A){return A.id===K})||{}).addressPrefix:null,Q=we(K,n);return{subnetId:K,vnetId:Z,cidr:de,nicNsg:null,subnetNsg:Q,name:B(z,o)}}if(e==="pe"){var he=null;if((n.privateEndpoints||[]).forEach(function(A){(A.id===o||A.name===o)&&(he=A)}),!he)return null;var S=he.properties||{},C=S.subnet&&S.subnet.id||null,D=C?C.split("/subnets/")[0]:null,N=C?((n.subnets||[]).find(function(A){return A.id===C})||{}).addressPrefix:null,O=we(C,n),x=S.customDnsConfigs&&S.customDnsConfigs[0]&&S.customDnsConfigs[0].ipAddresses&&S.customDnsConfigs[0].ipAddresses[0]||null;return{subnetId:C,vnetId:D,cidr:x?x+"/32":N,nicNsg:null,subnetNsg:O,name:B(he,o),ip:x,isPe:!0}}return null}function oi(e,o){if(!e||!o)return null;for(var n=o.privateEndpoints||[],t=0;t<n.length;t++){var r=n[t],s=r.properties||{},i=(s.privateLinkServiceConnections||[])[0];if(i){var a=i.properties||{};if(a.privateLinkServiceId===e){var l=(a.privateLinkServiceConnectionState||{}).status||"Unknown";return{pe:r,state:l}}}}return null}function Lo(e,o,n){var t=o.name||o.id||"PE",r=o.properties||{},s=r.customDnsConfigs&&r.customDnsConfigs[0]&&r.customDnsConfigs[0].ipAddresses&&r.customDnsConfigs[0].ipAddresses[0]||"",i=r.customDnsConfigs&&r.customDnsConfigs[0]&&r.customDnsConfigs[0].fqdn||"",a=n==="Approved"?"allow":"block",l='Traffic redirected via Private Endpoint "'+t+'"';return s&&(l+=" (IP: "+s+")"),i&&(l+=" FQDN: "+i),n!=="Approved"&&(l+=" [Connection "+n+"]"),{hop:e,type:"pe-redirect",id:t,action:a,detail:l,peId:o.id}}function ac(e,o,n){if(!o)return null;var t=e.closest(".internet-node");if(t)return{type:"internet",id:"internet"};var r=e.closest(".res-node"),s=e.closest(".subnet-node");if(r&&s){var i=s.getAttribute("data-subnet-id"),a=Array.from(s.querySelectorAll(".res-node")).indexOf(r),l=n?n(i,o):null;if(l&&l[a]){var u=l[a];if(u.type==="VM")return{type:"vm",id:u.rid||""};if(u.type==="LB")return{type:"lb",id:u.rid||u.name};if(u.type==="APPGW")return{type:"appgw",id:u.rid||u.name};if(u.type==="SQL")return{type:"sqldb",id:u.rid||u.name};if(u.type==="MYSQL")return{type:"mysql",id:u.rid||u.name};if(u.type==="PGSQL")return{type:"postgresql",id:u.rid||u.name};if(u.type==="COSMOS")return{type:"cosmosdb",id:u.rid||u.name};if(u.type==="FN")return{type:"functionapp",id:u.rid||u.name};if(u.type==="AKS")return{type:"aks",id:u.rid||u.name};if(u.type==="CONTAINER")return{type:"containerapp",id:u.rid||u.name};if(u.type==="REDIS")return{type:"redis",id:u.rid||u.name};if(u.type==="NIC")return{type:"subnet",id:i}}return{type:"subnet",id:i}}return s?{type:"subnet",id:s.getAttribute("data-subnet-id")}:null}function re(e,o,n,t,r,s,i,a){if(!e)return{action:"allow",detail:"No NSG attached (all traffic allowed)",rule:null};var l="*",u=o==="inbound"?"Inbound":"Outbound";if(a&&a.assumeAllow)return{action:"allow",detail:"NSG "+B(e)+" (assumed allow for discovery)",rule:null};var p=Le(e,u,n,r,l,s,t,{vnetPrefixes:i}),d=p.action==="Allow"?"allow":"deny",c=p.rule?p.rule.name:"unknown",f=p.priority||0,y=B(e)+": "+c+" (priority "+f+", "+p.action+")";return{action:d,detail:y,rule:p.rule}}function xo(e,o,n){if(!e&&(!n||n.length===0))return{action:"allow",nextHopType:"Internet",detail:"No UDR, default system routes apply",rule:null};var t=e||{};!t.vnetPrefixes&&n&&(t=Object.assign({},t,{vnetPrefixes:n}));var r=xe(t,o),s=r.nextHopType||"None",i=r.route?r.route.name:"system",a=r.route?r.route.isSystem:!0;if(s==="None")return{action:"block",nextHopType:"None",detail:"Route "+i+" drops traffic (nextHopType: None)",rule:r.route};var l="Route "+i+" -> "+s;return r.nextHopIpAddress&&(l+=" ("+r.nextHopIpAddress+")"),a&&(l+=" [system route]"),{action:"allow",nextHopType:s,detail:l,rule:r.route}}function at(e,o,n,t){var r=[],s=1,i=Ee(e.type,e.id,n);if(!i)return{path:[{hop:1,type:"error",id:"-",action:"block",detail:"Cannot resolve target"}],blocked:{hop:1,reason:"Target not found"}};r.push({hop:s++,type:"source",id:"Internet",action:"allow",detail:"Source: Internet (0.0.0.0/0)"});var a=i.vnetId,l=zt(a,n),u=Ft(i.subnetId,n),p=u?Object.assign({},u,{vnetPrefixes:l}):{vnetPrefixes:l},d=xe(p,"0.0.0.0"),c=d.nextHopType==="Internet";if(!c)return r.push({hop:s++,type:"internet-check",id:"No Internet route",action:"block",detail:"Target subnet has UDR overriding default Internet route (nextHopType: "+d.nextHopType+")"}),r.push({hop:s++,type:"target",id:i.name||e.id,action:"block",detail:"Target unreachable from Internet",subnetId:i.subnetId}),{path:r,blocked:{hop:2,reason:"Target subnet default route overridden by UDR",suggestion:"Remove UDR override for 0.0.0.0/0 or use Application Gateway / Load Balancer"}};r.push({hop:s++,type:"internet-check",id:"Internet route",action:"allow",detail:"Target subnet has default Internet route"});var f=t&&t.discovery?{assumeAllow:!0}:null,y=i.ip||xt(i.cidr)||"10.0.0.1",v=re(i.subnetNsg,"inbound",o.protocol,o.port,"0.0.0.0",y,l,f);if(r.push({hop:s++,type:"subnet-nsg-inbound",id:i.subnetNsg?B(i.subnetNsg):"No Subnet NSG",action:v.action,detail:"Subnet NSG inbound from Internet",rule:v.rule}),v.action==="deny")return r.push({hop:s++,type:"target",id:i.name||e.id,action:"block",detail:"Blocked by Subnet NSG",subnetId:i.subnetId}),{path:r,blocked:{hop:s-2,reason:"Subnet NSG denies inbound from Internet",suggestion:"Add NSG inbound rule allowing "+o.protocol+"/"+o.port+" from Internet"}};var b=re(i.nicNsg,"inbound",o.protocol,o.port,"0.0.0.0",y,l,f);return r.push({hop:s++,type:"nic-nsg-inbound",id:i.nicNsg?B(i.nicNsg):"No NIC NSG",action:b.action,detail:"NIC NSG inbound from Internet",rule:b.rule}),b.action==="deny"?(r.push({hop:s++,type:"target",id:i.name||e.id,action:"block",detail:"Blocked by NIC NSG",subnetId:i.subnetId}),{path:r,blocked:{hop:s-2,reason:"NIC NSG denies inbound "+o.protocol+"/"+o.port+" from Internet",suggestion:"Add NIC NSG inbound rule allowing "+o.protocol+"/"+o.port+" from Internet"}}):(r.push({hop:s++,type:"target",id:i.name||e.id,action:"allow",detail:"Target: "+(i.name||e.id)+" ("+e.type+")",subnetId:i.subnetId}),{path:r,blocked:null})}function ct(e,o,n,t){var r=[],s=1,i=Ee(e.type,e.id,n);if(!i)return{path:[{hop:1,type:"error",id:"-",action:"block",detail:"Cannot resolve source"}],blocked:{hop:1,reason:"Source not found"}};var a=zt(i.vnetId,n),l=i.ip||xt(i.cidr)||"10.0.0.1";r.push({hop:s++,type:"source",id:i.name||e.id,action:"allow",detail:"Source: "+(i.name||e.id)+" ("+e.type+")",subnetId:i.subnetId});var u=t&&t.discovery?{assumeAllow:!0}:null,p=re(i.nicNsg,"outbound",o.protocol,o.port,l,"0.0.0.0",a,u);if(r.push({hop:s++,type:"nic-nsg-outbound",id:i.nicNsg?B(i.nicNsg):"No NIC NSG",action:p.action,detail:"NIC NSG outbound to Internet",rule:p.rule}),p.action==="deny")return r.push({hop:s++,type:"target",id:"Internet",action:"block",detail:"Blocked by NIC NSG"}),{path:r,blocked:{hop:2,reason:"NIC NSG denies outbound",suggestion:"Add NIC NSG outbound rule allowing "+o.protocol+"/"+o.port+" to Internet"}};var d=re(i.subnetNsg,"outbound",o.protocol,o.port,l,"0.0.0.0",a,u);if(r.push({hop:s++,type:"subnet-nsg-outbound",id:i.subnetNsg?B(i.subnetNsg):"No Subnet NSG",action:d.action,detail:"Subnet NSG outbound to Internet",rule:d.rule}),d.action==="deny")return r.push({hop:s++,type:"target",id:"Internet",action:"block",detail:"Blocked by Subnet NSG"}),{path:r,blocked:{hop:s-2,reason:"Subnet NSG denies outbound to Internet",suggestion:"Add Subnet NSG outbound rule allowing "+o.protocol+"/"+o.port+" to Internet"}};var c=Ft(i.subnetId,n),f=xo(c,"8.8.8.8",a);if(f.nextHopType==="Internet")r.push({hop:s++,type:"udr",id:c?B(c):"System Routes",action:"allow",detail:"Route to Internet via default route",rule:f.rule?f.rule.addressPrefix+" -> "+f.nextHopType:"0.0.0.0/0 -> Internet"});else if(f.nextHopType==="VirtualAppliance")r.push({hop:s++,type:"udr",id:c?B(c):"UDR",action:"allow",detail:"Route to Internet via NVA ("+(f.rule&&f.rule.nextHopIpAddress||"VirtualAppliance")+")",rule:f.detail});else{if(f.action==="block")return r.push({hop:s++,type:"udr",id:"No route",action:"block",detail:"No route to Internet ("+f.detail+")"}),r.push({hop:s++,type:"target",id:"Internet",action:"block",detail:"No Internet route"}),{path:r,blocked:{hop:s-2,reason:"No route to Internet in route table",suggestion:"Add UDR route 0.0.0.0/0 with nextHopType Internet or VirtualAppliance"}};r.push({hop:s++,type:"udr",id:c?B(c):"UDR",action:"allow",detail:f.detail,rule:f.detail})}return r.push({hop:s++,type:"target",id:"Internet",action:"allow",detail:"Target: Internet (0.0.0.0/0)"}),{path:r,blocked:null}}function He(e,o,n,t,r){return e.type==="internet"?at(o,n,t,r):o.type==="internet"?ct(e,n,t,r):ni(e,o,n,t)}function ni(e,o,n,t){var r=[],s=Ee(e.type,e.id,t),i=Ee(o.type,o.id,t);if(!s)return{path:[{hop:1,type:"error",id:"-",action:"block",detail:"Cannot resolve source position"}],blocked:{hop:1,reason:"Source not found"}};if(!i)return{path:[{hop:1,type:"error",id:"-",action:"block",detail:"Cannot resolve target position"}],blocked:{hop:1,reason:"Target not found"}};var a=1,l=zt(s.vnetId,t),u=zt(i.vnetId,t),p=s.ip||xt(s.cidr)||"10.0.0.1",d=i.ip||xt(i.cidr)||"10.0.0.2";if(r.push({hop:a++,type:"source",id:s.name||e.id,action:"allow",detail:"Source: "+(s.name||e.id)+" ("+e.type+") in subnet "+(s.subnetId||"unknown"),subnetId:s.subnetId}),i.isPe)r.push(Lo(a++,{id:o.id,name:i.name,properties:{}},"Approved"));else{var c=oi(o.id,t);if(c){if(r.push(Lo(a++,c.pe,c.state)),c.state!=="Approved")return r.push({hop:a++,type:"target",id:i.name||o.id,action:"block",detail:"PE connection is "+c.state+": traffic cannot reach target",subnetId:i.subnetId}),{path:r,blocked:{hop:a-2,reason:"Private Endpoint connection is "+c.state,suggestion:"Approve the PE connection on the target resource"}};var f=Ee("pe",c.pe.id,t);f&&(i=f,d=f.ip||d)}}if(s.subnetId&&s.subnetId===i.subnetId){var y=re(s.nicNsg,"outbound",n.protocol,n.port,p,d,l,null);if(r.push({hop:a++,type:"nic-nsg-outbound",id:s.nicNsg?B(s.nicNsg):"No NIC NSG",action:y.action,detail:"Source NIC NSG outbound check",rule:y.rule}),y.action==="deny"){var v=re(i.nicNsg,"inbound",n.protocol,n.port,p,d,l,null);return r.push({hop:a++,type:"nic-nsg-inbound",id:i.nicNsg?B(i.nicNsg):"No NIC NSG",action:"skip",detail:"Skipped (blocked upstream)",rule:v.rule}),r.push({hop:a++,type:"target",id:i.name||o.id,action:"block",detail:"Target: "+(i.name||o.id),subnetId:i.subnetId}),{path:r,blocked:{hop:2,reason:"Source NIC NSG denies outbound "+n.protocol+"/"+n.port,suggestion:"Add outbound rule to source NIC NSG allowing "+n.protocol+"/"+n.port+" to "+d}}}var b=re(i.nicNsg,"inbound",n.protocol,n.port,p,d,l,null);return r.push({hop:a++,type:"nic-nsg-inbound",id:i.nicNsg?B(i.nicNsg):"No NIC NSG",action:b.action,detail:"Target NIC NSG inbound check",rule:b.rule}),b.action==="deny"?(r.push({hop:a++,type:"target",id:i.name||o.id,action:"block",detail:"Target: "+(i.name||o.id),subnetId:i.subnetId}),{path:r,blocked:{hop:a-2,reason:"Target NIC NSG denies inbound "+n.protocol+"/"+n.port,suggestion:"Add inbound rule to target NIC NSG allowing "+n.protocol+"/"+n.port+" from "+p}}):(r.push({hop:a++,type:"target",id:i.name||o.id,action:"allow",detail:"Target: "+(i.name||o.id)+" ("+o.type+")",subnetId:i.subnetId}),{path:r,blocked:null})}if(s.vnetId&&s.vnetId===i.vnetId){var m=re(s.nicNsg,"outbound",n.protocol,n.port,p,d,l,null);if(r.push({hop:a++,type:"nic-nsg-outbound",id:s.nicNsg?B(s.nicNsg):"No NIC NSG",action:m.action,detail:"Source NIC NSG outbound",rule:m.rule}),m.action==="deny")return r.push({hop:a++,type:"target",id:i.name||o.id,action:"block",detail:"Blocked by NIC NSG",subnetId:i.subnetId}),{path:r,blocked:{hop:a-2,reason:"Source NIC NSG denies outbound",suggestion:"Add NIC NSG outbound rule for "+n.protocol+"/"+n.port}};var h=re(s.subnetNsg,"outbound",n.protocol,n.port,p,d,l,null);if(r.push({hop:a++,type:"subnet-nsg-outbound",id:s.subnetNsg?B(s.subnetNsg):"No Subnet NSG",action:h.action,detail:"Source Subnet NSG outbound",rule:h.rule}),h.action==="deny")return r.push({hop:a++,type:"target",id:i.name||o.id,action:"block",detail:"Blocked by Subnet NSG",subnetId:i.subnetId}),{path:r,blocked:{hop:a-2,reason:"Source Subnet NSG denies outbound traffic",suggestion:"Add Subnet NSG outbound rule allowing "+n.protocol+"/"+n.port}};var g=Ft(s.subnetId,t),I=xo(g,d,l);if(r.push({hop:a++,type:"udr",id:g?B(g):"System Routes",action:I.action==="block"?"block":"allow",detail:"Route table lookup for "+d+": "+I.detail,rule:I.detail}),I.action==="block")return r.push({hop:a++,type:"target",id:i.name||o.id,action:"block",detail:"Target unreachable",subnetId:i.subnetId}),{path:r,blocked:{hop:a-2,reason:"Route table has no route to destination",suggestion:"Add a UDR route to "+d}};var $=re(i.subnetNsg,"inbound",n.protocol,n.port,p,d,u,null);if(r.push({hop:a++,type:"subnet-nsg-inbound",id:i.subnetNsg?B(i.subnetNsg):"No Subnet NSG",action:$.action,detail:"Target Subnet NSG inbound",rule:$.rule}),$.action==="deny")return r.push({hop:a++,type:"target",id:i.name||o.id,action:"block",detail:"Blocked by Subnet NSG",subnetId:i.subnetId}),{path:r,blocked:{hop:a-2,reason:"Target Subnet NSG denies inbound traffic",suggestion:"Add Subnet NSG inbound rule allowing "+n.protocol+"/"+n.port+" from "+p}};var P=re(i.nicNsg,"inbound",n.protocol,n.port,p,d,u,null);return r.push({hop:a++,type:"nic-nsg-inbound",id:i.nicNsg?B(i.nicNsg):"No NIC NSG",action:P.action,detail:"Target NIC NSG inbound",rule:P.rule}),P.action==="deny"?(r.push({hop:a++,type:"target",id:i.name||o.id,action:"block",detail:"Blocked by NIC NSG",subnetId:i.subnetId}),{path:r,blocked:{hop:a-2,reason:"Target NIC NSG denies inbound",suggestion:"Add NIC NSG inbound rule for "+n.protocol+"/"+n.port+" from source"}}):(r.push({hop:a++,type:"target",id:i.name||o.id,action:"allow",detail:"Target: "+(i.name||o.id)+" ("+o.type+")",subnetId:i.subnetId}),{path:r,blocked:null})}var T=re(s.nicNsg,"outbound",n.protocol,n.port,p,d,l,null);if(r.push({hop:a++,type:"nic-nsg-outbound",id:s.nicNsg?B(s.nicNsg):"No NIC NSG",action:T.action,detail:"Source NIC NSG outbound",rule:T.rule}),T.action==="deny")return r.push({hop:a++,type:"target",id:i.name||o.id,action:"block",detail:"Blocked by NIC NSG",subnetId:i.subnetId}),{path:r,blocked:{hop:a-2,reason:"Source NIC NSG denies outbound",suggestion:"Add NIC NSG outbound rule for "+n.protocol+"/"+n.port}};var w=re(s.subnetNsg,"outbound",n.protocol,n.port,p,d,l,null);if(r.push({hop:a++,type:"subnet-nsg-outbound",id:s.subnetNsg?B(s.subnetNsg):"No Subnet NSG",action:w.action,detail:"Source Subnet NSG outbound",rule:w.rule}),w.action==="deny")return r.push({hop:a++,type:"target",id:i.name||o.id,action:"block",detail:"Blocked by Subnet NSG",subnetId:i.subnetId}),{path:r,blocked:{hop:a-2,reason:"Source Subnet NSG denies outbound traffic",suggestion:"Add Subnet NSG outbound rule allowing "+n.protocol+"/"+n.port}};var L=Ft(s.subnetId,t),G=xo(L,d,l);if(r.push({hop:a++,type:"udr",id:L?B(L):"System Routes",action:G.action==="block"?"block":"allow",detail:"Route table lookup for "+d+": "+G.detail,rule:G.detail}),G.action==="block")return r.push({hop:a++,type:"target",id:i.name||o.id,action:"block",detail:"Target unreachable",subnetId:i.subnetId}),{path:r,blocked:{hop:a-2,reason:"Route table has no route to destination",suggestion:"Add a route to "+d+" via peering or VNet Gateway"}};var F=null;if((t.peerings||[]).forEach(function(K){var de=K.remoteVnetId||K.remoteVirtualNetwork&&K.remoteVirtualNetwork.id||"",Q=K.localVnetId||K.vnetId||"";(Q===s.vnetId&&de===i.vnetId||Q===i.vnetId&&de===s.vnetId)&&(F=K)}),F){var z=F.peeringState||"Connected";if(z!=="Connected")return r.push({hop:a++,type:"peering",id:B(F),action:"block",detail:"VNet Peering exists but state is "+z}),r.push({hop:a++,type:"target",id:i.name||o.id,action:"block",detail:"Target unreachable",subnetId:i.subnetId}),{path:r,blocked:{hop:a-2,reason:"VNet peering is not in Connected state",suggestion:"Ensure both sides of the peering are in Connected state"}};r.push({hop:a++,type:"peering",id:B(F),action:"allow",detail:"VNet Peering between "+s.vnetId+" and "+i.vnetId,rule:"Peering: "+B(F)})}else{var Z=!1;if((t.vnetGateways||[]).forEach(function(K){(K.vnetId===s.vnetId||K.vnetId===i.vnetId)&&(Z=!0)}),Z)r.push({hop:a++,type:"vnet-gateway",id:"VNet Gateway",action:"allow",detail:"VNet Gateway route between VNets"});else return r.push({hop:a++,type:"cross-vnet",id:"No route",action:"block",detail:"No peering or VNet Gateway connection between VNets"}),r.push({hop:a++,type:"target",id:i.name||o.id,action:"block",detail:"Target unreachable",subnetId:i.subnetId}),{path:r,blocked:{hop:a-2,reason:"No connectivity between VNets",suggestion:"Create a VNet peering or VNet Gateway connection"}}}var J=re(i.subnetNsg,"inbound",n.protocol,n.port,p,d,u,null);if(r.push({hop:a++,type:"subnet-nsg-inbound",id:i.subnetNsg?B(i.subnetNsg):"No Subnet NSG",action:J.action,detail:"Target Subnet NSG inbound",rule:J.rule}),J.action==="deny")return r.push({hop:a++,type:"target",id:i.name||o.id,action:"block",detail:"Blocked by Subnet NSG",subnetId:i.subnetId}),{path:r,blocked:{hop:a-2,reason:"Target Subnet NSG denies inbound traffic",suggestion:"Add Subnet NSG inbound rule allowing "+n.protocol+"/"+n.port+" from "+p}};var ie=re(i.nicNsg,"inbound",n.protocol,n.port,p,d,u,null);return r.push({hop:a++,type:"nic-nsg-inbound",id:i.nicNsg?B(i.nicNsg):"No NIC NSG",action:ie.action,detail:"Target NIC NSG inbound (cross-VNet)",rule:ie.rule}),ie.action==="deny"?(r.push({hop:a++,type:"target",id:i.name||o.id,action:"block",detail:"Blocked by NIC NSG",subnetId:i.subnetId}),{path:r,blocked:{hop:a-2,reason:"Target NIC NSG denies inbound from cross-VNet source",suggestion:"Add NIC NSG inbound rule for "+n.protocol+"/"+n.port}}):(r.push({hop:a++,type:"target",id:i.name||o.id,action:"allow",detail:"Target: "+(i.name||o.id)+" ("+o.type+")",subnetId:i.subnetId}),{path:r,blocked:null})}function cc(e,o,n,t){if(!t)return[];var r=Ee(o.type,o.id,t);if(!r)return[];var s=r.vnetId,i=[],a=[],l=e.type==="internet";(t.subnets||[]).forEach(function(b){if(b.name&&b.name.toLowerCase()==="azurebastionsubnet"){var m=b.vnetId;(l||m===s)&&a.push({ref:{type:"bastion",id:b.id},name:"Azure Bastion ("+(b.vnetId||"")+")",isPub:!0,defaultPort:443})}});var u=[];Object.keys(t.vmsBySub||{}).forEach(function(b){(t.vmsBySub[b]||[]).forEach(function(m){u.push(m)})}),u.forEach(function(b){var m=b.vnetId||((t.subnets||[]).find(function(g){return g.id===b.subnetId})||{}).vnetId;if(!(!l&&m!==s)&&b.id!==(o.type==="vm"?o.id:"")&&b.id!==(e.type==="vm"?e.id:"")){var h=b.publicIpAddress||t.pubSubs&&t.pubSubs.has(b.subnetId);a.push({ref:{type:"vm",id:b.id||b.name},name:B(b,b.id),isPub:!!h,defaultPort:22})}}),Object.keys(t.lbBySub||{}).forEach(function(b){var m=(t.subnets||[]).find(function(h){return h.id===b});!m||!l&&m.vnetId!==s||(t.lbBySub[b]||[]).forEach(function(h){h.id!==(o.type==="lb"?o.id:"")&&a.push({ref:{type:"lb",id:h.id||h.name},name:B(h,h.id),isPub:!0,defaultPort:443})})}),a.sort(function(b,m){return(m.isPub?1:0)-(b.isPub?1:0)});for(var p=0,d=0;d<a.length&&p<20&&i.length<5;d++){var c=a[d];p++;var f={protocol:"Tcp",port:c.defaultPort},y=He(e,c.ref,f,t);if(!y.blocked){var v=He(c.ref,o,n,t);v.blocked||i.push({via:{type:c.ref.type,id:c.ref.id,name:c.name},leg1Result:y,leg2Result:v,leg1Config:f})}}return i}var nn={};qe(nn,{_faDashRows:()=>on,_faDashState:()=>tn,_flowAnalysisCache:()=>en,_flowAnalysisMode:()=>Qo,classifyAllResources:()=>ui,detectBastions:()=>ci,discoverTrafficFlows:()=>bc,findBastionChains:()=>li,findEgressPaths:()=>ai,findIngressPaths:()=>ii,getFaDashRows:()=>hc,getFaDashState:()=>mc,getFlowAnalysisCache:()=>dc,getFlowAnalysisMode:()=>uc,setFaDashRows:()=>yc,setFaDashState:()=>gc,setFlowAnalysisCache:()=>fc,setFlowAnalysisMode:()=>pc});function ri(e,o,n,t){return typeof at=="function"?at(e,o,n,t):{blocked:!0,path:[]}}function lc(e,o,n,t){return typeof ct=="function"?ct(e,o,n,t):{blocked:!0,path:[]}}function si(e,o,n,t,r){return typeof He=="function"?He(e,o,n,t,r):{blocked:!0,path:[]}}var Qo=null,en=null,tn={section:"all",search:"",sort:"name",sortDir:"asc",page:1,perPage:50},on=null;function uc(){return Qo}function pc(e){Qo=e}function dc(){return en}function fc(e){en=e}function mc(){return tn}function gc(e){tn=e}function hc(){return on}function yc(e){on=e}function pe(e){return e.name||e.Name||e.id||"unknown"}function bc(e){if(!e)return null;let o=(e.nsgs||[]).length>0,n=(e.nsgs||[]).some(l=>(l.securityRules||[]).some(u=>(u.direction||"").toLowerCase()==="outbound")),t=ii(e),r=ai(e),s=ci(e),i=li(s,e),a=ui(e,t,i);return{ingressPaths:t,egressPaths:r,accessTiers:a,bastionChains:i,bastions:s,hasNsgData:o,hasNsgEgress:n}}function ii(e){let o=[];return(e.subnets||[]).forEach(n=>{if(!(e.pubSubs&&e.pubSubs.has(n.id)))return;let r=n.vnetId;(e.vmsBySub[n.id]||[]).forEach(s=>{[443,80,22].forEach(i=>{let a=ri({type:"vm",id:s.id||s.name},{protocol:"Tcp",port:i},e,{discovery:!0});a.blocked||o.push({from:"internet",to:{type:"vm",id:s.id||s.name},toName:pe(s),path:a.path,port:i,type:"direct",vnetId:r})})}),(e.lbBySub[n.id]||[]).forEach(s=>{let i=ri({type:"lb",id:s.id||s.name},{protocol:"Tcp",port:443},e,{discovery:!0});i.blocked||o.push({from:"internet",to:{type:"lb",id:s.id||s.name},toName:pe(s),path:i.path,port:443,type:"loadbalancer",vnetId:r})})}),o}function ai(e){let o=[],n=new Set;var t=[];return Object.keys(e.vmsBySub||{}).forEach(r=>{(e.vmsBySub[r]||[]).forEach(s=>t.push({vm:s,subnetId:r}))}),t.forEach(({vm:r,subnetId:s})=>{if(n.has(s))return;let i=lc({type:"vm",id:r.id||r.name},{protocol:"Tcp",port:443},e,{discovery:!0});if(!i.blocked){n.add(s);let a=i.path.some(l=>l.detail&&l.detail.includes("VirtualAppliance"))?"nva":i.path.some(l=>l.detail&&l.detail.includes("VirtualNetworkGateway"))?"gateway":"internet";o.push({from:{type:"vm",id:r.id||r.name},fromName:pe(r),to:"internet",subnetId:s,via:a})}}),o}function ci(e){let o=[],n=(e.nsgs||[]).length>0;(e.subnets||[]).forEach(r=>{r.name&&r.name.toLowerCase()==="azurebastionsubnet"&&o.push({type:"bastion",id:r.id,name:"Azure Bastion ("+(r.vnetId||"")+")",subnetId:r.id,vnetId:r.vnetId,isAzureBastion:!0})});var t=[];return Object.keys(e.vmsBySub||{}).forEach(r=>{(e.vmsBySub[r]||[]).forEach(s=>t.push(s))}),t.forEach(r=>{if(!(r.publicIpAddress||e.pubSubs&&e.pubSubs.has(r.subnetId)))return;let i=pe(r),a=/bastion|jump|ssh/i.test(i);if(n){let l=r.nicId?(e.nics||[]).find(f=>f.id===r.nicId):null,u=l&&(l.networkSecurityGroup||l.properties&&l.properties.networkSecurityGroup),p=u?(e.nsgs||[]).find(f=>f.id===u.id):null,d=(e.subnetNsgs||{})[r.subnetId],c=!1;if([p,d].forEach(f=>{f&&(f.securityRules||[]).forEach(y=>{if((y.direction||"").toLowerCase()!=="inbound"||(y.access||"").toLowerCase()!=="allow")return;let v=y.destinationPortRange||y.destinationPortRanges||"*",b=Array.isArray(v)?v.join(","):String(v);(b==="*"||b.includes("22"))&&(c=!0)})}),!c&&!a)return}else if(!a)return;o.push({type:"vm",id:r.id||r.name,name:i,subnetId:r.subnetId,vnetId:r.vnetId||((e.subnets||[]).find(l=>l.id===r.subnetId)||{}).vnetId})}),o}function li(e,o){let n=[],t=(o.nsgs||[]).length>0;return e.forEach(r=>{let s=[],i=new Set;var a=[];Object.keys(o.vmsBySub||{}).forEach(l=>{(o.vmsBySub[l]||[]).forEach(u=>a.push(u))}),a.forEach(l=>{if((l.id||l.name)===r.id||(l.vnetId||((o.subnets||[]).find(d=>d.id===l.subnetId)||{}).vnetId)!==r.vnetId||o.pubSubs&&o.pubSubs.has(l.subnetId))return;let p=pe(l);if(!t)s.length<50&&s.push({type:"vm",id:l.id||l.name,name:p});else if(i.has(l.subnetId))s.push({type:"vm",id:l.id||l.name,name:p});else{i.add(l.subnetId);let d=r.isAzureBastion?{type:"subnet",id:r.subnetId}:{type:"vm",id:r.id};si(d,{type:"vm",id:l.id||l.name},{protocol:"Tcp",port:22},o,{discovery:!0}).blocked||s.push({type:"vm",id:l.id||l.name,name:p})}}),Object.keys(o.dbBySub||{}).forEach(l=>{(o.dbBySub[l]||[]).forEach(u=>{if(((o.subnets||[]).find(c=>c.id===l)||{}).vnetId!==r.vnetId)return;let d=pe(u);if(!t)s.push({type:"sqldb",id:u.id||u.name,name:d});else{let c=u.port||1433,f=r.isAzureBastion?{type:"subnet",id:r.subnetId}:{type:"vm",id:r.id};si(f,{type:"sqldb",id:u.id||u.name},{protocol:"Tcp",port:c},o,{discovery:!0}).blocked||s.push({type:"sqldb",id:u.id||u.name,name:d})}})}),s.length>0&&n.push({bastion:r,targets:s})}),n}function ui(e,o,n){let t={internetFacing:[],bastionOnly:[],fullyPrivate:[],database:[]},r=new Set;o.forEach(a=>{r.add(a.to.type+":"+a.to.id)});let s=new Set;n.forEach(a=>{a.targets.forEach(l=>{s.add(l.type+":"+l.id)})});var i=[];return Object.keys(e.vmsBySub||{}).forEach(a=>{(e.vmsBySub[a]||[]).forEach(l=>i.push(l))}),i.forEach(a=>{let l="vm:"+(a.id||a.name),u={type:"vm",id:a.id||a.name,name:pe(a)};if(r.has(l)){t.internetFacing.push(u);return}if(s.has(l)){t.bastionOnly.push(u);return}t.fullyPrivate.push(u)}),Object.keys(e.lbBySub||{}).forEach(a=>{(e.lbBySub[a]||[]).forEach(l=>{let u="lb:"+(l.id||l.name),p={type:"lb",id:l.id||l.name,name:pe(l)};if(r.has(u)){t.internetFacing.push(p);return}t.fullyPrivate.push(p)})}),Object.keys(e.funcAppBySub||{}).forEach(a=>{(e.funcAppBySub[a]||[]).forEach(l=>{t.fullyPrivate.push({type:"functionapp",id:l.id||l.name,name:pe(l)})})}),Object.keys(e.dbBySub||{}).forEach(a=>{(e.dbBySub[a]||[]).forEach(l=>{t.database.push({type:"sqldb",id:l.id||l.name,name:pe(l)})})}),(e.redisCaches||[]).forEach(a=>{t.database.push({type:"redis",id:a.id||a.name,name:pe(a)})}),t}var ln={};qe(ln,{_loadedContexts:()=>Ie,_mergedCtx:()=>sn,_multiViewMode:()=>rn,_singleCtxBackup:()=>an,assignTenantColors:()=>$c,buildRlCtxFromData:()=>cn,buildTenantContext:()=>Nc,detectLocationFromCtx:()=>Gc,getLoadedContexts:()=>wc,getMergedCtx:()=>Cc,getMultiViewMode:()=>vc,getSingleCtxBackup:()=>Rc,getSubscriptionDisplayName:()=>Oc,getSubscriptions:()=>Ec,getTenantDisplayName:()=>Mc,getTenants:()=>kc,isLighthouse:()=>Pc,mergeContexts:()=>Tc,mergeTenantData:()=>Dc,setLoadedContexts:()=>Ic,setMergedCtx:()=>_c,setMultiViewMode:()=>Sc,setSingleCtxBackup:()=>Ac});var Ut=["#3b82f6","#ef4444","#10b981","#f59e0b","#8b5cf6","#ec4899","#14b8a6","#f97316","#6366f1","#84cc16","#06b6d4","#e11d48","#a855f7","#22c55e","#eab308"],rn=!1,Ie=[],sn=null,an=null;function vc(){return rn}function Sc(e){rn=e}function wc(){return Ie}function Ic(e){Ie=e}function Cc(){return sn}function _c(e){sn=e}function Rc(){return an}function Ac(e){an=e}function pi(e){if(!e)return"";let o=e.match(/\/subscriptions\/([^/]+)/i);return o?o[1]:""}function di(e){if(!e)return"";let o=e.match(/\/resourceGroups\/([^/]+)/i);return o?o[1]:""}function Nc(e){let o=new Map,n=new Map,t=new Map;return(e||[]).forEach(r=>{let s=pi(r.id)||r._subscriptionId||"",i=di(r.id)||r._resourceGroup||"",a=Ze(r)||r._tenantId||"default",l=r._isLighthouse===!0;s&&a&&n.set(s,a),o.has(a)||o.set(a,{tenantId:a,displayName:r._tenantDisplayName||a,subscriptions:new Map,isLighthouse:l});let u=o.get(a);if(l&&(u.isLighthouse=!0),s&&!u.subscriptions.has(s)&&u.subscriptions.set(s,{subscriptionId:s,displayName:r._subscriptionDisplayName||s,resourceGroups:new Map,isLighthouse:l}),s&&i){let p=u.subscriptions.get(s);p.resourceGroups.has(i)||p.resourceGroups.set(i,[]),p.resourceGroups.get(i).push(r);let d=s+"/"+i;t.has(d)||t.set(d,[]),t.get(d).push(r.id||"")}r._tenantId=a,r._subscriptionId=s,r._resourceGroup=i,r._isLighthouse=l}),{tenants:o,subscriptionToTenant:n,resourceGroupIndex:t}}function kc(){let e=new Map;return Ie.forEach(o=>{let n=o.tenantId||"default";e.has(n)||e.set(n,{tenantId:n,displayName:o.tenantDisplayName||n,subscriptions:new Set,resourceCount:0,isLighthouse:o.isLighthouse||!1,color:o.color||Ut[0]});let t=e.get(n);o.subscriptionId&&t.subscriptions.add(o.subscriptionId),t.resourceCount+=(o.rlCtx?.vnets?.length||0)+(o.rlCtx?.subnets?.length||0),o.isLighthouse&&(t.isLighthouse=!0)}),[...e.values()].map(o=>({...o,subscriptionCount:o.subscriptions.size,subscriptions:[...o.subscriptions]}))}function Ec(e){let o=new Map;return Ie.forEach(n=>{if(e&&n.tenantId!==e)return;let t=n.subscriptionId||"";t&&(o.has(t)||o.set(t,{subscriptionId:t,displayName:n.subscriptionDisplayName||n.subscriptionLabel||t,tenantId:n.tenantId||"default",isLighthouse:n.isLighthouse||!1,color:n.color||Ut[0],resourceGroups:new Set}),n.resourceGroup&&o.get(t).resourceGroups.add(n.resourceGroup))}),[...o.values()].map(n=>({...n,resourceGroups:[...n.resourceGroups]}))}function $c(e){let o=new Map;return e.map(t=>typeof t=="string"?t:t.tenantId).forEach((t,r)=>{o.set(t,Ut[r%Ut.length])}),Ie.forEach(t=>{t.tenantId&&o.has(t.tenantId)&&(t.color=o.get(t.tenantId))}),o}function Pc(e){return e?e._isLighthouse===!0:!1}function cn(e,o){try{let n=function(E){let j=e[E];if(!j)return null;if(typeof j=="string"){let ee=pt(j);return ee!==null&&(e[E]=ee),ee}return j},Z=function(E){return E&&(E._subscriptionId=pi(E.id)||E._subscriptionId||t||"default",E._resourceGroup=di(E.id)||E._resourceGroup||"",E._tenantId=Ze(E)||E._tenantId||"",E._location=E.location||"",E)},ie=function(E){E&&!E._location&&E._vnetId&&J[E._vnetId]&&(E._location=J[E._vnetId])},t=o||"",r=V(n("in_vnets"),["value"]),s=V(n("in_subnets"),["value"]),i=V(n("in_nsgs"),["value"]),a=V(n("in_route_tables"),["value"]),l=V(n("in_nics"),["value"]),u=V(n("in_nat_gateways"),["value"]),p=V(n("in_public_ips"),["value"]),d=V(n("in_vms"),["value"]),c=V(n("in_lbs"),["value"]),f=V(n("in_app_gateways"),["value"]),y=V(n("in_peerings"),["value"]),v=V(n("in_vpn_gateways"),["value"]),b=V(n("in_firewalls"),["value"]),m=V(n("in_bastion"),["value"]),h=V(n("in_private_dns"),["value"]),g=V(n("in_sql"),["value"]),I=V(n("in_aks"),["value"]),$=V(n("in_functions"),["value"]),P=V(n("in_appservices"),["value"]),T=V(n("in_redis"),["value"]),w=V(n("in_cosmos"),["value"]),L=V(n("in_storage"),["value"]),G=V(n("in_private_endpoints"),["value"]),F=V(n("in_disks"),["value"]),z=V(n("in_waf"),["value"]);[r,s,i,a,l,u,p,d,c,f,y,v,b,m,h,g,I,$,P,T,w,L,G,F,z].forEach(E=>E.forEach(Z));let J={};s.forEach(E=>{let j=E._vnetId||"";j&&E._location&&(J[j]=E._location)}),[i,a,l,u].forEach(E=>E.forEach(ie));let K=new Set,de=new Set;r.forEach(E=>{E._subscriptionId&&E._subscriptionId!=="default"&&K.add(E._subscriptionId),E._tenantId&&de.add(E._tenantId)});let Q=K.size>1,he=de.size>1,S=new Set;r.forEach(E=>{E._location&&S.add(E._location)});let C=S.size>1,D=new Set(r.map(E=>E.id));s.forEach(E=>{if(!E._vnetId){let j=(E.id||"").split("/subnets/");j.length===2&&(E._vnetId=j[0])}});let N={},O={},x={},A={};l.forEach(E=>{(E.properties?.ipConfigurations||[]).forEach(ee=>{let ae=ee.properties?.subnet?.id||"";ae&&(x[ae]||(x[ae]=[]),x[ae].push(E))})}),d.forEach(E=>{(E.properties?.networkProfile?.networkInterfaces||[]).forEach(ee=>{let ae=l.find(Ln=>Ln.id===ee.id);ae&&(ae.properties?.ipConfigurations||[]).forEach(hi=>{let _e=hi.properties?.subnet?.id||"";_e&&(O[_e]||(O[_e]=[]),O[_e].push(E),N[_e]||(N[_e]=[]),N[_e].push(E))})})}),c.forEach(E=>{(E.properties?.frontendIPConfigurations||[]).forEach(j=>{let ee=j.properties?.subnet?.id||"";ee&&(A[ee]||(A[ee]=[]),A[ee].push(E))})});let U={};s.forEach(E=>{let j=E.properties?.networkSecurityGroup?.id||E.nsgId;if(j){let ee=i.find(ae=>ae.id===j);ee&&(U[E.id]=ee)}});let Y={};s.forEach(E=>{let j=E.properties?.routeTable?.id||E.routeTableId;if(j){let ee=a.find(ae=>ae.id===j);ee&&(Y[E.id]=ee)}});let fe={};i.forEach(E=>{let j=E._vnetId||"";j&&(fe[j]||(fe[j]=[]),fe[j].push(E))});let Ce={};return G.forEach(E=>{let j=E.properties?.subnet?.id||"";j&&(Ce[j]||(Ce[j]=[]),Ce[j].push(E))}),{vnets:r,subnets:s,nsgs:i,routeTables:a,nics:l,natGateways:u,publicIps:p,vms:d,lbs:c,appGateways:f,peerings:y,vpnGateways:v,firewalls:b,bastionHosts:m,privateDnsZones:h,sqlServers:g,aksClusters:I,functionApps:$,appServices:P,redisCaches:T,cosmosAccounts:w,storageAccounts:L,privateEndpoints:G,disks:F,wafPolicies:z,resourcesBySub:N,vmBySub:O,nicBySub:x,lbBySub:A,nsgBySub:U,rtBySub:Y,nsgByVnet:fe,peBySub:Ce,_subscriptions:K,_tenants:de,_locations:S,_multiSubscription:Q,_multiTenant:he,_multiLocation:C}}catch(n){return console.warn("buildRlCtxFromData error:",n),null}}function Dc(e,o,n){if(!e){let t={};return o.forEach(r=>{let s=(r.type||"").toLowerCase(),i="in_misc";s.includes("virtualnetwork")&&!s.includes("subnet")?i="in_vnets":s.includes("subnet")?i="in_subnets":s.includes("networksecuritygroup")?i="in_nsgs":s.includes("routetable")?i="in_route_tables":s.includes("networkinterface")?i="in_nics":s.includes("natgateway")?i="in_nat_gateways":s.includes("publicipaddress")?i="in_public_ips":s.includes("virtualmachine")?i="in_vms":s.includes("loadbalancer")?i="in_lbs":s.includes("applicationgateway")&&(i="in_app_gateways"),t[i]||(t[i]={value:[]}),t[i].value.push(r)}),cn(t,n)}return o.forEach(t=>{t._tenantLabel=n;let r=(t.type||"").toLowerCase();r.includes("virtualnetwork")&&!r.includes("subnet")?e.vnets.push(t):r.includes("subnet")?e.subnets.push(t):r.includes("networksecuritygroup")?e.nsgs.push(t):r.includes("virtualmachine")&&e.vms.push(t)}),e}function Mc(e){if(!e||e==="default")return"Default Tenant";let o=Ie.find(n=>n.tenantId===e);return o?.tenantDisplayName?o.tenantDisplayName:e.length>12?e.substring(0,8)+"...":e}function Oc(e){if(!e||e==="default")return"Default Subscription";let o=Ie.find(n=>n.subscriptionId===e);return o?.subscriptionDisplayName||o?.subscriptionLabel?o.subscriptionDisplayName||o.subscriptionLabel:e.length>12?e.substring(0,8)+"...":e}function Tc(e){let o=e.filter(t=>t.visible);if(!o.length)return null;if(o.forEach(t=>{!t.rlCtx&&t.textareas&&(t.rlCtx=cn(t.textareas,t.subscriptionLabel))}),o.length===1)return o[0].rlCtx;let n={vnets:[],subnets:[],nsgs:[],routeTables:[],nics:[],natGateways:[],publicIps:[],vms:[],lbs:[],appGateways:[],peerings:[],vpnGateways:[],firewalls:[],bastionHosts:[],privateDnsZones:[],sqlServers:[],aksClusters:[],functionApps:[],appServices:[],redisCaches:[],cosmosAccounts:[],storageAccounts:[],privateEndpoints:[],disks:[],wafPolicies:[],resourcesBySub:{},vmBySub:{},nicBySub:{},lbBySub:{},nsgBySub:{},rtBySub:{},nsgByVnet:{},peBySub:{},_subscriptions:new Set,_tenants:new Set,_locations:new Set,_multiSubscription:!0,_multiTenant:!1,_multiLocation:!1};return o.forEach(t=>{let r=t.rlCtx;if(!r)return;let s=l=>(l&&(l._subscriptionId=l._subscriptionId||t.subscriptionId,l._tenantId=l._tenantId||t.tenantId,l._subscriptionLabel=t.subscriptionLabel,l._ctxColor=t.color,l._isLighthouse=t.isLighthouse||l._isLighthouse||!1),l);["vnets","subnets","nsgs","routeTables","nics","natGateways","publicIps","vms","lbs","appGateways","peerings","vpnGateways","firewalls","bastionHosts","privateDnsZones","sqlServers","aksClusters","functionApps","appServices","redisCaches","cosmosAccounts","storageAccounts","privateEndpoints","disks","wafPolicies"].forEach(l=>{r[l]&&Array.isArray(r[l])&&r[l].forEach(u=>{s(u),n[l].push(u)})}),r._subscriptions&&r._subscriptions.forEach(l=>n._subscriptions.add(l)),n._subscriptions.add(t.subscriptionId),r._tenants&&r._tenants.forEach(l=>n._tenants.add(l)),t.tenantId&&n._tenants.add(t.tenantId),r._locations&&r._locations.forEach(l=>n._locations.add(l)),["resourcesBySub","vmBySub","nicBySub","lbBySub","nsgBySub","rtBySub","nsgByVnet","peBySub"].forEach(l=>{if(!r[l])return;let u=r[l];(u instanceof Map?[...u.keys()]:Object.keys(u)).forEach(d=>{let c=u instanceof Map?u.get(d):u[d];Array.isArray(c)?(n[l][d]||(n[l][d]=[]),c.forEach(f=>n[l][d].push(f))):n[l][d]||(n[l][d]=c)})})}),n._multiTenant=n._tenants.size>1,n._multiSubscription=n._subscriptions.size>1,n._multiLocation=n._locations.size>1,n}function Gc(e){if(!e)return"unknown";let o=(e.vnets||[])[0];if(o&&o.location)return o.location;let n=(e.vms||[])[0];return n&&n.location?n.location:"unknown"}var Zt={};qe(Zt,{COL_GAP:()=>vn,GW_INSIDE_GAP:()=>yn,GW_INSIDE_H:()=>hn,GW_INSIDE_W:()=>gn,GW_ROW_H:()=>bn,LINE_H:()=>Vt,PX:()=>Bt,SUB_GAP:()=>dn,SUB_H_MIN:()=>jt,SUB_W:()=>pn,TOP_MARGIN:()=>Sn,VNET_HDR:()=>mn,VNET_PAD:()=>fn,addPolyEdge:()=>Pn,addRect:()=>$n,buildPolyConnector:()=>Kt,buildShape:()=>qt,buildSubText:()=>Wt,buildVsdxXml:()=>Dn,computePageDimensions:()=>Tn,computeSubnetHeights:()=>On,getIdMap:()=>Nn,getPolyEdges:()=>An,getShapes:()=>Rn,gwStyles:()=>wn,resetShapeState:()=>_n,resolveColor:()=>Mn,sanitizeName:()=>En,setIdMapEntry:()=>kn,toIn:()=>se,uid:()=>ut,xmlEsc:()=>We});var Bt=96,pn=520,jt=90,dn=24,fn=50,mn=80,gn=160,hn=50,yn=16,bn=70,vn=280,Vt=15,Sn=80;function se(e){return e/Bt}var wn={FW:{color:"#059669",pattern:1,label:"Azure Firewall",fill:"#ECFDF5",border:"#059669"},NAT:{color:"#D97706",pattern:2,label:"NAT Gateway",fill:"#FFFBEB",border:"#D97706"},VHUB:{color:"#2563EB",pattern:1,label:"Virtual Hub",fill:"#EFF6FF",border:"#2563EB"},VGW:{color:"#7C3AED",pattern:4,label:"VPN Gateway",fill:"#F5F3FF",border:"#7C3AED"},PCX:{color:"#EA580C",pattern:2,label:"VNet Peering",fill:"#FFF7ED",border:"#EA580C"},PE:{color:"#0891B2",pattern:3,label:"Private Endpoint",fill:"#ECFEFF",border:"#0891B2"},BAST:{color:"#0D9488",pattern:1,label:"Bastion Host",fill:"#F0FDFA",border:"#0D9488"},GW:{color:"#6B7280",pattern:1,label:"Gateway",fill:"#F9FAFB",border:"#6B7280"}},In=1,lt=[],Ht=[],Cn={};function _n(){In=1,lt=[],Ht=[],Cn={}}function Rn(){return lt}function An(){return Ht}function Nn(){return Cn}function kn(e,o){Cn[e]=o}function We(e){return String(e||"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;")}function ut(){return"{"+crypto.randomUUID()+"}"}function En(e){return e?e.replace(/[^a-zA-Z0-9_-]/g,"_").replace(/^[0-9]/,"r$&").replace(/-/g,"_").toLowerCase():"unnamed"}function $n(e,o,n,t,r,s,i,a,l={}){let u=In++;return lt.push({id:u,type:"rect",x:e,y:o,w:n,h:t,fill:r,stroke:s,strokeW:i,text:a,dashed:l.dashed||!1,fontSize:l.fontSize||11,fontColor:l.fontColor||"#1F2937",bold:l.bold||!1,topAlign:l.topAlign||!1,props:l.props||[],hAlign:l.hAlign||"left",linePattern:l.linePattern||1}),u}function Pn(e,o,n,t,r){Ht.push({waypoints:e,color:o,width:n,linePattern:t||1,label:r||"",id:In++})}function Wt(e,o){let{pubSubs:n,instBySub:t,eniBySub:r,lbBySub:s,subRT:i}=o,a=n.has(e.SubnetId),l=t[e.SubnetId]||[],u=r[e.SubnetId]||[],p=s[e.SubnetId]||[],d=[];d.push((a?"[PUBLIC] ":"[PRIVATE] ")+dt(e,e.SubnetId)),d.push(e.CidrBlock+"  |  "+(e.AvailabilityZone||""));let c=[];l.length&&c.push(l.length+" VM"),u.length&&c.push(u.length+" NIC"),p.length&&c.push(p.length+" LB"),c.length&&d.push(c.join(" | "));let f=i[e.SubnetId];if(f){let y=(f.Routes||[]).filter(v=>{let b=v.GatewayId||v.NatGatewayId||v.TransitGatewayId||v.VpcPeeringConnectionId;return b&&b!=="local"});y.length&&(d.push("Routes:"),y.forEach(v=>{let b=v.DestinationCidrBlock||v.DestinationPrefixListId||"?",m=v.GatewayId||v.NatGatewayId||v.TransitGatewayId||v.VpcPeeringConnectionId;d.push("  "+b+" -> "+ft(m||"")+" "+$e(m))}))}return{text:d.join(`
`),lineCount:d.length}}function qt(e,o){let n=se(e.w),t=se(e.h),r=se(e.x)+n/2,s=o-(se(e.y)+t/2),i=e.linePattern||1,a=e.dashed?'<Cell N="LinePattern" V="2"/>':i!==1?'<Cell N="LinePattern" V="'+i+'"/>':"",l=se(e.strokeW||1),u=(e.fontSize||11)/72,p='<Section N="Geometry" IX="0"><Cell N="NoFill" V="0"/><Cell N="NoLine" V="0"/><Row T="MoveTo" IX="1"><Cell N="X" V="0"/><Cell N="Y" V="0"/></Row><Row T="LineTo" IX="2"><Cell N="X" V="'+n+'"/><Cell N="Y" V="0"/></Row><Row T="LineTo" IX="3"><Cell N="X" V="'+n+'"/><Cell N="Y" V="'+t+'"/></Row><Row T="LineTo" IX="4"><Cell N="X" V="0"/><Cell N="Y" V="'+t+'"/></Row><Row T="LineTo" IX="5"><Cell N="X" V="0"/><Cell N="Y" V="0"/></Row></Section>',d=e.topAlign?0:1,c=e.hAlign==="center"?1:0,f=e.props&&e.props.length?'<Section N="Property">'+e.props.map((y,v)=>'<Row N="Row_'+v+'"><Cell N="Label" V="'+We(y.label)+'"/><Cell N="Value" V="'+We(y.val)+'"/><Cell N="Type" V="0"/></Row>').join("")+"</Section>":"";return'<Shape ID="'+e.id+'" NameU="Shape'+e.id+'" Type="Shape" UniqueID="'+ut()+'"><Cell N="PinX" V="'+r+'"/><Cell N="PinY" V="'+s+'"/><Cell N="Width" V="'+n+'"/><Cell N="Height" V="'+t+'"/><Cell N="LocPinX" V="'+n/2+'"/><Cell N="LocPinY" V="'+t/2+'"/><Cell N="TxtWidth" V="'+n+'"/><Cell N="TxtHeight" V="'+t+'"/><Cell N="TxtPinX" V="'+n/2+'"/><Cell N="TxtPinY" V="'+t/2+'"/><Cell N="TxtLocPinX" V="'+n/2+'"/><Cell N="TxtLocPinY" V="'+t/2+'"/><Cell N="FillForegnd" V="'+e.fill+'"/><Cell N="FillBkgnd" V="'+e.fill+'"/><Cell N="LineColor" V="'+e.stroke+'"/><Cell N="LineWeight" V="'+l+'"/><Cell N="VerticalAlign" V="'+d+'"/><Cell N="HorzAlign" V="'+c+'"/><Cell N="TopMargin" V="0.06"/><Cell N="BottomMargin" V="0.06"/><Cell N="LeftMargin" V="0.1"/><Cell N="RightMargin" V="0.1"/>'+a+'<Section N="Character" IX="0"><Row IX="0"><Cell N="Font" V="Calibri"/><Cell N="Color" V="'+(e.fontColor||"#000000")+'"/><Cell N="Size" V="'+u+'"/><Cell N="Style" V="'+(e.bold?1:0)+'"/></Row></Section>'+p+f+"<Text>"+We(e.text)+"</Text></Shape>"}function Kt(e,o){let n=e.waypoints.map(l=>({x:se(l.x),y:o-se(l.y)}));if(n.length<2)return"";let t=n[0],r=n[n.length-1],s=se(e.width||1),i=e.id,a='<Row T="MoveTo" IX="1"><Cell N="X" V="'+t.x+'"/><Cell N="Y" V="'+t.y+'"/></Row>';for(let l=1;l<n.length;l++)a+='<Row T="LineTo" IX="'+(l+1)+'"><Cell N="X" V="'+n[l].x+'"/><Cell N="Y" V="'+n[l].y+'"/></Row>';return'<Shape ID="'+i+'" NameU="Conn.'+i+'" Type="Shape" UniqueID="'+ut()+'"><Cell N="ObjType" V="2"/><Cell N="BeginX" V="'+t.x+'"/><Cell N="BeginY" V="'+t.y+'"/><Cell N="EndX" V="'+r.x+'"/><Cell N="EndY" V="'+r.y+'"/><Cell N="LineColor" V="'+(e.color||"#6B7280")+'"/><Cell N="LineWeight" V="'+s+'"/><Cell N="LinePattern" V="'+(e.linePattern||1)+'"/><Cell N="BeginArrow" V="0"/><Cell N="EndArrow" V="5"/><Cell N="EndArrowSize" V="2"/><Section N="Geometry" IX="0"><Cell N="NoFill" V="1"/><Cell N="NoLine" V="0"/>'+a+"</Section></Shape>"}function Dn(e,o){let n="";lt.forEach(p=>{n+=qt(p,o)}),Ht.forEach(p=>{n+=Kt(p,o)});let t='<?xml version="1.0" encoding="utf-8"?><PageContents xmlns="http://schemas.microsoft.com/office/visio/2012/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><Shapes>'+n+"</Shapes></PageContents>",r='<?xml version="1.0" encoding="utf-8"?><Pages xmlns="http://schemas.microsoft.com/office/visio/2012/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><Page ID="0" Name="Azure Network Map" NameU="Azure Network Map"><PageSheet><Cell N="PageWidth" V="'+e+'"/><Cell N="PageHeight" V="'+o+'"/><Cell N="PrintPageOrientation" V="2"/></PageSheet><Rel r:id="rId1"/></Page></Pages>';return{page1:t,pagesXml:r,docXml:'<?xml version="1.0" encoding="utf-8"?><VisioDocument xmlns="http://schemas.microsoft.com/office/visio/2012/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><DocumentProperties><Creator>Azure Network Map Tool</Creator><Description>Azure Network Infrastructure Diagram</Description></DocumentProperties></VisioDocument>',contentTypes:'<?xml version="1.0" encoding="utf-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Override PartName="/visio/document.xml" ContentType="application/vnd.ms-visio.drawing.main+xml"/><Override PartName="/visio/pages/pages.xml" ContentType="application/vnd.ms-visio.pages+xml"/><Override PartName="/visio/pages/page1.xml" ContentType="application/vnd.ms-visio.page+xml"/></Types>',topRels:'<?xml version="1.0" encoding="utf-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/document" Target="visio/document.xml"/></Relationships>',docRels:'<?xml version="1.0" encoding="utf-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/pages" Target="pages/pages.xml"/></Relationships>',pagesRels:'<?xml version="1.0" encoding="utf-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.microsoft.com/visio/2010/relationships/page" Target="page1.xml"/></Relationships>'}}var un=new Map;function Mn(e){if(un.has(e))return un.get(e);if(typeof document>"u")return"#888888";let o=document.createElement("div");o.style.color=e,document.body.appendChild(o);let n=getComputedStyle(o).color;document.body.removeChild(o);let t=n.match(/(\d+)/g);if(!t)return"#888888";let r="#"+t.slice(0,3).map(s=>(+s).toString(16).padStart(2,"0")).join("");return un.set(e,r),r}function On(e,o){let n={};return e.forEach(t=>{let r=Wt(t,o);n[t.SubnetId]=Math.max(jt,r.lineCount*Vt+30)}),n}function Tn(e,o,n,t){let r=e+200,s=o+(n+2)*t+300;lt.forEach(l=>{r=Math.max(r,l.x+l.w+120),s=Math.max(s,l.y+l.h+120)});let i=se(r)+2,a=se(s)+2;return{pgWpx:r,pgHpx:s,pgW:i,pgH:a}}var Yt=typeof window<"u"?window:null;if(Yt){Yt.resolveColor=Mn,Yt._sanitizeName=En;let e=null;Object.defineProperty(Yt,"_vsdx",{get(){return e||(e={resetShapeState:_n,getShapes:Rn,getPolyEdges:An,getIdMap:Nn,setIdMapEntry:kn,xmlEsc:We,uid:ut,addRect:$n,addPolyEdge:Pn,buildSubText:Wt,buildShape:qt,buildPolyConnector:Kt,buildVsdxXml:Dn,computeSubnetHeights:On,computePageDimensions:Tn,gwStyles:wn,PX:Bt,SUB_W:pn,SUB_H_MIN:jt,SUB_GAP:dn,VNET_PAD:fn,VNET_HDR:mn,GW_INSIDE_W:gn,GW_INSIDE_H:hn,GW_INSIDE_GAP:yn,GW_ROW_H:bn,COL_GAP:vn,LINE_H:Vt,TOP_MARGIN:Sn,toIn:se}),e},configurable:!0})}function Gn(e){if(e){var o=e.tags;o&&!Array.isArray(o)&&typeof o=="object"&&(e.Tags=Object.keys(o).map(function(n){return{Key:n,Value:o[n]||""}})),!e.Tags&&!e.tags&&e.name&&(e.Tags=[{Key:"Name",Value:e.name}])}}function fi(e){var o=[e.vpcs,e.subnets,e.rts,e.sgs,e.enis,e.igws,e.nats,e.vpces,e.instances,e.albs,e.tgs,e.peerings,e.vpns,e.volumes,e.snapshots,e.s3bk,e.zones,e.wafAcls,e.rdsInstances,e.ecsServices,e.lambdaFns,e.ecacheClusters,e.redshiftClusters,e.tgwAttachments,e.cfDistributions];o.forEach(function(t){t&&t.forEach(function(r){Gn(r),r.properties&&r.properties!==r&&Object.keys(r.properties).forEach(function(s){s in r||(r[s]=r.properties[s])}),r&&!r.properties&&Object.defineProperty(r,"properties",{value:r,writable:!0,configurable:!0}),["ipConfigurations","securityRules","defaultSecurityRules","routes","frontendIPConfigurations","gatewayIPConfigurations","backendPools","originGroups","backends","origins","privateLinkServiceConnections","privateEndpointConnections","agentPoolProfiles","virtualNetworkLinks","loadBalancingRules"].forEach(function(s){r[s]&&Array.isArray(r[s])&&r[s].forEach(function(i){i&&typeof i=="object"&&!i.properties&&Object.defineProperty(i,"properties",{value:i,writable:!0,configurable:!0})})})})}),e.vpcs&&e.vpcs.forEach(function(t){t.VpcId||(t.VpcId=t.id||""),t.CidrBlock||(t.CidrBlock=t.addressSpace&&t.addressSpace.addressPrefixes&&t.addressSpace.addressPrefixes[0]||"")}),e.subnets&&e.subnets.forEach(function(t){t.SubnetId||(t.SubnetId=t.id||""),t.VpcId||(t.VpcId=(t.id||"").split("/subnets/")[0]||""),t.CidrBlock||(t.CidrBlock=t.addressPrefix||(t.addressPrefixes||[])[0]||"")}),e.rts&&e.rts.forEach(function(t){t.RouteTableId||(t.RouteTableId=t.id||"");var r=(t.subnets||[]).map(function(a){return a.id}).filter(Boolean);(e.subnets||[]).forEach(function(a){var l=a.properties||a;l.routeTable&&String(l.routeTable.id).toLowerCase()===String(t.RouteTableId).toLowerCase()&&r.push(a.SubnetId||a.id)});var s=t.Associations||[];if(r.forEach(function(a){s.some(function(l){return String(l.SubnetId).toLowerCase()===a.toLowerCase()})||s.push({SubnetId:a})}),t.Associations=s,!t.VpcId){var i=s.find(function(a){return a.SubnetId});i&&(t.VpcId=i.SubnetId.split("/subnets/")[0]||"")}!t.Routes&&t.routes&&(t.Routes=t.routes.map(function(a){var l=a.properties||a;return{DestinationCidrBlock:l.addressPrefix||"",GatewayId:l.nextHopType||"",State:"active",_azRoute:a}}))}),e.sgs&&e.sgs.forEach(function(t){if(t.GroupId||(t.GroupId=t.id||""),t.GroupName||(t.GroupName=t.name||""),!t.VpcId&&t.subnets&&t.subnets[0]&&t.subnets[0].id&&(t.VpcId=t.subnets[0].id.split("/subnets/")[0]||""),!t.IpPermissions&&(t.securityRules||t.defaultSecurityRules)){var r=[].concat(t.securityRules||[]).concat(t.defaultSecurityRules||[]);t.IpPermissions=r.filter(function(s){return(s.direction||"").toLowerCase()==="inbound"}).map(function(s){return{IpProtocol:(s.protocol||"*").toLowerCase(),FromPort:s.destinationPortRange==="*"?0:parseInt(s.destinationPortRange)||0,ToPort:s.destinationPortRange==="*"?65535:parseInt((s.destinationPortRange||"").split("-").pop())||0,IpRanges:[{CidrIp:s.sourceAddressPrefix||"*"}],_azRule:s}}),t.IpPermissionsEgress=r.filter(function(s){return(s.direction||"").toLowerCase()==="outbound"}).map(function(s){return{IpProtocol:(s.protocol||"*").toLowerCase(),FromPort:s.destinationPortRange==="*"?0:parseInt(s.destinationPortRange)||0,ToPort:s.destinationPortRange==="*"?65535:parseInt((s.destinationPortRange||"").split("-").pop())||0,IpRanges:[{CidrIp:s.destinationAddressPrefix||"*"}],_azRule:s}})}}),e.enis&&e.enis.forEach(function(t){t.NetworkInterfaceId||(t.NetworkInterfaceId=t.id||""),!t.SubnetId&&t.ipConfigurations&&t.ipConfigurations[0]&&t.ipConfigurations[0].subnet&&(t.SubnetId=t.ipConfigurations[0].subnet.id||""),!t.VpcId&&t.SubnetId&&(t.VpcId=(t.SubnetId||"").split("/subnets/")[0]||"")}),e.igws&&e.igws.forEach(function(t){t.InternetGatewayId||(t.InternetGatewayId=t.id||"");var r=(t.ipConfigurations||[])[0]||{},s=r.properties||r;t.SubnetId||(t.SubnetId=(s.subnet||{}).id||""),!t.VpcId&&t.SubnetId&&(t.VpcId=t.SubnetId.split("/subnets/")[0]),!t.Attachments&&t.VpcId&&(t.Attachments=[{VpcId:t.VpcId}])}),e.nats&&e.nats.forEach(function(t){t.NatGatewayId||(t.NatGatewayId=t.id||""),!t.SubnetId&&t.subnets&&t.subnets[0]&&(t.SubnetId=t.subnets[0].id||""),!t.VpcId&&t.SubnetId&&(t.VpcId=(t.SubnetId||"").split("/subnets/")[0]||"")}),e.vpces&&e.vpces.forEach(function(t){if(t.VpcEndpointId||(t.VpcEndpointId=t.id||""),!t.ServiceName&&t.privateLinkServiceConnections&&t.privateLinkServiceConnections[0]){var r=t.privateLinkServiceConnections[0];t.ServiceName=r.groupIds&&r.groupIds[0]||r.privateLinkServiceId||""}!t.SubnetId&&t.subnet&&(t.SubnetId=t.subnet.id||""),!t.VpcId&&t.SubnetId&&(t.VpcId=(t.SubnetId||"").split("/subnets/")[0]||"")}),e.instances&&e.instances.forEach(function(t){t.InstanceId||(t.InstanceId=t.id||""),!t.InstanceType&&t.hardwareProfile&&(t.InstanceType=t.hardwareProfile.vmSize||"");var r=t.networkProfile&&t.networkProfile.networkInterfaces||[],s=r.find(function(p){return p.primary||p.properties&&p.properties.primary})||r[0];s&&(t._nicId=s.id||"");var i=(e.enis||[]).find(function(p){return(p.id||p.NetworkInterfaceId||"").toLowerCase()===(t._nicId||"").toLowerCase()});if(i){var a=i.ipConfigurations||[],l=a.find(function(p){return(p.properties||p).primary})||a[0],u=l&&(l.properties||l)||{};t.SubnetId||(t.SubnetId=(u.subnet||{}).id||i.SubnetId||""),!t.VpcId&&t.SubnetId&&(t.VpcId=t.SubnetId.split("/subnets/")[0]),t.PrivateIpAddress||(t.PrivateIpAddress=u.privateIPAddress||""),!t.SecurityGroups&&i.networkSecurityGroup&&(t.SecurityGroups=[{GroupId:i.networkSecurityGroup.id}]),t._asgIds=(u.applicationSecurityGroups||[]).map(function(p){return p.id}),t.hasPublicIp=!!u.publicIPAddress}}),e.albs&&e.albs.forEach(function(t){t.LoadBalancerArn||(t.LoadBalancerArn=t.id||""),t.LoadBalancerName||(t.LoadBalancerName=t.name||""),!t.AvailabilityZones&&t.frontendIPConfigurations&&(t.AvailabilityZones=t.frontendIPConfigurations.filter(function(r){return r.subnet}).map(function(r){return{SubnetId:r.subnet.id||""}}))}),e.tgs&&e.tgs.forEach(function(t){t.TargetGroupArn||(t.TargetGroupArn=t.id||""),t.TargetGroupName||(t.TargetGroupName=t.name||""),!t.LoadBalancerArns&&t.loadBalancingRules&&(t.LoadBalancerArns=t.loadBalancingRules.map(function(r){return(r.id||"").split("/loadBalancingRules/")[0]}).filter(Boolean))}),e.peerings&&e.peerings.forEach(function(t){t.VpcPeeringConnectionId||(t.VpcPeeringConnectionId=t.id||"");var r=(t.localVirtualNetwork||{}).id||t.localVnetId||(t.id||"").match(/^(.*)\/virtualNetworkPeerings\//i)?.[1]||"";!t.RequesterVpcInfo&&r&&(t.RequesterVpcInfo={VpcId:r,CidrBlock:(t.localAddressSpace||{}).addressPrefixes?.[0]||""}),!t.AccepterVpcInfo&&t.remoteVirtualNetwork&&(t.AccepterVpcInfo={VpcId:t.remoteVirtualNetwork.id||"",CidrBlock:(t.remoteAddressSpace||{}).addressPrefixes?.[0]||""}),!t.Status&&t.peeringState&&(t.Status={Code:t.peeringState})}),e.vpns&&e.vpns.forEach(function(t){t.VpnGatewayId||(t.VpnGatewayId=t.virtualNetworkGateway1&&t.virtualNetworkGateway1.id||t.id||""),t.State||(t.State=t.connectionStatus||t.provisioningState||"")}),e.volumes&&e.volumes.forEach(function(t){t.VolumeId||(t.VolumeId=t.id||""),!t.Size&&t.diskSizeGb&&(t.Size=t.diskSizeGb),!t.VolumeType&&t.sku&&(t.VolumeType=t.sku.name||""),t.State||(t.State=t.diskState||t.provisioningState||""),!t.Attachments&&t.managedBy&&(t.Attachments=[{InstanceId:t.managedBy}])}),e.snapshots&&e.snapshots.forEach(function(t){t.SnapshotId||(t.SnapshotId=t.id||""),!t.VolumeId&&t.creationData&&(t.VolumeId=t.creationData.sourceResourceId||""),!t.VolumeSize&&t.diskSizeGb&&(t.VolumeSize=t.diskSizeGb),t.State||(t.State=t.provisioningState||"")}),e.s3bk&&e.s3bk.forEach(function(t){t.Name||(t.Name=t.name||"")}),e.zones&&e.zones.forEach(function(t){t.Id||(t.Id=t.id||""),t.Name||(t.Name=t.name||t.Id||""),t.Config||(t.Config={PrivateZone:t.zoneType==="Private"})}),e.wafAcls&&e.wafAcls.forEach(function(t){!t.ResourceArns&&t.applicationGateways&&(t.ResourceArns=t.applicationGateways.map(function(r){return r.id||""}))}),e.rdsInstances&&e.rdsInstances.forEach(function(t){t.DBInstanceIdentifier||(t.DBInstanceIdentifier=t.name||""),!t.DBInstanceClass&&t.sku&&(t.DBInstanceClass=t.sku.tier||t.sku.name||""),t.Engine||(t.Engine=t.version||t.kind||"SQL")}),e.ecsServices&&e.ecsServices.forEach(function(t){t.serviceName||(t.serviceName=t.name||""),t.serviceArn||(t.serviceArn=t.id||"")}),e.lambdaFns&&e.lambdaFns.forEach(function(t){if(t.FunctionName||(t.FunctionName=t.name||""),t.FunctionArn||(t.FunctionArn=t.id||""),!t.Runtime){var r=t.siteConfig&&t.siteConfig.linuxFxVersion;t.Runtime=r||t.kind||""}!t.VpcConfig&&t.virtualNetworkSubnetId&&(t.VpcConfig={SubnetIds:[t.virtualNetworkSubnetId]})}),e.ecacheClusters&&e.ecacheClusters.forEach(function(t){t.CacheClusterId||(t.CacheClusterId=t.name||""),!t.Engine&&t.sku&&(t.Engine=t.sku.family||"Redis"),!t.CacheNodeType&&t.sku&&(t.CacheNodeType=t.sku.capacity||""),t.CacheClusterStatus||(t.CacheClusterStatus=t.provisioningState||"")}),e.redshiftClusters&&e.redshiftClusters.forEach(function(t){t.ClusterIdentifier||(t.ClusterIdentifier=t.name||""),!t.NumberOfNodes&&t.agentPoolProfiles&&t.agentPoolProfiles[0]&&(t.NumberOfNodes=t.agentPoolProfiles[0].count||1),!t.NodeType&&t.agentPoolProfiles&&t.agentPoolProfiles[0]&&(t.NodeType=t.agentPoolProfiles[0].vmSize||""),t.ClusterStatus||(t.ClusterStatus=t.provisioningState||"")}),e.tgwAttachments&&e.tgwAttachments.forEach(function(t){t.TransitGatewayId||(t.TransitGatewayId=t.id||""),t.State||(t.State=t.provisioningState||"")}),e.cfDistributions&&e.cfDistributions.forEach(function(t){t.Id||(t.Id=t.id||""),!t.DomainName&&t.frontendEndpoints&&t.frontendEndpoints[0]&&(t.DomainName=t.frontendEndpoints[0].hostName||t.frontendEndpoints[0].name||"")});function n(t,r,s){if(!t)return t;var i=(r||[]).find(function(a){return String(a[s]||a.id||"").toLowerCase()===String(t).toLowerCase()});return i?i[s]||i.id:t}o.forEach(function(t){(t||[]).forEach(function(r){r.VpcId&&(r.VpcId=n(r.VpcId,e.vpcs,"VpcId")),r.SubnetId&&(r.SubnetId=n(r.SubnetId,e.subnets,"SubnetId"))})}),(e.instances||[]).forEach(function(t){var r=(e.subnets||[]).find(function(s){return s.SubnetId===t.SubnetId});r&&(t.VpcId=r.VpcId),(t.SecurityGroups||[]).forEach(function(s){s.GroupId=n(s.GroupId,e.sgs,"GroupId")})}),(e.rts||[]).forEach(function(t){(t.Associations||[]).forEach(function(r){r.SubnetId=n(r.SubnetId,e.subnets,"SubnetId")})})}var Jt=[{id:"in_vnets",patterns:["vnet","vnets","virtual-network","virtualnetwork"]},{id:"in_subnets",patterns:["subnet","subnets"]},{id:"in_udrs",patterns:["route-table","route_table","routetable","udr","udrs"]},{id:"in_nsgs",patterns:["nsg","nsgs","network-security-group","networksecuritygroup"]},{id:"in_nics",patterns:["nic","nics","network-interface","networkinterface"]},{id:"in_pubips",patterns:["public-ip","publicip","pip","pubip"]},{id:"in_nats",patterns:["nat-gw","nat_gw","natgw","nat-gateway","nat_gateway","natgateway"]},{id:"in_pvteps",patterns:["private-endpoint","privateendpoint","pvtep","private_endpoint"]},{id:"in_azfws",patterns:["azfw","azure-firewall","azurefirewall","firewall"]},{id:"in_bastions",patterns:["bastion","bastions","azure-bastion"]},{id:"in_vms",patterns:["vm","vms","virtual-machine","virtualmachine"]},{id:"in_albs",patterns:["appgw","app-gateway","applicationgateway","agw"]},{id:"in_tgs",patterns:["lb","lbs","load-balancer","load_balancer","loadbalancer"]},{id:"in_peer",patterns:["peering","vnet-peering","vnetpeering","peer"]},{id:"in_vpn",patterns:["vpn","vpn-connection","vpn_connection"]},{id:"in_disks",patterns:["disk","disks","managed-disk","manageddisk"]},{id:"in_snaps",patterns:["snapshot","snapshots","snap"]},{id:"in_storage",patterns:["storage-account","storageaccount","storage"]},{id:"in_dnsz",patterns:["dns-zone","dnszone","dns"]},{id:"in_r53records",patterns:["record-set","recordset","dns-record","dnsrecord"]},{id:"in_waf",patterns:["waf","waf-policy","wafpolicy"]},{id:"in_sql",patterns:["sql","sql-server","sqlserver"]},{id:"in_containers",patterns:["container","containers","aci","containerinstance"]},{id:"in_funcapps",patterns:["functionapp","func","function-app","funcapp"]},{id:"in_elasticache",patterns:["redis","redis-cache","rediscache"]},{id:"in_synapse",patterns:["synapse","synapse-workspace","synapseworkspace","synapse-workspaces"]},{id:"in_aks",patterns:["aks","kubernetes","k8s"]},{id:"in_tgwatt",patterns:["vwan","virtual-wan","virtualwan"]},{id:"in_cf",patterns:["frontdoor","front-door","afd","front_door"]},{id:"in_rbac",patterns:["rbac","role-assignment","roleassignment"]},{id:"in_rgs",patterns:["resource-group","resourcegroup","rg"]},{id:"in_vnetgw",patterns:["vnet-gateway","vnetgateway","vnet_gateway","vpn-gateway","vpngateway"]},{id:"in_expressrt",patterns:["express-route","expressroute","express_route","expressrt"]},{id:"in_pdnslinks",patterns:["private-dns-link","privatednslink","pdns-link","private_dns_link"]},{id:"in_aspans",patterns:["app-service-plan","appserviceplan","asp","app_service_plan"]},{id:"in_webapps",patterns:["webapp","web-app","web_app","webapps","app-service","appservice"]},{id:"in_cosmosdb",patterns:["cosmos","cosmosdb","cosmos-db","cosmos_db","documentdb"]},{id:"in_keyvaults",patterns:["keyvault","key-vault","key_vault","kv"]},{id:"in_svcbus",patterns:["service-bus","servicebus","service_bus","svcbus"]},{id:"in_evhubs",patterns:["event-hub","eventhub","event_hub","eventhubs"]},{id:"in_appinsights",patterns:["app-insight","appinsight","application-insight","app_insight"]},{id:"in_acr",patterns:["acr","container-registry","containerregistry","container_registry"]},{id:"in_batch",patterns:["batch","batch-account","batchaccount","batch_account"]},{id:"in_avd",patterns:["virtual-desktop","virtualdesktop","hostpool","host-pool","avd"]},{id:"in_cdn",patterns:["cdn","cdn-profile","cdnprofile"]},{id:"in_trafficmgr",patterns:["traffic-manager","trafficmanager","traffic_manager","tm-profile"]},{id:"in_privlink",patterns:["private-link-service","privatelinkservice","private_link_service","privlink"]},{id:"in_ddos",patterns:["ddos","ddos-protection","ddosprotection","ddos_protection"]},{id:"in_netapp",patterns:["netapp","netappfiles","netapp-files","netapp_files"]},{id:"in_mysql",patterns:["mysql","mysql-server","mysqlserver","mysql_server"]},{id:"in_postgres",patterns:["postgres","postgresql","postgres-server","postgresserver"]},{id:"in_apim",patterns:["apim","api-management","apimanagement","api_management"]},{id:"in_logicapps",patterns:["logic-app","logicapp","logic_app","logic-workflow"]},{id:"in_signalr",patterns:["signalr","signal-r","signal_r"]},{id:"in_relay",patterns:["relay","relay-namespace","relaynamespace"]},{id:"in_adf",patterns:["data-factory","datafactory","data_factory","adf"]},{id:"in_iothub",patterns:["iot-hub","iothub","iot_hub","iot"]},{id:"in_loganalytics",patterns:["log-analytics","loganalytics","log_analytics","la-workspace"]},{id:"in_actiongroups",patterns:["action-group","actiongroup","action_group"]},{id:"in_metricalerts",patterns:["metric-alert","metricalert","metric_alert","metrics-alert"]},{id:"in_automation",patterns:["automation","automation-account","automationaccount"]},{id:"in_cognitive",patterns:["cognitive","cognitiveservices","cognitive-services","cognitive_services"]},{id:"in_mlworkspace",patterns:["ml-workspace","mlworkspace","ml_workspace","machine-learning"]},{id:"in_purview",patterns:["purview","purview-account","purviewaccount"]},{id:"in_managedid",patterns:["managed-identity","managedidentity","managed_identity","identity"]},{id:"in_policyassign",patterns:["policy-assignment","policyassignment","policy_assignment","policy"]},{id:"in_arcmachines",patterns:["arc-machine","arcmachine","arc_machine","connectedmachine","arc"]},{id:"in_recoveryvaults",patterns:["recovery-vault","recoveryvault","recovery_vault","backup-vault"]},{id:"in_managedapps",patterns:["managed-app","managedapp","managed_app","managedapplication"]},{id:"in_mapsaccts",patterns:["maps","maps-account","mapsaccount","azure-maps"]}];function mi(e,o){let n=e.replace(/\.json$/i,"").toLowerCase().replace(/[^a-z0-9-_]/g,"");function t(s){return o?typeof o=="object"?s in o:o.slice(0,500).includes('"'+s+'"'):!1}for(let s of Jt)for(let i of s.patterns)if(n===i||n===i+"s")return s.id;let r=[];for(let s of Jt)for(let i of s.patterns)n.includes(i)&&r.push({id:s.id,p:i,len:i.length});if(r.length){r.sort((i,a)=>a.len-i.len);let s=r[0].id;if(o){if(s==="in_vms"){if(t("servers")&&!t("virtualMachines"))return"in_sql";if(t("CacheClusters")||t("redisConfiguration"))return"in_elasticache"}let i={in_udrs:"value",in_vnets:"value",in_subnets:"value",in_nsgs:"value",in_nics:"value"};if(i[s]&&!t(i[s])&&!(typeof o=="string"?o.trimStart():"").startsWith("["))return null}return s}if(o){if(t("virtualMachines")||t("value")&&t("osProfile"))return"in_vms";if(t("servers")&&t("administratorLogin"))return"in_sql";if(t("addressSpace")||t("value")&&t("addressSpace"))return"in_vnets";if(t("addressPrefix")&&t("networkSecurityGroup"))return"in_subnets";if(t("securityRules"))return"in_nsgs";if(t("routes")&&t("disableBgpRoutePropagation"))return"in_udrs";if(t("privateIPAddress")&&t("macAddress"))return"in_nics";if(t("natRuleCollections"))return"in_azfws";if(t("dnsSettings")&&t("publicIPAllocationMethod"))return"in_pubips";if(t("natGatewayTimeout"))return"in_nats";if(t("privateLinkServiceConnections"))return"in_pvteps";if(t("bastionHostPropertiesFormat"))return"in_bastions";if(t("applicationGatewayIPConfigurations"))return"in_albs";if(t("frontendIPConfigurations")&&t("loadBalancingRules"))return"in_tgs";if(t("peeringState")&&t("remoteVirtualNetwork"))return"in_peer";if(t("vpnConnectionType"))return"in_vpn";if(t("diskSizeGB")&&t("diskState"))return"in_disks";if(t("snapshotType"))return"in_snaps";if(t("primaryEndpoints")&&t("accountType"))return"in_storage";if(t("zoneType")&&t("nameServers"))return"in_dnsz";if(t("TTL")&&t("fqdn"))return"in_r53records";if(t("policySettings")&&t("managedRules"))return"in_waf";if(t("vnetType")&&t("type")&&t("allowVnetToVnetTraffic"))return"in_tgwatt";if(t("frontendEndpoints")&&t("backendPools"))return"in_cf";if(t("hostNames")&&t("functionAppConfig"))return"in_funcapps";if(t("redisConfiguration"))return"in_elasticache";if(t("Microsoft.Synapse/workspaces")||t("connectivityEndpoints")&&t("managedVirtualNetwork"))return"in_synapse";if(t("agentPoolProfiles")&&t("kubernetesVersion"))return"in_aks";if(t("containers")&&t("osType")&&!t("agentPoolProfiles"))return"in_containers";if(t("roleDefinitionId")&&t("principalId"))return"in_rbac";if(t("managedBy")&&t("properties")&&t("provisioningState"))return"in_rgs"}return null}function gi(e){if(!e)return null;var o=e.match(/^azure-export-(.+?)-\d{8}-\d{6}$/);if(o){var n=o[1];return/^[0-9a-f]{8}-[0-9a-f]{4}-/.test(n)?n.substring(0,13)+"...":n}return e.length>30?e.substring(0,27)+"...":e}var Lc={createEvidenceStore:as,createInvestigation:ks,createAssessmentDemo:ms,topologyDemoEvidence:gs,observations:Tt,latestEvaluations:rt},xc={AzureAssessment:Lc,offlineExportScripts:{"export-azure-data.sh":Es,"export-azure-data.ps1":$s},SEV_ORDER:Qt,FW_LABELS:eo,EOL_RUNTIMES:xn,EFFORT_LABELS:zn,EFFORT_TIME:Fn,PRIORITY_META:to,TIER_META:Un,PRIORITY_ORDER:Bn,PRIORITY_KEYS:jn,MUTE_KEY:Vn,NOTES_KEY:Hn,SNAP_KEY:Wn,SAVE_KEY:qn,MAX_SNAPSHOTS:Kn,SAVE_INTERVAL:Zn,NOTE_CATEGORIES:Yn,_SEV_ORDER:Qt,_FW_LABELS:eo,safeParse:pt,ext:V,esc:Ke,gn:dt,sid:$e,clsGw:ft,isShared:Jn,gcv:Xn,gch:Qn,gv:er,parseResourceId:tr,getTenantFromResource:Ze,CLOUDS:Pe,getCloudEnv:gt,setCloudEnv:hr,getCloudConfig:ht,getComplianceFrameworks:yt,isServiceAvailable:yr,getPortalUrl:br,detectCloudFromEndpoint:vr,showToast:nr,toggleClass:rr,setVisible:sr,getEl:ir,qs:ar,qsa:cr,_prefs:mt,loadPrefs:oo,savePrefs:ur,ipToInt:Ye,intToIp:ro,parseCIDR:ce,cidrToString:bt,splitCIDR:wr,cidrContains:Ir,cidrOverlap:Cr,ipInCIDR:le,runComplianceChecks:qr,invalidateComplianceCache:Wr,evaluateNsgRules:Le,evaluateNsgPath:Qr,evaluateRoute:xe,hasExplicitOutbound:ts,protocolMatch:wo,portMatch:kt,addressMatch:Et,classifySubnet:es,State:Oo,buildEl:Us,buildOption:To,buildSelect:Bs,buildButton:js,setText:Vs,replaceChildren:Hs,safeHtml:Ws,_BUDR_STRATEGY:_r,_BUDR_STRATEGY_ORDER:Rr,_BUDR_STRATEGY_LEGEND:Ar,_BUDR_RTO_RPO:H,_BUDR_EST_MINUTES:so,_TIER_TARGETS:io,runBUDRChecks:wt,_budrTierCompliance:ao,_fmtMin:vt,_enrichBudrWithClassification:co,_reapplyBUDROverrides:$r,_getBUDRTierCounts:Pr,_getBudrComplianceCounts:Dr,_budrFindings:St,_budrAssessments:ye,_budrOverrides:Je,setBudrFindings:Nr,setBudrAssessments:kr,setBudrOverrides:Er,buildDependencyGraph:Ks,getBlastRadius:Zs,getResType:Ys,getResName:Js,clearBlastRadius:Xs,resetDepGraph:Qs,isBlastActive:ei,analyzeRoleAssignments:et,findOverPrivileged:uo,findOrphanedAssignments:po,countOwnersPerScope:fo,findGuestPrivileges:mo,findServicePrincipalRisks:go,classifyPermission:Xe,getScopeLevel:Oe,parseRBACData:Tr,getRBACForScope:Gr,FlowTracing:Xo,FlowAnalysis:nn,MultiTenant:ln,ExportUtils:Zt,_normalizeAzureResources:fi,_normTags:Gn,matchFile:mi,fileMap:Jt,_friendlyFolderLabel:gi};dr(xc);fr();mr();console.log("Azure Network Mapper modules loaded");})();
