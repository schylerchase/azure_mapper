const {test,expect}=require('@playwright/test');
const fs=require('node:fs/promises');
const {BASE}=require('./helpers');
const {execFile}=require('node:child_process');
const {promisify}=require('node:util');
const run=promisify(execFile);
const fixture=require('./fixtures/assessment.cjs');
const upload=(name,data)=>({name,mimeType:'application/json',buffer:Buffer.from(JSON.stringify(data))});
async function load(page,data=fixture.project()) {
  await page.goto(BASE);
  await page.locator('#loadProjectInput').setInputFiles(upload('two.azuremap',data));
  await expect(page.locator('#assessmentView')).toBeVisible();
}

test('explores and reopens the bundled assessment demo using the normal project controls',async({page})=>{
  await page.goto(BASE);
  await page.getByRole('button',{name:'Subscription Assessments',exact:true}).click();
  const view=page.locator('#assessmentView');
  await expect(view.getByRole('heading',{name:'No subscriptions loaded'})).toBeVisible();
  await expect(view.locator('.assessment-finding')).toHaveCount(0);
  await view.getByRole('button',{name:'Explore assessment demo'}).press('Enter');
  await expect(view.locator('.subscription')).toHaveCount(2);
  for(const name of ['Azure Policy','Defender for Cloud','Azure-Mapper'])
    await expect(view.getByRole('heading',{name,exact:true})).toBeAttached();
  const defender=view.locator('.assessment-finding').filter({hasText:'Secure transfer should be required for storage'});
  await expect(defender.locator('code')).toHaveText('de000000-0000-4000-8000-000000000051');
  const origin=view.locator('.resource').filter({has:page.getByRole('button',{name:'stprodledger',exact:true})});
  await origin.getByRole('button',{name:/failed/}).click();
  await view.getByRole('button',{name:/restrict-public-access · NonCompliant · stprodledger/}).click();
  await view.getByRole('button',{name:'stdevledger · Exempt'}).click();
  await expect(view.getByRole('heading',{name:/recorded exemption applies/})).toBeVisible();
  for(const kind of ['peering','private','iam'])await expect(view.locator('path[data-kind="'+kind+'"]')).toHaveCount(1);
  await view.getByRole('button',{name:'Coverage',exact:true}).click();
  await expect(view.getByText(/Demo collector lacks permission/)).toBeVisible();
  await view.getByRole('button',{name:'Tenant review'}).click();
  await expect(view.getByText('EXO · DEMO.EXO.1 · Pass')).toBeVisible();
  const downloading=page.waitForEvent('download');
  await page.locator('#saveProjectBtn').dispatchEvent('click');
  const saved=JSON.parse(await fs.readFile(await (await downloading).path(),'utf8'));
  await load(page,saved);
  await expect(view.getByRole('button',{name:'Ledger readers',exact:true})).toBeVisible();
  await load(page,{_format:'azuremap',_version:'1.0',layout:'subscription',textareas:{}});
  await expect(view.getByRole('button',{name:'Explore assessment demo'})).toBeVisible();
  await view.getByRole('button',{name:'Tenant review'}).click();
  await expect(view.getByText('No SCuBA report imported.')).toBeVisible();
});

test('Explore Demo includes assessment evaluations for the existing topology resources',async({page})=>{
  await page.goto(BASE);
  await page.getByRole('button',{name:'Explore Demo',exact:true}).click();
  await page.locator('.vpc-group').first().waitFor();
  await page.getByRole('button',{name:'Subscription Assessments',exact:true}).click();
  const view=page.locator('#assessmentView');
  await view.getByRole('button',{name:/restrict-public-access · NonCompliant · stdevpublic002/}).click();
  await expect(view.getByRole('button',{name:'stdataprodblob · Compliant'})).toBeVisible();
  await view.getByRole('button',{name:'stdevlegacy001 · Exempt'}).click();
  await expect(view.getByRole('heading',{name:/recorded exemption applies/})).toBeVisible();
});

test('assessment follows the dashboard theme and fits beside or below the map',async({page})=>{
  await load(page);
  const view=page.locator('#assessmentView'), panel=view.locator('.assessment-inspector');
  const map=view.getByRole('region',{name:'Subscription topology'});
  const background=()=>panel.evaluate(el=>getComputedStyle(el).backgroundColor);
  const before=await background();
  await page.locator('#themeToggle').click();
  await expect.poll(background).not.toBe(before);
  const coverage=view.getByRole('button',{name:'Coverage',exact:true});
  await coverage.press('Enter');
  await expect(coverage).toHaveAttribute('aria-current','page');
  await expect(view.getByRole('heading',{name:'Collection coverage'})).toBeVisible();
  const desktopMap=await map.boundingBox(), desktopPanel=await panel.boundingBox();
  expect(desktopPanel.x).toBeGreaterThanOrEqual(desktopMap.x+desktopMap.width-1);
  await page.setViewportSize({width:414,height:884});
  const narrowMap=await map.boundingBox(), narrowPanel=await panel.boundingBox();
  expect(narrowPanel.y).toBeGreaterThanOrEqual(narrowMap.y+narrowMap.height-1);
  expect(await view.evaluate(el=>el.scrollWidth<=el.clientWidth+1)).toBe(true);
});

test('keeps Layout and Export clear of the evidence tabs while scrolling',async({page})=>{
  await page.setViewportSize({width:1400,height:650});
  await load(page);
  const view=page.locator('#assessmentView');
  await view.evaluate(el=>{ el.scrollTop=120; });
  expect(await view.evaluate(el=>el.scrollTop)).toBeGreaterThan(0);
  for(const expanded of [false,true]){
    if(expanded)await page.locator('#ebToggle').click();
    const toolbar=await page.locator('#exportBar').boundingBox();
    const design=await page.locator('#designToggle').boundingBox();
    const tabs=await view.locator('.assessment-nav').boundingBox();
    expect(toolbar.y+toolbar.height).toBeLessThanOrEqual(tabs.y+1);
    expect(design.y+design.height).toBeLessThanOrEqual(tabs.y+1);
    await view.getByRole('button',{name:'Coverage',exact:true}).click();
    await expect(view.getByRole('heading',{name:'Collection coverage'})).toBeVisible();
    await view.getByRole('button',{name:'Controls',exact:true}).click();
  }
  await page.locator('#ebToggle').click();
  await page.locator('#layoutMode').selectOption('grid');
  await expect(view).toBeHidden();
  await expect(page.locator('.assessment-heading')).toBeHidden();
  await expect(page.locator('#exportBar')).toHaveCSS('position','absolute');
  await expect(page.locator('.zoom-controls')).toHaveCSS('position','absolute');
});

test('downloads both canonical scan scripts when the mapper is opened from disk',async({page})=>{
  const {pathToFileURL}=require('node:url');
  const {resolve}=require('node:path');
  await page.goto(pathToFileURL(resolve('index.html')).href);
  for(const [control,filename] of [['dlBash','export-azure-data.sh'],['dlPowershell','export-azure-data.ps1']]){
    const pending=page.waitForEvent('download');
    await page.locator('#'+control).dispatchEvent('click');
    const download=await pending;
    expect(download.suggestedFilename()).toBe(filename);
    expect(await fs.readFile(await download.path())).toEqual(await fs.readFile(filename));
  }
});

test('downloadable scan scripts emit the same assessment contract',async({page},testInfo)=>{
  test.setTimeout(120000);
  await page.goto(BASE);
  for(const [control,command] of [['dlBash','bash'],['dlPowershell','pwsh']]){
    const downloaded=page.waitForEvent('download');
    await page.locator('#'+control).dispatchEvent('click');
    const file=await downloaded;
    const dest=testInfo.outputPath(file.suggestedFilename());await file.saveAs(dest);
    const verify="import sys; sys.path.insert(0,'tests/collectors'); from test_exporters import ExportTest; "+
      "ExportTest().check_export(sys.argv[1],sys.argv[2:])";
    await run('python3',['-B','-c',verify,dest,...(command==='bash'?['bash']:['pwsh','-NoProfile','-File'])]);
  }
});
test('opens a failed control, compares peers and inspects the recorded relationship',async({page})=>{
  await load(page);
  const view=page.locator('#assessmentView');
  await view.getByRole('button',{name:/restrict-public-access · NonCompliant/}).click();
  const suggested=view.getByRole('button',{name:'stdevledger · Exempt'});
  await suggested.focus();await suggested.press('Enter');
  await expect(view.getByRole('heading',{name:/recorded exemption applies/})).toBeVisible();
  await expect(view.locator('table')).toContainText('Enabled');
  await expect(view.getByText(fixture.waiver,{exact:true})).toBeVisible();
  await view.getByRole('button',{name:'Choose peer on map'}).click();
  await view.getByRole('button',{name:'stdevledger',exact:true}).press('Enter');
  await expect(view.getByRole('heading',{name:'Pinned · stprodledger'})).toBeVisible();
  await view.getByRole('button',{name:/Collapse Development/}).click();
  await view.getByRole('button',{name:/VNet peering ·/}).click();
  await expect(view.getByText('Connection ID',{exact:false}).first()).toBeVisible();
  await view.getByRole('button',{name:'Return to pinned finding'}).click();
  await view.getByRole('button',{name:'Coverage',exact:true}).click();
  await expect(view.locator('.assessment-reads li').filter({hasText:'Denied'}).first()).toContainText('0 records');
});
test('labels different assignments and keeps storage-only projects usable',async({page})=>{
  const data=fixture.project();
  data.accounts.forEach(a=>delete a.textareas.in_vnets);
  const dev=data.assessmentEvidence[1].reads[0].records[0];
  dev.policyAssignmentId+='/different';
  await load(page,data);
  const view=page.locator('#assessmentView');
  await view.getByRole('button',{name:/restrict-public-access · NonCompliant/}).click();
  await expect(view.getByText(/No same-type peer/)).toBeVisible();
  await view.getByRole('button',{name:'Choose peer on map'}).click();
  await view.getByRole('button',{name:'stdevledger',exact:true}).press('Enter');
  await expect(view.getByRole('heading',{name:/Different or unavailable assignments/})).toBeVisible();
  await expect(view.locator('table')).toContainText(dev.policyAssignmentId);
});

test('retains the original failure and verifies only a later comparable pass',async({page})=>{
  const data=fixture.project(), later=structuredClone(data.assessmentEvidence[0]);
  later.id='after-change';
  later.reads[0].records[0].timestamp='2026-11-02T12:00:00Z';
  later.reads[0].records[0].complianceState='Compliant';later.reads[0].status='partial';
  for(const r of later.reads)r.time='2026-11-02T12:15:00Z';
  later.capturedAt='2026-11-02T12:15:00Z';
  data.assessmentEvidence.push(later);
  await load(page,data);
  const view=page.locator('#assessmentView');
  await view.getByRole('button',{name:/restrict-public-access · NonCompliant/}).click();
  await expect(view.getByText('Verified by the later evaluation at 2026-11-02T12:00:00Z')).toBeVisible();
  await expect(view.getByText(/policy · partial/)).toBeVisible();
});

test('holds unassociated reports until the tenant is chosen and sanitizes session and snapshot storage',async({page})=>{
  const project=fixture.project();
  project._version='1.0';delete project.accounts;delete project.multiViewMode;
  await load(page,project);
  const raw=structuredClone(fixture.report);delete raw.MetaData.TenantId;
  await page.locator('#in_vnets').evaluate((el,report)=>{
    el.value=JSON.stringify(report);el.dispatchEvent(new Event('input',{bubbles:true}));
  },raw);
  const view=page.locator('#assessmentView');
  await view.getByRole('button',{name:'Tenant review'}).click();
  await expect(view.getByText(/Unassociated report/)).toBeVisible();
  await expect(view.getByText(/EXO · MS.EXO/)).toHaveCount(0);
  await view.getByRole('button',{name:'Associate report'}).click();
  await expect(view.getByText(/EXO · MS.EXO/)).toBeVisible();
  const saved=await page.evaluate(()=>{_autoSaveSession();const snap=takeSnapshot('assessment');
    return [sessionStorage.getItem('azureMapper_session'),JSON.stringify(snap)];});
  for(const payload of saved){expect(payload).toContain('offline-report');expect(payload).not.toContain('raw-only-sentinel');}
  await page.locator('#loadProjectInput').setInputFiles(upload('replacement.azuremap',{_format:'azuremap',_version:'1.0',layout:'subscription',textareas:{}}));
  await expect(view.getByText('Recorded controls')).toBeVisible();
  await view.getByRole('button',{name:'Tenant review'}).click();
  await expect(view.getByText('No SCuBA report imported.')).toBeVisible();
});

test('imports a renamed SCuBA report, saves and reopens without raw configuration',async({page})=>{
  await load(page);
  await page.locator('#fileInput').setInputFiles(upload('renamed.json',fixture.report));
  const view=page.locator('#assessmentView');
  await view.getByRole('button',{name:'Tenant review'}).click();
  await expect(view.getByText('EXO · MS.EXO.1.1v1 · Pass')).toBeVisible();
  const promise=page.waitForEvent('download');
  await page.locator('#saveProjectBtn').dispatchEvent('click');
  const body=await fs.readFile(await (await promise).path(),'utf8');
  expect(body).not.toContain('raw-only-sentinel');
  await load(page,JSON.parse(body));
  await view.getByRole('button',{name:'Tenant review'}).click();
  await view.getByText('EXO · MS.EXO.1.1v1 · Pass').click();
  await expect(view.getByText('Fail',{exact:true})).toBeVisible();
});
