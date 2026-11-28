const {test,expect}=require('@playwright/test');
const {readFile}=require('node:fs/promises');
const {BASE,loadDemo}=require('./helpers');

async function openAssessmentDemo(page){
  await page.goto(BASE);
  await page.getByRole('button',{name:'Subscription Assessments',exact:true}).click();
  await page.getByRole('button',{name:'Explore assessment demo',exact:true}).click();
  await expect(page.locator('.assessment-link')).toHaveCount(3);
}

async function expectWirePorts(page,kind,first,second){
  const ports=page.locator(`.assessment-wires circle[data-kind="${kind}"]`);
  await expect(ports).toHaveCount(2);
  await expect.poll(async()=>{
    const [a,b]=await Promise.all([first.boundingBox(),second.boundingBox()]);
    const centers=await ports.evaluateAll(nodes=>nodes.map(node=>{
      const r=node.getBoundingClientRect();
      return {x:r.left+r.width/2,y:r.top+r.height/2};
    }));
    return Math.max(...[a,b].map((box,i)=>{
      const other=i===0?b:a;
      const x=box.x+box.width<=other.x ? box.x+box.width+5 : box.x-5;
      const y=box.y+box.height/2;
      return Math.min(...centers.map(c=>Math.hypot(c.x-x,c.y-y)));
    }));
  }).toBeLessThan(1);
}

test('all connector endpoints follow visible cards on resize, collapse and expand',async({page})=>{
  await page.setViewportSize({width:587,height:907});
  await openAssessmentDemo(page);
  const head=name=>page.locator('.assessment-head').filter({has:page.getByRole('button',{name,exact:true})});
  const prod=head('vnet-ledger-prod'),dev=head('vnet-ledger-dev');
  const endpoint=head('pe-ledger'),storage=head('stprodledger');
  const principal=head('Ledger readers'),scope=head('rg-ledger-prod');
  for(const width of [587,390]){
    await page.setViewportSize({width,height:844});
    await expectWirePorts(page,'peering',prod,dev);
    await expectWirePorts(page,'private',endpoint,storage);
    await expectWirePorts(page,'iam',principal,scope);
  }
  const sub=page.locator('.assessment-box.subscription').filter({has:prod});
  await sub.locator(':scope > .assessment-head .assessment-fold').click();
  const collapsed=page.locator('.subscription > .assessment-head').filter({has:page.getByRole('button',{name:/^Expand /})});
  await expectWirePorts(page,'peering',collapsed,dev);
  await expectWirePorts(page,'iam',principal,collapsed);
  await expect(page.locator('.assessment-wires [data-kind="private"]')).toHaveCount(0);
  await collapsed.locator('.assessment-fold').click();
  await expectWirePorts(page,'private',endpoint,storage);
});

async function readSavedProject(page){
  const download=page.waitForEvent('download');
  await page.locator('#saveProjectBtn').click();
  return JSON.parse(await readFile(await (await download).path(),'utf8'));
}

async function reopenFromMainMap(page){
  const open=page.getByRole('button',{name:'Subscription Assessments',exact:true});
  const back=page.getByRole('button',{name:'Back to map',exact:true});
  await expect(open).toBeFocused();
  await expect(open).toBeInViewport({ratio:1});
  await open.click();
  await expect(page.locator('#assessmentView .subscription')).toHaveCount(2);
  await expect(open).toBeHidden();
  await expect(back).toBeFocused();
  await back.press('Enter');
  await expect(open).toBeFocused();
}

for(const [width,theme] of [[390,'light'],[390,'dark'],[587,'dark'],[1500,'light']]){
  test('switching between the main map and assessments preserves the project at '+width+' in '+theme,async({page})=>{
    await page.emulateMedia({colorScheme:theme});
    await page.setViewportSize({width,height:907});
    await openAssessmentDemo(page);
    await expect(page.locator('#in_vnets')).toHaveValue(/"name":\s*"vnet-ledger-dev"/);
    await expect(page.locator('#in_storage')).toHaveValue(/"name":\s*"stdevledger"/);
    await expect(page.locator('#in_rgs')).toHaveValue(/"name":\s*"rg-ledger-dev"/);
    const before=await readSavedProject(page);
    expect(before.accounts).toHaveLength(2);
    expect(before.assessmentEvidence.length).toBeGreaterThan(0);
    const back=page.getByRole('button',{name:'Back to map',exact:true});
    await expect(back).toBeInViewport();
    await back.press('Enter');
    await expect(page.locator('#assessmentView')).toBeHidden();
    await expect(back).toBeHidden();
    await reopenFromMainMap(page);
    await expect(page.locator('#mapSvg .vpc-group')).toHaveCount(2);
    const after=await readSavedProject(page);
    expect(after.layout).toBe('grid');
    for(const field of ['accountLabel','accounts','textareas','assessmentEvidence','annotations','multiViewMode']){
      expect(after[field],field).toEqual(before[field]);
    }
  });
}

test('Back to map opens the landing screen when there is no topology',async({page})=>{
  await page.setViewportSize({width:390,height:844});
  await page.goto(BASE);
  await page.getByRole('button',{name:'Subscription Assessments',exact:true}).click();
  await page.getByRole('button',{name:'Back to map',exact:true}).click();
  await expect(page.locator('#landingDash')).toBeVisible();
  await expect(page.locator('#assessmentView')).toBeHidden();
  await expect(page.getByRole('button',{name:'Subscription Assessments',exact:true})).toHaveCount(1);
});

test('assessment sidebar toggle follows the toolbar and the open phone drawer',async({page})=>{
  await page.setViewportSize({width:587,height:907});
  await openAssessmentDemo(page);
  const toggle=page.locator('#sidebarToggle');
  const toolbarToggle=page.locator('.map-workbench-tools > #sidebarToggle');
  await expect(toolbarToggle).toHaveAccessibleName('Sidebar');
  const button=await toggle.boundingBox(), design=await page.locator('#designToggle').boundingBox();
  expect(design.x-button.x-button.width).toBeGreaterThanOrEqual(6);
  expect(Math.abs(button.y+button.height/2-design.y-design.height/2)).toBeLessThanOrEqual(1);
  await toggle.focus();
  await page.keyboard.press('Enter');
  await expect(toggle).toHaveAccessibleName('Close sidebar');
  await expect(toggle).toBeFocused();
  await expect(toggle).toHaveAttribute('aria-expanded','true');
  await page.keyboard.press('Enter');
  await expect(toolbarToggle).toBeFocused();
  await expect(toggle).toHaveAttribute('aria-expanded','false');
  await toggle.click();
  await page.setViewportSize({width:1500,height:907});
  await expect(toolbarToggle).toBeVisible();
  await expect(page.locator('#mobileBackdrop')).toBeHidden();
  await toolbarToggle.click();
  await expect(toggle).toHaveAttribute('aria-expanded','false');
  await page.locator('#ebToggle').click();
  await page.locator('#layoutMode').selectOption('grid');
  await expect(page.locator('body > #sidebarToggle')).toBeVisible();
  await expect(toggle).toHaveAccessibleName('Open sidebar');
});

for(const width of [390,1500]){
  test('topology controls stay clickable with the merge banner at '+width,async({page})=>{
    await page.setViewportSize({width,height:900});
    await loadDemo(page);
    for(const id of ['saveProjectBtn','loadProjectBtn','searchBtn']){
      await page.locator('#'+id).click({trial:true});
    }
    await page.locator('#accountsBtn').click();
    await page.locator('#accountPanelClose').click();
    await expect(page.locator('#accountPanel')).not.toHaveClass(/open/);
    await page.locator('#designToggle').click();
    await page.locator('#designBannerClose').click();
    await expect(page.locator('#designBanner')).toBeHidden();
    await page.locator('#designToggle').click();
  });
}

function measureRows(links){
  function firstLine(element){
    const range=document.createRange();
    range.selectNodeContents(element);
    return range.getClientRects()[0];
  }
  return links.map(link=>{
    const row=link.getBoundingClientRect();
    const label=firstLine(link.querySelector('.assessment-link-kind'));
    const endpoints=link.querySelector('.assessment-endpoints');
    const first=firstLine(endpoints);
    const range=document.createRange();
    range.selectNodeContents(endpoints);
    const content=range.getBoundingClientRect();
    return {start:first.left-row.left,labelStart:label.left-row.left,labelEnd:label.right-row.left,
      firstLineOffset:first.top-label.top,labelHeight:label.height,
      top:label.top-row.top,right:row.right-content.right,bottom:row.bottom-content.bottom};
  });
}

for(const sample of [
  {name:'desktop',width:1500,theme:'dark',stacked:false},
  {name:'phone',width:390,theme:'dark',stacked:true},
  {name:'enlarged text',width:1500,theme:'light',stacked:true}
]){
  test('connection labels and endpoints align at '+sample.name,async({page})=>{
    await page.emulateMedia({colorScheme:sample.theme});
    await page.setViewportSize({width:sample.width,height:900});
    await openAssessmentDemo(page);
    if(sample.name==='enlarged text'){
      const increase=page.locator('#gTxtUp');
      for(let n=0;n<10;n++)await increase.click();
    }
    const rows=await page.locator('.assessment-link').evaluateAll(measureRows);
    const starts=rows.map(row=>row.start);
    expect(Math.max(...starts)-Math.min(...starts)).toBeLessThanOrEqual(1);
    for(const row of rows){
      expect(Math.min(row.top,row.bottom)).toBeGreaterThanOrEqual(8);
      expect(row.right).toBeGreaterThanOrEqual(12);
      if(sample.stacked){
        expect(Math.abs(row.start-row.labelStart)).toBeLessThanOrEqual(1);
        expect(row.firstLineOffset).toBeGreaterThanOrEqual(row.labelHeight);
      }else{
        expect(row.start-row.labelEnd).toBeGreaterThanOrEqual(10);
        expect(Math.abs(row.firstLineOffset)).toBeLessThanOrEqual(1);
      }
    }
  });
}

async function checkPanel(panel,subject,name,report){
  await expect(subject).toBeVisible();
  const bounds=await subject.boundingBox(), frame=await panel.boundingBox();
  expect(bounds.x-frame.x).toBeGreaterThanOrEqual(12);
  expect(frame.x+frame.width-bounds.x-bounds.width).toBeGreaterThanOrEqual(12);
  expect(await panel.evaluate(el=>el.scrollWidth-el.clientWidth)).toBeLessThanOrEqual(1);
  const body=await panel.locator('..').screenshot({animations:'disabled'});
  await report.attach(name,{body,contentType:'image/png'});
}

async function checkStickyComparison(page,panel){
  const target=panel.getByRole('rowheader',{name:'Target ID',exact:true});
  await target.evaluate(el=>{
    const pane=el.closest('.assessment-panel');
    pane.scrollTop+=el.getBoundingClientRect().top-pane.getBoundingClientRect().top-72;
  });
  const header=await panel.getByRole('columnheader',{name:'stprodledger'}).boundingBox();
  const other=await panel.getByRole('columnheader',{name:'stdevledger'}).boundingBox();
  const pane=await panel.boundingBox();
  expect(Math.abs(header.y-pane.y)).toBeLessThanOrEqual(2);
  expect(Math.abs(header.y-other.y)).toBeLessThanOrEqual(1);
  expect((await target.boundingBox()).y).toBeGreaterThanOrEqual(header.y+header.height);
  const dock=await page.locator('#bottomToolbar').boundingBox(),view=await page.locator('#assessmentView').boundingBox();
  expect(view.y+view.height).toBeLessThanOrEqual(dock.y+1);
}

for(const width of [390,1500])for(const theme of ['dark','light']){
  test('assessment panel gutters and screenshots at '+width+' in '+theme,async({page},report)=>{
    await page.setViewportSize({width,height:900});
    await page.emulateMedia({colorScheme:theme});
    await openAssessmentDemo(page);
    const view=page.locator('#assessmentView'), panel=view.locator('.assessment-panel');
    await expect(page.getByText('Loaded 2 accounts in merge view',{exact:true})).toHaveCSS('opacity','0');
    await view.getByRole('button',{name:'Coverage',exact:true}).click();
    await expect(panel.locator('.assessment-evidence-group')).toHaveCount(2);
    const dev=panel.locator('.assessment-evidence-group').filter({has:page.getByRole('heading',{name:'Demo Development'})});
    await expect(dev.locator('code')).toHaveText('de000000-0000-4000-8000-000000000020');
    await expect(dev.locator('li').filter({hasText:'Defender for Cloud'})).toContainText('Denied');
    await checkPanel(panel,dev,'Coverage',report);
    await view.getByRole('button',{name:'Tenant review',exact:true}).click();
    await panel.locator('summary').first().click();
    await expect(panel.getByRole('button',{name:'Copy Report GUID'})).toHaveCount(1);
    await expect(panel.locator('.assessment-report')).toContainText('ScubaGear');
    await checkPanel(panel,panel.locator('details[open]'),'Tenant review',report);
    await view.getByRole('button',{name:'Controls',exact:true}).click();
    await view.getByRole('button',{name:/restrict-public-access · NonCompliant/}).click();
    await view.getByRole('button',{name:'stdevledger · Exempt',exact:true}).click();
    await checkPanel(panel,panel.locator('table'),'Comparison',report);
    await checkStickyComparison(page,panel);
    await view.getByRole('button',{name:'Ledger readers',exact:true}).click();
    await expect(panel.locator('dt')).toHaveText(['Principal GUID']);
    await expect(panel.getByRole('button',{name:'Copy Principal GUID'})).toBeVisible();
    await page.locator('#compDashBtn').click();
    const actions=page.locator('#udashToolbar .udash-action');
    const heights=await actions.evaluateAll(els=>els.map(el=>el.getBoundingClientRect().height));
    expect(heights).toHaveLength(3);
    expect(Math.max(...heights)-Math.min(...heights)).toBeLessThanOrEqual(1);
    await actions.filter({hasText:'Investigate on map'}).click();
    await expect(view).toBeVisible();
  });
}
