// Local-only UI check with a disposable database, no upstream accounts.
import {chromium,expect} from '@playwright/test';
import {createServer} from 'node:http';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {Store} from '../server/store.js';
import {createApp} from '../server/app.js';
const dir=mkdtempSync(join(tmpdir(),'agyp-pause-browser-')),store=new Store(dir);
const config={origin:'',upstream:'http://127.0.0.1:1',clientId:'',clientSecret:'',secure:false};
const {app}=createApp(store,config),server=createServer(app);
await new Promise<void>(r=>server.listen(0,'127.0.0.1',r));config.origin='http://127.0.0.1:'+(server.address() as any).port;
const admin=store.key(store.adminToken.slice(5,21))!;
const limited=store.createKey({name:'limited',inputCap:100}).key;
const browser=await chromium.launch({executablePath:process.env.CHROME_BIN||undefined,args:['--no-sandbox']});
try{
 for(const width of [390,1440])for(const colorScheme of ['light','dark'] as const){
  store.setServicePaused(false);
  const context=await browser.newContext({viewport:{width,height:900},colorScheme});
  const session=store.session(admin);
  await context.addCookies([{name:'agyp_session',value:session.token,url:config.origin}]);
  const page=await context.newPage(),errors:string[]=[];
  page.on('pageerror',e=>errors.push(e.message));
  await page.goto(config.origin);
  await expect(page.getByRole('button',{name:'Pause service',exact:true})).toBeEnabled();
  await page.getByRole('button',{name:'Pause service',exact:true}).click();
  await expect(page.getByRole('alertdialog')).toBeVisible();
  await page.getByRole('alertdialog').getByRole('button',{name:'Pause service',exact:true}).click();
  await expect(page.getByRole('button',{name:'Resume service',exact:true})).toBeEnabled();
  expect(store.servicePaused()).toBe(true);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
  await page.screenshot({path:'/tmp/agyp-pause-'+width+'-'+colorScheme+'.png',fullPage:true});
  await page.getByRole('button',{name:'Resume service',exact:true}).click();
  await page.getByRole('alertdialog').getByRole('button',{name:'Resume service',exact:true}).click();
  await expect(page.getByRole('button',{name:'Pause service',exact:true})).toBeEnabled();
  expect(store.servicePaused()).toBe(false);expect(errors).toEqual([]);
  await context.close();
 }
 store.setServicePaused(true);
 const context=await browser.newContext(),session=store.session(limited);
 await context.addCookies([{name:'agyp_session',value:session.token,url:config.origin}]);
 const page=await context.newPage();await page.goto(config.origin);
 await expect(page.locator('#allowance')).toContainText('0%');
 await expect(page.locator('#pause-service')).toHaveCount(0);
 await context.close();console.log('PASS desktop/mobile light/dark pause/resume, no overflow/errors, limited-key 0% and no admin control');
}finally{await browser.close();server.closeAllConnections();await new Promise<void>(r=>server.close(()=>r()));store.close();rmSync(dir,{recursive:true,force:true});}
