// Isolated mocked UI test for account pool controls. Run npm run test:pools-browser (needs npm run build:web). Fixtures only, no live service.
import {chromium,expect} from '@playwright/test';
import {createServer} from 'node:http';
import express from 'express';
import {createHmac} from 'node:crypto';
import assert from 'node:assert/strict';
import {resolve} from 'node:path';
const app=express();
app.get('/',(_req,res)=>res.sendFile(resolve('web/index.html')));
app.use('/assets',express.static(resolve('web'),{index:false,dotfiles:'deny',redirect:false}));
app.use((_req,res)=>{res.sendStatus(404);});
const server=createServer(app);await new Promise<void>(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({executablePath:process.env.CHROME_BIN||undefined,args:['--no-sandbox']});
const token='agyp_0123456789abcdef.test-secret';
try{
 for(const device of ['desktop','mobile'] as const){
  const ctx=await browser.newContext({viewport:device==='desktop'?{width:1440,height:1000}:{width:390,height:844}});
  const page=await ctx.newPage();const errors:string[]=[];
  page.on('console',m=>{if(m.type()==='error'&&!/status of (401|403) \(/.test(m.text()))errors.push(m.text());});
  page.on('pageerror',e=>errors.push(e.message));
  let auth=false;const writes:{method:string;path:string;body:any}[]=[];
  const admin={id:'0123456789abcdef',name:'Admin',admin:true,allowance:null,inputCap:null,outputCap:null,period:'never',expires:null,used:{input:0,output:0,total:0},pool:null};
  const keys:any[]=[{...admin,id:'aaaaaaaaaaaaaaaa',name:'Workstation',admin:false,pool:null},{...admin,id:'bbbbbbbbbbbbbbbb',name:'Team key',admin:false,pool:'team'}];
  const accounts:any[]=[{id:'acct1',email:'one@example.com',shared:false,status:'ready',buckets:[],pool:null},{id:'acct2',email:'two@example.com',shared:false,status:'ready',buckets:[],pool:'team'}];
  await page.route('**/auth/**',async route=>{const p=new URL(route.request().url()).pathname,b=route.request().postDataJSON();let r:object={};
   if(p==='/auth/challenge')r={nonce:'n',expires:Date.now()+60000};else if(p==='/auth/verify'){assert.equal(b.proof,createHmac('sha256',token).update('n').digest('hex'));auth=true;r={csrf:'csrf-test',expires:Date.now()+900000};}else auth=false;
   await route.fulfill({json:r});});
  await page.route('**/api/**',async route=>{
   const req=route.request(),path=new URL(req.url()).pathname;
   if(!auth){await route.fulfill({status:401,json:{error:'Unauthenticated'}});return;}
   if(req.method()!=='GET')assert.equal(req.headers()['x-csrf-token'],'csrf-test');
   let body:any={};
   const m=/^\/api\/(accounts|keys)\/([^/]+)\/pool$/.exec(path);
   if(path==='/api/me')body={key:admin,csrf:'csrf-test',sessionExpires:Date.now()+900000};
   else if(path==='/api/stats')body={overview:[],models:[]};
   else if(m&&req.method()==='PUT'){const b=req.postDataJSON();writes.push({method:'PUT',path,body:b});const t=(m[1]==='keys'?keys:accounts).find(x=>x.id===m[2]);assert.ok(t);t.pool=b.pool===null?null:String(b.pool).trim().toLowerCase();body={ok:true,pool:t.pool};}
   else if(path==='/api/keys'&&req.method()==='POST'){const b=req.postDataJSON();writes.push({method:'POST',path,body:b});const k={...admin,id:'cccccccccccccccc',name:b.name,admin:false,pool:b.pool===null?null:String(b.pool).trim().toLowerCase()};keys.push(k);body={key:k,token:'agyp_cccccccccccccccc.new-secret'};}
   else if(path==='/api/keys')body={keys};
   else if(path==='/api/accounts')body={accounts,active:{}};
   await route.fulfill({json:body});});
  await page.goto('http://127.0.0.1:'+(server.address() as any).port);
  await page.locator('#login').waitFor({state:'visible'});await page.fill('#token',token);await page.click('#login-form button');await page.locator('#dashboard').waitFor({state:'visible'});
  // accounts: assign, then clear
  await page.locator('[data-view=accounts]:visible').first().click();
  const a1=page.locator('#account-pool-acct1');await expect(a1).toBeVisible();await expect(a1).toHaveAccessibleName('Pool for one@example.com');
  await expect(page.locator('#account-pool-acct2')).toHaveValue('team');
  await a1.fill(' Alpha ');await a1.press('Enter');
  await expect.poll(()=>accounts[0].pool).toBe('alpha');await expect(page.locator('#account-pool-acct1')).toHaveValue('alpha');
  await page.screenshot({path:'/tmp/agyp-pools-accounts-'+device+'.png',fullPage:true});
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth&&!document.querySelector('.account-table-scroll')),false);
  await page.locator('#account-pool-acct2').fill('');await page.locator('#account-pool-acct2').blur();
  await expect.poll(()=>accounts[1].pool).toBe(null);
  assert.deepEqual(writes.map(w=>[w.path,w.body]),[['/api/accounts/acct1/pool',{pool:'Alpha'}],['/api/accounts/acct2/pool',{pool:null}]]);
  // keys: assign and clear inline, create tagged and untagged
  await page.locator('[data-view=keys]:visible').first().click();
  const k1=page.locator('#key-pool-aaaaaaaaaaaaaaaa');await expect(k1).toBeVisible();
  await k1.fill('alpha');await k1.press('Enter');await expect.poll(()=>keys[0].pool).toBe('alpha');
  const k2=page.locator('#key-pool-bbbbbbbbbbbbbbbb');await expect(k2).toHaveValue('team');await k2.fill('');await k2.blur();await expect.poll(()=>keys[1].pool).toBe(null);
  await page.screenshot({path:'/tmp/agyp-pools-keys-'+device+'.png',fullPage:true});
  await page.click('#add-key');await page.fill('#key-name','Tagged');await page.fill('#key-pool','Alpha');
  await page.evaluate(async()=>{await Promise.all(document.getAnimations().filter(a=>a.effect?.getComputedTiming().iterations!==Infinity).map(a=>a.finished.catch(()=>{})));});
  await page.screenshot({path:'/tmp/agyp-pools-create-'+device+'.png'});
  await page.click('#key-form button[type=submit]');await page.locator('#secret-dialog').waitFor({state:'visible'});
  assert.deepEqual(writes.at(-1)!.body.pool,'Alpha');
  await page.locator('#secret-dialog').getByRole('button',{name:'Close',exact:true}).click();
  await expect(page.locator('#key-pool-cccccccccccccccc')).toHaveValue('alpha');
  await page.click('#add-key');await page.fill('#key-name','Plain');await page.click('#key-form button[type=submit]');await page.locator('#secret-dialog').waitFor({state:'visible'});
  assert.equal(writes.at(-1)!.body.pool,null);
  await page.locator('#secret-dialog').getByRole('button',{name:'Close',exact:true}).click();
  // an invalid tag is not sent
  const before=writes.length;await k1.fill('default');await k1.press('Enter');await page.waitForTimeout(200);assert.equal(writes.length,before);await expect(page.locator('#key-pool-aaaaaaaaaaaaaaaa')).toHaveValue('alpha');
  assert.deepEqual(errors,[],device+' console errors');
  await ctx.close();
 }
 console.log('pools browser ok');
}finally{await browser.close();server.close();}
