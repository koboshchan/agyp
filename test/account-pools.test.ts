import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHmac} from 'node:crypto';
import {once} from 'node:events';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createServer,type Server} from 'node:http';
import {DatabaseSync} from 'node:sqlite';
import WebSocket from 'ws';
import {Store,normalizePool,poolOf,type Account} from '../server/store.js';
import {createApp} from '../server/app.js';
import {Pool} from '../server/pool.js';
import {attachWebSocket} from '../server/ws.js';
async function listen(s:Server){await new Promise<void>(r=>s.listen(0,'127.0.0.1',r));return 'http://127.0.0.1:'+(s.address() as any).port;}
async function close(s:Server){s.closeAllConnections();await new Promise<void>(r=>s.close(()=>r()));}
const acct=(id:string,pool?:string|null,extra:Partial<Account>={}):Account=>({id,email:id+'@example.invalid',refresh_token:'fake',access_token:'tok-'+id,token_expiry:Date.now()+1e6,status:'ready',shared:false,blocked:false,buckets:[{family:'gemini',label:'Gemini',remaining:1,reset:0},{family:'claude',label:'Claude',remaining:1,reset:0}],cooldowns:{},denied:{},updated:Date.now(),...(pool===undefined?{}:{pool}),...extra});
const tmp=()=>mkdtempSync(join(tmpdir(),'agyp-pools-'));

test('pool tag normalization and validation',()=>{
 assert.equal(normalizePool(null),null);assert.equal(normalizePool(undefined),null);
 assert.equal(normalizePool('  Team-A '),'team-a');assert.equal(normalizePool('a.b_c-1'),'a.b_c-1');
 for(const bad of ['','   ','default','DEFAULT',' Default ','-x','.x','a b','a/b','a@b','x'.repeat(33),'é','a\nb',0,1,true,{},[],['a']])assert.throws(()=>normalizePool(bad as any),/pool/i,JSON.stringify(bad));
 assert.equal(normalizePool('x'.repeat(32)),'x'.repeat(32));
 assert.equal(poolOf({pool:null}),null);assert.equal(poolOf({}),null);assert.equal(poolOf(undefined),null);assert.equal(poolOf(null),null);
 for(const bad of ['Bad Tag','',' a',5,0,false,{},['a'],'default'])assert.equal(poolOf({pool:bad as any}),undefined,'malformed persisted tag fails closed: '+JSON.stringify(bad));
 assert.equal(poolOf({pool:'ok'}),'ok');
});

test('pool routing isolation in both directions, exhausted pool fails closed, active preference per pool',()=>{
 const dir=tmp(),s=new Store(dir),p=new Pool(s,'http://x','','');
 try{
  s.putAccount(acct('d1'));s.putAccount(acct('d2',null));s.putAccount(acct('a1','alpha'));s.putAccount(acct('b1','beta'));
  assert(['d1','d2'].includes(p.select('gemini-flash',new Set(),null)!.id));
  assert(['d1','d2'].includes(p.select('gemini-flash',new Set(),null)!.id));
  assert.equal(p.select('gemini-flash',new Set(),'alpha')?.id,'a1');
  assert.equal(p.select('gemini-flash',new Set(),'beta')?.id,'b1');
  assert.equal(p.select('gemini-flash',new Set(),'gamma'),undefined,'unknown pool has no accounts and never falls back');
  assert.equal(p.select('gemini-flash',new Set(['a1']),'alpha'),undefined,'excluding the only pool account never widens');
  assert.equal(p.select('gemini-flash',new Set(['d1','d2']),null),undefined,'default exclusion never reaches tagged accounts');
  // exhausted tagged pool
  const a1=acct('a1','alpha');a1.buckets[0].remaining=0;a1.buckets[0].reset=Date.now()+1e6;s.putAccount(a1);
  assert.equal(p.select('gemini-flash',new Set(),'alpha'),undefined);
  assert(p.select('gemini-flash',new Set(),null),'default pool unaffected');
  // disabled / auth error tagged accounts
  s.putAccount(acct('a1','alpha',{status:'disabled'}));assert.equal(p.select('gemini-flash',new Set(),'alpha'),undefined);
  // active preference is independent per pool and per family
  s.putAccount(acct('a1','alpha'));s.putAccount(acct('a2','alpha'));
  p.select('gemini-flash',new Set(),'alpha');p.select('gemini-flash',new Set(),'beta');p.select('gemini-flash',new Set(),null);
  assert.equal(p.active['gemini@alpha'],'a1');assert.equal(p.active['gemini@beta'],'b1');assert(['d1','d2'].includes(p.active.gemini));
  p.select('gemini-flash',new Set(['a1']),'alpha');assert.equal(p.active['gemini@alpha'],'a2');assert.equal(p.active['gemini@beta'],'b1');assert(!('gemini@alpha' in p.active)||p.active['gemini@alpha']==='a2');
  // exhausting a pool clears only that pool's preference
  p.select('gemini-flash',new Set(['a1','a2']),'alpha');assert(!('gemini@alpha' in p.active));assert.equal(p.active['gemini@beta'],'b1');
  // pool membership is tag-exact (no prefix/case aliasing)
  assert.equal(p.select('gemini-flash',new Set(),'alph'),undefined);assert.equal(p.select('gemini-flash',new Set(),'Alpha'),undefined);
  assert.deepEqual(p.inPool('beta').map(a=>a.id),['b1']);
 }finally{s.close();rmSync(dir,{recursive:true,force:true});}
});

test('Argon trial promotion and eligibility fallbacks stay inside the pool',()=>{
 const dir=tmp(),s=new Store(dir),p=new Pool(s,'http://x','','');
 const ultra=(id:string,pool?:string)=>acct(id,pool,{shared:true,buckets:[{family:'gemini',label:'g',remaining:1,reset:0}]});
 const pro=(id:string,pool?:string)=>acct(id,pool,{buckets:[{family:'argon',label:'argon trial',remaining:1,reset:0,bucketId:'gemini-argon-wtu-weekly'}]});
 try{
  s.putAccount(ultra('uD'));s.putAccount(pro('pA','alpha'));
  assert.equal(p.route('gemini-4-argon-trial',new Set(),null)?.account.id,'uD');
  assert.equal(p.route('gemini-4-argon-trial',new Set(),'alpha')?.account.id,'pA');
  assert.equal(p.route('gemini-4-argon-trial',new Set(),'alpha')?.model,'gemini-4-argon-trial');
  assert.equal(p.route('gemini-4-argon-low',new Set(),'alpha')?.model,'gemini-4-argon-trial','Pro trial fallback inside its own pool');
  // default pool has only an Ultra account: argon model there must not borrow alpha's Pro trial account
  s.putAccount(acct('plain'));s.removeAccount('uD');
  assert.equal(p.route('gemini-4-argon-high',new Set(),null),undefined);
  assert.equal(p.route('gemini-4-argon-trial',new Set(),null)?.account.id,'plain','existing default-pool behaviour, never alpha\'s account');
  // an eligible Ultra account in ANOTHER pool must not suppress this pool's trial fallback or be used
  s.putAccount(ultra('uB','beta'));
  assert.equal(p.route('gemini-4-argon-high',new Set(),'alpha')?.account.id,'pA');
  assert.equal(p.route('gemini-4-argon-high',new Set(),'beta')?.account.id,'uB');
  assert.equal(p.route('carbon',new Set(),'alpha'),undefined);
  // model denial and cooldown are per account, so they stay scoped
  p.failed('uB','gemini-flash',429,'');assert.equal(p.select('gemini-flash',new Set(),'beta'),undefined);assert(p.select('gemini-flash',new Set(),null));
 }finally{s.close();rmSync(dir,{recursive:true,force:true});}
});

test('store: legacy database migrates additively, tags persist, key tag validated',()=>{
 const dir=tmp();
 try{
  const first=new Store(dir);first.close();
  // Rebuild a pre-pool keys table to simulate an upgrade from the deployed schema.
  const db=new DatabaseSync(join(dir,'agyp.sqlite'));
  db.exec('ALTER TABLE keys DROP COLUMN pool;');
  db.prepare("INSERT INTO keys VALUES('0123456789abcdef','legacy','agyp_0123456789abcdef.x',0,0,NULL,NULL,NULL,NULL,'never',1)").run();db.close();
  const s=new Store(dir);
  assert.equal(s.key('0123456789abcdef')?.pool,null,'legacy key becomes default pool');
  assert.equal(s.keys().find(k=>k.id==='0123456789abcdef')?.pool,null);
  const k=s.createKey({name:'t',pool:' Team '});assert.equal(k.key.pool,'team');assert.equal(s.createKey({name:'u'}).key.pool,null);
  assert.throws(()=>s.createKey({name:'bad',pool:'a b'}));assert.throws(()=>s.createKey({name:'bad',pool:5 as any}));
  s.putAccount(acct('x'));assert.equal(poolOf(s.accounts()[0]),null,'legacy account JSON without a pool field is default');
  assert.equal(s.setAccountPool('x','Zed'),'zed');s.close();
  const again=new Store(dir);// reopen: migration is idempotent and tags persist
  assert.equal(again.key(k.key.id)?.pool,'team');assert.equal(again.accounts()[0].pool,'zed');
  assert.equal(again.setKeyPool(k.key.id,null),null);assert.equal(again.key(k.key.id)?.pool,null);
  assert.equal(again.setAccountPool('x',null),null);assert.equal(poolOf(again.accounts()[0]),null);
  assert.equal(again.setAccountPool('missing','a'),undefined);assert.equal(again.setKeyPool('missing','a'),undefined);
  assert.throws(()=>again.setAccountPool('x','default'));assert.throws(()=>again.setKeyPool(k.key.id,''));
  assert.equal(again.setKeyPool(again.key(again.db.prepare('SELECT id FROM keys WHERE admin=1').get()!.id as string)!.id,'a'),undefined,'admin key cannot be tagged');
  // account pool survives token refresh style rewrites
  again.close();
 }finally{rmSync(dir,{recursive:true,force:true});}
});

async function harness(){
 const dir=tmp(),store=new Store(dir),calls:{auth:string;path:string}[]=[],behavior:Record<string,number>={};
 const upstream=createServer(async(req,res)=>{for await(const _ of req);const auth=String(req.headers.authorization);calls.push({auth,path:String(req.url)});
  const st=behavior[auth.slice(7)]??200;
  if(st!==200){res.writeHead(st).end('{"error":{"status":"RESOURCE_EXHAUSTED"}}');return;}
  res.setHeader('content-type','application/json');
  if(String(req.url).includes('fetchAvailableModels'))res.end('{"models":{"gemini-flash":{"quotaInfo":{"remainingFraction":1}}}}');
  else if(String(req.url).includes('loadCodeAssist'))res.end('{"currentTier":{"id":"free-tier"}}');
  else res.end('{"usageMetadata":{"promptTokenCount":1,"candidatesTokenCount":1,"totalTokenCount":2},"text":"OK"}');});
 const config={origin:'',upstream:await listen(upstream),clientId:'',clientSecret:'',secure:false};
 const {app,pool}=createApp(store,config),server=createServer(app),transport=attachWebSocket(server,store,pool);config.origin=await listen(server);
 const admin=store.key(store.adminToken.slice(5,21))!,as=store.session(admin);
 const gen=(token:string,model='gemini-flash')=>fetch(config.origin+'/v1internal:generateContent',{method:'POST',headers:{authorization:'Bearer '+token,'content-type':'application/json'},body:JSON.stringify({model,request:{contents:[{parts:[{text:'hi'}]}]}})});
 const sess=(k:any)=>store.session(k.key).token;
 const done=async()=>{await transport.close();await close(server);await close(upstream);store.close();rmSync(dir,{recursive:true,force:true});};
 return {store,pool,config,calls,behavior,admin,as,gen,sess,server,done};
}

test('HTTP proxy: untagged keys use only untagged accounts, tagged keys only matching, no cross-pool fallback',async()=>{
 const h=await harness();
 try{
  h.store.putAccount(acct('d'));h.store.putAccount(acct('a','alpha'));h.store.putAccount(acct('b','beta'));
  const plain=h.store.createKey({name:'plain'}),alpha=h.store.createKey({name:'alpha',pool:'alpha'}),beta=h.store.createKey({name:'beta',pool:'Beta'}),ghost=h.store.createKey({name:'ghost',pool:'ghost'});
  const tok=(k:any)=>h.sess(k);
  for(const [k,want] of [[plain,'tok-d'],[alpha,'tok-a'],[beta,'tok-b']] as const){
   const r=await h.gen(tok(k));assert.equal(r.status,200);await r.text();assert.equal(h.calls.at(-1)!.auth,'Bearer '+want);
  }
  const n=h.calls.length;
  const r=await h.gen(tok(ghost));assert.equal(r.status,503);await r.text();assert.equal(h.calls.length,n,'empty pool makes no upstream call');
  // untagged key with the default pool emptied does not borrow a tagged account
  h.store.removeAccount('d');const r2=await h.gen(tok(plain));assert.equal(r2.status,503);await r2.text();assert.equal(h.calls.length,n);
  // control/discovery requests are scoped too
  for(const [k,want] of [[alpha,'tok-a'],[beta,'tok-b']] as const){
   const c=await fetch(h.config.origin+'/v1internal:fetchAvailableModels',{method:'POST',headers:{authorization:'Bearer '+tok(k),'content-type':'application/json'},body:'{}'});assert.equal(c.status,200);await c.text();assert.equal(h.calls.at(-1)!.auth,'Bearer '+want);
  }
  const c2=await fetch(h.config.origin+'/v1internal:fetchAvailableModels',{method:'POST',headers:{authorization:'Bearer '+tok(plain),'content-type':'application/json'},body:'{}'});assert.equal(c2.status,503);await c2.text();assert.equal(h.calls.length,n+2);
  // a bounded tagged key is scoped as well
  const bounded=h.store.createKey({name:'bounded',allowance:1000,pool:'beta'}),br=await h.gen(tok(bounded));assert.equal(br.status,200);await br.text();assert.equal(h.calls.at(-1)!.auth,'Bearer tok-b');
 }finally{await h.done();}
});

test('HTTP proxy: retry and cooldown stay inside the pool and never spill over',async()=>{
 const h=await harness();
 try{
  h.store.putAccount(acct('d'));h.store.putAccount(acct('a1','alpha'));h.store.putAccount(acct('a2','alpha'));h.store.putAccount(acct('b','beta'));
  const alpha=h.store.createKey({name:'alpha',pool:'alpha'}),token=h.sess(alpha);
  h.behavior['tok-a1']=429;
  let r=await h.gen(token);assert.equal(r.status,200);await r.text();
  assert.deepEqual(h.calls.map(c=>c.auth),['Bearer tok-a1','Bearer tok-a2'],'429 retries onto the next account of the same pool only');
  h.behavior['tok-a2']=429;h.calls.length=0;
  r=await h.gen(token);assert.equal(r.status,429);await r.text();
  assert(h.calls.every(c=>['Bearer tok-a1','Bearer tok-a2'].includes(c.auth)),'never reaches default or beta');
  assert(!h.calls.some(c=>c.auth==='Bearer tok-d'||c.auth==='Bearer tok-b'));
  // pool-wide exhaustion made no cross-pool progress: default pool still serves
  h.calls.length=0;r=await h.gen(h.sess(h.store.createKey({name:'p'})));assert.equal(r.status,200);await r.text();assert.equal(h.calls[0].auth,'Bearer tok-d');
  // subscription rejection (400/403) in a tagged pool cools only that model there
  h.behavior['tok-a1']=200;h.behavior['tok-a2']=200;h.store.putAccount(acct('a1','alpha'));h.store.putAccount(acct('a2','alpha'));
  h.calls.length=0;h.behavior['tok-b']=403;
  const beta=h.store.createKey({name:'beta',pool:'beta'});r=await h.gen(h.sess(beta));assert([403,429,503].includes(r.status));await r.text();
  assert(h.calls.every(c=>c.auth==='Bearer tok-b'));
 }finally{await h.done();}
});

test('HTTP proxy: Argon model fallback is within the pool',async()=>{
 const h=await harness();
 try{
  const trialPro=(id:string,pool?:string)=>acct(id,pool,{buckets:[{family:'argon',label:'argon trial',remaining:1,reset:0,bucketId:'gemini-argon-wtu-weekly'}]});
  h.store.putAccount(acct('d'));h.store.putAccount(trialPro('pa','alpha'));
  const alpha=h.store.createKey({name:'alpha',pool:'alpha'}),plain=h.store.createKey({name:'plain'});
  let r=await h.gen(h.sess(alpha),'gemini-4-argon-high');assert.equal(r.status,200);await r.text();assert.equal(h.calls.at(-1)!.auth,'Bearer tok-pa');assert.equal(r.headers.get('x-agyp-upstream-model'),'gemini-4-argon-trial');
  const n=h.calls.length;r=await h.gen(h.sess(plain),'gemini-4-argon-high');assert.equal(r.status,503);await r.text();assert.equal(h.calls.length,n);
 }finally{await h.done();}
});

test('bootstrap eligibility is pool scoped',async()=>{
 const h=await harness();
 try{
  h.store.putAccount(acct('d'));h.store.putAccount(acct('a','alpha'));
  const boot=(k:any)=>fetch(h.config.origin+'/v1internal:loadCodeAssist',{method:'POST',headers:{authorization:'Bearer '+h.sess(k),'content-type':'application/json'},body:'{"metadata":{"ideType":"ANTIGRAVITY"}}'});
  const alpha=h.store.createKey({name:'a',pool:'alpha',allowance:100}),plain=h.store.createKey({name:'p',allowance:100}),ghost=h.store.createKey({name:'g',pool:'ghost',allowance:100});
  let r=await boot(alpha);assert.equal(r.status,200);await r.text();assert.equal(h.calls.at(-1)!.auth,'Bearer tok-a');
  r=await boot(plain);assert.equal(r.status,200);await r.text();assert.equal(h.calls.at(-1)!.auth,'Bearer tok-d');
  const n=h.calls.length;r=await boot(ghost);assert.equal(r.status,503);await r.text();assert.equal(h.calls.length,n);
 }finally{await h.done();}
});

test('re-tagging a key between requests takes effect and never leaks the old pool',async()=>{
 const h=await harness();
 try{
  h.store.putAccount(acct('a','alpha'));h.store.putAccount(acct('b','beta'));
  const k=h.store.createKey({name:'k',pool:'alpha'}),token=h.sess(k);
  let r=await h.gen(token);await r.text();assert.equal(h.calls.at(-1)!.auth,'Bearer tok-a');
  h.store.setKeyPool(k.key.id,'beta');r=await h.gen(token);await r.text();assert.equal(h.calls.at(-1)!.auth,'Bearer tok-b');
  h.store.setKeyPool(k.key.id,null);const n=h.calls.length;r=await h.gen(token);assert.equal(r.status,503);await r.text();assert.equal(h.calls.length,n,'cleared tag means default pool, which is empty, so fail closed');
 }finally{await h.done();}
});

test('malformed persisted tags fail closed, never broaden into the default pool',async()=>{
 const h=await harness();
 try{
  h.store.putAccount(acct('d'));
  for(const bad of [5,'Bad Tag','',{},true])h.store.putAccount(acct('bad'+JSON.stringify(bad).length,bad as any));
  // corrupted ACCOUNT tags: not default, not any tag
  assert.equal(h.pool.inPool(null).map(a=>a.id).join(),'d');
  assert.equal(h.pool.inPool(undefined).length,0);
  assert.equal(h.pool.select('gemini-flash',new Set(['d']),null),undefined);
  assert(h.pool.safe().filter(a=>a.id!=='d').every(a=>a.poolInvalid===true&&a.pool===null));
  const plain=h.store.createKey({name:'p'});let r=await h.gen(h.sess(plain));assert.equal(r.status,200);await r.text();assert.equal(h.calls.at(-1)!.auth,'Bearer tok-d');
  // corrupted KEY tags (written straight into SQLite, bypassing validation)
  for(const bad of [5,'Bad Tag','','default',3.5]){
   const k=h.store.createKey({name:'k'+String(bad)});h.store.db.prepare('UPDATE keys SET pool=? WHERE id=?').run(bad as any,k.key.id);
   const n=h.calls.length;
   r=await h.gen(h.sess(k));assert([403,503].includes(r.status),'corrupt key tag '+JSON.stringify(bad)+' '+r.status);if(typeof bad==='string'&&!/^[a-z0-9]/.test(bad)||bad==='default'||bad==='Bad Tag')assert.equal(r.status,403);await r.text();
   const b=await fetch(h.config.origin+'/v1internal:loadCodeAssist',{method:'POST',headers:{authorization:'Bearer '+h.sess(k),'content-type':'application/json'},body:'{"metadata":{"ideType":"ANTIGRAVITY"}}'});await b.text();
   assert([403,503].includes(b.status));
   const c=await fetch(h.config.origin+'/v1internal:fetchAvailableModels',{method:'POST',headers:{authorization:'Bearer '+h.sess(k),'content-type':'application/json'},body:'{}'});assert([403,503].includes(c.status));await c.text();
   assert.equal(h.calls.length,n,'no upstream call for a malformed key tag');
  }
  // legacy absent/null key tag is the default pool
  h.store.db.prepare('UPDATE keys SET pool=NULL WHERE id=?').run(plain.key.id);r=await h.gen(h.sess(plain));assert.equal(r.status,200);await r.text();
 }finally{await h.done();}
});

function deferred<T>(){let resolve!:(v:T)=>void;const promise=new Promise<T>(r=>resolve=r);return {promise,resolve};}
const tick=()=>new Promise(r=>setTimeout(r,25));

test('retag or revoke while awaiting the OAuth token never sends to the old pool (deterministic)',async()=>{
 const scenarios:{name:string,mutate:(h:Awaited<ReturnType<typeof harness>>,k:any)=>void,expect:number|'other'}[]=[
  {name:'account retagged away',mutate:(h)=>h.store.setAccountPool('a1','beta'),expect:'other'},
  {name:'account removed',mutate:(h)=>h.store.removeAccount('a1'),expect:'other'},
  {name:'key retagged',mutate:(h,k)=>h.store.setKeyPool(k.key.id,'beta'),expect:401},
  {name:'key retagged to default',mutate:(h,k)=>h.store.setKeyPool(k.key.id,null),expect:401},
  {name:'key revoked',mutate:(h,k)=>h.store.revoke(k.key.id),expect:401},
 ];
 for(const sc of scenarios){
  const h=await harness();
  try{
   h.store.putAccount(acct('a1','alpha'));h.store.putAccount(acct('a2','alpha'));h.store.putAccount(acct('b','beta'));h.store.putAccount(acct('d'));
   const k=h.store.createKey({name:'k',pool:'alpha'}),token=h.sess(k),gate=deferred<string>();let waiting=0;
   const real=h.pool.access.bind(h.pool);
   h.pool.access=((id:string,force?:boolean)=>{if(id==='a1'&&!force){waiting++;return gate.promise;}return real(id,force);}) as any;
   const pending=h.gen(token);
   while(!waiting)await tick();
   sc.mutate(h,k);
   gate.resolve('tok-a1');
   const r=await pending;await r.text();
   if(sc.expect==='other'){assert.equal(r.status,200,sc.name);assert.deepEqual(h.calls.map(c=>c.auth),['Bearer tok-a2'],sc.name+': a1 never contacted, no cross-pool account used');}
   else{assert.equal(r.status,sc.expect,sc.name);assert.equal(h.calls.length,0,sc.name+': nothing sent upstream');}
  }finally{await h.done();}
 }
});

test('retag during forced refresh after upstream 401 never resends',async()=>{
 for(const which of ['account','key'] as const){
  const h=await harness();
  try{
   h.store.putAccount(acct('a1','alpha'));h.store.putAccount(acct('b','beta'));h.store.putAccount(acct('d'));
   const k=h.store.createKey({name:'k',pool:'alpha'}),token=h.sess(k),gate=deferred<string>();let waiting=0;
   h.behavior['tok-a1']=401;
   const real=h.pool.access.bind(h.pool);
   h.pool.access=((id:string,force?:boolean)=>{if(force){waiting++;return gate.promise;}return real(id,force);}) as any;
   const pending=h.gen(token);while(!waiting)await tick();
   if(which==='account')h.store.setAccountPool('a1','beta');else h.store.setKeyPool(k.key.id,'beta');
   gate.resolve('fresh-token');
   const r=await pending;await r.text();
   assert.deepEqual(h.calls.map(c=>c.auth),['Bearer tok-a1'],which+': only the original pre-retag send happened');
   assert([401,503].includes(r.status),which+' '+r.status);
  }finally{await h.done();}
 }
});

test('bootstrap: retag or revoke while awaiting token never sends upstream',async()=>{
 for(const which of ['account','key','revoke'] as const){
  const h=await harness();
  try{
   h.store.putAccount(acct('a1','alpha'));h.store.putAccount(acct('b','beta'));h.store.putAccount(acct('d'));
   const k=h.store.createKey({name:'k',pool:'alpha',allowance:100}),token=h.sess(k),gate=deferred<string>();let waiting=0;
   h.pool.access=((id:string)=>{waiting++;return gate.promise;}) as any;
   const pending=fetch(h.config.origin+'/v1internal:loadCodeAssist',{method:'POST',headers:{authorization:'Bearer '+token,'content-type':'application/json'},body:'{"metadata":{"ideType":"ANTIGRAVITY"}}'});
   while(!waiting)await tick();
   if(which==='account')h.store.setAccountPool('a1','beta');else if(which==='key')h.store.setKeyPool(k.key.id,'beta');else h.store.revoke(k.key.id);
   gate.resolve('tok-a1');const r=await pending;await r.text();
   assert([401,503].includes(r.status),which+' '+r.status);assert.equal(h.calls.length,0,which);
  }finally{await h.done();}
 }
});

class Peer{
 ws:WebSocket;messages:any[]=[];wake?:()=>void;
 constructor(url:string){this.ws=new WebSocket(url.replace('http','ws')+'/transport','agyp.v1');this.ws.on('message',b=>{this.messages.push(JSON.parse(b.toString()));this.wake?.();});this.ws.on('error',()=>{});}
 async next(){if(this.messages.length)return this.messages.shift();await Promise.race([new Promise<void>(r=>this.wake=r),new Promise<void>((_,j)=>setTimeout(()=>j(new Error('frame timeout')),3000))]);return this.messages.shift();}
 send(o:any){this.ws.send(JSON.stringify(o));}
 async auth(token:string){const c=await this.next();this.send({type:'auth',keyId:token.slice(5,21),proof:createHmac('sha256',token).update('agyp-ws-v1\n'+c.salt+'\n'+c.nonce).digest('hex')});assert.equal((await this.next()).type,'ready');}
 async request(n:number,body:string,path='/v1internal:generateContent'){const id=n.toString(16).padStart(32,'0');this.send({type:'start',id,method:'POST',path,headers:{'content-type':'application/json'},deadline:Date.now()+10000});this.send({type:'data',id,data:Buffer.from(body).toString('base64')});this.send({type:'end',id});
  const h=await this.next();let out='';for(;;){const f=await this.next();if(f.type==='end')return {status:h.status as number,body:out};if(f.type==='data')out+=Buffer.from(f.data,'base64').toString();}}
 async stop(){if(this.ws.readyState===WebSocket.CLOSED)return;const p=once(this.ws,'close');this.ws.terminate();await p;}
}
test('websocket transport applies the same pool scope, including bootstrap and empty pools',async()=>{
 const h=await harness(),peers:Peer[]=[];
 try{
  h.store.putAccount(acct('d'));h.store.putAccount(acct('a','alpha'));
  const body=JSON.stringify({model:'gemini-flash',request:{contents:[{parts:[{text:'hi'}]}]}});
  const open=async(k:any)=>{const p=new Peer(h.config.origin);peers.push(p);await p.auth(k.token);return p;};
  const alpha=h.store.createKey({name:'a',pool:'alpha'}),plain=h.store.createKey({name:'p'}),ghost=h.store.createKey({name:'g',pool:'ghost'});
  let r=await (await open(alpha)).request(1,body);assert.equal(r.status,200);assert.equal(h.calls.at(-1)!.auth,'Bearer tok-a');
  r=await (await open(plain)).request(1,body);assert.equal(r.status,200);assert.equal(h.calls.at(-1)!.auth,'Bearer tok-d');
  const n=h.calls.length;r=await (await open(ghost)).request(1,body);assert.equal(r.status,503);assert.equal(h.calls.length,n);
  const ba=h.store.createKey({name:'ba',pool:'alpha',allowance:100});
  r=await (await open(ba)).request(1,'{"metadata":{"ideType":"ANTIGRAVITY"}}','/v1internal:loadCodeAssist');assert.equal(r.status,200);assert.equal(h.calls.at(-1)!.auth,'Bearer tok-a');
  // a re-tag on a live socket is honoured on the very next request
  const live=await open(alpha);h.store.setKeyPool(alpha.key.id,null);r=await live.request(2,body);assert.equal(r.status,200);assert.equal(h.calls.at(-1)!.auth,'Bearer tok-d');
 }finally{await Promise.all(peers.map(p=>p.stop()));await h.done();}
});

test('admin API: assign, clear, validate, auth and CSRF enforced, non-admin forbidden',async()=>{
 const h=await harness();
 try{
  h.store.putAccount(acct('x'));const k=h.store.createKey({name:'k'}),other=h.store.createKey({name:'o'});
  const bearer=(t:string,method:string,path:string,body?:unknown)=>fetch(h.config.origin+path,{method,headers:{authorization:'Bearer '+t,'content-type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});
  const a=h.as.token;
  let r=await bearer(a,'PUT','/api/accounts/x/pool',{pool:'  Alpha '});assert.equal(r.status,200);assert.deepEqual(await r.json(),{ok:true,pool:'alpha'});
  assert.equal(h.store.accounts()[0].pool,'alpha');
  r=await bearer(a,'GET','/api/accounts');const list=await r.json() as any;assert.equal(list.accounts[0].pool,'alpha');
  r=await bearer(a,'PUT','/api/accounts/x/pool',{pool:null});assert.equal(r.status,200);assert.equal(h.store.accounts()[0].pool,null);
  for(const bad of [{pool:''},{pool:'   '},{pool:'default'},{pool:7},{pool:['a']},{pool:{}},{pool:true},{pool:'a b'},{pool:'x'.repeat(65)},{},{pool:'a',extra:1}]){
   for(const path of ['/api/accounts/x/pool','/api/keys/'+k.key.id+'/pool']){r=await bearer(a,'PUT',path,bad);assert.equal(r.status,400,JSON.stringify(bad)+path);await r.text();}
  }
  assert.equal(h.store.accounts()[0].pool??null,null);assert.equal(h.store.key(k.key.id)?.pool,null,'rejected input never broadens or clears');
  r=await bearer(a,'PUT','/api/accounts/missing/pool',{pool:'a'});assert.equal(r.status,404);await r.text();
  r=await bearer(a,'PUT','/api/keys/missing/pool',{pool:'a'});assert.equal(r.status,404);await r.text();
  r=await bearer(a,'PUT','/api/keys/'+k.key.id+'/pool',{pool:'Team'});assert.equal(r.status,200);assert.equal(h.store.key(k.key.id)?.pool,'team');
  r=await bearer(a,'GET','/api/keys');assert.equal(((await r.json()) as any).keys.find((x:any)=>x.id===k.key.id).pool,'team');
  // key creation
  r=await bearer(a,'POST','/api/keys',{name:'new',pool:' Alpha'});assert.equal(r.status,201);assert.equal(((await r.json()) as any).key.pool,'alpha');
  r=await bearer(a,'POST','/api/keys',{name:'new2'});assert.equal(r.status,201);assert.equal(((await r.json()) as any).key.pool,null);
  r=await bearer(a,'POST','/api/keys',{name:'new3',pool:null});assert.equal(r.status,201);assert.equal(((await r.json()) as any).key.pool,null);
  for(const bad of ['',' ','default',5,['a'],'a b'])assert.equal((await bearer(a,'POST','/api/keys',{name:'bad',pool:bad})).status,400);
  // non-admin
  const ns=h.sess(other);
  for(const [m,p] of [['PUT','/api/accounts/x/pool'],['PUT','/api/keys/'+k.key.id+'/pool']])assert.equal((await bearer(ns,m,p,{pool:'a'})).status,403);
  assert.equal((await bearer(ns,'POST','/api/keys',{name:'z',pool:'a'})).status,403);
  // unauthenticated
  assert.equal((await fetch(h.config.origin+'/api/accounts/x/pool',{method:'PUT',headers:{'content-type':'application/json'},body:'{"pool":"a"}'})).status,401);
  // cookie session without CSRF header is rejected; with it succeeds
  const cookie={cookie:'agyp_session='+h.as.token,origin:h.config.origin,'content-type':'application/json'};
  r=await fetch(h.config.origin+'/api/accounts/x/pool',{method:'PUT',headers:cookie,body:'{"pool":"c"}'});assert.equal(r.status,403);await r.text();
  r=await fetch(h.config.origin+'/api/keys/'+k.key.id+'/pool',{method:'PUT',headers:{...cookie,'x-csrf-token':'wrong'},body:'{"pool":"c"}'});assert.equal(r.status,403);await r.text();
  assert.equal(h.store.accounts()[0].pool??null,null);
  r=await fetch(h.config.origin+'/api/accounts/x/pool',{method:'PUT',headers:{...cookie,'x-csrf-token':h.as.csrf},body:'{"pool":"c"}'});assert.equal(r.status,200);await r.text();assert.equal(h.store.accounts()[0].pool,'c');
  // other account fields survive a tag change
  assert.equal(h.store.accounts()[0].refresh_token,'fake');
 }finally{await h.done();}
});
