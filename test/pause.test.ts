import {MAX_REQUEST_BODY_BYTES} from '../server/limits.js';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHmac} from 'node:crypto';
import {createServer,type Server} from 'node:http';
import {once} from 'node:events';
import {mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import WebSocket from 'ws';
import {Store} from '../server/store.js';
import {createApp} from '../server/app.js';
import {allowedProxy} from '../server/proxy.js';
import {attachWebSocket} from '../server/ws.js';
async function listen(s:Server){await new Promise<void>(r=>s.listen(0,'127.0.0.1',r));return 'http://127.0.0.1:'+(s.address() as any).port;}
async function close(s:Server){s.closeAllConnections();await new Promise<void>(r=>s.close(()=>r()));}
class Peer{
 ws:WebSocket;messages:any[]=[];wake?:()=>void;
 constructor(url:string,options:any={}){this.ws=new WebSocket(url.replace('http','ws')+'/transport','agyp.v1',options);this.ws.on('message',b=>{this.messages.push(JSON.parse(b.toString()));this.wake?.();});this.ws.on('error',()=>{});}
 async next(){if(this.messages.length)return this.messages.shift();await Promise.race([new Promise<void>(r=>this.wake=r),new Promise<void>((_,reject)=>{const timer=setTimeout(()=>reject(new Error('frame timeout')),3000);timer.unref();})]);this.wake=undefined;return this.messages.shift();}
 send(o:any){this.ws.send(JSON.stringify(o));}
 async auth(token:string){const c=await this.next();assert.equal(c.type,'challenge');this.send({type:'auth',keyId:token.slice(5,21),proof:createHmac('sha256',token).update('agyp-ws-v1\n'+c.salt+'\n'+c.nonce).digest('hex')});assert.equal((await this.next()).type,'ready');}
 async stop(){if(this.ws.readyState===WebSocket.CLOSED)return;const p=once(this.ws,'close');this.ws.terminate();await p;}
}
const rid=(n:number)=>n.toString(16).padStart(32,'0');
function start(p:Peer,n:number,body:string,path='/v1internal:generateContent'){const id=rid(n);p.send({type:'start',id,method:'POST',path,headers:{'content-type':'application/json','user-agent':'unchanged-client'},deadline:Date.now()+10000});if(body)p.send({type:'data',id,data:Buffer.from(body).toString('base64')});p.send({type:'end',id});}
async function result(p:Peer){const h=await p.next();assert.equal(h.type,'headers');let body='';for(;;){const f=await p.next();assert.equal(f.id,h.id);if(f.type==='end')return {status:h.status,body,headers:h.headers};assert.equal(f.type,'data');body+=Buffer.from(f.data,'base64').toString();}}
import {displayQuota,mapQuotaSummary,mapLegacyQuota,mapAvailableModels} from '../server/quota-display.js';

test('pause persists without mutating usage/windows and zeroes every quota bucket',()=>{
 const dir=mkdtempSync(join(tmpdir(),'agyp-pause-'));let s=new Store(dir);
 try{
  const k=s.createKey({name:'limited',allowance:100,period:'5h'}).key;
  const reservation=s.reserve(k,'gemini-flash',0,0);
  s.finish(reservation,{input:10,output:5,cached:0,total:15},200);
  const snapshot=()=>JSON.stringify({usage:s.db.prepare('SELECT * FROM usage').all(),windows:s.db.prepare('SELECT * FROM key_windows').all(),keys:s.db.prepare('SELECT * FROM keys').all()});
  const before=snapshot();s.setServicePaused(true);
  assert.equal(s.safeKey(k).remainingFraction,0);assert.equal(s.safeKey(k).paused,true);
  for(const cap of [{allowance:1},{inputCap:1},{outputCap:1},{allowance:0}]){
   const key=s.createKey({name:'cap',...cap}).key;assert.throws(()=>s.reserve(key,'gemini',0,0,false),{status:429});
   assert.equal(s.db.prepare('SELECT * FROM key_windows WHERE key_id=?').get(key.id),undefined);
   s.db.prepare('DELETE FROM keys WHERE id=?').run(key.id);
  }
  assert.equal(snapshot(),before);
  const q=displayQuota(s,k);assert.equal(q.fraction,0);
  const bucket={modelId:'gemini-flash',quotaDuration:'604800s',remainingFraction:1};
  assert.equal(mapLegacyQuota({buckets:[bucket]},q).buckets[0].remainingFraction,0);
  assert.equal(mapQuotaSummary({groups:[{displayName:'Gemini models',buckets:[bucket]}]},q).groups[0].buckets[0].remainingFraction,0);
  assert.equal((mapAvailableModels({models:{'gemini-flash':{quotaInfo:{remainingFraction:1}}}},q).models['gemini-flash'] as any).quotaInfo.remainingFraction,0);
  const unlimited=s.createKey({name:'unlimited'}).key;assert.equal(s.pausedKey(unlimited),false);
  const admin=s.key(s.adminToken.slice(5,21))!;assert.equal(s.pausedKey({...admin,allowance:1}),false);
  s.close();s=new Store(dir);assert.equal(s.servicePaused(),true);
  s.setServicePaused(false);assert.equal(s.safeKey(k).remainingFraction,0.85);assert.equal(displayQuota(s,k).fraction,0.85);
  assert.equal(JSON.stringify(s.used(k)),JSON.stringify({input:10,output:5,total:15}));
 }finally{s.close();rmSync(dir,{recursive:true,force:true});}
});

test('admin authorization, CSRF, HTTP/WSS denial, resume and admitted work finishes',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'agyp-pause-http-')),store=new Store(dir);
 let calls=0,release:(()=>void)|undefined,entered:(()=>void)|undefined;
 const upstream=createServer(async(req,res)=>{
  calls++;let b='';for await(const c of req)b+=c;
  if(b.includes('hold')){entered?.();await new Promise<void>(r=>release=r);}
  res.setHeader('content-type','application/json');
  res.end('{"response":{"text":"OK","usageMetadata":{"promptTokenCount":2,"candidatesTokenCount":1,"totalTokenCount":3}}}');
 });
 const config={origin:'',upstream:await listen(upstream),clientId:'',clientSecret:'',secure:false};
 const {app,pool}=createApp(store,config),server=createServer(app),transport=attachWebSocket(server,store,pool);
 config.origin=await listen(server);
 store.putAccount({id:'a',email:'fake@example.invalid',refresh_token:'fake',access_token:'fake',token_expiry:Date.now()+1e6,status:'ready',shared:false,blocked:false,buckets:[{family:'gemini',label:'Gemini',remaining:1,reset:0}],cooldowns:{},denied:{},updated:Date.now()});
 const limited=store.createKey({name:'limited',allowance:100,period:'5h'}).key,unlimited=store.createKey({name:'unlimited'}).key;
 const admin=store.key(store.adminToken.slice(5,21))!,a=store.session(admin),l=store.session(limited),u=store.session(unlimited);
 const p=new Peer(config.origin);
 const request=(path:string,token?:string,body?:unknown,extra:Record<string,string>={})=>fetch(config.origin+path,{method:body===undefined?'GET':'POST',headers:{...(token?{authorization:'Bearer '+token}:{}),'content-type':'application/json',...extra},...(body===undefined?{}:{body:JSON.stringify(body)})});
 const raw={model:'gemini-flash',request:{contents:[{parts:[{text:'test'}]}]}};
 const pause=(paused:boolean)=>request('/api/service/pause',a.token,{paused});
 try{
  assert.equal((await request('/api/service/pause',undefined,{paused:true})).status,401);
  assert.equal((await request('/api/service/pause',l.token,{paused:true})).status,403);
  assert.equal((await request('/api/service/pause',a.token,{paused:'true'})).status,400);
  assert.equal((await request('/api/service/pause',a.token,{paused:true,extra:1})).status,400);
  assert.equal((await request('/api/service/pause',undefined,{paused:true},{cookie:'agyp_session='+a.token,origin:config.origin})).status,403);
  assert.equal(store.servicePaused(),false);
  await p.auth(limited.token);
  const arrived=new Promise<void>(r=>entered=r);
  const inflight=request('/v1internal:generateContent',l.token,{...raw,request:{contents:[{parts:[{text:'hold'}]}]}});
  await arrived;
  const before=calls;
  assert.equal((await pause(true)).status,200);
  for(const [path,body]of [['/v1internal:generateContent',raw],['/v1internal:streamGenerateContent',raw],['/v1beta/models/gemini-flash:generateContent',{contents:[]}],['/v1internal:loadCodeAssist',{metadata:{ideType:'ANTIGRAVITY'}}],['/v1internal:retrieveUserQuota',{}],['/v1internal:retrieveUserQuotaSummary',{}],['/v1internal:fetchAvailableModels',{}]] as const){
   const r=await request(path,l.token,body);assert.equal(r.status,429);assert.match((await r.json() as any).error.message,/Token allowance exhausted/);
   start(p,calls+path.length,JSON.stringify(body),path);assert.equal((await result(p)).status,429);
  }
  assert.equal((await request('/v1/models',l.token)).status,429);
  assert.equal(calls,before);assert.equal(p.ws.readyState,WebSocket.OPEN);
  const me=await (await request('/api/me',l.token)).json() as any;assert.equal(me.key.remainingFraction,0);
  const keys=await (await request('/api/keys',a.token)).json() as any;assert.equal(keys.keys.find((k:any)=>k.id===limited.id).remainingFraction,0);
  release!();assert.equal((await inflight).status,200);
  // Accounting can finish a moment after the client receives its response.
  assert.equal((await request('/v1internal:generateContent',u.token,raw)).status,200);
  assert.equal((await request('/v1internal:generateContent',a.token,raw)).status,200);
  assert.equal(store.used(limited).total,3);
  assert.equal((await pause(false)).status,200);
  start(p,999,JSON.stringify(raw));assert.equal((await result(p)).status,200);
  assert.equal(store.used(limited).total,6);
  assert.equal(store.safeKey(limited).remainingFraction,0.94);
 }finally{release?.();await p.stop();await transport.close();await close(server);await close(upstream);store.close();rmSync(dir,{recursive:true,force:true});}
});
