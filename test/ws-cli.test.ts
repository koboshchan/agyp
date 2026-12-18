import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createServer,type Server} from 'node:http';
import {existsSync,mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {delimiter,dirname,join} from 'node:path';
import {spawn,spawnSync} from 'node:child_process';
import {Store} from '../server/store.js';
import {createApp} from '../server/app.js';
import {attachWebSocket} from '../server/ws.js';
function goRaceEnv(extra:Record<string,string>):NodeJS.ProcessEnv{
 const env:NodeJS.ProcessEnv={...process.env,...extra};
 if(process.platform==='win32'&&process.arch==='x64'&&!env.CC){
  const machine=(cc:string)=>spawnSync(cc,['-dumpmachine'],{encoding:'utf8'}).stdout??'';
  if(!/x86_64|amd64/i.test(machine('gcc'))){
   const cc=['C:\\msys64\\ucrt64\\bin\\gcc.exe','C:\\msys64\\mingw64\\bin\\gcc.exe','C:\\mingw64\\bin\\gcc.exe'].find(p=>existsSync(p)&&/x86_64|amd64/i.test(machine(p)));
   if(cc){const pathKey=Object.keys(env).find(k=>k.toLowerCase()==='path')??'PATH';env.CC=cc;env[pathKey]=dirname(cc)+delimiter+(env[pathKey]??'');}
  }
 }
 return env;
}
async function listen(s:Server){await new Promise<void>(r=>s.listen(0,'127.0.0.1',r));return 'http://127.0.0.1:'+(s.address() as any).port;}
async function close(s:Server){s.closeAllConnections();await new Promise<void>(r=>s.close(()=>r()));}
test('native Go websocket client interoperates with real Node adapter, concurrent streaming and billing',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'agyp-ws-cli-')),store=new Store(dir);let calls=0,connections=0,compatCalls=0,bootstrapCalls=0;
 const raw='{ "model":"gemini-flash", "request":{"contents":[{"parts":[{"text":"雪"}]}]}, "n":1e+05 }';
 const upstream=createServer(async(req,res)=>{if(req.headers['x-compat-fixture']==='1'){compatCalls++;for await(const _ of req){}res.end(JSON.stringify(req.url==='/v1internal:fetchAvailableModels'?{models:{'fixture-compatible':{displayName:'fixture-compatible'}}}:req.url==='/v1internal:retrieveUserQuotaSummary'?{groups:[{displayName:'fixture-compatible',buckets:[]}]}:req.url==='/v1internal:retrieveUserQuota'?{buckets:[{modelId:'fixture-compatible',remainingFraction:1}]}:{'fixture-compatible':true}));return;}if(req.url==='/v1internal:loadCodeAssist'){bootstrapCalls++;let raw='';for await(const c of req)raw+=c;assert.equal(raw,'{"metadata":{"ideType":"ANTIGRAVITY"}}');res.end(JSON.stringify({currentTier:{id:'premium-tier',name:'Pro',description:'private'},cloudaicompanionProject:'private-project',token:'private-token'}));return;}calls++;let body='';for await(const c of req)body+=c;if(req.method==='POST')assert.equal(body,raw);res.setHeader('content-type','text/event-stream');res.write('data: {"response":{"text":"OK"}}\n\n');setTimeout(()=>res.end('data: {"response":{"usageMetadata":{"promptTokenCount":2,"candidatesTokenCount":1,"totalTokenCount":3}}}\n\n'),20);});
 const config={origin:'',upstream:await listen(upstream),clientId:'',clientSecret:'',secure:false}, {app,pool}=createApp(store,config),server=createServer(app);server.on('upgrade',()=>connections++);const transport=attachWebSocket(server,store,pool);config.origin=await listen(server);
 store.putAccount({id:'a',email:'fake@example.invalid',refresh_token:'fake',access_token:'fake',token_expiry:Date.now()+1e6,status:'ready',shared:false,blocked:false,buckets:[{family:'gemini',label:'Gemini',remaining:1,reset:0}],cooldowns:{},denied:{},updated:Date.now()});
 const key=store.createKey({name:'fixture'}),boundedKey=store.createKey({name:'zero-budget',allowance:0});
 try{
  const proc=spawn('go',['test','-race','-run','^TestWSNodeIntegration$','-count=1','.'],{cwd:join(process.cwd(),'cli'),env:goRaceEnv({AGYP_WS_TEST_BASE:config.origin,AGYP_WS_TEST_KEY:key.token,AGYP_WS_BOUNDED_KEY:boundedKey.token}),stdio:['ignore','pipe','pipe']});
  let output='';proc.stdout.on('data',c=>output+=c);proc.stderr.on('data',c=>output+=c);
  const code=await new Promise<number|null>((resolve,reject)=>{proc.on('error',reject);proc.on('close',resolve);});
  assert.equal(code,0,output);assert.equal(connections,2);assert.equal(bootstrapCalls,2);assert.deepEqual({...store.used(boundedKey.key)},{input:0,output:0,total:0});assert.equal(compatCalls,JSON.parse(readFileSync(new URL('./fixtures/cloudcode-paths.json',import.meta.url),'utf8')).filter((c:any)=>c.allowed).length);assert.equal(calls,5);const matrix=JSON.parse(readFileSync(new URL('./fixtures/cloudcode-paths.json',import.meta.url),'utf8')) as {method:string;path:string;allowed:boolean}[];
  const internalPayload='{ "metadata":{"ideType":"ANTIGRAVITY"}, "model":"gemini-flash", "request":{"generationConfig":{"maxOutputTokens":10}}, "n":1e+05 }';
  const modelPayload='{ "generationConfig":{"maxOutputTokens":10}, "n":1e+05 }';
  const generationCases=matrix.filter(c=>c.allowed&&c.method==='POST'&&/:(?:generateContent|streamGenerateContent)$/.test(c.path));
  // Without provider metadata, generation fixtures add no estimated charge.
  const expectedInput=10,expectedOutput=5;
  const used=store.used(key.key);assert.equal(used.input,expectedInput);assert.equal(used.output,expectedOutput);assert.equal(used.total,expectedInput+expectedOutput);
  assert.equal((store.db.prepare('SELECT COUNT(*) n FROM sessions').get() as any).n,0);
  assert.equal((store.db.prepare('SELECT COUNT(*) n FROM reservations').get() as any).n,0);
 }finally{await transport.close();await close(server);await close(upstream);store.close();rmSync(dir,{recursive:true,force:true});}
});
