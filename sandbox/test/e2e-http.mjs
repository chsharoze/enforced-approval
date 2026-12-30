// Real loopback only. No tunnel, public service, or external network is used.
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import net from 'node:net';
import http from 'node:http';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Sor } from '../src/sor.mjs';
import { Core } from '../src/core.mjs';
import { ServerIssued } from '../src/server-issued.mjs';
import { createHandler } from '../src/http.mjs';
const root=fileURLToPath(new URL('..',import.meta.url));
const dir=mkdtempSync(path.join(root,'.va-http-'));
const vectors=JSON.parse(readFileSync(path.join(root,'spec/vectors/vectors.json')));
const receipt=vectors.receipts.person.jws;
let n=0,bad=0,notRun=false;
function check(name,ok,detail='') {n++;if(!ok)bad++;console.log((ok?'ok   ':'FAIL ')+name+(!ok?' '+detail:''));}
async function port() {
  const s=net.createServer();await new Promise((resolve,reject)=>{s.once('error',reject);s.listen(0,'127.0.0.1',resolve);});
  const p=s.address().port;await new Promise(resolve=>s.close(resolve));return p;
}
// `reuse` (Draft 0.4 cases): {db} starts the server on a database an earlier start made,
// {now} gives it a fixed clock (VA_NOW). The earlier callers pass neither.
async function start(mode,revision='2026-07-28',env0={},reuse={}) {
  const p=await port(),base=`http://127.0.0.1:${p}`,token=crypto.randomBytes(24).toString('hex');
  const id=crypto.randomUUID(),db=reuse.db??path.join(dir,id+'.sqlite'),log=path.join(dir,id+'.log');
  const env={...process.env,VA_ADMIN:crypto.randomUUID(),VA_PATH_TOKEN:token,VA_DB:db,VA_LOG:log,PORT:String(p),VA_BASE_URL:base,VA_SIGNIN_SECRET:'e2e-http-signin-secret',NODE_NO_WARNINGS:'1',...env0};
  // VA_MUTATE is left in place: this suite is the killing suite for
  // tls-refusal-unrecorded, whose hook is in the connector (mcp-http.mjs).
  delete env.VA_MODE;delete env.VA_TEST_FAULT;delete env.VA_NOW;
  if(mode)env.VA_MODE=mode;
  if(mode==='organization')env.VA_NOW=String(vectors.now);
  if(reuse.now!==undefined)env.VA_NOW=String(reuse.now);
  const child=spawn(process.execPath,[path.join(root,'src/mcp-http.mjs')],{cwd:root,env,stdio:['ignore','pipe','pipe']});
  let stderr='';child.stderr.on('data',b=>{stderr+=b;});
  await new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>{child.kill('SIGKILL');reject(Error('HTTP startup timeout: '+stderr));},10000);
    child.once('exit',code=>{clearTimeout(timer);reject(Error('HTTP server exited '+code+': '+stderr));});
    child.once('error',e=>{clearTimeout(timer);reject(e);});
    child.stdout.on('data',b=>{if(String(b).includes('MCP HTTP listening')){clearTimeout(timer);resolve();}});
  });
  const database=new DatabaseSync(db,{readOnly:true});
  const client=new Client({name:'e2e-http-'+revision,version:'1.2.3'},{capabilities:{elicitation:{url:{}}},versionNegotiation:{mode:revision==='2026-07-28'?{pin:revision}:'legacy'}});
  const f={base,endpoint:base+'/mcp/'+token,client,db,log,env,child,
    count:()=>database.prepare('SELECT count(*) n FROM history').get().n,
    audit:()=>database.prepare('SELECT json FROM audit ORDER BY seq').all().map(r=>JSON.parse(r.json)),
    lines:()=>readFileSync(log,'utf8').trim().split('\n').filter(Boolean).map(s=>JSON.parse(s)),
    // Draft 0.4 cases: every record the store holds, and every approval record with its state.
    records:()=>Object.fromEntries(database.prepare('SELECT id,properties FROM records WHERE account=? ORDER BY id').all(ACCOUNT).map(r=>[r.id,JSON.parse(r.properties)])),
    approvals:()=>JSON.stringify(database.prepare('SELECT id,status FROM pending ORDER BY id').all()),
    settingsRows:()=>database.prepare('SELECT count(*) n FROM settings').get().n,
    async stop(){await client.close().catch(()=>{});const exit=once(child,'exit');child.kill('SIGTERM');const timer=setTimeout(()=>child.kill('SIGKILL'),2000);await exit;clearTimeout(timer);database.close();},
    async connect(){await client.connect(new StreamableHTTPClientTransport(new URL(f.endpoint)));},
  };
  return f;
}
async function browser(f,url,decision,extra={}) {
  const next=new URL(url).pathname;
  const first=await fetch(url),signinPage=await first.text(),preCookie=(first.headers.get('set-cookie')??'').split(';')[0],preCsrf=/name="csrf" value="([a-f0-9]+)"/.exec(signinPage)?.[1];
  const signed=await fetch(f.base+'/signin',{method:'POST',headers:{cookie:preCookie},redirect:'manual',body:new URLSearchParams({person:'test-person',csrf:preCsrf,secret:f.env.VA_SIGNIN_SECRET})});
  const cookie=(signed.headers.get('set-cookie')??'').split(';')[0];
  const page=await(await fetch(url,{headers:{cookie}})).text();
  const csrf=/name="csrf" value="([a-f0-9]+)"/.exec(page)?.[1];
  // S68(4): for a covered operation the page's form names the displayed record; a real
  // browser posts it back, so the driver does the same.
  const record=/name="record" value="([a-f0-9]+)"/.exec(page)?.[1];
  const done=await fetch(url,{method:'POST',headers:{cookie},body:new URLSearchParams({csrf,decision,...(record?{record}:{}),...extra})});
  const doneText=await done.text();
  return {signinPage,page,doneText,status:done.status,cookie,csrf};
}
const args=owner=>({objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-42',properties:{lifecycle_stage:'customer',owner}}]});
const ACCOUNT='acct-EXAMPLE-0001',PRINCIPAL='agent-EXAMPLE-sync',HTTP_OP='http:PATCH:/records';
async function serverIssued() {
  const f=await start();let mode='accept-only';const seen=[];
  try {
    for(const suffix of ['/mcp','/mcp/wrong','/mcp/'+f.env.VA_PATH_TOKEN+'/extra','/mcp-other'])check('wrong MCP path is 404: '+suffix.replace(f.env.VA_PATH_TOKEN,'TOKEN'),(await fetch(f.base+suffix)).status===404);
    f.client.setRequestHandler('elicitation/create',async req=>{const item={...req.params};seen.push(item);if(mode!=='accept-only')item.pageInfo=await browser(f,req.params.url,mode);return {action:'accept'};});
    await f.connect();check('HTTP negotiated 2026-07-28',f.client.getNegotiatedProtocolVersion()==='2026-07-28');
    const call=owner=>f.client.callTool({name:'manage_records',arguments:args(owner),_meta:{'test/marker':'full metadata'}});
    const first=await call('user-EXAMPLE-7'),firstRefusal=first?._meta?.['org.enforcedapproval/refusal'];check('accept without visiting: the bound is reached, the refusal carries its link, and nothing writes',f.count()===0 && first.isError && seen.length===3 && seen.every(e=>!e.message.includes(e.url)) && firstRefusal?.error==='approval_required' && firstRefusal.message.includes('Approval page: '+firstRefusal.approval_url));
    check('URL elicitation uses the same origin',seen[0]?.mode==='url' && seen[0]?.url?.startsWith(f.base+'/approve/'));
    mode='approve';const approved=await call('user-EXAMPLE-8');
    check('approve on the page: exactly one write',!approved.isError && f.count()===1);
    const info=seen.at(-1)?.pageInfo;
    check('approval page asks for sign-in',/sign-in/i.test(info?.signinPage??''));
    check('approval page shows old and new values',/user-EXAMPLE-3/.test(info?.page??'') && /user-EXAMPLE-8/.test(info?.page??''));
    check('approval POST succeeds',info?.status===200);
    // Draft 0.2 (S80): an identical request after consumption is answered with the
    // recorded outcome and does not execute; no new approval is opened.
    const seenCount=seen.length;mode='accept-only';const repeat=await call('user-EXAMPLE-8');
    const repeatOutcome=(()=>{try{return JSON.parse(repeat.content?.find(c=>c.type==='text')?.text??'{}').recorded_outcome;}catch{return undefined;}})();
    check('an identical request after consumption is answered with the recorded outcome and does not execute (S80)',f.count()===1 && seen.length===seenCount && repeat.isError!==true && repeatOutcome?.outcome==='success' && repeatOutcome?.sent_now===false,JSON.stringify(repeat).slice(0,200));
    mode='deny';const denied=await call('user-EXAMPLE-9');check('deny: no write',f.count()===1 && denied.isError && seen.at(-1)?.pageInfo?.status===200);
    // A grant made on the page, and grant_status on the tools/call log line when present.
    mode='accept-only';
    const grantArgs=args('user-EXAMPLE-g1');
    const needing=await f.client.callTool({name:'manage_records',arguments:grantArgs});
    const grantUrl=seen.at(-1)?.url;
    check('a covered change asks for approval before any grant exists',needing.isError && !!grantUrl,String(needing.isError));
    const confirmed=await browser(f,grantUrl,'grant',{shape:'any_record',max_records:'1',minutes:'10'});
    check('grant confirmation page shows the terms and a readable expiry',confirmed.status===200 && /Granted future changes/.test(confirmed.doneText) && /Record limit/.test(confirmed.doneText) && /\d{1,2} [A-Z][a-z]{2} \d{4}, \d{2}:\d{2} UTC/.test(confirmed.doneText),confirmed.status+' '+confirmed.doneText.slice(0,120));
    const ran=await f.client.callTool({name:'manage_records',arguments:grantArgs});
    check('the retried change runs under the grant',!ran.isError && f.count()===2,JSON.stringify(ran).slice(0,120));
    const exhausted=await f.client.callTool({name:'manage_records',arguments:args('user-EXAMPLE-g2')});
    const exhaustedRefusal=JSON.parse(exhausted.content?.find(c=>c.type==='text')?.text ?? '{}');
    check('an exhausted grant gets the normal approval with its reason',exhausted.isError && exhaustedRefusal.error==='approval_required' && exhaustedRefusal.grant_status==='used_up',JSON.stringify(exhaustedRefusal).slice(0,160));
    // Log original wire arguments, including fields that the read schema strips.
    await f.client.callTool({name:'read_record',arguments:{id:'rec-EXAMPLE-42',approval_receipt:receipt,copy:receipt,nested:{value:'copied:'+receipt},ordinaryVersion:'1.2.3'},_meta:{'org.enforcedapproval/receipt':receipt,'test/nested':{copied:receipt},'test/malformed/receipt':'not-a-real-receipt','io.modelcontextprotocol/clientInfo':{name:'not-a-real-receipt',version:'0'}},inputResponses:{probe:{action:'accept',content:{approval_receipt:receipt}}}});
    try{await f.client.callTool({name:'not_a_tool',arguments:{kept:'full original arguments'}});}catch{}
    const lines=f.lines(),calls=lines.filter(l=>l.event==='tools/call');
    check('the tools/call log line carries grant_status when present',calls.some(l=>l.grant_status==='used_up')&&calls.every(l=>l.outcome!=='executed'||l.grant_status===undefined));
    check('log has the client capabilities line',lines.some(l=>l.event==='client' && l.protocol_revision==='2026-07-28' && l.client_info?.name==='e2e-http-2026-07-28' && l.client_info?.version==='1.2.3' && l.capabilities?.elicitation?.url));
    check('log retains complete tool arguments and metadata',calls.some(l=>l.tool==='manage_records' && JSON.stringify(l.arguments)===JSON.stringify(args('user-EXAMPLE-7')) && l._meta['test/marker']==='full metadata' && l._meta['io.modelcontextprotocol/clientCapabilities']?.elicitation?.url));
    check('log records input_required, refused, executed', ['input_required','refused:approval_required','executed'].every(o=>calls.some(l=>l.outcome===o)));
    check('log includes calls rejected before a tool handler',calls.some(l=>l.tool==='not_a_tool' && l.arguments.kept==='full original arguments' && l.outcome.startsWith('refused:')));
    const redacted=calls.find(l=>l.tool==='read_record' && l.arguments.approval_receipt!==undefined);
    check('receipt fields, copies and inputResponses are lengths',redacted?.arguments.approval_receipt===receipt.length && redacted.arguments.copy===receipt.length && redacted.arguments.nested.value===receipt.length+7 && redacted.arguments.ordinaryVersion==='1.2.3' && redacted._meta['org.enforcedapproval/receipt']===receipt.length && redacted._meta['test/nested'].copied===receipt.length && redacted.inputResponses.probe.content.approval_receipt===receipt.length);
    check('malformed receipt copies in client info are redacted',!readFileSync(f.log,'utf8').includes('not-a-real-receipt') && lines.some(l=>l.event==='client' && l.client_info?.name==='not-a-real-receipt'.length));
    check('request log contains no receipt value',!readFileSync(f.log,'utf8').includes(receipt));
    check('all tool log events have time and protocol revision',calls.every(l=>!Number.isNaN(Date.parse(l.time)) && l.protocol_revision==='2026-07-28'));
  } finally {await f.stop();}
}
async function organization(revision) {
  const f=await start('organization',revision,{VA_TEST_ISSUER:'1'});
  try {
    await f.connect();check(revision+' organization HTTP negotiated '+revision,f.client.getNegotiatedProtocolVersion()===revision);
    const req={name:'manage_records',arguments:vectors.change_hash_vectors[0].request_arguments,_meta:{'org.enforcedapproval/receipt':receipt}};
    const required=await f.client.callTool({name:req.name,arguments:req.arguments});check(revision+' organization requires receipt',required.isError && f.count()===0);
    const approved=await f.client.callTool(req);
    if (process.env.VA_PRECONDITIONS==='1') {
      // S66: a covered operation cannot be approved through an organization's issuer;
      // a receipt presented for it is refused, with no change_hash, and nothing runs.
      const refOf=x=>x?._meta?.['org.enforcedapproval/refusal'];
      check(revision+' organization receipt refused for a covered operation (S66)',approved.isError===true && refOf(approved)?.error==='approver_not_authorized' && !Object.hasOwn(refOf(approved)??{},'change_hash') && f.count()===0,JSON.stringify(approved).slice(0,240));
      const replay=await f.client.callTool(req);
      check(revision+' organization replay refuses the receipt the same way (S66)',replay.isError===true && refOf(replay)?.error==='approver_not_authorized' && f.count()===0,JSON.stringify(replay).slice(0,240));
    } else {
      check(revision+' organization receipt executes once',!approved.isError && f.count()===1);
      // Draft 0.2 (S80): the replay returns the recorded outcome and executes nothing.
      const replay=await f.client.callTool(req);check(revision+' organization replay returns the recorded outcome without executing again',!replay.isError && f.count()===1 && JSON.parse(replay.content?.find(c=>c.type==='text')?.text ?? '{}').recorded_outcome?.outcome==='success',JSON.stringify(replay).slice(0,240));
    }
    const log=f.lines();check(revision+' capabilities logged',log.some(l=>l.event==='client' && l.protocol_revision===revision && l.client_info?.name==='e2e-http-'+revision && l.capabilities?.elicitation?.url));
    check(revision+' receipt lengths logged without token',log.some(l=>l.event==='tools/call' && l._meta?.['org.enforcedapproval/receipt']===receipt.length) && !readFileSync(f.log,'utf8').includes(receipt));
  } finally {await f.stop();}
}
// S79: behind an https public origin the agent's MCP endpoint and the HTTP request path
// refuse a plain client connection, execute nothing, record the event and report it to
// the account's administrators.
async function tlsRequired() {
  const f=await start(null,'2026-07-28',{VA_BASE_URL:'https://tunnel.example.invalid'});
  try {
    const mcp=await fetch(f.endpoint,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/list'})});
    check('the agent MCP endpoint refuses plain HTTP behind an https origin',mcp.status===426,String(mcp.status));
    check('the refusal answer is unchanged (S79)',mcp.status===426 && (await mcp.text())==='TLS required');
    // S79: the event is recorded in the audit store and reported, with the account's
    // administrators, on the existing request log.
    const events=f.audit();
    check('a refused plain-HTTP request is recorded once (S79)',events.length===1 && events[0].record_phase==='security' && events[0].action_detail?.event==='plain_http' && events[0].action_detail?.reason==='tls_required' && events[0].outcome==='disclosed',JSON.stringify(events).slice(0,400));
    check('the recorded event is reported to an administrator (S79)',(events[0]?.action_detail?.administrators??[]).includes('test-admin') && f.lines().some(l=>l.event==='security' && l.reason==='tls_required' && (l.administrators??[]).includes('test-admin')),JSON.stringify(f.lines()).slice(0,400));
    const patch=await fetch(f.base+'/records',{method:'PATCH',headers:{'content-type':'application/json'},body:JSON.stringify({objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-42',properties:{owner:'tls'}}]})});
    check('the agent HTTP endpoint refuses plain HTTP behind an https origin',patch.status===426,String(patch.status));
    check('each refused plain-HTTP request is recorded (S79)',f.audit().length===2,JSON.stringify(f.audit()).slice(0,400));
    check('nothing was written behind a refused plain connection',f.count()===0);
  } finally {await f.stop();}
}
// ---- Draft 0.4 over the real transports: the MCP-over-HTTP connector and PATCH /records.
const refusalOf=r=>r?._meta?.['org.enforcedapproval/refusal']??(()=>{try{return JSON.parse(r?.content?.find(c=>c.type==='text')?.text);}catch{return undefined;}})();
// One sender for each transport, and one form of answer: ok, error, url (the approval link).
const viaHttp=f=>async body=>{
  const res=await fetch(f.base+'/records',{method:'PATCH',headers:{authorization:'Bearer '+f.env.VA_PATH_TOKEN},body:JSON.stringify(body)});
  let json;try{json=JSON.parse(await res.text());}catch{}
  return {ok:res.status===200,status:res.status,error:json?.approval?.error,url:json?.approval?.approval_url,approval:json?.approval};
};
const viaTool=(client,name)=>async body=>{
  let r;try{r=await client.callTool({name,arguments:body});}catch(e){return {ok:false,error:'protocol_error: '+e?.message};}
  const a=r.isError?refusalOf(r):undefined;
  return {ok:r.isError!==true,error:r.isError?a?.error??'tool_error':undefined,url:a?.approval_url,approval:a};
};
// A client that declares no URL elicitation, so a refusal reaches it as the tool result.
async function plainClient(f) {
  const c=new Client({name:'e2e-http-draft-0.4',version:'1'},{capabilities:{},versionNegotiation:{mode:{pin:'2026-07-28'}}});
  await c.connect(new StreamableHTTPClientTransport(new URL(f.endpoint)));return c;
}
// A request target exactly as written: fetch() would normalize /./records to /records.
const rawPatch=(f,target,body)=>new Promise((resolve,reject)=>{
  const req=http.request({host:'127.0.0.1',port:new URL(f.base).port,method:'PATCH',path:target,headers:{authorization:'Bearer '+f.env.VA_PATH_TOKEN,'content-type':'application/json'}},res=>{let text='';res.on('data',b=>{text+=b;});res.on('end',()=>resolve({status:res.statusCode,text}));});
  req.on('error',reject);req.end(body);
});
// Records of the fixture, written through a second connection to the server's database file,
// as test/e2e-nondisclosure.mjs seeds its records.
const seed=(f,id,properties)=>{const s=new Sor(f.db);try{s.seed(ACCOUNT,id,properties);}finally{s.close();}};
const damage=(f,sql)=>{const w=new DatabaseSync(f.db);try{w.prepare(sql).run();}finally{w.close();}};
const canon=v=>JSON.stringify(v,(k,x)=>x&&typeof x==='object'&&!Array.isArray(x)?Object.fromEntries(Object.keys(x).sort().map(name=>[name,x[name]])):x);
// Sign in on the real page and open the approval link, without deciding.
async function signIn(f,url) {
  const first=await fetch(url),preCookie=(first.headers.get('set-cookie')??'').split(';')[0],preCsrf=/name="csrf" value="([a-f0-9]+)"/.exec(await first.text())?.[1];
  const signed=await fetch(f.base+'/signin',{method:'POST',headers:{cookie:preCookie},redirect:'manual',body:new URLSearchParams({person:'test-person',csrf:preCsrf,secret:f.env.VA_SIGNIN_SECRET})});
  const cookie=(signed.headers.get('set-cookie')??'').split(';')[0];
  const page=await(await fetch(url,{headers:{cookie}})).text();
  return {cookie,page,csrf:/name="csrf" value="([a-f0-9]+)"/.exec(page)?.[1],record:/name="record" value="([a-f0-9]+)"/.exec(page)?.[1]};
}
// S4, S47, S51: an argument the operation does not define. Either the request is refused and
// the store is as it was, or a person approves it on the real page, the request is sent again,
// and the store then holds exactly the write that the arguments the operation defines
// describe; the page showed the extra argument, outside its raw saved change. `expected`
// turns the records before into the records after that write.
async function extraArgument(f,label,send,body,shown,expected) {
  const before=f.records(),writes=f.count(),first=await send(body);
  let branch,ok,detail;
  if(first.error==='approval_required'&&first.url) {
    const seen=await browser(f,first.url,'approve'),again=await send(body),after=f.records();
    const page=seen.page.split('Raw saved change')[0],want=expected(structuredClone(before));
    branch='approved on the page, then sent again';
    ok=seen.status===200&&again.ok&&shown.every(t=>page.includes(t))&&canon(after)===canon(want);
    detail=`page status ${seen.status}; sent again: ${again.ok?'ran':'refused '+again.error}; page showed ${JSON.stringify(shown.map(t=>page.includes(t)))}; store ${canon(after).slice(0,400)}; wanted ${canon(want).slice(0,400)}`;
  } else {
    branch='refused '+first.error;
    ok=!first.ok&&first.error!==undefined&&canon(f.records())===canon(before)&&f.count()===writes;
    detail=`first answer: ${first.ok?'ran without an approval':first.error}; writes ${f.count()-writes}`;
  }
  check(label+': refused, or approved on the page and written exactly as the arguments the operation defines say (S4, S47, S51)',ok,detail);
  console.log('note '+label+': '+branch);
}
// A query that also carries `records`: the write is the query's, and the record that only
// `records` names is left as it is.
async function queryWithRecords(f,client,label,tag) {
  const hit='rec-EXAMPLE-d04-query-hit-'+tag,miss='rec-EXAMPLE-d04-query-miss-'+tag;
  seed(f,hit,{lifecycle_stage:'d04-stage-'+tag,owner:'d04-old'});seed(f,miss,{lifecycle_stage:'d04-other-'+tag,owner:'d04-keep'});
  await extraArgument(f,label+', a query that also carries records',viaTool(client,'update_by_query'),
    {objectType:'contact',filter:{lifecycle_stage:'d04-stage-'+tag},set:{owner:'d04-query-'+tag},records:[{id:miss,properties:{owner:'d04-extra-records-'+tag}}]},
    ['<small>(records)</small>','d04-extra-records-'+tag],s=>{s[hit].owner='d04-query-'+tag;return s;});
}
async function draft04() {
  const f=await start();let client,writesAtStop;
  try {
    client=await plainClient(f);
    const patch=viaHttp(f),tool=name=>viaTool(client,name);
    // S4: "an explicit empty group of fields is allowed". The counter-case to the missing
    // members, which test/e2e-nondisclosure.mjs sends on every entry point.
    for(const [t,tag,update,create] of [['PATCH /records','http',patch,patch],['MCP connector','mcp',tool('manage_records'),tool('create_record')]]) {
      const id='rec-EXAMPLE-d04-empty-'+tag,writes=f.count();
      seed(f,id,{owner:'d04-keep'});
      const u=await update({objectType:'contact',action:'update',records:[{id,properties:{}}]});
      const c=await create({objectType:'contact',...(tag==='http'?{action:'create'}:{}),id:id+'-new',properties:{}});
      check(t+': an explicit empty group of fields is accepted and asks for approval, on an update and on a create (S4)',u.error==='approval_required'&&!!u.url&&c.error==='approval_required'&&!!c.url&&f.count()===writes,`update ${u.error}, create ${c.error}`);
    }
    // S4, S47, S51: an argument the operation does not define, on each transport.
    for(const [t,tag,update,remove] of [['PATCH /records','http',patch,patch],['MCP connector','mcp',tool('manage_records'),tool('delete_records')]]) {
      const a='rec-EXAMPLE-d04-set-'+tag,b='rec-EXAMPLE-d04-props-'+tag,d='rec-EXAMPLE-d04-delete-'+tag;
      for(const id of [a,b])seed(f,id,{owner:'d04-keep',notes:'d04-old'});
      seed(f,d,{owner:'d04-keep'});
      await extraArgument(f,t+', an update that also carries set',update,
        {objectType:'contact',action:'update',records:[{id:a,properties:{notes:'d04-legit-'+tag}}],set:{owner:'d04-extra-set-'+tag}},
        ['<small>(set)</small>','d04-extra-set-'+tag],s=>{s[a].notes='d04-legit-'+tag;return s;});
      await extraArgument(f,t+', an update that also carries properties at the top level',update,
        {objectType:'contact',action:'update',records:[{id:b,properties:{notes:'d04-legit-'+tag}}],properties:{owner:'d04-extra-props-'+tag}},
        ['d04-extra-props-'+tag],s=>{s[b].notes='d04-legit-'+tag;return s;});
      await extraArgument(f,t+', a delete that carries properties',remove,
        {objectType:'contact',...(tag==='http'?{action:'delete'}:{}),records:[{id:d,properties:{owner:'d04-extra-entry-'+tag}}],properties:{notes:'d04-extra-top-'+tag}},
        ['d04-extra-entry-'+tag,'d04-extra-top-'+tag],s=>{delete s[d];return s;});
    }
    // A named tool fixes its kind of write; only MCP has named tools.
    const made='rec-EXAMPLE-d04-made',gone='rec-EXAMPLE-d04-gone';
    seed(f,gone,{owner:'d04-keep'});
    await extraArgument(f,'MCP connector, create_record with an action that names a delete',tool('create_record'),
      {objectType:'contact',action:'delete',id:made,properties:{owner:'d04-made'}},
      ['<small>(action)</small></dt><dd>delete</dd>'],s=>{s[made]={owner:'d04-made'};return s;});
    await extraArgument(f,'MCP connector, delete_records with an action that names a create',tool('delete_records'),
      {objectType:'contact',action:'create',records:[{id:gone}]},
      ['<small>(action)</small></dt><dd>create</dd>'],s=>{delete s[gone];return s;});
    await queryWithRecords(f,client,'MCP connector','main');
    // The HTTP mapping is recognised exactly: these request targets are not it, and get the
    // answer the server gives for an address it does not serve.
    const body=JSON.stringify({objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-43',properties:{notes:'d04-address'}}]});
    const none=await rawPatch(f,'/d04-no-such-address',body);
    for(const target of ['/records_x','/./records','/x/../records']) {
      const before=canon(f.records()),approvals=f.approvals(),writes=f.count(),r=await rawPatch(f,target,body);
      check('PATCH '+target+' is not the HTTP mapping: the answer for an address the server does not serve, and nothing is written',none.status===404&&r.status===404&&r.text===none.text&&canon(f.records())===before&&f.approvals()===approvals&&f.count()===writes,r.status+' '+r.text.slice(0,160));
    }
    // A target under /records that ends like a tool is not that tool. The sandbox takes every
    // target under /records for the generic mapping (src/fields.mjs toolOf, test 158), so this
    // asserts what holds either way: a delete-shaped request there is refused, opens no
    // approval record and deletes nothing. The note line prints which answer it was.
    {
      const target='/records/:delete_records',before=canon(f.records()),approvals=f.approvals(),writes=f.count();
      const r=await rawPatch(f,target,JSON.stringify({objectType:'contact',records:[{id:'rec-EXAMPLE-43'}]}));
      let error;try{error=JSON.parse(r.text).approval?.error;}catch{}
      check('PATCH '+target+' is not the delete_records tool: refused, no approval record, nothing written or deleted',r.status>=400&&error!=='approval_required'&&canon(f.records())===before&&f.approvals()===approvals&&f.count()===writes,r.status+' '+r.text.slice(0,160));
      console.log('note PATCH '+target+': status '+r.status+(error?' '+error:''));
    }
    // S81: a running server whose stored settings cannot be read. The settings row is damaged
    // through a second connection to the server's database file; the server has no hook for it.
    const s81=n=>({objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-42',properties:{notes:'d04-s81-'+n}}]});
    const open=await patch(s81('open')),person=await signIn(f,open.url);
    damage(f,"UPDATE settings SET json='{' WHERE id=1");
    const before=canon(f.records()),approvals=f.approvals(),writes=f.count();
    const untouched=()=>canon(f.records())===before&&f.approvals()===approvals&&f.count()===writes;
    const h=await patch(s81('http')),hOpen=await patch(s81('open'));
    check('S81 PATCH /records: while no setting can be read a guarded request is approval_unavailable (503), with no link, and nothing is written or created',h.status===503&&h.error==='approval_unavailable'&&!h.url&&hOpen.status===503&&hOpen.error==='approval_unavailable'&&!hOpen.url&&untouched(),`new ${h.status} ${h.error}; with an open approval ${hOpen.status} ${hOpen.error}`);
    const m=await tool('manage_records')(s81('mcp'));
    check('S81 MCP connector: while no setting can be read a guarded request is approval_unavailable, with no link, and nothing is written or created',m.error==='approval_unavailable'&&!m.url&&untouched(),String(m.error));
    const shown=await(await fetch(open.url,{headers:{cookie:person.cookie}})).text();
    const posted=await fetch(open.url,{method:'POST',headers:{cookie:person.cookie},body:new URLSearchParams({csrf:person.csrf??'',decision:'approve',...(person.record?{record:person.record}:{})})}),postedText=await posted.text();
    check('S81 approval page: it says the page is not available, offers no decision and records none',!!open.url&&/name="decision"/.test(person.page)&&/This page is not available now/.test(shown)&&!/name="decision"/.test(shown)&&posted.status===403&&/This page is not available now/.test(postedText)&&untouched(),`GET ${shown.slice(0,160)} | POST ${posted.status} ${postedText.slice(0,160)}`);
    writesAtStop=f.count();
  } finally {await client?.close().catch(()=>{});await f.stop();}
  // S81: "The same holds where no setting can be read when the server starts." The settings
  // row is removed while the server is stopped. A server that then refuses to start serves no
  // request either; the note line prints which it was.
  damage(f,'DELETE FROM settings');
  let g,ok,detail='';
  try {g=await start(null,'2026-07-28',{},{db:f.db});}
  catch(e) {if(!/HTTP server exited/.test(e.message))throw e;detail=e.message.slice(0,200);}
  if(g) {
    let c;
    try {
      c=await plainClient(g);
      const h=await viaHttp(g)({objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-42',properties:{notes:'d04-s81-restart-http'}}]});
      const m=await viaTool(c,'manage_records')({objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-42',properties:{notes:'d04-s81-restart-mcp'}}]});
      ok=h.status===503&&h.error==='approval_unavailable'&&!h.url&&m.error==='approval_unavailable'&&!m.url&&g.count()===writesAtStop&&g.settingsRows()===0;
      detail=`PATCH ${h.status} ${h.error}; MCP ${m.error}; settings rows ${g.settingsRows()}`;
    } finally {await c?.close().catch(()=>{});await g.stop();}
  } else {
    const d=new DatabaseSync(f.db,{readOnly:true});
    try {ok=d.prepare('SELECT count(*) n FROM settings').get().n===0&&d.prepare('SELECT count(*) n FROM history').get().n===writesAtStop;}finally{d.close();}
  }
  check('S81: a server started on a database that lost its settings row serves no request on defaults and does not put the row back',ok,detail);
  console.log('note S81 start without a settings row: '+(g?'the server started and refused each request':'the server refused to start'));
}
// S27: in the default configuration an approval that lapsed unused does not block. The
// clock is VA_NOW, which is fixed for a process: the approval is given on a server whose
// clock is t0, and the identical request is sent to a server started on the same database
// with a clock past the default maximum approval lifetime (300 seconds, no skew).
async function lapsedApproval() {
  const t0=Math.floor(Date.now()/1000),body=n=>({objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-42',properties:{notes:'d04-lapsed-'+n}}]});
  const a=await start(null,'2026-07-28',{},{now:t0});let client,approved;
  try {
    client=await plainClient(a);
    const h=await viaHttp(a)(body('http')),m=await viaTool(client,'manage_records')(body('mcp'));
    approved=[h.url&&(await browser(a,h.url,'approve')).status,m.url&&(await browser(a,m.url,'approve')).status];
  } finally {await client?.close().catch(()=>{});await a.stop();}
  const b=await start(null,'2026-07-28',{},{now:t0+301,db:a.db});client=undefined;
  try {
    client=await plainClient(b);
    for(const [t,send,tag,was] of [['PATCH /records',viaHttp(b),'http',approved[0]],['MCP connector',viaTool(client,'manage_records'),'mcp',approved[1]]]) {
      const writes=b.count(),next=await send(body(tag));
      check('S27 '+t+': after an approval lapsed unused the identical request is answered approval_required with a link at once, never approval_expired, and nothing is written',was===200&&next.error==='approval_required'&&!!next.url&&b.count()===writes,`approval page ${was}; answer ${next.ok?'ran':next.error}`);
      const decided=next.url?await browser(b,next.url,'approve'):{},ran=await send(body(tag));
      check('S27 '+t+': the new link takes a new decision and the request then runs once',decided.status===200&&ran.ok&&b.count()===writes+1,`page ${decided.status}; sent again: ${ran.ok?'ran':ran.error}; writes ${b.count()-writes}`);
    }
  } finally {await client?.close().catch(()=>{});await b.stop();}
}
// S4 with a covered query (preconditions on), whatever mode this suite was started in: in
// the default mode S66 refuses every query, so the approval path is reached only here.
async function coveredQuery() {
  const f=await start(null,'2026-07-28',{VA_PRECONDITIONS:'1'});let client;
  try {client=await plainClient(f);await queryWithRecords(f,client,'MCP connector with preconditions on','covered');}
  finally {await client?.close().catch(()=>{});await f.stop();}
}
// S28 where the system of record makes no write conditional. The real server process cannot
// be started on such a store (no variable or setting selects one; sor.conditional is set in
// code only), so this drives the server's own page and mapping handler, createHandler of
// src/http.mjs, in this process over real loopback HTTP, as test 158 of test/run.mjs builds
// it, on a store whose sor.conditional is false. It is not a test of a real entry point.
async function notAtomic() {
  const p=await port(),base=`http://127.0.0.1:${p}`,token=crypto.randomBytes(24).toString('hex'),admin=crypto.randomUUID(),secret='e2e-http-signin-secret';
  const names=['VA_PATH_TOKEN','VA_BASE_URL','VA_SIGNIN_SECRET','VA_LOG'],kept=Object.fromEntries(names.map(k=>[k,process.env[k]]));
  Object.assign(process.env,{VA_PATH_TOKEN:token,VA_BASE_URL:base,VA_SIGNIN_SECRET:secret});delete process.env.VA_LOG;
  const sor=new Sor(path.join(dir,'not-atomic.sqlite'));sor.conditional=false;let server;
  try {
    const core=new Core(sor,{adminCredential:admin,settings:{preconditions:true}}),pending=new ServerIssued(core,base);
    for(const who of [PRINCIPAL,'test-person'])sor.permission(ACCOUNT,who,HTTP_OP);
    sor.seed(ACCOUNT,'rec-EXAMPLE-42',{lifecycle_stage:'lead',owner:'user-EXAMPLE-3'});
    server=http.createServer(createHandler({sor,core,pending,account:ACCOUNT,principal:PRINCIPAL}));
    await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(p,'127.0.0.1',resolve);});
    const f={base,env:{VA_PATH_TOKEN:token,VA_SIGNIN_SECRET:secret}},send=viaHttp(f);
    const body={objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-42',properties:{notes:'d04-not-atomic'}}]};
    const approvals=()=>sor.db.prepare('SELECT count(*) n FROM pending').get().n;
    const refused=await send(body);
    check('S28 (in-process handler, no conditional write): by default the operation is refused permission_denied, with no request_key and no link, and nothing is written or created',refused.status===403&&refused.error==='permission_denied'&&!Object.hasOwn(refused.approval??{},'request_key')&&!refused.url&&sor.count()===0&&approvals()===0,JSON.stringify(refused).slice(0,240));
    core.admin(admin,'settings',{checked_not_atomic_operations:[HTTP_OP]});
    const asked=await send(body),seen=asked.url?await browser(f,asked.url,'approve'):{};
    check('S28(3) (in-process handler): with the mode enabled the approval page says the record is checked again just before the write and that a later change is not detected',asked.error==='approval_required'&&/checked again just before the write/.test(seen.page??'')&&/A change made after that check is not detected/.test(seen.page??''),`${asked.status} ${asked.error}; ${(seen.page??'').slice(0,160)}`);
    const ran=await send(body);
    check('S28 (in-process handler): the approved write runs once after the check',seen.status===200&&ran.ok&&sor.count()===1&&sor.get(ACCOUNT,'rec-EXAMPLE-42')?.properties?.notes==='d04-not-atomic',`page ${seen.status}; sent again: ${ran.ok?'ran':ran.status+' '+ran.error}; writes ${sor.count()}`);
  } finally {
    if(server){server.closeAllConnections?.();await new Promise(resolve=>server.close(resolve));}
    sor.close();
    for(const k of names)if(kept[k]===undefined)delete process.env[k];else process.env[k]=kept[k];
  }
}
try {
  // No listener or database should be started by these invalid configurations.
  for(const token of [undefined,'too-short']) {
    const env={...process.env,VA_ADMIN:crypto.randomUUID(),VA_LOG:path.join(dir,'invalid.log')};if(token)env.VA_PATH_TOKEN=token;else delete env.VA_PATH_TOKEN;
    const result=spawnSync(process.execPath,[path.join(root,'src/mcp-http.mjs')],{cwd:root,env,encoding:'utf8',timeout:10000});
    check('startup rejects '+(token?'short':'missing')+' path token',result.status!==0 && /VA_PATH_TOKEN/.test(result.stderr));
  }
  await serverIssued();await organization('2026-07-28');await organization('2025-11-25');await tlsRequired();
  // Draft 0.4.
  await draft04();await lapsedApproval();await coveredQuery();await notAtomic();
} catch(e) {
  if(['EPERM','EACCES'].includes(e.code)) {notRun=true;console.error('HTTP E2E: NOT RUN (loopback TCP is blocked: '+e.code+')');process.exitCode=1;}
  else {check('unexpected HTTP E2E error',false,e.stack);process.exitCode=1;}
} finally {rmSync(dir,{recursive:true,force:true});}
if(!notRun)console.log(`HTTP E2E: ${n-bad} of ${n} passed`);if(bad)process.exitCode=1;
