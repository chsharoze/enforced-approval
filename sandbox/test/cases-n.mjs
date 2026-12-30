import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { approvalPage, outcomePage } from '../src/pages.mjs';
import { Core, ISSUER, CREATE, QUERY } from '../src/core.mjs';
import { sign } from '../src/receipt.mjs';

const vectors=JSON.parse(readFileSync(new URL('../spec/vectors/vectors.json',import.meta.url)));

export function cases({helpers:{setup,req,ask,browser},call,A,P}) {
  const tests=[],names=[];
  const person={id:'test-person',authenticated:true};
  // S68(6): what the page of a record closed at consumption says, in the text's words or
  // the earlier ones; the page of a record closed by a setting says neither.
  const ALREADY=/already (?:handled|ran)/i;
  const add=(name,test)=>{names.push(name);tests.push(test);};
  const answered=(r,action)=>action?{...r,inputResponses:{approve:{action}}}:r;
  const store=f=>JSON.stringify(Object.fromEntries(['pending','contexts','used','grants','server_grants','outcomes'].map(table=>[table,f.core.db.prepare('SELECT * FROM '+table+' ORDER BY rowid').all()])));
  function importApprovals(from,to) {
    for(const table of ['contexts','pending','used','grants','server_grants','outcomes'])for(const row of from.core.db.prepare('SELECT * FROM '+table+' ORDER BY rowid').all()) {
      const columns=Object.keys(row);
      to.core.db.prepare('INSERT INTO '+table+' ('+columns.join(',')+') VALUES ('+columns.map(()=>'?').join(',')+')').run(...columns.map(column=>row[column]));
    }
    const auditIds=new Map();
    for(const record of from.core.records()) {
      const detail={...record.action_detail};
      if(detail.authorization_record_id!==undefined)detail.authorization_record_id=auditIds.get(detail.authorization_record_id)??detail.authorization_record_id;
      auditIds.set(record.record_id, to.core.audit(record.record_phase,{principal:record.principal,operation:record.action_type},detail,record.outcome));
    }
  }
  const state=f=>({
    pending:f.core.db.prepare('SELECT status,locked_until FROM pending ORDER BY rowid').all(),
    contexts:f.core.db.prepare('SELECT status,locked_until FROM contexts ORDER BY rowid').all(),
  });
  async function collect(items) {
    const failures=[];
    for(const [label,run] of items)try{await run();}catch(e){failures.push(label+': '+e.message);}
    assert.deepEqual(failures,[],'regression cases');
  }
  function decide(f,token,decision) {
    const session='round4-'+cryptoRandom();
    const shown=f.pending.page(token,person,session);
    const act=id=>decision==='grant'
      ?f.pending.createGrant(id,person,5,f.now()+500,session,'these_records')
      :f.pending.decide(id,person,decision==='approve',session);
    const result=shown.recordId?f.pending.decideNamed(token,shown.recordId,person,act):act(token);
    return {token,recordId:shown.recordId??token,result};
  }
  function cryptoRandom(){return Math.random().toString(36).slice(2);}
  function deterministic(run) {
    const uuid=crypto.randomUUID,bytes=crypto.randomBytes;
    let u=0,b=0;
    crypto.randomUUID=()=>'00000000-0000-4000-8000-'+String(++u).padStart(12,'0');
    crypto.randomBytes=n=>{const out=Buffer.alloc(n);for(let i=0;i<n;i++)out[i]=(i+b)%256;b++;return out;};
    try{return run();}finally{crypto.randomUUID=uuid;crypto.randomBytes=bytes;}
  }
  function approved(covered,tag) {
    const f=setup({preconditions:covered}),r=req(f,tag),approval=decide(f,ask(f,r),'approve');
    return {f,r,...approval};
  }
  function invalidate(kind,{f,recordId}) {
    if(kind==='superseded')f.pending.supersede(recordId);
    else if(kind==='binding')f.core.admin(f.options.adminCredential,'settings',{approverModel:'named'});
    else if(kind==='tightened')f.core.admin(f.options.adminCredential,'settings',{maxLifetime:60});
    else assert.fail('unknown invalidation '+kind);
  }
  function assertAnswerShape(out,{covered,reader,required,label}) {
    const members=required?['error','message','audience','operation','approver_types','max_lifetime']:['error'];
    if(covered)members.push('request_key');
    if(reader||!covered)members.push('change_hash');
    if(required) {
      members.push('approval_url','pending_expires','poll_interval');
      if(reader||!covered)members.push('change');
    }
    // An approval_required answer carries exactly its members; any other error may carry a
    // message beyond them.
    const ignored=out.approval.error==='approval_required'?[]:['message'];
    const present=Object.keys(out.approval).filter(member=>!ignored.includes(member));
    assert.deepEqual(present.sort(),members.sort(),label+' answer members were '+JSON.stringify(out.approval));
  }
  function consumptionRecheck(covered,kind,reader) {
    const a=approved(covered,'consume-'+covered+'-'+kind),before=a.f.count();
    if(!reader)a.f.sor.permission(A,P,a.r.operation,false,true);
    a.f.sor.inject('before-consume',()=>invalidate(kind,a));
    const out=call(a.f,a.r);
    assert.equal(out.approval?.error,'approval_required',kind+' returned '+out.approval?.error+' instead of the repeat answer');
    assertAnswerShape(out,{covered,reader,required:true,label:kind+' '+(reader?'reader':'non-reader')});
    const rows=a.f.core.db.prepare('SELECT id,status,context FROM pending ORDER BY rowid').all(),original=rows.find(row=>row.id===a.recordId);
    if(!covered&&kind==='tightened') {
      // S27: the new pending record replaces the approval that fails the time check. The
      // text does not name the state the replaced record is then held in.
      assert.notEqual(original?.status,'approved','the approval that fails the time check is still approved');
      const open=rows.filter(row=>row.status==='pending');
      assert.equal(open.length,1,'the answer left '+open.length+' pending records instead of one new one');
      assert.notEqual(open[0].id,a.recordId,'the replaced record was opened again instead of a new one');
      assert.equal(out.approval.approval_url.split('/').at(-1),open[0].id,'the answer does not name the new pending record');
    } else {
      assert.equal(rows.length,2,kind+' did not create exactly one pending replacement');
      assert.equal(original.status,kind==='tightened'?'expired':'superseded',kind+' old record has wrong status');
      const current=rows.find(row=>row.id!==a.recordId);
      assert.equal(current.status,'pending',kind+' replacement is not pending');
      if(covered) {
        assert.equal(current.context,a.token,kind+' replacement left its context');
        assert.equal(out.approval.approval_url.split('/').at(-1),a.token,kind+' answer does not use the same context');
        assert.equal(a.f.pending.contextOf(a.token).status,'open',kind+' context is not open');
      } else assert.equal(out.approval.approval_url.split('/').at(-1),current.id,kind+' answer does not name the new pending record');
    }
    assert.equal(a.f.count(),before,kind+' changed the system-of-record write count to '+a.f.count()+' from '+before);
    assert.equal(a.f.core.db.prepare("SELECT count(*) n FROM pending WHERE status='consumed'").get().n,0,kind+' consumed an approval');
    assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM outcomes').get().n,0,kind+' recorded an outcome');
    assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM used').get().n,0,kind+' consumed a receipt identifier');
  }
  for(const kind of ['superseded','binding','tightened'])add('Consumption rechecks covered '+kind,async()=>{
    await collect([true,false].map(reader=>[String(reader),()=>consumptionRecheck(true,kind,reader)]));
  });
  add('Consumption rechecks uncovered invalid approvals',async()=>{
    await collect(['binding','tightened'].flatMap(kind=>[true,false].map(reader=>[kind+' '+reader,()=>consumptionRecheck(false,kind,reader)])));
  });

  function responseWithoutPageDependency(kind,action,viewed) {
    const a=approved(true,'page-independent-'+kind+'-'+action),claims=JSON.parse(a.f.pending.get(a.recordId).claims);
    if(kind==='expired')a.f.time(claims.exp);
    else a.f.core.admin(a.f.options.adminCredential,'settings',{maxLifetime:60});
    if(viewed)a.f.pending.page(a.token,person,'round4-later-view');
    const out=call(a.f,answered(a.r,action));
    return {out,outcomeState:state(a.f)};
  }
  for(const kind of ['expired','tightened'])add('Connection answers ignore page views after '+kind,async()=>{
    await collect(['decline','cancel',undefined].map(action=>[String(action),async()=>{
      const plain=deterministic(()=>responseWithoutPageDependency(kind,action,false)),viewed=deterministic(()=>responseWithoutPageDependency(kind,action,true));
      assert.deepEqual(viewed.out,plain.out,'page view changed '+String(action)+' answer: viewed='+JSON.stringify(viewed.out)+' unviewed='+JSON.stringify(plain.out));
      if(action==='decline')assert.deepEqual(viewed.outcomeState,plain.outcomeState,'page view changed pending/context statuses or locks after decline');
    }]));
  });

  function coveredFixture(reader,mode,tag) {
    const f=setup({preconditions:true});
    const r=req(f,tag);
    if(!reader)f.sor.permission(A,P,r.operation,false,true);
    let token,recordId;
    if(mode==='person')({token,recordId}=decide(f,ask(f,r),'approve'));
    else {
      decide(f,ask(f,req(f,tag+'-grant-seed')),'grant');
      const ids=f.core.db.prepare('SELECT id FROM server_grants').all().map(x=>x.id);
      token=ask(f,{...r,excludeGrants:ids});
      recordId=f.core.db.prepare('SELECT id FROM pending WHERE context=? OR id=? ORDER BY rowid DESC LIMIT 1').get(token,token)?.id;
    }
    return {f,r,token,recordId,mode};
  }
  function refuseAtConsumption(a,refusal) {
    a.f.sor.inject('before-consume',()=>{
      if(refusal==='approval_cancelled')a.f.core.handle(answered(a.r,'decline'));
      else {
        const session='round4-denial-race',shown=a.f.pending.page(a.token,person,session);
        const act=id=>a.f.pending.decide(id,person,false,session);
        if(shown.recordId)a.f.pending.decideNamed(a.token,shown.recordId,person,act);
        else act(a.recordId);
      }
    });
    return call(a.f,a.r);
  }
  function assertCoveredRefusal(a,raced,code) {
    const audit=a.f.core.records().filter(x=>x.record_phase==='refusal').at(-1);
    const expected=code==='approval_cancelled'
      ?['approval_stands','client_action','error','message','request_key','retry_after']
      :['error','message','request_key','retry_after'];
    assert.deepEqual(Object.keys(raced.approval).sort(),expected,'post-prepare '+code+' members were '+JSON.stringify(raced.approval));
    for(const member of ['audience','operation','approver_types','max_lifetime','approval_url','change','change_hash'])assert(!Object.hasOwn(raced.approval,member),'post-prepare '+code+' leaked '+member);
    const lookup=call(a.f,code==='approval_cancelled'?answered(a.r,'decline'):a.r);
    assert.deepEqual(raced.approval,lookup.approval,'post-prepare '+code+' differed from the lookup answer: raced='+JSON.stringify(raced.approval)+' lookup='+JSON.stringify(lookup.approval));
    for(const member of ['approver_id','approver_type','grant_id','receipt_id'])assert(!Object.hasOwn(audit.action_detail,member),'refusal audit action_detail leaked '+member+': '+JSON.stringify(audit.action_detail));
  }
  for(const code of ['approval_cancelled','approval_denied'])for(const reader of [true,false])for(const mode of ['person','grant'])add((code==='approval_cancelled'?'CAN-C ':'DEN-C ')+mode+' '+(reader?'reader':'non-reader'),()=>{
    let a,raced;
    if(code==='approval_denied'&&mode==='person') {
      const f=setup({preconditions:true}),r=req(f,'person-denial-lock-'+reader);
      if(!reader)f.sor.permission(A,P,r.operation,false,true);
      const token=ask(f,r),decision=decide(f,token,'deny');
      a={f,r,token,recordId:decision.recordId,mode};
      raced=call(f,r);
    } else {
      a=coveredFixture(reader,mode,code+'-'+reader+'-'+mode);
      raced=refuseAtConsumption(a,code);
    }
    assert.equal(raced.approval?.error,code,'wrong raced refusal: '+JSON.stringify(raced));
    assertCoveredRefusal(a,raced,code);
  });

  function invalidArguments(r) {
    const bad=structuredClone(r);
    bad.args.records=bad.args.records.map(record=>({...record,properties:{bogus:'x'}}));
    return bad;
  }
  for(const covered of [true,false])add('Schema refusal precedes responses on '+(covered?'covered':'uncovered')+' operations',async()=>{
    await collect(['decline','cancel'].map(action=>[action,()=>{
      const f=setup({preconditions:covered}),bad=invalidArguments(req(f,'schema-first-'+covered+'-'+action)),before=store(f),writes=f.count();
      const plain=call(f,bad);
      assert.equal(plain.approval?.error,'invalid_input','no-response baseline: '+JSON.stringify(plain));
      const out=call(f,answered(bad,action));
      assert.equal(out.approval?.error,'invalid_input',action+' returned '+out.approval?.error+' instead of invalid_input');
      assert.deepEqual(out,plain,action+' did not return the no-response invalid_input refusal');
      assert.equal(store(f),before,action+' changed an approval/grant table');
      assert.equal(f.count(),writes,action+' changed the system of record');
    }]));
  });

  add('Sibling notices report cancellation cause and time',async()=>{
    const variants=[];
    for(const covered of [true,false])for(const cause of ['decline','cancel','legacy'])variants.push([covered+' '+cause,()=>{
      const f=setup({preconditions:covered,pendingLifetime:7200,approverNotification:true}),tagged=(r,tag)=>({...r,args:{...structuredClone(r.args),change_tag:tag}});
      f.time(Date.UTC(2030,0,10,23)/1000);
      const r=req(f,'sibling-cause-'+covered+'-'+cause),old=ask(f,r),approval=decide(f,old,'approve');
      const recordId=approval.recordId;
      f.time(f.now()+3600);
      if(cause==='decline')assert.equal(call(f,answered(r,'decline')).approval?.error,'approval_cancelled');
      else f.core.db.prepare("UPDATE pending SET status='cancelled',client_action=? WHERE id=?").run(cause==='legacy'?null:'cancel',recordId);
      const fresh=ask(f,tagged(r,'fresh-sibling-'+covered+'-'+cause)),body=approvalPage(f.pending.page(fresh,person,'round4-sibling'));
      const notice=/<p class="notice">An earlier request[\s\S]*?<\/p>/.exec(body)?.[0]??'';
      if(cause!=='decline')f.core.db.prepare("UPDATE pending SET status='approved',client_action=NULL WHERE id=?").run(recordId);
      assert(notice,'no sibling notice in page output');
      if(cause==='decline') {
        const approvedDay=new Date((f.now()-3600)*1000).toISOString().slice(0,10),cancelledDay=new Date(f.now()*1000).toISOString().slice(0,10);
        assert(notice.includes(cancelledDay),'sibling decline notice showed the approval time instead of '+cancelledDay+': '+notice);
        assert(!notice.includes(approvedDay),'sibling decline notice retained approval day '+approvedDay+': '+notice);
      } else assert.doesNotMatch(notice,/was declined/i,cause+' cancellation was mislabelled as a client decline: '+notice);
    }]);
    await collect(variants);
  });
  add('Consumption does not run a change twice through a grant',()=>{
    const a=coveredFixture(true,'grant','double-grant-248'),grantIds=a.f.core.db.prepare('SELECT id FROM server_grants').all().map(x=>x.id);
    decide(a.f,a.token,'approve');
    const request={...a.r,excludeGrants:grantIds};
    let expected;
    a.f.sor.inject('before-consume',()=>{
      a.f.sor.seed(A,'rec-EXAMPLE-42',{lifecycle_stage:'changed',owner:'S2-248'});
      const b=a.f.core.handle(a.r);
      assert.equal(b.ok,true,'request B did not consume through the grant: '+JSON.stringify(b));
      assert.equal(a.f.count(),1,'request B did not make exactly one write');
      assert.equal(a.f.pending.get(a.recordId).status,'superseded','request B did not supersede r1');
      expected=a.f.core.handle(request);
      assert.equal(a.f.count(),1,'the post-B baseline request made another write');
    });
    const actual=call(a.f,request);
    assert.equal(a.f.count(),1,'request A ran a second write after grant B; system-of-record write count='+a.f.count());
    const requestKey=a.f.core.db.prepare('SELECT request_key FROM contexts WHERE token=?').get(a.token).request_key;
    assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM outcomes WHERE request_key=?').get(requestKey).n,1,'request A created another outcomes row for the request key');
    assert.deepEqual(actual,expected,'request A differed from the same request arriving after B: actual='+JSON.stringify(actual)+' expected='+JSON.stringify(expected));
  });

  add('Cap counts both covered contexts and uncovered records',async()=>{
    await collect([false,true].map(covered=>[covered?'new covered request':'new uncovered request',()=>{
      const f=setup({preconditions:covered,pendingCap:4}),g=setup({preconditions:!covered});
      const makeCovered=(h,prefix)=>{
        const r=req(h,prefix+'-stale'),id=ask(h,r),approval=decide(h,id,'approve');
        h.sor.seed(A,'rec-EXAMPLE-42',{lifecycle_stage:'changed',owner:prefix+'-S2'});
        assert.equal(call(h,r).approval?.error,'approval_required','the covered replacement flow did not ask again');
        assert.equal(h.pending.get(approval.recordId).status,'stale','the ordinary flow did not close the old covered record as stale');
        assert.equal(h.core.db.prepare('SELECT count(*) n FROM pending WHERE context=?').get(approval.token).n,2,'the covered context does not hold an old and current record');
        const second=ask(h,req(h,prefix+'-second'));
        const approvedSecond=decide(h,second,'approve');
        assert.equal(h.pending.get(approvedSecond.recordId).status,'approved','the second covered context does not hold a live approved record');
      };
      const makeUncovered=(h,prefix)=>{ask(h,req(h,prefix+'-u1'));ask(h,req(h,prefix+'-u2'));};
      (covered?makeCovered:makeUncovered)(f,'cap-primary-249');
      (covered?makeUncovered:makeCovered)(g,'cap-imported-249');
      for(const table of ['contexts','pending'])for(const row of g.core.db.prepare('SELECT * FROM '+table+' ORDER BY rowid').all()) {
        const columns=Object.keys(row);
        f.core.db.prepare('INSERT INTO '+table+' ('+columns.join(',')+') VALUES ('+columns.map(()=>'?').join(',')+')').run(...columns.map(column=>row[column]));
      }
      for(const record of g.core.records())f.core.audit(record.record_phase,{principal:record.principal,operation:record.operation},record.action_detail,record.outcome);
      assert.equal(f.core.db.prepare('SELECT count(*) n FROM contexts').get().n,2,'S70 expects two contexts to count as two');
      assert.equal(f.core.db.prepare('SELECT count(*) n FROM pending').get().n,5,'one covered context must hold two records while the other holds one, plus two uncovered records');
      const before=store(f),out=call(f,req(f,'cap-mixed-at-cap-249'));
      assert.equal(out.approval?.error,'approval_limit_reached','the fifth open unit was accepted: '+JSON.stringify(out));
      assert.equal(out.approval.open,4,'LIMIT open must be 4: two uncovered records plus two covered contexts, not five records');
      assert.equal(out.approval.limit,4,'LIMIT limit is the configured cap 4');
      assert.equal(store(f),before,'the at-cap request changed the approval store');
    }]));
  });

  add('Ended uncovered lock at the cap leaves the store unchanged',()=>{
    const f=setup({pendingCap:1,pendingLifetime:7200,approverNotification:true}),r=req(f,'ended-lock-cap-250'),id=ask(f,r);
    decide(f,id,'deny');const row=f.pending.get(id);
    f.time(row.locked_until+1);
    const before=store(f),out=call(f,req(f,'ended-lock-other-250'));
    assert.equal(out.approval?.error,'approval_limit_reached','ended lock at cap returned '+out.approval?.error);
    assert.deepEqual({open:out.approval.open,limit:out.approval.limit},{open:1,limit:1},'the ended-lock record still counts until pending expiry');
    assert.equal(store(f),before,'LIMIT rewrote the ended-lock record or another approval table');
    const sameBefore=store(f),same=call(f,r);
    assert.equal(same.approval?.error,'approval_limit_reached','the same request with an ended lock returned '+same.approval?.error);
    assert.equal(store(f),sameBefore,'the same request rewrote the hash or another stored value before LIMIT');
  });

  add('Future-issued covered approval follows all three response rows',async()=>{
    await collect([undefined,'decline','cancel'].flatMap(action=>[true,false].map(reader=>[String(action)+' reader='+reader,()=>{
      const a=approved(true,'future-251-'+action),claims=JSON.parse(a.f.pending.get(a.recordId).claims);
      if(!reader)a.f.sor.permission(A,P,a.r.operation,false,true);
      a.f.time(claims.iat-a.f.core.settings().skew-1);
      const out=call(a.f,answered(a.r,action));
      if(action===undefined) {
        assert.equal(out.approval?.error,'approval_required','future-issued covered approval returned '+out.approval?.error);
        assert.equal(out.approval.approval_url.split('/').at(-1),a.token,'the replacement left the original context');
        assert.equal(Object.hasOwn(out.approval,'change_hash'),reader,'reader visibility was wrong for future-issued approval');
      } else if(action==='decline') {
        assert.equal(out.approval?.error,'approval_cancelled','future-issued decline returned '+out.approval?.error);
        assert(out.approval.retry_after>0,'future-issued decline did not lock');
        assert.equal(a.f.pending.get(a.recordId).status,'cancelled','future-issued approval was not cancelled');
        assert.equal(a.f.pending.contextOf(a.token).status,'cancelled','future-issued context was not cancelled');
      } else {
        assert.equal(out.approval?.error,'approval_required','future-issued cancel returned '+out.approval?.error);
        assert(!Object.hasOwn(out.approval,'change'),'future-issued cancel leaked change');
        assert(!Object.hasOwn(out.approval,'change_hash'),'future-issued cancel leaked change_hash');
      }
      assert.equal(a.f.count(),0,'future-issued '+String(action)+' executed a write');
    }])));
  });

  add('Uncovered approval outliving its pending lifetime still declines',()=>{
    const f=setup({pendingLifetime:60}),created=f.now(),r=req(f,'uncovered-window-252'),id=ask(f,r);
    decide(f,id,'approve');
    const claims={...JSON.parse(f.pending.get(id).claims),exp:created+300};
    f.core.db.prepare('UPDATE pending SET claims=? WHERE id=?').run(JSON.stringify(claims),id);
    f.time(created+61);
    const out=call(f,answered(r,'decline'));
    assert.equal(out.approval?.error,'approval_cancelled','decline after pending lifetime returned '+out.approval?.error);
    assert(out.approval.retry_after>0,'decline after pending lifetime did not lock');
    assert.equal(f.pending.get(id).status,'cancelled','usable approval was not cancelled');
    assert(f.pending.get(id).locked_until>f.now(),'the cancelled approval has no running lock');
    call(f,r);
    assert.equal(f.count(),0,'the request after decline executed despite the running lock');
  });

  add('Covered receipt refusals retain their precedence and shape',async()=>{
    await collect(['two-receipts','bad-input','no-permission'].flatMap(kind=>[undefined,'decline','cancel'].map(action=>[kind+' '+String(action),()=>{
      const f=setup({preconditions:true});let r=req(f,'receipt-order-253-'+kind);
      r={...r,receipt:['first-receipt','second-receipt']};
      if(kind==='bad-input')r=invalidArguments(r);
      if(kind==='no-permission')f.sor.permission(A,P,r.operation,false,false);
      const out=call(f,answered(r,action)),expected=kind==='two-receipts'?'approver_not_authorized':kind==='bad-input'?'invalid_input':'permission_denied';
      assert.equal(out.approval?.error,expected,kind+' with '+String(action)+' returned '+out.approval?.error);
      assert(!Object.hasOwn(out.approval,'change_hash'),kind+' with '+String(action)+' leaked change_hash');
      assert.equal(f.count(),0,kind+' with '+String(action)+' executed a write');
    }])));
  });

  add('Consumption rechecks an expired covered context',async()=>{
    await collect([true,false].map(reader=>[String(reader),()=>{
      const a=approved(true,'expired-context-254'),oldContext={...a.f.pending.contextOf(a.token)};
      if(!reader)a.f.sor.permission(A,P,a.r.operation,false,true);
      a.f.sor.inject('before-consume',()=>a.f.time(oldContext.expires+1));
      const out=call(a.f,a.r);
      assert.equal(out.approval?.error,'approval_required','expired context repeat returned '+out.approval?.error);
      assertAnswerShape(out,{covered:true,reader,required:true,label:'expired context '+(reader?'reader':'non-reader')});
      const token=out.approval.approval_url.split('/').at(-1);
      assert.notEqual(token,a.token,'expired context repeat did not create a new context');
      assert.equal(a.f.pending.contextOf(a.token).status,'expired','the original context was not closed as expired');
      assert.equal(a.f.pending.contextOf(token).status,'open','the replacement context is not open');
      const current=a.f.core.db.prepare("SELECT id,context,status FROM pending WHERE context=? AND status='pending'").get(token);
      assert(current,'the new context has no pending record');
      assert.equal(a.f.pending.get(a.recordId).status,'expired','the original approval was not closed as expired');
      assert.equal(a.f.pending.contextOf(token).request_key,oldContext.request_key,'the replacement changed the request key');
      assert.equal(a.f.count(),0,'expired context consumption executed a write');
      assert.equal(a.f.core.db.prepare("SELECT count(*) n FROM pending WHERE status='consumed'").get().n,0,'expired context consumed an approval');
      assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM outcomes').get().n,0,'expired context recorded an outcome');
      assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM used').get().n,0,'expired context consumed a receipt identifier');
    }]));
  });

  add('Repeated consumption recheck failure is unavailable',()=>{
    const a=approved(true,'repeat-recheck-255'),binds=a.f.pending.approvalBinds.bind(a.f.pending);
    let passes=0,invalid=false;
    a.f.pending.approvalBinds=claims=>{
      if(invalid){invalid=false;return false;}
      return binds(claims);
    };
    const bound=Number(/const CONSUMPTION_REPEATS\s*=\s*(\d+)/.exec(readFileSync(new URL('../src/core.mjs',import.meta.url),'utf8'))[1]);
    const invalidate=()=>{passes++;invalid=true;if(passes<=bound)a.f.sor.inject('before-consume',invalidate);};
    a.f.sor.inject('before-consume',invalidate);
    const out=call(a.f,a.r);
    assert.equal(out.approval?.error,'approval_unavailable','repeated invalidation returned '+out.approval?.error+' after '+passes+' consumption passes');
    assert.equal(passes,bound+1,'the request did not stop at bound+1 failed rechecks');
    assert.equal(a.f.count(),0,'repeated invalidation executed a write');
    assert.notEqual(a.f.pending.get(a.recordId).status,'consumed','repeated invalidation consumed the approval');
  });

  add('Decline cancels only the current record after a stale replacement',()=>{
    const a=approved(true,'stale-replacement-256');
    a.f.sor.seed(A,'rec-EXAMPLE-42',{lifecycle_stage:'changed',owner:'S2-256'});
    const shown=a.f.pending.page(a.token,person,'round4-stale-replacement'),pendingId=shown.recordId;
    assert.equal(a.f.pending.get(a.recordId).status,'stale','page display did not close the old approval as stale');
    assert.notEqual(pendingId,a.recordId,'page display did not create a pending replacement');
    const stale=structuredClone(a.f.pending.get(a.recordId)),before=a.f.core.records().length,out=call(a.f,answered(a.r,'decline'));
    assert.equal(out.approval?.error,'approval_cancelled','decline returned '+out.approval?.error);
    assert.equal(a.f.pending.get(pendingId).status,'cancelled','pending replacement was not cancelled');
    assert(a.f.pending.get(pendingId).locked_until>a.f.now(),'pending replacement has no running lock');
    assert.equal(a.f.pending.contextOf(a.token).status,'cancelled','context was not cancelled');
    assert.deepEqual(a.f.pending.get(a.recordId),stale,'decline changed the stale history row');
    const cancellations=a.f.core.records().slice(before).filter(x=>x.record_phase==='decision'&&x.outcome==='cancelled');
    assert.equal(cancellations.length,1,'decline wrote '+cancellations.length+' cancellation decision records');
  });

  // 257. S25: the write is not sent again, also where the system of record would treat a
  // repeat as the same write (`idempotent`).
  add('Interleaved unknown consumption replays without an extra execution',()=>collect([false,true].map(idempotent=>['idempotent='+idempotent,()=>{
    const a=approved(true,'unknown-race-257'),write=a.f.sor.write.bind(a.f.sor);
    a.f.sor.idempotent=idempotent;
    let sends=0;
    a.f.sor.write=(...args)=>{sends++;return write(...args);};
    a.f.sor.inject('before-consume',()=>{
      a.f.sor.inject('after-write',()=>{throw Error('unknown-257');});
      const b=a.f.core.handle(a.r);
      assert.equal(b.result?.outcome,'unknown','interleaved request did not record unknown: '+JSON.stringify(b));
      assert.equal(sends,1,'interleaved request did not execute exactly once');
    });
    const out=call(a.f,a.r);
    assert.equal(out.result?.recorded_outcome?.outcome,'unknown','request A returned '+JSON.stringify(out)+' instead of the recorded unknown outcome');
    assert.equal(sends,1,'request A sent the unknown write again: sends='+sends);
    assert.equal(a.f.count(),1,'the system of record holds '+a.f.count()+' changes');
    for(const action of ['decline','cancel']) {
      const before=store(a.f),sent=sends,answer=call(a.f,answered(a.r,action));
      assert.equal(answer.result?.recorded_outcome?.outcome,'unknown',action+' changed the retained outcome to '+answer.result?.recorded_outcome?.outcome);
      assert.equal(sends,sent,action+' sent the unknown write again');
      assert.equal(store(a.f),before,action+' changed a stored row');
    }
  }])));

  add('Covered lock answers omit hash and skip record reads',async()=>{
    for(const kind of ['denial','decline']) {
      const answers={};
      for(const reader of [true,false]) {
        const f=setup({preconditions:true}),r=req(f,'lock-read-258-'+kind);
        if(!reader)f.sor.permission(A,P,r.operation,false,true);
        const id=ask(f,r);
        if(kind==='denial')decide(f,id,'deny');else assert.equal(call(f,answered(r,'decline')).approval?.error,'approval_cancelled');
        const reads=f.sor.reads(),out=call(f,r);
        answers[reader]=out;
        assert.equal(out.approval?.error,kind==='denial'?'approval_denied':'approval_cancelled',kind+' returned '+out.approval?.error);
        assert.equal(typeof out.approval.request_key,'string',kind+' omitted request_key');
        assert(!Object.hasOwn(out.approval,'change_hash'),kind+' leaked change_hash to '+(reader?'reader':'non-reader'));
        assert.equal(f.sor.reads(),reads,kind+' read record state while the lock ran');
      }
      assert.deepEqual(answers[true],answers[false],kind+' lock answer differed between reader and non-reader: '+JSON.stringify(answers));
    }
  });

  add('Decline lock rolls back the grant charge',()=>{
    const a=coveredFixture(true,'grant','grant-lock-259'),id=a.f.core.db.prepare('SELECT id FROM server_grants').get().id,charged=a.f.pending.grants.get(id).charged;
    const out=refuseAtConsumption(a,'approval_cancelled');
    assert.equal(out.approval?.error,'approval_cancelled','grant race returned '+out.approval?.error);
    assert.equal(a.f.count(),0,'grant race executed a write');
    assert.equal(a.f.pending.grants.get(id).charged,charged,'grant race changed the grant charge from '+charged+' to '+a.f.pending.grants.get(id).charged);
    const requestKey=a.f.core.db.prepare('SELECT request_key FROM contexts WHERE token=?').get(a.token).request_key;
    assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM outcomes WHERE request_key=?').get(requestKey).n,0,'grant race recorded consumption');
  });
  add('The consumed answer comes before a failed record read',()=>{
    const a=approved(true,'consumed-read-failure-260'),consumed=call(a.f,a.r);
    assert.equal(consumed.ok,true,'the covered setup did not consume the change: '+JSON.stringify(consumed));
    assert.equal(consumed.result?.changed,1,'the covered setup did not execute exactly one write');
    for(const action of [undefined,'decline','cancel']) {
      const before=store(a.f);
      a.f.sor.inject('before-get',()=>{throw Error('SOR unavailable, consumed answer must win: '+String(action));});
      const out=call(a.f,answered(a.r,action));
      assert.equal(out.approval?.error,undefined,String(action)+' returned '+out.approval?.error+' instead of the consumed answer');
      assert.equal(out.result?.recorded_outcome?.outcome,'success',String(action)+' returned '+JSON.stringify(out)+' instead of the recorded success');
      assert.equal(a.f.count(),1,String(action)+' executed another write');
      assert.equal(store(a.f),before,String(action)+' changed a stored row after the failed read');
    }
  });
  add('Consumption recheck isolates the approval record status',()=>{
    const a=approved(false,'record-status-off-261');
    a.f.sor.inject('before-consume',()=>{
      const declined=a.f.core.handle(answered(a.r,'decline'));
      assert.equal(declined.approval?.error,'approval_cancelled','the interleaved decline did not cancel the approval');
      assert.equal(a.f.pending.get(a.recordId).status,'cancelled','the interleaved decline did not close the record');
    });
    const out=call(a.f,a.r);
    assert.equal(out.approval?.error,'approval_cancelled','cancelled record returned '+(out.approval?.error??'success')+' instead of its running decline lock');
    assert.equal(a.f.count(),0,'cancelled record executed a write');
    assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM outcomes').get().n,0,'cancelled record created an outcomes row');
    assert.notEqual(a.f.pending.get(a.recordId).status,'consumed','cancelled record was consumed');
    assert(a.f.pending.get(a.recordId).locked_until>a.f.now(),'the cancelled record lost its running lock');
  });
  add('Consumption recheck isolates context expiry inside receipt skew',()=>{
    const f=setup({preconditions:true,pendingLifetime:60,skew:30}),r=req(f,'context-expiry-off-263'),token=ask(f,r),approval=decide(f,token,'approve'),a={f,r,...approval};
    f.sor.inject('before-consume',()=>{
      const claims=JSON.parse(f.pending.get(a.recordId).claims);
      f.time(f.pending.contextOf(token).expires+1);
      assert(f.core.approvalTimeValid(claims),'step 7 also rejects the receipt at context expiry');
      assert(f.pending.approvalBinds(claims),'S85 also rejects the receipt at context expiry');
    });
    const out=call(f,r);
    assert.equal(out.approval?.error,'approval_required','expired context inside receipt skew returned '+(out.approval?.error??'success'));
    assertAnswerShape(out,{covered:true,reader:true,required:true,label:'expired context inside receipt skew'});
    assert.equal(f.count(),0,'expired context executed a write while the receipt was still within skew');
    assert.equal(f.core.db.prepare('SELECT count(*) n FROM outcomes').get().n,0,'expired context recorded an outcome');
    assert.notEqual(f.pending.get(a.recordId).status,'consumed','expired context approval was consumed');
    assert.notEqual(out.approval.approval_url.split('/').at(-1),token,'expired context did not get a replacement context');
  });
  function uncoveredGrantFixture(tag) {
    const f=setup(),r=req(f,tag);
    decide(f,ask(f,req(f,tag+'-grant-seed')),'grant');
    const grantId=f.core.db.prepare('SELECT id FROM server_grants').get().id,token=ask(f,{...r,excludeGrants:[grantId]});
    return {f,r,token,recordId:token,mode:'grant',grantId};
  }

  add('Uncovered cap includes a covered approved context',()=>{
    const f=setup({pendingCap:2});
    ask(f,req(f,'cap-bypass-263-uncovered'));
    const g=setup({preconditions:true}),id=ask(g,req(g,'cap-bypass-263-covered'));
    decide(g,id,'approve');importApprovals(g,f);
    const out=call(f,req(f,'cap-bypass-263-next'));
    assert.equal(out.approval?.error,'approval_limit_reached','one covered context plus one uncovered record did not reach cap 2');
    assert.equal(out.approval.open,2,'LIMIT open must be one covered context plus one uncovered record');
  });
  add('Reopened covered denial remains one cap unit',()=>{
    const f=setup({pendingCap:2}),g=setup({preconditions:true,pendingLifetime:7200,approverNotification:true}),r=req(g,'cap-reopen-264'),id=ask(g,r);
    const decision=decide(g,id,'deny');g.time(g.pending.get(decision.recordId).locked_until+1);
    assert.equal(call(g,r).approval?.error,'approval_required','the ended covered denial did not reopen');
    const context=g.pending.contextOf(id);
    assert.equal(context.status,'open','the denied context was not reopened');
    assert.equal(g.core.db.prepare('SELECT count(*) n FROM pending WHERE context=?').get(id).n,2,'the reopened context does not hold denial and pending rows');
    importApprovals(g,f);
    const out=call(f,req(f,'cap-reopen-264-next'));
    assert.equal(out.approval?.error,'approval_required','one reopened context barred an uncovered record below cap 2: '+out.approval?.error);
  });
  add('Consumed covered context frees its cap unit',()=>{
    const f=setup({pendingCap:1,pendingLifetime:7200,approverNotification:true,grantSecondsLimit:4000}),g=setup({preconditions:true,pendingCap:1,pendingLifetime:7200,approverNotification:true,grantSecondsLimit:4000}),r=req(g,'cap-consumed-265'),id=ask(g,r);
    for(const h of [f,g])h.core.admin(h.options.adminCredential,'settings',{grantConfig:{[A]:{[r.operation]:{maxRecords:10,maxSeconds:4000,anyRecord:true}}}});
    const decision=decide(g,id,'deny'),row=g.pending.get(decision.recordId),grant=g.pending.grants.create(row.display.change,person,5,g.now()+4000,g.now(),'these_records',row.display.records,g.pending.requestKeyOf(row));
    assert(grant.id,'the covered fixture has no standing grant');
    g.time(row.locked_until+1);
    const consumed=call(g,r);
    assert.equal(consumed.ok,true,'the ended covered denial did not consume through its grant: '+JSON.stringify(consumed));
    assert.equal(g.pending.contextOf(id).status,'consumed','the covered context was not consumed');
    importApprovals(g,f);
    f.sor.write(A,[{id:'rec-EXAMPLE-42',properties:g.sor.get(A,'rec-EXAMPLE-42').properties}],'update','contact');
    const out=call(f,req(f,'cap-consumed-265-next'));
    assert.equal(out.approval?.error,'approval_required','a consumed covered context still charged the uncovered cap: '+out.approval?.error);
  });
  add('Signed receipt consumption rechecks approval authority',async()=>{
    await collect(['approver-types','issuer','issuer-operation','issuer-type'].map(kind=>[kind,()=>{
      const f=setup(),r=req(f,'signed-authority-266-'+kind),changeHash=f.core.prepare(r).change_hash;
      f.core.pending=undefined;
      const receipt=sign({iss:ISSUER,aud:f.core.settings().audience,jti:crypto.randomUUID(),iat:f.now(),exp:f.now()+300,change_hash:changeHash,approver:{type:'person',id:'test-person'}});
      const registered=()=>JSON.parse(f.core.db.prepare('SELECT json FROM issuers WHERE account=? AND issuer=?').get(A,ISSUER).json);
      f.sor.inject('before-consume',()=>{
        if(kind==='approver-types')f.core.admin(f.options.adminCredential,'settings',{approverTypes:['policy']});
        else if(kind==='issuer')f.core.admin(f.options.adminCredential,'removeIssuer',{account:A,issuer:ISSUER});
        else if(kind==='issuer-operation')f.core.admin(f.options.adminCredential,'issuer',{...registered(),operations:registered().operations.filter(operation=>operation!==r.operation)});
        else f.core.admin(f.options.adminCredential,'issuer',{...registered(),types:registered().types.filter(type=>type!=='person')});
      });
      const out=call(f,{...r,receipt});
      assert.equal(out.ok,false,kind+' change allowed the signed receipt to execute');
      // Section 6: an issuer no longer registered for the account is refused at step 4
      // with `approval_invalid`; an issuer still registered that no longer lists this
      // operation, or no longer lists this approver type, is refused at step 5 with
      // `approver_not_authorized`; an approver type the account no longer allows is
      // refused at step 9 with `approver_not_authorized`.
      const expected=kind==='issuer'?'approval_invalid':'approver_not_authorized';
      assert.equal(out.approval?.error,expected,kind+' returned '+out.approval?.error+' instead of '+expected);
      assert.equal(f.count(),0,kind+' change executed a write');
      assert.equal(f.core.db.prepare('SELECT count(*) n FROM outcomes').get().n,0,kind+' change recorded consumption');
      assert.equal(f.core.db.prepare('SELECT count(*) n FROM used').get().n,0,kind+' change consumed the receipt');
    }]));
  });
  add('Expired tightened uncovered approval cannot be revived',async()=>{
    await collect([undefined,'decline'].map(action=>[String(action),()=>{
      const f=setup({pendingLifetime:3600,pendingCap:1}),created=f.now(),r=req(f,'tightened-expiry-267-'+action),id=ask(f,r);
      f.time(created+10);decide(f,id,'approve');
      f.time(created+20);f.core.admin(f.options.adminCredential,'settings',{pendingLifetime:60});
      f.time(created+400);
      if(action===undefined) {
        const out=call(f,r);
        assert.equal(out.approval?.error,'approval_required','past both lifetimes returned '+out.approval?.error);
      } else {
        const before=store(f),beforeRow=structuredClone(f.pending.get(id)),out=call(f,answered(r,'decline'));
        assert.equal(out.approval?.error,'approval_cancelled','past both lifetimes decline returned '+out.approval?.error);
        assert.equal(out.approval.retry_after,0,'past both lifetimes decline revived a lock: retry_after='+out.approval.retry_after);
        assert.deepEqual(f.pending.get(id),beforeRow,'decline changed the expired row');
        assert.equal(store(f),before,'decline wrote the expired store');
        assert.equal(call(f,req(f,'tightened-expiry-267-after')).approval?.error,'approval_required','the expired row counted at cap 1 again');
      }
      assert.equal(f.count(),0,'past both lifetimes executed a write');
    }]));
  });
  add('Uncovered grant lock refusal audits omit rolled-back claims',async()=>{
    await collect(['approval_denied','approval_cancelled'].map(code=>[code,()=>{
      const a=uncoveredGrantFixture('uncovered-grant-audit-268-'+code),out=refuseAtConsumption(a,code),charged=a.f.pending.grants.get(a.grantId).charged;
      assert.equal(out.approval?.error,code,'uncovered '+code+' race returned '+out.approval?.error);
      const audit=a.f.core.records().filter(x=>x.record_phase==='refusal').at(-1);
      for(const member of ['receipt_id','issuer','grant_id','grant_shape','approver_type','approver_id'])assert(!Object.hasOwn(audit.action_detail,member),'uncovered '+code+' audit leaked '+member+': '+JSON.stringify(audit.action_detail));
      const lookup=call(a.f,a.r);
      assert.deepEqual(out.approval,lookup.approval,'grant-lock response differed from lookup');
      assert.equal(a.f.count(),0,'uncovered grant lock executed a write');
      assert.equal(a.f.pending.grants.get(a.grantId).charged,charged,'uncovered grant lock charged the grant');
    }]));
  });
  add('S85-invalid covered approval is superseded on page display',()=>{
    const a=approved(true,'voided-page-269');
    a.f.core.admin(a.f.options.adminCredential,'settings',{approverModel:'named'});
    const shown=a.f.pending.page(a.token,person,'round5-voided-page');
    assert.equal(a.f.pending.get(a.recordId).status,'superseded','S85-voided approval was closed as '+a.f.pending.get(a.recordId).status);
    assert(!shown.staleNotice,'S85-voided approval exposed the record-changed staleNotice');
    assert.doesNotMatch(approvalPage(shown),/no longer matched the record/i,'S85-voided approval showed the record-changed warning');
    const closed=outcomePage(a.f.pending.outcome(a.recordId));
    assert(closed.includes('A setting changed after this approval'),'the closed record\'s page does not say a setting changed after the approval: '+closed);
    assert.doesNotMatch(closed,ALREADY,'the closed record\'s page says the change was already handled under another approval: '+closed);
    assert(closed.includes('What to do next'),'the closed record\'s page does not tell the person what to do next (S58): '+closed);
    // The same S85-voided approval closed on the request path, with no page display:
    // a repeat with no response closes the old record as superseded, its outcome page
    // says a setting changed and not that the change ran, and a new pending record
    // exists in the same context.
    const b=approved(true,'voided-request-269');
    b.f.core.admin(b.f.options.adminCredential,'settings',{approverModel:'named'});
    const out=call(b.f,b.r);
    assert.equal(out.approval?.error,'approval_required','the repeat with no response was answered '+(out.approval?.error??'success'));
    assert.equal(b.f.pending.get(b.recordId).status,'superseded','the request path closed the S85-voided approval as '+b.f.pending.get(b.recordId).status);
    assert.equal(b.f.core.db.prepare("SELECT count(*) n FROM pending WHERE context=? AND status='pending'").get(b.token).n,1,'the request path left no new pending record in the same context');
    const requestClosed=outcomePage(b.f.pending.outcome(b.recordId));
    assert(requestClosed.includes('A setting changed after this approval'),'the request path closed record\'s page does not say a setting changed after the approval: '+requestClosed);
    assert.doesNotMatch(requestClosed,ALREADY,'the request path closed record\'s page says the change was already handled under another approval: '+requestClosed);
    assert(requestClosed.includes('What to do next'),'the request path closed record\'s page does not tell the person what to do next (S58): '+requestClosed);
  });
  add('Grant match on consumption repeat replays interleaved outcome',()=>{
    const a=coveredFixture(true,'grant','repeat-grant-outcome-270'),grantId=a.f.core.db.prepare('SELECT id FROM server_grants').get().id;
    decide(a.f,a.token,'approve');
    let passes=0;
    const race=()=>{
      passes++;
      if(passes===1) {
        a.f.core.admin(a.f.options.adminCredential,'settings',{maxLifetime:60});
        a.f.sor.inject('before-consume',race);
      } else {
        const b=a.f.core.handle(a.r);
        assert.equal(b.ok,true,'interleaved request B did not complete under the grant: '+JSON.stringify(b));
      }
    };
    a.f.sor.inject('before-consume',race);
    const out=call(a.f,a.r),requestKey=a.f.core.db.prepare('SELECT request_key FROM contexts WHERE token=?').get(a.token).request_key;
    assert.equal(passes,2,'the fixture did not reach person and grant consumption passes');
    assert.equal(out.result?.recorded_outcome?.outcome,'success','request A returned '+JSON.stringify(out)+' instead of B\'s recorded outcome');
    assert.equal(out.result?.recorded_outcome?.sent_now,false,'request A sent the write again');
    assert.equal(a.f.count(),1,'repeat grant race executed '+a.f.count()+' writes');
    assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM outcomes WHERE request_key=?').get(requestKey).n,1,'repeat grant race created another outcomes row');
    assert.equal(a.f.pending.grants.get(grantId).charged,1,'repeat grant race charged '+a.f.pending.grants.get(grantId).charged+' times');
  });
  add('Decline never carries grant status for revoked grants',async()=>{
    await collect([false,true].map(covered=>[covered?'covered':'uncovered',()=>{
      const f=setup({preconditions:covered}),seed=req(f,'grant-status-decline-271-seed-'+covered);
      decide(f,ask(f,seed),'grant');
      const grantId=f.core.db.prepare('SELECT id FROM server_grants').get().id;
      f.pending.grants.revoke(A,grantId,person);
      const r=req(f,'grant-status-decline-271-'+covered);
      ask(f,r);
      const baseline=call(f,r);
      assert.equal(baseline.approval?.error,'approval_required','revoked grant baseline returned '+baseline.approval?.error);
      assert.equal(baseline.approval?.grant_status,'revoked','revoked grant baseline omitted or changed grant_status');
      const out=call(f,answered(r,'decline'));
      assert.equal(out.approval?.error,'approval_cancelled','revoked grant decline returned '+out.approval?.error);
      assert(!Object.hasOwn(out.approval,'grant_status'),'decline leaked grant_status='+out.approval.grant_status);
    }]));
  });
  add('Uncovered decline lock rolls back the grant charge',()=>{
    const a=uncoveredGrantFixture('uncovered-grant-lock-272'),charged=a.f.pending.grants.get(a.grantId).charged,out=refuseAtConsumption(a,'approval_cancelled');
    assert.equal(out.approval?.error,'approval_cancelled','uncovered grant decline returned '+out.approval?.error);
    assert.equal(out.approval.client_action,'decline','uncovered grant decline changed client_action');
    assert(out.approval.retry_after>0,'uncovered grant decline lost its running retry_after lock');
    assert.equal(a.f.count(),0,'uncovered grant decline executed a write');
    assert.equal(a.f.pending.grants.get(a.grantId).charged,charged,'uncovered grant decline charged the grant');
    assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM outcomes').get().n,0,'uncovered grant decline recorded an outcome');
  });
  add('Non-state refusals precede record-scoped permission checks',async()=>{
    const scenarios=[
      ['covered-receipt',true,'approver_not_authorized'],
      ['uncovered-receipts',false,'approval_invalid'],
      ['covered-bad-input',true,'invalid_input'],
      ['uncovered-bad-input',false,'invalid_input'],
      ['covered-plain',true,'permission_denied'],
      ['uncovered-plain',false,'permission_denied'],
    ];
    await collect(scenarios.flatMap(([kind,covered,expected])=>[undefined,'decline','cancel'].map(action=>[kind+' '+String(action),()=>{
      const f=setup({preconditions:covered});let r=req(f,'scope-order-273-'+kind);
      f.sor.recordWriteScope(A,P);f.sor.recordPermission(A,P,'rec-EXAMPLE-42',true,false);
      if(!kind.endsWith('plain'))r={...r,receipt:kind.startsWith('covered')?'receipt':['first','second']};
      if(kind.endsWith('bad-input'))r=invalidArguments(r);
      const reads=f.sor.reads();
      const out=call(f,answered(r,action));
      assert.equal(out.approval?.error,expected,kind+' with '+String(action)+' returned '+out.approval?.error);
      // S66 refuses a covered request's receipt without reading record state and with no
      // change_hash; S5's approval_invalid for two receipts and the input check of step 2
      // (S63: invalid_input arises before a hash is computed and carries none) likewise
      // read no record state before the record-scoped part of step 1 (S60(c), S78).
      if(!kind.endsWith('plain'))assert.equal(f.sor.reads(),reads,kind+' with '+String(action)+' read record state before the refusal: '+f.sor.reads()+' read from '+reads);
      if(kind==='covered-receipt'||kind.endsWith('bad-input'))assert(!Object.hasOwn(out.approval,'change_hash'),kind+' with '+String(action)+' carried change_hash');
      assert.equal(f.count(),0,kind+' with '+String(action)+' executed a write');
    }])));
  });
  add('Stale person approval does not exclude the live grant',()=>{
    // Live grant G1 and a PENDING record R1 in the same context (asked with G1 excluded).
    // The plain request matches G1; just before the grant unit (before-consume) a person
    // approves R1 on the page and another path edits rec-EXAMPLE-42, raising its `version`
    // as a real write does (sor.mjs's update path bumps version on every write, where
    // sor.seed resets it to 1, which would let Pass 0's stale versions still apply). The
    // unit then finds a person-approved R1 for the lookup hash; the request is handled
    // again, R1 (approved on the older state) is closed as stale, and the change runs once
    // under G1 for the state after the edit (table "Consumption re-check"; S13, S34, S35).
    const a=coveredFixture(true,'grant','person-grant-stale-274'),grantId=a.f.core.db.prepare('SELECT id FROM server_grants').get().id;
    assert.equal(a.f.pending.get(a.recordId)?.status,'pending','the fixture did not leave R1 pending beside the grant');
    let passes=0,expected;
    const countPass=()=>{passes++;a.f.sor.inject('before-consume',countPass);};
    a.f.sor.inject('before-consume',({c})=>{
      assert.equal(c?.grant?.id,grantId,'the request was not matched to G1 before consumption');
      decide(a.f,a.token,'approve');
      assert.equal(a.f.pending.get(a.recordId).status,'approved','the person approval of R1 did not land');
      // Another path's write: new content with version+1, as sor.write's update path
      // stores it, without a history row the ledger would need a consumption to pay for.
      a.f.core.db.prepare('UPDATE records SET properties=?,version=version+1 WHERE account=? AND id=?').run(JSON.stringify({lifecycle_stage:'changed',owner:'person-grant-stale-274'}),A,'rec-EXAMPLE-42');
      expected=a.f.core.prepare(a.r).change_hash;
      countPass();
    });
    const out=call(a.f,a.r),requestKey=a.f.core.db.prepare('SELECT request_key FROM contexts WHERE token=?').get(a.token).request_key;
    assert.equal(passes,2,'the grant unit did not run again on a second pass after the person approval was found; passes='+passes);
    assert.equal(out.ok,true,'stale approval blocked the live grant: '+JSON.stringify(out));
    assert.equal(out.result?.changed,1,'the live grant did not execute exactly once: '+JSON.stringify(out));
    assert.equal(a.f.count(),1,'stale approval or grant executed the wrong number of writes');
    const outcome=a.f.core.db.prepare('SELECT change_hash FROM outcomes WHERE request_key=?').get(requestKey);
    assert.equal(outcome?.change_hash,expected,'the outcome recorded the pre-edit change hash '+outcome?.change_hash+' instead of the post-edit '+expected);
    assert.equal(a.f.pending.grants.get(grantId).charged,1,'the live grant was not charged exactly once');
    assert.equal(out.grant?.id,grantId,'the live grant was excluded: '+JSON.stringify(out));
    assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM outcomes WHERE request_key=?').get(requestKey).n,1,'the live grant did not leave exactly one outcome');
    assert.equal(a.f.pending.get(a.recordId).status,'superseded','the original approval is not closed as superseded when the grant consumes the request key (S68(6))');
  });
  add('The refusal after a lapsed approval has a message',async()=>{
    // Sent over the HTTP mapping, because the mapping puts the link in the message (S59).
    const f=setup(),r={...req(f,'expired-message-275'),operation:'http:PATCH:/records'},id=ask(f,r);
    decide(f,id,'approve');
    const claims=JSON.parse(f.pending.get(id).claims);
    f.time(claims.exp+1);
    const sent=await browser(f).send('PATCH','/records',JSON.stringify(r.args)),approval=JSON.parse(sent.body).approval;
    assert.equal(approval?.error,'approval_required','the request after the approval lapsed was answered '+approval?.error);
    assert.equal(sent.status,403,'the refusal has status '+sent.status);
    assert.equal(typeof approval.message,'string','the refusal has no message');
    assert(approval.message.length>0,'the message of the refusal is empty');
    assert.equal(typeof approval.approval_url,'string','the refusal has no approval link');
    assert.notEqual(approval.approval_url.split('/').at(-1),id,'the refusal gives the link of the lapsed approval');
    assert(approval.message.includes(approval.approval_url),'the message does not contain the approval link: '+approval.message);
    assert.equal(f.count(),0,'the lapsed approval executed a write');
  });
  add('Ended covered denial reopens at cap in the same context',()=>{
    const f=setup({preconditions:true,pendingCap:1,pendingLifetime:7200,approverNotification:true}),r=req(f,'covered-at-cap-276'),id=ask(f,r);
    const approval=decide(f,id,'deny');
    const decision=approval.token,lockedUntil=f.pending.get(approval.recordId).locked_until;
    f.time(lockedUntil+1);
    assert.equal(f.pending.contextOf(decision).status,'denied','the denial lock fixture is not denied');
    const out=call(f,r);
    assert.equal(out.approval?.error,'approval_required','ended denial at cap returned '+out.approval?.error);
    assert.equal(out.approval.approval_url.split('/').at(-1),decision,'ended denial created another context at cap');
    const contexts=f.core.db.prepare('SELECT * FROM contexts').all();
    assert.equal(contexts.length,1,'the context count changed at cap');
    assert.equal(contexts[0].status,'open','the existing context did not reopen');
    assert.equal(out.approval.pending_expires,contexts[0].expires,'the new pending record does not use the existing context expiry');
    assert.equal(f.core.db.prepare('SELECT count(*) n FROM pending WHERE context=?').get(decision).n,2,'the same context does not retain denial and new pending rows');
    assert.equal(f.count(),0,'ended denial at cap executed a write');
  });
  add('A cancellation raised at consumption does not name the approver in its audit',()=>{
    const a=approved(false,'cancel-audit-277');
    a.f.sor.inject('before-consume',()=>{
      const declined=a.f.core.handle(answered(a.r,'decline'));
      assert.equal(declined.approval?.error,'approval_cancelled','the decline that landed at consumption did not cancel the approval');
      assert.equal(a.f.pending.get(a.recordId).status,'cancelled','the decline that landed at consumption did not close the record');
    });
    const out=call(a.f,a.r);
    assert.equal(out.approval?.error,'approval_cancelled','the request with no response was answered '+(out.approval?.error??'success')+' instead of the running decline lock');
    const audit=a.f.core.records().filter(x=>x.record_phase==='refusal').at(-1);
    for(const member of ['approver_id','approver_type'])assert(!Object.hasOwn(audit.action_detail,member),'the approval_cancelled refusal audit leaked '+member+': '+JSON.stringify(audit.action_detail));
  });
  add('A not-covered approval voided by a setting change is closed with that reason',async()=>{
    const a=approved(false,'settings-reason-278');
    a.f.core.admin(a.f.options.adminCredential,'settings',{approverModel:'named'});
    // The page before a request replaced the approval, and in a covered context.
    const covered=approved(true,'settings-reason-278');
    covered.f.core.admin(covered.f.options.adminCredential,'settings',{approverModel:'named'});
    for(const [x,link] of [[a,a.recordId],[covered,covered.recordId],[covered,covered.token]]) {
      const before=outcomePage(x.f.pending.outcome(link));
      assert(before.includes('A setting changed after this approval'),'the page of a voided approval does not say that a setting changed: '+before);
      assert.doesNotMatch(before,/can be used until/,'the page of a voided approval says that it can be used: '+before);
    }
    // S50: the same decision posted again returns the first result, and another one is refused.
    const repeated=setup(),rid=ask(repeated,req(repeated,'settings-repeat-278')),b=browser(repeated);await b.login();await b.show(rid);
    const first=await b.decide(rid,'approve');assert.equal(first.status,200);
    repeated.core.admin(repeated.options.adminCredential,'settings',{approverModel:'named'});
    const again=await b.decide(rid,'approve');
    assert.deepEqual([again.status,again.body],[first.status,first.body],'the same decision posted again does not return the first result');
    assert.notEqual((await b.decide(rid,'deny')).status,200,'another decision is accepted');
    const out=call(a.f,a.r);
    assert.equal(out.approval?.error,'approval_required','the repeat after the setting change was answered '+out.approval?.error);
    const rows=a.f.core.db.prepare('SELECT id,status FROM pending ORDER BY rowid').all();
    assert.equal(rows.length,2,'the repeat did not leave the old record and one new pending record');
    assert.equal(a.f.pending.get(a.recordId).status,'superseded','the voided approval was closed as '+a.f.pending.get(a.recordId).status);
    const closed=outcomePage(a.f.pending.outcome(a.recordId));
    assert(closed.includes('A setting changed after this approval'),'the closed record\'s page does not say a setting changed after the approval: '+closed);
    assert.doesNotMatch(closed,ALREADY,'the closed record\'s page says the change was already handled under another approval: '+closed);
    assert(closed.includes('What to do next'),'the closed record\'s page does not tell the person what to do next (S58): '+closed);
  });
  add('The repeat bound sends nothing for an unknown outcome',()=>{
    const a=coveredFixture(true,'grant','repeat-bound-unknown-279'),grantId=a.f.core.db.prepare('SELECT id FROM server_grants').get().id;
    decide(a.f,a.token,'approve');
    a.f.sor.idempotent=true;
    const write=a.f.sor.write.bind(a.f.sor);
    let sends=0;
    a.f.sor.write=(...args)=>{sends++;return write(...args);};
    let passes=0;
    const race=()=>{
      passes++;
      if(passes===1) {
        a.f.core.admin(a.f.options.adminCredential,'settings',{maxLifetime:60});
        a.f.sor.inject('before-consume',race);
      } else {
        a.f.sor.inject('after-write',()=>{throw Error('unknown-279');});
        const b=a.f.core.handle(a.r);
        assert.equal(b.result?.outcome,'unknown','interleaved request B did not record unknown: '+JSON.stringify(b));
        assert.equal(sends,1,'interleaved request B did not execute exactly once');
      }
    };
    a.f.sor.inject('before-consume',race);
    const out=call(a.f,a.r),requestKey=a.f.core.db.prepare('SELECT request_key FROM contexts WHERE token=?').get(a.token).request_key;
    assert.equal(passes,2,'the fixture did not reach person and grant consumption passes');
    assert.equal(out.ok,true,'request A was not answered with the recorded outcome: '+JSON.stringify(out));
    assert.equal(out.result?.recorded_outcome?.outcome,'unknown','request A returned '+JSON.stringify(out)+' instead of B\'s recorded unknown outcome');
    assert.equal(out.result.recorded_outcome.sent_now,false,'the bound answer says something was sent now');
    assert.equal(sends,1,'request A sent the write again at the bound; the system of record received '+sends+' sends');
    assert.equal(a.f.count(),1,'the race executed '+a.f.count()+' writes');
    assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM outcomes WHERE request_key=?').get(requestKey).n,1,'the race created another outcomes row for the request key');
    assert.equal(a.f.pending.grants.get(grantId).charged,1,'the race charged '+a.f.pending.grants.get(grantId).charged+' times');
  });
  add('Server-issued consumption rechecks the account approver types',async()=>{
    // S13: inside the consumption transaction the server must check again that the
    // account still allows this approver type (step 9). `operationTypes` configured for
    // another operation leaves `approverTypes` out of the effect record (S85), so the
    // setting change voids no approval and retires no grant: only the step 9 re-check
    // inside the transaction can catch it. The correct answer is the one the same request
    // gets when it arrives after the change, found here by sending the identical request
    // in a fresh fixture with the change already in force.
    // The two fixtures of a case must hash the same state: they share the S61 key
    // and start at the same clock, so the answers can be compared member for
    // member, change_hash included — except the members that follow the fresh
    // answer's own new pending record, which no two fixtures can share (below).
    const build=kind=>{
      const f=setup({operationTypes:{[CREATE]:['person']},approverTypes:['person','grant'],stateKey:vectors.state_manifest_hmac_key,...(kind.startsWith('covered')?{preconditions:true}:{})});
      const r=req(f,'approver-type-recheck-280-'+kind);
      if(kind.endsWith('grant'))decide(f,ask(f,req(f,'approver-type-recheck-280-'+kind+'-seed')),'grant');
      const recordId=kind.endsWith('grant')?undefined:decide(f,ask(f,r),'approve').recordId;
      return {f,r,recordId};
    };
    // Core.COMPLETES_APPROVER_TYPES_IN_FLIGHT: true where the server completes a request in
    // flight under the approver types it was verified with (S13). It then runs two cases.
    const completes=Core.COMPLETES_APPROVER_TYPES_IN_FLIGHT===true;
    await collect((completes?['covered','covered-grant']:['uncovered','covered','grant','covered-grant','covered-person-grant-types']).map(kind=>[kind,()=>{
      // The covered-grant case runs the step 9 re-check on a grant a covered request
      // matched; the covered-person-grant-types case leaves `grant` allowed while `person`
      // no longer is, so the person approval is refused while the account still has a
      // server-issued type.
      const types=kind==='covered-person-grant-types'?['grant']:['policy'];
      const a=build(kind);
      a.f.sor.inject('before-consume',()=>a.f.core.admin(a.f.options.adminCredential,'settings',{approverTypes:types}));
      const out=call(a.f,a.r);
      const g=build(kind);
      g.f.core.admin(g.f.options.adminCredential,'settings',{approverTypes:types});
      const reads=g.f.sor.reads();
      const fresh=call(g.f,a.r);
      // S66: a server that completes a request in flight under the settings it was verified
      // with completes a covered request already matched to a grant.
      if(completes&&kind==='covered-grant') {
        assert.equal(out.ok,true,kind+': the request already matched to a grant completes, but was answered '+out.approval?.error);
        assert.equal(a.f.count(),1,kind+': the request writes once');
        for(const from of ["pending WHERE status='consumed'",'used','outcomes'])assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM '+from).get().n,1,kind+': one approval is consumed and one outcome recorded: '+from);
        assert.equal(a.f.pending.grants.get(a.f.core.db.prepare('SELECT id FROM server_grants').get().id).charged,1,kind+': the grant is charged once');
        assert.equal(fresh.approval?.error,'approver_not_authorized',kind+': the request sent after the change is refused');
        assert(!Object.hasOwn(fresh.approval,'change_hash'),kind+': the answer after the change carries no change_hash');
        assert.equal(g.f.sor.reads(),reads,kind+': the request sent after the change reads no record state');
        return;
      }
      assert.equal(out.ok,false,kind+': the request executed although the account no longer allows its approver type: '+JSON.stringify(out));
      assert.equal(a.f.count(),0,kind+': the raced request executed a write');
      assert.equal(a.f.core.db.prepare("SELECT count(*) n FROM pending WHERE status='consumed'").get().n,0,kind+': the raced request consumed an approval');
      assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM used').get().n,0,kind+': the raced request consumed an approval identifier');
      assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM outcomes').get().n,0,kind+': the raced request recorded an outcome');
      if(kind.endsWith('grant'))assert.equal(a.f.pending.grants.get(a.f.core.db.prepare('SELECT id FROM server_grants').get().id).charged,0,kind+': the raced request charged the grant');
      // S85 (last sentences): where the account no longer allows the approver type of a
      // stored approval, the record is treated as no approval from the next request on,
      // so the fresh answer of several cases is the ordinary approval_required of a new
      // pending record. No two fixtures can share that record: approval_url carries its
      // random token and pending_expires its window, and any identifier or time value
      // derived from the new record differs with them (poll_interval is a setting, so it
      // stays comparable). Compare approval_url for presence and shape and pending_expires
      // for presence, and every other member strictly — error, change_hash, audience,
      // operation, approver_types, grant_status, request_key — the fixtures sharing the S61
      // key and the clock. No member is exempt from being compared.
      for(const m of new Set([...Object.keys(out.approval),...Object.keys(fresh.approval)])) {
        const inRaced=Object.hasOwn(out.approval,m),inFresh=Object.hasOwn(fresh.approval,m);
        assert.equal(inRaced,inFresh,kind+': the raced and fresh answers disagree on the presence of '+m);
        if(!inFresh)continue;
        if(m==='approval_url') {
          for(const [whose,answer] of [['raced',out.approval],['fresh',fresh.approval]])
            assert.match(answer[m],/\/approve\/[A-Za-z0-9_-]{1,64}$/,kind+': the '+whose+' approval_url is not an approval page link: '+answer[m]);
          continue;
        }
        if(m==='pending_expires')continue;
        assert.deepEqual(out.approval[m],fresh.approval[m],kind+': the raced answer differed from the identical request after the change on '+m+': raced='+JSON.stringify(out.approval[m])+' fresh='+JSON.stringify(fresh.approval[m]));
      }
      // The error of each case. S66: the covered cases whose account then allows only
      // `policy` have no server-issued type left, so both answers are its refusal, with no
      // change_hash and no read of record state. In the other cases the stored approval or
      // grant is no approval (S85) and the request asks for one.
      const refusedByS66=kind==='covered'||kind==='covered-grant',expected=refusedByS66?'approver_not_authorized':'approval_required';
      assert.equal(fresh.approval?.error,expected,kind+': the request sent after the change is answered '+expected);
      assert.equal(out.approval?.error,expected,kind+': the request in flight is answered '+expected);
      if(refusedByS66) {
        assert(!Object.hasOwn(fresh.approval,'change_hash'),kind+': the answer after the change carries no change_hash');
        assert(!Object.hasOwn(out.approval,'change_hash'),kind+': the answer in flight carries no change_hash');
        assert.equal(g.f.sor.reads(),reads,kind+': the request sent after the change reads no record state');
      }
      // S66: the person's approval is closed when the condition begins to hold, also for a
      // request in flight, so allowing `person` again does not revive it (S84).
      if(kind==='covered') {
        assert.equal(a.f.pending.get(a.recordId).status,'superseded',kind+': the approval is closed as superseded when the account allows only policy');
        a.f.core.admin(a.f.options.adminCredential,'settings',{approverTypes:['person','grant']});
        const again=call(a.f,a.r);
        assert.equal(again.approval?.error,'approval_required',kind+': with person allowed again the request asks for a new approval, but was answered '+(again.approval?.error??'a result'));
        assert.equal(a.f.count(),0,kind+': the closed approval writes nothing');
      }
    }]));
    // The sandbox's own: the consumption transaction itself refuses, so the answer is the same
    // at the bound on handling a request again (S13, S66). Another setting, which stops the
    // person's approval and is changed back for the covered case, makes the request be handled
    // again first; in the covered-grant case the second pass is under the grant.
    if(!completes)await collect(['covered','covered-grant'].map(kind=>[kind+', at the repeat bound',()=>{
      const {f,r}=build('covered'),set=data=>f.core.admin(f.options.adminCredential,'settings',data);let passes=0;
      if(kind==='covered-grant')decide(f,ask(f,req(f,'approver-type-recheck-280-bound-seed')),'grant');
      const race=()=>{
        if(++passes===1) {
          set({maxLifetime:60});f.sor.inject('before-consume',race);
          if(kind==='covered')f.sor.inject('before-get',()=>set({maxLifetime:300}));
        } else set({approverTypes:['policy']});
      };
      f.sor.inject('before-consume',race);
      const out=call(f,r);
      assert.equal(passes,2,'fixture: the request did not reach consumption twice');
      assert.equal(out.approval?.error,'approver_not_authorized','the request at the bound was answered '+(out.approval?.error??'a result'));
      assert(!Object.hasOwn(out.approval,'change_hash'),'the answer carries no change_hash');
      assert.equal(f.count(),0,'nothing is written');
      for(const from of ['used','outcomes',"pending WHERE status IN ('pending','approved')"])assert.equal(f.core.db.prepare('SELECT count(*) n FROM '+from).get().n,0,'no row in '+from);
      if(kind==='covered-grant')assert.equal(f.pending.grants.get(f.core.db.prepare('SELECT id FROM server_grants').get().id).charged,0,'the grant is not charged');
    }]));
  });
  add('Tightening the pending lifetime does not shorten a decline lock below the approval\'s expiry',()=>{
    // S30: an approved record's window runs to the later of the end of its pending
    // lifetime, as any tightening has shortened it, and the approval's own expiry; the
    // decline lock lasts until the sooner of one hour and that window's end; and the
    // cancelled record counts toward the cap of S27 until the record's time ends.
    const f=setup({pendingLifetime:600,maxLifetime:600,pendingCap:1}),created=f.now(),r=req(f,'tightened-lock-281'),id=ask(f,r);
    f.time(created+10);decide(f,id,'approve');
    const claims=JSON.parse(f.pending.get(id).claims);
    assert.equal(claims.exp,created+600,'fixture: the approval must expire at its own expiry');
    f.time(created+20);
    assert.equal(call(f,answered(r,'decline')).approval?.error,'approval_cancelled','the decline did not cancel the approval');
    f.time(created+30);
    f.core.admin(f.options.adminCredential,'settings',{pendingLifetime:30});
    let row=f.pending.get(id);
    assert(row.expires>=claims.exp,'tightening lowered the cancelled record\'s window to '+row.expires+', below the approval\'s expiry '+claims.exp);
    assert(row.locked_until>=claims.exp,'tightening lowered the decline lock to '+row.locked_until+', below the approval\'s expiry '+claims.exp);
    f.time(created+61);
    const out=call(f,r);
    assert.equal(out.approval?.error,'approval_cancelled','the same request inside the window was answered '+(out.approval?.error??'success')+' instead of the running decline lock');
    row=f.pending.get(id);
    assert.equal(out.approval.retry_after,row.locked_until-f.now(),'retry_after is not the lock\'s remaining time');
    assert.equal(f.core.db.prepare('SELECT count(*) n FROM pending').get().n,1,'the locked answer opened another pending record');
    assert.equal(row.status,'cancelled','the cancelled record changed status');
    const other=call(f,req(f,'tightened-lock-281-other'));
    assert.equal(other.approval?.error,'approval_limit_reached','the cancelled record no longer counted at the cap: '+other.approval?.error);
    assert.deepEqual({open:other.approval.open,limit:other.approval.limit},{open:1,limit:1},'the cap did not count exactly the cancelled record');
    assert.equal(f.core.db.prepare('SELECT count(*) n FROM pending').get().n,1,'the capped request created a record');
    assert.equal(f.count(),0,'a locked or capped request executed a write');
    // the fixture above has the approval's own expiry equal to
    // its pending expiry, so it cannot tell a server that skips every cancelled record in
    // tightenLifetime from one that keeps a declined person's approval to its expiry.
    // Here the approval expires at 310 while the record's pending window runs to 3600:
    // the decline keeps the record to 3600, and tightening to 60 at +30 must bring the
    // window and the lock down to the approval's expiry at 310 — not past it, to the
    // tightened pending end at 90, and not left at 3600.
    const h=setup({pendingLifetime:3600,maxLifetime:300}),made=h.now(),q=req(h,'tightened-lock-281-window'),qid=ask(h,q);
    h.time(made+10);decide(h,qid,'approve');
    const windowClaims=JSON.parse(h.pending.get(qid).claims);
    assert.equal(windowClaims.exp,made+310,'fixture: the approval must expire at its own expiry of 310');
    h.time(made+20);
    assert.equal(call(h,answered(q,'decline')).approval?.error,'approval_cancelled','the decline did not cancel the approval');
    let windowRow=h.pending.get(qid);
    assert.equal(windowRow.expires,made+3600,'fixture: the declined record\'s window must still run to the pending expiry');
    assert.equal(windowRow.locked_until,made+3600,'fixture: the decline lock must still run to the pending expiry');
    h.time(made+25);
    const deniedId=ask(h,req(h,'tightened-lock-281-denied'));
    decide(h,deniedId,'deny');
    assert.equal(h.pending.get(deniedId).expires,made+3625,'fixture: the denied record must still run to the pending expiry');
    h.time(made+30);
    h.core.admin(h.options.adminCredential,'settings',{pendingLifetime:60});
    windowRow=h.pending.get(qid);
    assert.equal(windowRow.expires,windowClaims.exp,'tightening lowered the declined approval\'s window to '+windowRow.expires+' instead of the approval\'s expiry '+windowClaims.exp);
    assert.equal(windowRow.locked_until,windowClaims.exp,'tightening lowered the decline lock to '+windowRow.locked_until+' instead of the approval\'s expiry '+windowClaims.exp);
    // a record a person denied is not a declined person's
    // approval. It tightens with everything else, to the lifetime now in force.
    assert.equal(h.pending.get(deniedId).expires,made+90,'tightening left the denied record at its pending expiry instead of the tightened lifetime');
    h.time(made+61);
    const windowAgain=call(h,q);
    assert.equal(windowAgain.approval?.error,'approval_cancelled','the same request inside the window was answered '+(windowAgain.approval?.error??'success')+' instead of the running decline lock');
    assert.equal(windowAgain.approval.retry_after,windowClaims.exp-h.now(),'retry_after is not the lock\'s remaining time to the approval\'s expiry');
    assert.equal(h.count(),0,'a locked or tightened request executed a write');
  });
  add('A request in flight completes under the settings it was verified with',async()=>{
    // S13, S84: a request is verified under the settings version in force when its
    // verification began, and it completes under that version; a setting changed after
    // that takes effect for the next request, the one whose verification begins after
    // the change (S84). This reference server applies in flight the settings its
    // consumption transaction re-derives — the time checks, the S85 configuration,
    // issuer registration and the approver types (tests 232 to 234, 266, 280) — and it
    // does not apply in flight the settings only verification computes: `audience`
    // (Section 6 step 6), the S61 state key and the S29 selection limit, none of them
    // bound by the S85 effect record. Changed at before-consume, after verification,
    // each leaves the request to complete exactly as the same request does in a
    // fixture where no setting changes — one write (the selected records once, for a
    // query), one outcomes row, the approval or the grant spent once, the same answer
    // member for member — while the next request, a new change, is answered under the
    // new settings: approval_required for `audience` and the state key,
    // selection_limit for the limit. One case names the exception a grant makes: a
    // covered grant's terms do not depend on the state key, so after a rotation the
    // answer of the new settings is still the grant's, and the change hash the next
    // request is consumed under is the rotated key's.
    const KEY=vectors.state_manifest_hmac_key;
    const CHANGES={
      audience:{audience:'https://mcp.crm.example/other-audience'},
      stateKey:{stateKey:'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210'},
      selectionLimit:{selectionLimit:1},
    };
    const V=vectors.change_hash_vectors;
    const queryArgs=()=>structuredClone(V[12].request_arguments);
    const comparable=answer=>{const out={...answer};if(typeof out.approval_url==='string')out.approval_url=out.approval_url.split('/').slice(0,-1).join('/')+'/{token}';if(out.grant)out.grant={...out.grant,id:'{grant}'};return out;};
    const seedRecords=f=>{f.core.db.prepare('DELETE FROM records WHERE account=?').run(A);for(const id of ['11','12','13'])f.sor.seed(A,'rec-EXAMPLE-'+id,{lifecycle_stage:'lead'});};
    const grantConfigFor=(f,operation)=>f.core.admin(f.options.adminCredential,'settings',{grantConfig:{...f.core.settings().grantConfig,[A]:{...f.core.settings().grantConfig?.[A],[operation]:{maxRecords:10,maxSeconds:1000,anyRecord:true}}}});
    const build=spec=>{
      const f=setup({stateKey:KEY,...(spec.covered?{preconditions:true}:{})});
      const r=spec.query?f.req(queryArgs(),{operation:QUERY}):req(f,'completes-under-'+spec.setting+'-'+spec.kind+(spec.covered?'-covered':''));
      if(spec.query)seedRecords(f);
      if(spec.kind==='grant') {
        if(spec.query)grantConfigFor(f,QUERY);
        decide(f,ask(f,spec.query?f.req(queryArgs(),{operation:QUERY}):req(f,'completes-under-'+spec.setting+'-'+spec.kind+'-seed')),'grant');
      } else decide(f,ask(f,r),'approve');
      return {f,r};
    };
    const CASES=[
      ['audience person on an operation that is not covered',{setting:'audience',kind:'person',covered:false}],
      ['audience person on a covered operation',{setting:'audience',kind:'person',covered:true}],
      ['audience grant on an operation that is not covered',{setting:'audience',kind:'grant',covered:false}],
      ['audience grant on a covered operation',{setting:'audience',kind:'grant',covered:true}],
      ['stateKey person on a covered operation',{setting:'stateKey',kind:'person',covered:true}],
      ['stateKey grant on a covered operation',{setting:'stateKey',kind:'grant',covered:true}],
      ['selectionLimit person on a covered query',{setting:'selectionLimit',kind:'person',covered:true,query:true}],
      ['selectionLimit grant on a covered query',{setting:'selectionLimit',kind:'grant',covered:true,query:true}],
    ];
    await collect(CASES.map(([label,spec])=>[label,()=>{
      const change=f=>f.core.admin(f.options.adminCredential,'settings',CHANGES[spec.setting]);
      const a=build(spec);
      a.f.sor.inject('before-consume',()=>change(a.f));
      const out=call(a.f,a.r),writes=spec.query?3:1;
      assert.equal(out.ok,true,label+': the request in flight was answered '+(out.approval?.error??'success')+' instead of completing under the settings it was verified with: '+JSON.stringify(out));
      assert.equal(a.f.count(),writes,label+': the request in flight made '+a.f.count()+' writes where the same change makes '+writes);
      assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM outcomes').get().n,1,label+': the request in flight left more than one outcomes row');
      assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM used').get().n,1,label+': the request in flight consumed the approval identifier more than once');
      assert.equal(a.f.core.db.prepare("SELECT count(*) n FROM pending WHERE status='consumed'").get().n,1,label+': the request in flight consumed the approval more than once');
      if(spec.kind==='grant') {
        const charged=a.f.pending.grants.get(a.f.core.db.prepare('SELECT id FROM server_grants').get().id).charged;
        assert.equal(charged,writes,label+': the request in flight charged the grant '+charged+' times instead of once');
      }
      const g=build(spec),plain=call(g.f,a.r);
      assert.equal(plain.ok,true,label+': fixture: the same request did not complete with no setting changed: '+JSON.stringify(plain));
      assert.deepEqual(comparable(out),comparable(plain),label+': the answer differed from the same request with no setting changed: in-flight='+JSON.stringify(out)+' no-change='+JSON.stringify(plain));
      assert.equal(a.f.core.db.prepare('SELECT change_hash FROM outcomes').get().change_hash,g.f.core.db.prepare('SELECT change_hash FROM outcomes').get().change_hash,label+': the consumption recorded a change hash other than the one its verification computed');
      // The next request is a new change, so no recorded outcome answers it, and its
      // verification begins after the change, so it is answered under the new settings.
      const next=spec.query
        ?a.f.req({...queryArgs(),set:{owner:'user-EXAMPLE-next'}},{operation:QUERY})
        :req(a.f,'completes-under-'+spec.setting+'-'+spec.kind+'-next'+(spec.covered?'-covered':''));
      if(spec.setting==='stateKey'&&spec.kind==='grant') {
        const nextHash=a.f.core.prepare(next).change_hash,again=call(a.f,next);
        assert.equal(again.ok,true,label+': the next request did not run under the grant, which the new settings still answer: '+JSON.stringify(again));
        const charged=a.f.pending.grants.get(a.f.core.db.prepare('SELECT id FROM server_grants').get().id).charged;
        assert.equal(charged,writes+1,label+': the next request did not charge the grant exactly once');
        assert.equal(a.f.core.db.prepare('SELECT change_hash FROM outcomes ORDER BY rowid DESC LIMIT 1').get().change_hash,nextHash,label+': the next request was not consumed under the change hash the rotated key computes');
        return;
      }
      const expected=spec.setting==='selectionLimit'?'selection_limit':'approval_required',again=call(a.f,next);
      assert.equal(again.ok,false,label+': the next request completed instead of being refused '+expected+': '+JSON.stringify(again));
      assert.equal(again.approval?.error,expected,label+': the next request was answered '+(again.approval?.error??'success')+' instead of the new settings\' '+expected);
      assert.equal(a.f.count(),writes,label+': the next request executed a write');
      assert.equal(a.f.core.db.prepare('SELECT count(*) n FROM outcomes').get().n,1,label+': the next request recorded an outcome');
    }]));
  });
  add('A covered operation whose account allows no server-issued approver type refuses every request',async()=>{
    // S66: where the account allows no approver type the server-issued profile can issue
    // for a covered operation, every request for it is refused `approver_not_authorized`
    // — the account's list must hold a server-issued type, so `policy` alone does not
    // satisfy the requirement. The refusal comes before any
    // read of record state and before any context answer, so it is the same answer in
    // every record state, for a reader and a non-reader, with `decline` and `cancel` too,
    // and it carries no `change_hash`: neither approval presence nor record state leaks
    // (S60(c), S63, S68(1)).
    const answers=new Map();
    const STATES={
      'no context':()=>{},
      'a pending record':(f,r)=>{ask(f,r);},
      'an approved record':(f,r)=>{decide(f,ask(f,r),'approve');},
      'an approved record after another path edited the record':(f,r)=>{
        decide(f,ask(f,r),'approve');
        f.core.db.prepare('UPDATE records SET properties=?,version=version+1 WHERE account=? AND id=?').run(JSON.stringify({lifecycle_stage:'changed',owner:'edited-283'}),A,'rec-EXAMPLE-42');
      },
    };
    await collect(Object.entries(STATES).flatMap(([state,make])=>[true,false].map(reader=>[state+', '+(reader?'reader':'non-reader'),()=>{
      const f=setup({preconditions:true,operationTypes:{[CREATE]:['person']},approverTypes:['person','grant']});
      const r=req(f,'no-server-issued-type-283');
      if(!reader)f.sor.permission(A,P,r.operation,false,true);
      make(f,r);
      f.core.admin(f.options.adminCredential,'settings',{approverTypes:['policy']});
      for(const action of [undefined,'decline','cancel']) {
        const reads=f.sor.reads(),out=call(f,answered(r,action));
        assert.equal(out.approval?.error,'approver_not_authorized',state+' with '+String(action)+' was answered '+out.approval?.error+' instead of the S66 refusal');
        assert(!Object.hasOwn(out.approval,'change_hash'),state+' with '+String(action)+' carried a change_hash');
        assert.deepEqual(Object.keys(out.approval).filter(member=>member!=='message').sort(),['error','request_key'],state+' with '+String(action)+' members were '+JSON.stringify(Object.keys(out.approval)));
        assert.equal(f.sor.reads(),reads,state+' with '+String(action)+' read record state: '+f.sor.reads()+' reads from '+reads);
        assert.equal(f.count(),0,state+' with '+String(action)+' executed a write');
        answers.set(state+' | '+(reader?'reader':'non-reader')+' | '+String(action),out.approval);
      }
    }])));
    const first=answers.values().next().value;
    for(const [key,answer] of answers)assert.deepEqual(answer,first,'the S66 answer differed for '+key+': '+JSON.stringify(answer)+' instead of '+JSON.stringify(first));
  });
  add('A stored approval of a type the account no longer allows is no approval',async()=>{
    // S85, new last sentences: where the account stops allowing the approver type of an
    // approval the server keeps a record of, the record is treated as no approval from
    // the next request on, and allowing the type again does not revive it (S84). The
    // `operationTypes` fixture names another operation only, so `approverTypes` is not
    // part of the effect record and the change voids nothing by effect hash: only this
    // rule can catch it. S67: an approved record that S85
    // voids is closed as superseded, never as stale, when the next request creates the
    // new pending record in its context, and the closed record's page says that a
    // setting changed after the approval. The answer is `approval_required` in every
    // record state, for a reader and a non-reader alike: S66 does not apply, for the
    // account still allows a server-issued type, and step 9 has no approval to check,
    // for the voided record is no approval. A decline is different (the decision
    // table's S85 row with Q19): it cancels the record and its context and locks, and
    // the covered non-reader's answer equals the decline answer on a pending record
    // of the same context.
    const NARROW=['grant'],WIDE=['person','grant'];
    const STATES={
      'the approved record unchanged':()=>{},
      'the record edited by another path':f=>{
        f.core.db.prepare('UPDATE records SET properties=?,version=version+1 WHERE account=? AND id=?').run(JSON.stringify({lifecycle_stage:'changed',owner:'type-voided-284'}),A,'rec-EXAMPLE-42');
      },
      'the approval past its own expiry':f=>f.time(f.now()+301),
    };
    const answers=new Map();
    const run=(covered,reader,state,make)=>{
      const f=setup({operationTypes:{[CREATE]:['person']},approverTypes:[...WIDE],...(covered?{preconditions:true}:{})});
      const r=req(f,'type-voided-284');
      if(!reader)f.sor.permission(A,P,r.operation,false,true);
      const approval=decide(f,ask(f,r),'approve');
      f.core.admin(f.options.adminCredential,'settings',{approverTypes:[...NARROW]});
      make(f);
      const before=f.count(),out=call(f,r);
      assert.equal(out.approval?.error,'approval_required','the next request was answered '+(out.approval?.error??'success')+' instead of approval_required: a record of a disallowed approver type is no approval');
      assert.equal(f.count(),before,'the next request executed a write');
      const row=f.pending.get(approval.recordId);
      assert.equal(row.status,'superseded','the voided approval was closed as '+row.status+' instead of superseded');
      assert.equal(row.display.superseded_reason,'settings_changed','the voided approval was closed without the settings-changed reason');
      const closed=outcomePage(f.pending.outcome(approval.recordId));
      assert(closed.includes('A setting changed after this approval'),'the closed record\'s page does not say a setting changed after the approval: '+closed);
      assert.doesNotMatch(closed,ALREADY,'the closed record\'s page says the change was already handled under another approval: '+closed);
      assert.equal(f.core.db.prepare("SELECT count(*) n FROM pending WHERE status='consumed'").get().n,0,'the next request consumed the approval');
      assert.equal(f.core.db.prepare('SELECT count(*) n FROM outcomes').get().n,0,'the next request recorded an outcome');
      assert.equal(f.core.db.prepare('SELECT count(*) n FROM used').get().n,0,'the next request consumed an approval identifier');
      if(covered) {
        assert.equal(out.approval.approval_url.split('/').at(-1),approval.token,'the answer does not use the same context');
        assert.equal(f.pending.contextOf(approval.token).status,'open','the context is not open');
        assert.equal(f.core.db.prepare("SELECT count(*) n FROM pending WHERE context=? AND status='pending'").get(approval.token).n,1,'the answer left no new pending record in the same context');
        if(!reader) {
          assert(!Object.hasOwn(out.approval,'change_hash'),'the non-reader answer leaked change_hash');
          assert(!Object.hasOwn(out.approval,'change'),'the non-reader answer leaked the change');
        }
      } else assert.equal(f.core.db.prepare("SELECT count(*) n FROM pending WHERE status='pending'").get().n,1,'the answer left no new pending record');
      // Allowing the type again does not revive the approval (S85 with S84).
      f.core.admin(f.options.adminCredential,'settings',{approverTypes:[...WIDE]});
      const revived=call(f,r);
      assert.equal(revived.approval?.error,'approval_required','re-allowing the type made the old approval usable: the request was answered '+(revived.approval?.error??'success'));
      assert.equal(f.count(),before,'the request after re-allowing executed a write');
      assert.equal(f.pending.get(approval.recordId).status,'superseded','re-allowing the type revived the closed record');
      assert.equal(f.core.db.prepare("SELECT count(*) n FROM pending WHERE status='consumed'").get().n,0,'the request after re-allowing consumed the approval');
      assert.equal(f.core.db.prepare('SELECT count(*) n FROM outcomes').get().n,0,'the request after re-allowing recorded an outcome');
      assert.equal(f.core.db.prepare('SELECT count(*) n FROM used').get().n,0,'the request after re-allowing consumed an approval identifier');
      return out.approval;
    };
    // The decision table's row "Approved, voided by an S85 setting change, or of an
    // approver type the account no longer allows": a decline cancels and locks —
    // CAN-C(decline,false,r>0) — for Q19 keeps the record in the requirement ("S85's
    // \"as no approval\" governs matching and does not take the record out of this
    // requirement"), so the answer shows neither that an approval was given nor that a
    // setting changed: it equals the decline answer on a pending record of the same
    // context, which the covered non-reader's comparison below checks.
    const declineVoided=(reader,approved=true)=>{
      const f=setup({operationTypes:{[CREATE]:['person']},approverTypes:[...WIDE],preconditions:true});
      const r=req(f,'type-voided-284-decline');
      if(!reader)f.sor.permission(A,P,r.operation,false,true);
      const token=ask(f,r);
      const recordId=approved?decide(f,token,'approve').recordId
        :f.core.db.prepare("SELECT id FROM pending WHERE context=? AND status='pending'").get(token).id;
      f.core.admin(f.options.adminCredential,'settings',{approverTypes:[...NARROW]});
      const writes=f.count(),out=call(f,answered(r,'decline'));
      assert.equal(out.approval?.error,'approval_cancelled','the decline was answered '+(out.approval?.error??'success')+' instead of approval_cancelled: a record of a disallowed approver type is still an approved record for a decline');
      assert.equal(out.approval.client_action,'decline','the decline answer carried client_action '+out.approval.client_action+' instead of decline');
      assert.equal(out.approval.approval_stands,false,'the decline answer reported a standing approval of a disallowed type');
      assert(out.approval.retry_after>0,'the decline answered retry_after '+out.approval.retry_after+', cancelling and locking nothing, instead of the lock of the table\'s row');
      assert.deepEqual(Object.keys(out.approval).sort(),['approval_stands','client_action','error','message','request_key','retry_after'],'the covered decline answer members were '+JSON.stringify(out.approval));
      assert.equal(f.count(),writes,'the decline executed a write');
      const row=f.pending.get(recordId);
      assert.equal(row.status,'cancelled','the decline left the record '+row.status+' instead of cancelled');
      assert(row.locked_until>f.now(),'the cancelled record has no running lock');
      const context=f.pending.contextOf(token);
      assert.equal(context.status,'cancelled','the decline left the context '+context.status+' instead of cancelled');
      assert(context.locked_until>f.now(),'the cancelled context has no running lock');
      const next=call(f,r);
      assert.equal(next.approval?.error,'approval_cancelled','the request after the decline was answered '+(next.approval?.error??'success')+' instead of the lock\'s approval_cancelled');
      assert.equal(next.approval.client_action,'decline','the request after the decline carried client_action '+next.approval.client_action+' instead of the stored decline');
      assert.equal(next.approval.approval_stands,false,'the request after the decline reported a standing approval');
      assert(next.approval.retry_after>0,'the request after the decline answered retry_after '+next.approval.retry_after+' without the lock');
      return out.approval;
    };
    // The two fixtures start at the same clock and send the same request, so every
    // member compares strictly apart from the time-dependent retry_after and the
    // message that embeds its duration.
    const normalizeDecline=answer=>{
      const {retry_after,...members}=answer;
      return {...members,retry_after:'locked'};
    };
    // A decline sent at the point before
    // consumption, while a grant-matched request is in flight, must not be lost
    // where the approval's approver type has since become disallowed. The
    // sequence: the account allows person and grant (per-operation types name
    // another operation only, so the change retires nothing by effect hash), a
    // person approves request R, a grant is made that covers the change, the
    // administrator sets the types to grant only, and the agent sends R with no
    // response, so it is matched to the grant. Correct behaviour is what the
    // control gives — the same sequence with a PENDING record in place of the
    // approved one, the decision table's S85 row with Q19 for a decline — and
    // the covered non-reader's decline answer equals the control's member for
    // member.
    const declineInFlight=(reader,approved=true)=>{
      const f=setup({operationTypes:{[CREATE]:['person']},approverTypes:['person','grant'],preconditions:true});
      const r=req(f,'type-voided-284-decline-grant');
      if(!reader)f.sor.permission(A,P,r.operation,false,true);
      const token=ask(f,r);
      const recordId=approved?decide(f,token,'approve').recordId
        :f.core.db.prepare("SELECT id FROM pending WHERE context=? AND status='pending'").get(token).id;
      decide(f,ask(f,req(f,'type-voided-284-decline-grant-seed')),'grant');
      const grantId=f.core.db.prepare('SELECT id FROM server_grants').get().id;
      f.core.admin(f.options.adminCredential,'settings',{approverTypes:['grant']});
      let decline;
      f.sor.inject('before-consume',()=>{decline=f.core.handle(answered(r,'decline'));});
      const writes=f.count(),out=call(f,r);
      assert.equal(decline.approval?.error,'approval_cancelled','the decline in flight was answered '+(decline.approval?.error??'success')+' instead of approval_cancelled: a record of a disallowed approver type is still an approved record for a decline');
      assert.equal(decline.approval.client_action,'decline','the decline answer carried client_action '+decline.approval.client_action+' instead of decline');
      assert.equal(decline.approval.approval_stands,false,'the decline answer reported a standing approval of a disallowed type');
      assert(decline.approval.retry_after>0,'the decline in flight answered retry_after '+decline.approval.retry_after+', cancelling and locking nothing, instead of the lock of the table\'s row');
      assert.deepEqual(Object.keys(decline.approval).sort(),['approval_stands','client_action','error','message','request_key','retry_after'],'the covered decline answer members were '+JSON.stringify(decline.approval));
      const row=f.pending.get(recordId);
      assert.equal(row.status,'cancelled','the decline in flight left the record '+row.status+' instead of cancelled');
      assert(row.locked_until>f.now(),'the cancelled record has no running lock');
      const context=f.pending.contextOf(token);
      assert.equal(context.status,'cancelled','the decline in flight left the context '+context.status+' instead of cancelled');
      assert(context.locked_until>f.now(),'the cancelled context has no running lock');
      assert.equal(out.approval?.error,'approval_cancelled','the grant-matched request in flight was answered '+(out.approval?.error??'success')+' instead of the lock\'s approval_cancelled');
      assert.equal(out.approval.client_action,'decline','the request in flight carried client_action '+out.approval.client_action+' instead of the stored decline');
      assert.equal(out.approval.approval_stands,false,'the request in flight reported a standing approval');
      assert(out.approval.retry_after>0,'the request in flight answered retry_after '+out.approval.retry_after+' without the lock');
      assert.deepEqual(Object.keys(out.approval).sort(),['approval_stands','client_action','error','message','request_key','retry_after'],'the covered raced answer members were '+JSON.stringify(out.approval));
      assert.equal(f.count(),writes,'the request in flight executed a write instead of being refused by the decline\'s lock');
      assert.equal(f.pending.grants.get(grantId).charged,0,'the refused request charged the grant');
      assert.equal(f.core.db.prepare('SELECT count(*) n FROM outcomes').get().n,0,'the refused request recorded an outcome');
      assert.equal(f.core.db.prepare('SELECT count(*) n FROM used').get().n,0,'the refused request consumed an approval identifier');
      const lookup=call(f,answered(r,'decline'));
      assert.deepEqual(out.approval,lookup.approval,'the raced refusal differed from the lock\'s lookup answer: raced='+JSON.stringify(out.approval)+' lookup='+JSON.stringify(lookup.approval));
      return decline.approval;
    };
    await collect([
      ...Object.entries(STATES).flatMap(([state,make])=>[
        ['covered '+state+', reader',()=>{run(true,true,state,make);}],
        ['covered '+state+', non-reader',()=>{answers.set(state,run(true,false,state,make));}],
        ...(state==='the approved record unchanged'?[
          ['uncovered '+state+', reader',()=>{run(false,true,state,()=>{});}],
          ['uncovered '+state+', non-reader',()=>{run(false,false,state,()=>{});}],
        ]:[]),
      ]),
      ['covered record unchanged, reader, decline',()=>{declineVoided(true);}],
      ['covered record unchanged, non-reader, decline equals the decline on a pending record',()=>{
        const voided=declineVoided(false),pending=declineVoided(false,false);
        assert.deepEqual(normalizeDecline(voided),normalizeDecline(pending),'the covered non-reader\'s decline answer on the voided approval differed from the one on a pending record of the same context: voided='+JSON.stringify(voided)+' pending='+JSON.stringify(pending));
      }],
      ['a decline in flight is not lost where the approval\'s type is disallowed and a grant matches',()=>{
        declineInFlight(true);
        declineInFlight(false);
      }],
      ['the control: the same decline in flight on a pending record of the same sequence',()=>{
        declineInFlight(false,false);
      }],
      ['the covered non-reader\'s decline answer in flight equals the control\'s on a pending record',()=>{
        const voided=declineInFlight(false),pending=declineInFlight(false,false);
        assert.deepEqual(normalizeDecline(voided),normalizeDecline(pending),'the covered non-reader\'s decline answer in flight differed from the control\'s on a pending record of the same context: voided='+JSON.stringify(voided)+' pending='+JSON.stringify(pending));
      }],
    ]);
    // S68(2): the non-reader's three answers agree member for member — the three state
    // fixtures send the same request arguments from the same starting clock, so their
    // request_key values are compared strictly — apart from the link's random token
    // (approval_url, compared by presence and shape) and the members the lapsed state's
    // later clock can move (pending_expires, compared by presence): the answer shows
    // neither that an approval existed nor what state the record was in.
    assert.equal(answers.size,3,'fixture: the covered non-reader cases did not all run');
    const normalize=answer=>{
      assert(Object.hasOwn(answer,'approval_url'),'the non-reader answer omitted approval_url');
      assert(Object.hasOwn(answer,'pending_expires'),'the non-reader answer omitted pending_expires');
      const {pending_expires,...members}=answer;
      return {...members,approval_url:answer.approval_url.split('/').slice(0,-1).join('/')+'/{token}',pending_expires:'present'};
    };
    const unchanged=normalize(answers.get('the approved record unchanged'));
    for(const state of ['the record edited by another path','the approval past its own expiry']) {
      const other=normalize(answers.get(state));
      assert.deepEqual(other,unchanged,'the non-reader answer for '+state+' differed from the unchanged one: '+JSON.stringify(other)+' instead of '+JSON.stringify(unchanged));
    }
  });
  add('A grant does not match where grant is not an allowed type; a cancel does not report a standing approval of a disallowed type',async()=>{
    // under S85's new sentences and S30(c). A grant and
    // a person approval of a type the account no longer allows are no approvals: a
    // request is not run under the grant but asked for again, a person record of a
    // disallowed type does not exclude a live grant, and a cancel does not report a
    // standing approval. `operationTypes` names another operation only, so the
    // `approverTypes` change retires nothing by effect hash. For (c), S66 speaks of
    // covered operations and does not apply to this one, and step 9 has no approval to
    // check, for the voided record is no approval: the request with no response is
    // answered approval_required. S30(c): a cancel on an approval that is no approval
    // is answered approval_cancelled with retry_after 0 and approval_stands false, and
    // creates and closes nothing. A decline is not a cancel (the decision table's S85
    // row): CAN-U(decline,false,r>0), the record cancelled with a lock, for Q19 keeps
    // the record in the requirement — S85's "as no approval" governs matching and does
    // not take the record out of it.
    const build=()=>setup({operationTypes:{[CREATE]:['person']},approverTypes:['person','grant']});
    await collect([
      ['a live grant is not used where grant is disallowed',()=>{
        const f=build();
        decide(f,ask(f,req(f,'type-voided-grant-285-seed')),'grant');
        const grantId=f.core.db.prepare('SELECT id FROM server_grants').get().id;
        f.core.admin(f.options.adminCredential,'settings',{approverTypes:['person']});
        const r=req(f,'type-voided-grant-285-next'),before=f.count(),out=call(f,r);
        assert.equal(out.approval?.error,'approval_required','the new request was answered '+(out.approval?.error??'success')+' instead of approval_required: a grant of a disallowed type does not match');
        assert.equal(out.approval.grant_status,'outside','the refusal carries grant_status '+out.approval.grant_status+' instead of outside (S56)');
        assert.equal(f.count(),before,'the new request ran under the disallowed grant');
        assert.equal(f.pending.grants.get(grantId).charged,0,'the new request charged the disallowed grant');
        assert.equal(f.core.db.prepare("SELECT count(*) n FROM pending WHERE status='pending'").get().n,1,'the refusal opened no new pending record');
      }],
      ['a person record of a disallowed type does not block a live grant',()=>{
        const f=build();
        const r=req(f,'type-voided-person-285'),approval=decide(f,ask(f,r),'approve');
        f.core.admin(f.options.adminCredential,'settings',{approverTypes:['grant']});
        decide(f,ask(f,req(f,'type-voided-person-285-seed')),'grant');
        const grantId=f.core.db.prepare('SELECT id FROM server_grants').get().id;
        const before=f.count(),out=call(f,r);
        assert.equal(out.ok,true,'the request was answered '+(out.approval?.error??'success')+' instead of running under the grant: the person record of a disallowed type blocked it');
        assert.equal(f.count(),before+1,'the request did not execute exactly one write under the grant');
        assert.equal(f.pending.grants.get(grantId).charged,1,'the request did not charge the grant exactly once');
        assert.equal(f.pending.get(approval.recordId).status,'superseded','the voided person record was left open');
      }],
      ['policy only: the request with no response',()=>{
        const f=build();
        const r=req(f,'type-voided-policy-285'),approval=decide(f,ask(f,r),'approve');
        f.core.admin(f.options.adminCredential,'settings',{approverTypes:['policy']});
        const before=f.count(),out=call(f,r);
        assert.equal(out.approval?.error,'approval_required','the request was answered '+(out.approval?.error??'success')+' instead of approval_required: S66 speaks of covered operations and the voided record is no approval for step 9 to refuse');
        assert.equal(f.count(),before,'the request executed a write');
        const row=f.pending.get(approval.recordId);
        assert.equal(row.status,'superseded','the voided approval was closed as '+row.status+' instead of superseded');
        assert.equal(row.display.superseded_reason,'settings_changed','the voided approval was closed without the settings-changed reason');
        const closed=outcomePage(f.pending.outcome(approval.recordId));
        assert(closed.includes('A setting changed after this approval'),'the closed record\'s page does not say a setting changed after the approval: '+closed);
        assert.equal(f.core.db.prepare("SELECT count(*) n FROM pending WHERE status='pending'").get().n,1,'the refusal opened no new pending record');
      }],
      ['policy only: a cancel does not report a standing approval',()=>{
        const f=build();
        const r=req(f,'type-voided-policy-285-cancel');
        decide(f,ask(f,r),'approve');
        f.core.admin(f.options.adminCredential,'settings',{approverTypes:['policy']});
        const before=store(f),out=call(f,answered(r,'cancel'));
        assert.equal(out.approval?.error,'approval_cancelled','the cancel was answered '+(out.approval?.error??'success')+' instead of approval_cancelled');
        assert.equal(out.approval.approval_stands,false,'the cancel reported a standing approval of a disallowed type');
        assert.equal(out.approval.retry_after,0,'the cancel locked the change');
        assert(!out.approval.message.includes('still stands'),'the cancel message says the approval still stands: '+out.approval.message);
        assert.equal(store(f),before,'the cancel created, closed or changed an approval record');
        assert.equal(f.count(),0,'the cancel executed a write');
      }],
      ['a decline cancels a record of a disallowed type',()=>{
        const f=build();
        const r=req(f,'type-voided-person-285-decline'),approval=decide(f,ask(f,r),'approve');
        f.core.admin(f.options.adminCredential,'settings',{approverTypes:['grant']});
        const writes=f.count(),out=call(f,answered(r,'decline'));
        assert.equal(out.approval?.error,'approval_cancelled','the decline was answered '+(out.approval?.error??'success')+' instead of approval_cancelled: a record of a disallowed approver type is still an approved record for a decline');
        assert.equal(out.approval.client_action,'decline','the decline answer carried client_action '+out.approval.client_action+' instead of decline');
        assert.equal(out.approval.approval_stands,false,'the decline answer reported a standing approval of a disallowed type');
        assert(out.approval.retry_after>0,'the decline answered retry_after '+out.approval.retry_after+', cancelling and locking nothing, instead of the lock of the table\'s row');
        assert(Object.hasOwn(out.approval,'change_hash'),'the uncovered decline answer omitted change_hash');
        assert.equal(f.count(),writes,'the decline executed a write');
        const row=f.pending.get(approval.recordId);
        assert.equal(row.status,'cancelled','the decline left the record '+row.status+' instead of cancelled');
        assert(row.locked_until>f.now(),'the cancelled record has no running lock');
        const next=call(f,r);
        assert.equal(next.approval?.error,'approval_cancelled','the request after the decline was answered '+(next.approval?.error??'success')+' instead of the lock\'s approval_cancelled');
        assert.equal(next.approval.client_action,'decline','the request after the decline carried client_action '+next.approval.client_action+' instead of the stored decline');
        assert(next.approval.retry_after>0,'the request after the decline answered retry_after '+next.approval.retry_after+' without the lock');
      }],
      ['a decline in flight is not lost where the approval\'s type is disallowed and a grant matches',()=>{
        // The round-eight blocker, on an operation that is not covered: the grant
        // match commits the close of the disallowed approval before the decline
        // arrives, and the decline must not be lost. Correct behaviour is the one
        // the pending-record control and test 272 give: the decline cancels and
        // locks, and the grant-matched request in flight is refused with the
        // lock's answer and no write and no charge.
        const f=build();
        const r=req(f,'type-voided-285-decline-grant'),approval=decide(f,ask(f,r),'approve');
        decide(f,ask(f,req(f,'type-voided-285-decline-grant-seed')),'grant');
        const grantId=f.core.db.prepare('SELECT id FROM server_grants').get().id;
        f.core.admin(f.options.adminCredential,'settings',{approverTypes:['grant']});
        let decline;
        f.sor.inject('before-consume',()=>{decline=f.core.handle(answered(r,'decline'));});
        const writes=f.count(),out=call(f,r);
        assert.equal(decline.approval?.error,'approval_cancelled','the decline in flight was answered '+(decline.approval?.error??'success')+' instead of approval_cancelled: a record of a disallowed approver type is still an approved record for a decline');
        assert.equal(decline.approval.client_action,'decline','the decline answer carried client_action '+decline.approval.client_action+' instead of decline');
        assert.equal(decline.approval.approval_stands,false,'the decline answer reported a standing approval of a disallowed type');
        assert(decline.approval.retry_after>0,'the decline in flight answered retry_after '+decline.approval.retry_after+', cancelling and locking nothing, instead of the lock of the table\'s row');
        assert(Object.hasOwn(decline.approval,'change_hash'),'the uncovered decline answer omitted change_hash');
        const row=f.pending.get(approval.recordId);
        assert.equal(row.status,'cancelled','the decline in flight left the record '+row.status+' instead of cancelled');
        assert(row.locked_until>f.now(),'the cancelled record has no running lock');
        assert.equal(out.approval?.error,'approval_cancelled','the grant-matched request in flight was answered '+(out.approval?.error??'success')+' instead of the lock\'s approval_cancelled');
        assert.equal(out.approval.client_action,'decline','the request in flight carried client_action '+out.approval.client_action+' instead of the stored decline');
        assert.equal(out.approval.approval_stands,false,'the request in flight reported a standing approval');
        assert(out.approval.retry_after>0,'the request in flight answered retry_after '+out.approval.retry_after+' without the lock');
        assert.equal(f.count(),writes,'the request in flight executed a write instead of being refused by the decline\'s lock');
        assert.equal(f.pending.grants.get(grantId).charged,0,'the refused request charged the grant');
        assert.equal(f.core.db.prepare('SELECT count(*) n FROM outcomes').get().n,0,'the refused request recorded an outcome');
        assert.equal(f.core.db.prepare('SELECT count(*) n FROM used').get().n,0,'the refused request consumed an approval identifier');
        const lookup=call(f,answered(r,'decline'));
        assert.deepEqual(out.approval,lookup.approval,'the raced refusal differed from the lock\'s lookup answer: raced='+JSON.stringify(out.approval)+' lookup='+JSON.stringify(lookup.approval));
      }],
    ]);
  });
  add('Tightening the pending lifetime does not break the page of a live approval',()=>{
    // S30: an approved record's window runs to the later of the end of its pending
    // lifetime, as any tightening has shortened it, and the approval's own expiry — the
    // same rule that keeps a declined person's approval (test 281). S50: a request to
    // view a record that is no longer pending shows the recorded outcome, describes the
    // state at the time it is viewed — for an approval, whether it has been used — and
    // shows no decision form and does not present the change as still open.
    // tightenLifetime clips a live uncovered approved record
    // below its own expiry, so its outcome page stops answering while the approval
    // still writes.
    const f=setup({pendingLifetime:600,maxLifetime:600}),created=f.now(),r=req(f,'tightened-live-page-286'),id=ask(f,r);
    f.time(created+10);decide(f,id,'approve');
    const claims=JSON.parse(f.pending.get(id).claims);
    assert.equal(claims.exp,created+600,'fixture: the approval must expire at its own expiry');
    f.time(created+30);
    f.core.admin(f.options.adminCredential,'settings',{pendingLifetime:30});
    const row=f.pending.get(id);
    assert(row.expires>=claims.exp,'tightening lowered the live approval\'s window to '+row.expires+', below the approval\'s expiry '+claims.exp);
    f.time(created+61);
    const outcome=f.pending.outcome(id);
    assert(outcome,'the tightened record no longer answers its outcome page: the link is refused as unknown');
    assert.equal(outcome.kind,'approve','the outcome page shows '+String(outcome.kind)+' instead of the recorded approval');
    assert.equal(outcome.used,false,'the outcome page says a usable approval was already used');
    const page=outcomePage(outcome);
    assert(page.includes('Change approved'),'the outcome page does not show the recorded approval: '+page);
    assert(page.includes('It can be used until'),'the outcome page does not say until when the approval can be used: '+page);
    assert(!/<form/.test(page),'the outcome page shows a decision form: '+page);
    assert(!page.includes('Review change'),'the outcome page presents the change as still open: '+page);
    const before=f.count(),out=call(f,r);
    assert.equal(out.ok,true,'the approval inside its window was answered '+(out.approval?.error??'success')+' instead of running');
    assert.equal(f.count(),before+1,'the approval inside its window did not execute exactly one write');
  });
  return {tests,names};
}
