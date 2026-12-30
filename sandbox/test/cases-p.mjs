// CONFORMANCE.md Draft 0.4 tests 298 to 300, 330, 331, 336 and 337: the distinguishing
// argument on a create and under a grant, two identical requests under a grant, and a
// lapsed approval with the requests and declines around it.
//
// Fixture options these tests use beyond the existing ones:
//   sor.assignIds = true      the system of record assigns the identifier of a record that a
//                             create names no identifier for (test 298).
//   an error with lost:true   thrown from the existing hook 'before-record:<id>': the answer
//                             for that one entry was lost, so its outcome is unknown (299).
//   core.learnOutcome(hash, {outcome:'partial', changed, entries})
//                             also settles the unknown entry of a recorded partial (299).
//   hook 'before-record-creation'
//                             a request found no usable approval and has not yet created a
//                             record, with no transaction open (330). A server that finds and
//                             creates in one atomic step has no such moment and never calls it.
//   Core.DISTINGUISHING_ARGUMENT
//                             the documented name of the argument, where it is not `change_tag`.
import assert from 'node:assert/strict';
import { Worker } from 'node:worker_threads';
import { approvalPage } from '../src/pages.mjs';
import { Core, CREATE, OP, mcpResult } from '../src/core.mjs';
import { readableTime } from '../src/presentation.mjs';
import { ServerIssued } from '../src/server-issued.mjs';
import { Sor } from '../src/sor.mjs';

export function cases({helpers:{setup,req,ask,browser,concurrent},call,A,P,sdk}) {
  const tests=[],names=[],numbers=[];
  const add=(number,name,test)=>{numbers.push(number);names.push(name);tests.push(test);};
  const person={id:'test-person',authenticated:true};
  const RECORD='rec-EXAMPLE-42',SECOND='rec-SECOND-299';
  const answered=(r,action)=>({...r,inputResponses:{approve:{action}}});
  const TAG=Core.DISTINGUISHING_ARGUMENT??'change_tag';
  const tagged=(r,tag)=>{const args=structuredClone(r.args);if(tag===undefined||tag===null)delete args[TAG];else args[TAG]=tag;return {...r,args};};
  const settings=(f,data)=>f.core.admin(f.options.adminCredential,'settings',data);
  const store=f=>JSON.stringify(Object.fromEntries(['pending','contexts','used','grants','server_grants','outcomes'].map(table=>[table,f.core.db.prepare('SELECT * FROM '+table+' ORDER BY rowid').all()])));
  const rows=(f,status)=>f.core.db.prepare('SELECT * FROM pending ORDER BY rowid').all().filter(row=>status===undefined||row.status===status);
  const answerOf=out=>out.approval?.error??(out.ok?'a result: '+JSON.stringify(out.result):JSON.stringify(out));
  const linkOf=out=>out.approval.approval_url.split('/').at(-1);
  const charged=(f,id)=>f.pending.grants.get(id).charged;
  // S36: a text block of the result names the grant the write ran under.
  const namesGrant=(out,id)=>mcpResult(out).content.some(block=>block.type==='text'&&block.text.includes(id));
  async function collect(items) {
    const failures=[];
    for(const [label,run] of items)try{await run();}catch(e){failures.push(label+': '+e.message);}
    assert.deepEqual(failures,[],'cases that failed');
  }
  let sessions=0;
  // The person opens the page behind a link and records one decision on what it shows.
  function decide(f,token,decision) {
    const session='cases-p-'+(++sessions),shown=f.pending.page(token,person,session);
    const act=id=>decision==='grant'
      ?f.pending.createGrant(id,person,10,f.now()+900,session,'these_records')
      :f.pending.decide(id,person,decision==='approve',session);
    const result=shown.recordId?f.pending.decideNamed(token,shown.recordId,person,act):act(token);
    return {recordId:shown.recordId??token,result};
  }
  // A live grant for the fields and records of `r`, made on the page of another change.
  function grantFor(f,r) {
    const seed=tagged(r,undefined);
    for(const entry of seed.args.records)entry.properties={...entry.properties,owner:'grant-seed'};
    return decide(f,ask(f,seed),'grant').result.id;
  }
  // A second server instance on the same store.
  function instance(f) {
    const sor=new Sor(f.db),core=new Core(sor,{adminCredential:f.options.adminCredential,now:f.options.now});
    return {sor,core,pending:new ServerIssued(core)};
  }
  function recorded(out,outcome,label) {
    const mark=(out.result??out.approval)?.recorded_outcome;
    assert.equal(mark?.outcome,outcome,label+': expected the recorded outcome '+outcome+', the answer was '+JSON.stringify(out));
    assert.equal(mark.sent_now,false,label+': the answer must say that nothing was sent now');
  }

  add(298,'Distinguishing argument on a create',async()=>{
    await collect([
      ['the operation',()=>{
        const f=setup();
        // This operation offers no grants, and the system of record assigns identifiers.
        settings(f,{grantConfig:{[A]:{[OP]:{maxRecords:10,maxSeconds:1000,anyRecord:true}}}});
        f.sor.assignIds=true;
        const properties={lifecycle_stage:'lead',owner:'assigned-298'};
        const r=f.req({objectType:'contact',properties},{operation:CREATE});
        const created=()=>f.core.db.prepare('SELECT id,properties FROM records WHERE account=? ORDER BY rowid').all(A).filter(row=>JSON.parse(row.properties).owner==='assigned-298');
        const showPage=token=>approvalPage({...f.pending.page(token,person,'page-298'),now:f.now()},'csrf-298');
        const NOTICE=/\bdiffer\w*\s+only\b/i; // S69(4): "a request ... that differs only in this argument"
        const first=call(f,r);
        assert.equal(first.approval?.error,'approval_required','a create without the distinguishing argument must be accepted and get the normal approval request; it was answered '+answerOf(first));
        const token=linkOf(first);
        assert(!showPage(token).includes('id="grant-terms"'),'fixture: the operation must offer no grant');
        assert.doesNotMatch(showPage(token),NOTICE,'the page of the first create must speak of no earlier request');
        decide(f,token,'approve');
        const ran=call(f,r);
        assert.equal(ran.ok,true,'the approved create must run; it was answered '+answerOf(ran));
        assert.equal(ran.result.changed,1,'the approved create must be reported as one plain success: '+JSON.stringify(ran.result));
        assert(!Object.hasOwn(ran.result,'recorded_outcome'),'the first execution is not a recorded outcome');
        assert.equal(f.count(),1,'the approved create must write once');
        assert.equal(created().length,1,'the approved create must create one record');
        assert(typeof created()[0].id==='string'&&created()[0].id.length>0,'the system of record must have assigned an identifier');

        const repeat=call(f,r);
        assert.equal(repeat.ok,true,'the identical create must return the recorded outcome; it was answered '+answerOf(repeat));
        recorded(repeat,'success','the identical create');
        assert.equal(f.count(),1,'the identical create must write nothing');
        assert.equal(created().length,1,'the identical create must create nothing');

        const again=tagged(r,'second-298'),fresh=call(f,again);
        assert.equal(fresh.approval?.error,'approval_required','the same create with a value of the argument is a new change and needs its own approval; it was answered '+answerOf(fresh));
        const freshToken=linkOf(fresh);
        assert.notEqual(freshToken,token,'the new change must have its own approval link');
        assert.match(showPage(freshToken),NOTICE,'the page must say that a request differing only in this argument was consumed');
        assert.equal(f.count(),1,'asking for approval must write nothing');
        decide(f,freshToken,'approve');
        const second=call(f,again);
        assert.equal(second.ok,true,'the second approved create must run; it was answered '+answerOf(second));
        assert(!Object.hasOwn(second.result,'recorded_outcome'),'the second create is a new write, not a recorded outcome');
        assert.equal(f.count(),2,'the second approved create must write once');
        const both=created();
        assert.equal(both.length,2,'a second record must exist');
        assert.notEqual(both[0].id,both[1].id,'the two records must have different identifiers');
        for(const row of both)assert.deepEqual(JSON.parse(row.properties),properties,'both records must have the content that was requested, without the argument');
      }],
      // The sandbox's own: a create that names no identifier and does not succeed has a
      // recorded outcome like any other (S64, S80).
      ...[false,true].flatMap(covered=>[['execution_failed','before-write',Error('failure')],['unknown','after-write',Error('response lost')]].map(([outcome,point,fault])=>
        ['a create without an identifier whose outcome is '+outcome+(covered?', covered operation':', operation that is not covered'),()=>{
          const f=setup({preconditions:covered});f.sor.assignIds=true;
          const r=f.req({objectType:'contact',properties:{lifecycle_stage:'lead',owner:'failed-298'}},{operation:CREATE});
          decide(f,linkOf(call(f,r)),'approve');
          f.sor.inject(point,()=>{throw fault;});
          const out=call(f,r),writes=f.count();
          assert.equal(out.ok?out.result.outcome:out.approval.error,outcome,'the create was answered '+answerOf(out));
          recorded(call(f,r),outcome,'the identical create');
          assert.equal(f.count(),writes,'the identical create must write nothing');
        }])),
      ['the documentation of the argument',async()=>{
        const f=setup();
        await sdk(f,'server',async c=>{
          const tool=(await c.listTools()).tools.find(t=>t.name==='create_record');
          const argument=tool?.inputSchema?.properties?.[TAG],text=argument?.description??'';
          assert(argument,'the create operation must document the distinguishing argument');
          assert(!(tool.inputSchema.required??[]).includes(TAG),'the argument must not be required');
          assert.match(text,/\b(sent|send|sending|repeat\w*)\b[^.]*\bagain\b|\brepeat/i,'the documentation must speak of a request sent again for the same write: '+text);
          assert.match(text,/as it was|unchanged|\bkeep|\bsame value\b/i,'the documentation must say that a request sent again for the same write keeps the argument as it was: '+text);
          assert.match(text,/new value[^.]*(another|new|second|different)[^.]*write|(another|new|second|different)[^.]*write[^.]*new value/i,'the documentation must say that a new value asks for another write: '+text);
        });
      }],
    ]);
  });

  // ---- 299. One earlier request that a later one, differing only in the argument, must not pass.
  const EARLIER=['denied','declined','unknown','partial with an unknown entry','in progress'];
  function build299(covered,kind,earlier='first-299') {
    const f=setup({preconditions:covered,pendingLifetime:120});
    const base=req(f,'tag-299');
    if(kind==='partial with an unknown entry') {
      f.sor.seed(A,SECOND,{lifecycle_stage:'lead',owner:'before-299'});
      base.args.records.push({id:SECOND,properties:{lifecycle_stage:'customer',owner:'tag-299'}});
    }
    return {f,base,first:tagged(base,earlier),size:base.args.records.length,created:f.now()};
  }
  // The later request is asked for: no write, no charge, and the grant is named as not applying.
  function barred(f,grantId,r,label) {
    const writes=f.count(),before=charged(f,grantId),out=call(f,r);
    assert.equal(out.approval?.error,'approval_required',label+' must get the normal approval request and not run under the grant; it was answered '+answerOf(out));
    assert.equal(out.approval.grant_status,'outside',label+' must carry grant_status outside');
    assert.equal(charged(f,grantId),before,label+' must charge nothing to the grant');
    assert.equal(f.count(),writes,label+' must write nothing');
    return linkOf(out);
  }
  function approvedRuns(f,grantId,r,token,size,label) {
    const writes=f.count(),before=charged(f,grantId);
    decide(f,token,'approve');
    const out=call(f,r);
    assert.equal(out.ok,true,label+' must run after a person approved it; it was answered '+answerOf(out));
    assert(!Object.hasOwn(out.result,'recorded_outcome'),label+' must be a new write after the approval');
    assert(!namesGrant(out,grantId),label+' must run on the approval of the person and not under the grant');
    assert.equal(f.count(),writes+size,label+' must write once after the approval');
    assert.equal(charged(f,grantId),before,label+' must not charge the grant for a write a person approved');
  }
  function runsUnderGrant(f,grantId,r,size,label) {
    const writes=f.count(),before=charged(f,grantId),out=call(f,r);
    assert.equal(out.ok,true,label+' must run under the grant; it was answered '+answerOf(out));
    assert(namesGrant(out,grantId),label+' must say in a text block which grant it ran under');
    assert.equal(f.count(),writes+size,label+' must write once');
    assert.equal(charged(f,grantId),before+size,label+' must be charged to the grant');
  }
  function passes299(covered,kind,later,earlier) {
    const {f,base,first,size,created}=build299(covered,kind,earlier),next=tagged(base,later);
    const label='the request with '+(later===undefined?'no value':'a new value')+' of the argument';
    let grantId,token,release;
    if(kind==='denied'||kind==='declined') {
      const old=ask(f,first);
      if(kind==='denied')decide(f,old,'deny');
      else assert.equal(call(f,answered(first,'decline')).approval?.error,'approval_cancelled','fixture: the decline must cancel the earlier request');
      grantId=grantFor(f,base);
      token=barred(f,grantId,next,label);
      release=()=>f.time(created+121); // the lock ends with the pending lifetime of 120 seconds
    } else {
      grantId=grantFor(f,base);
      if(kind==='in progress') {
        let failure;
        f.sor.inject('after-consume',()=>{try{token=barred(f,grantId,next,label);}catch(e){failure=e;}});
        const held=call(f,first);
        if(failure)throw failure;
        assert(token,'fixture: the earlier request must be held after consumption');
        assert.equal(held.ok,true,'fixture: the held request must succeed; it was answered '+answerOf(held));
        assert.equal(held.result.changed,size,'fixture: the held request must succeed');
        release=()=>{};
      } else {
        if(kind==='unknown')f.sor.inject('after-write',()=>{throw Error('response lost');});
        else f.sor.inject('before-record:'+SECOND,()=>{throw Object.assign(Error('response lost'),{lost:true});});
        const out=call(f,first),hash=f.core.db.prepare('SELECT change_hash FROM outcomes').get()?.change_hash;
        assert.equal(out.ok,true,'the earlier request must be answered with a result; it was answered '+answerOf(out));
        recorded(call(f,first),kind==='unknown'?'unknown':'partial','the earlier request sent again');
        if(kind!=='unknown')assert.deepEqual(out.result.entries.map(e=>e.outcome),['success','unknown'],'the entry whose answer was lost must have the outcome unknown');
        assert.equal(charged(f,grantId),size,'fixture: the earlier request ran under the grant');
        token=barred(f,grantId,next,label);
        release=()=>{
          f.core.learnOutcome(hash,kind==='unknown'?{outcome:'success',changed:1}
            :{outcome:'partial',changed:1,entries:[{id:RECORD,outcome:'success'},{id:SECOND,outcome:'execution_failed'}]});
          const learned=call(f,first).result;
          if(kind==='unknown')assert.equal(learned.recorded_outcome.outcome,'success','fixture: the server learned the outcome');
          else assert.deepEqual(learned.entries.map(e=>e.outcome),['success','execution_failed'],'the server must record the learned outcome of the entry');
        };
      }
    }
    approvedRuns(f,grantId,next,token,size,label);
    release();
    runsUnderGrant(f,grantId,tagged(base,'third-299'),size,'a request with another new value, sent after the earlier one was settled,');
  }
  // While the earlier request is still held, a person's approval lets the later one write once.
  function approvedWhileHeld(covered) {
    const {f,base,first,size}=build299(covered,'in progress'),next=tagged(base,'second-299'),grantId=grantFor(f,base);
    let failure,ran=false;
    f.sor.inject('after-consume',()=>{
      ran=true;
      try{approvedRuns(f,grantId,next,barred(f,grantId,next,'the request with a new value'),size,'the request with a new value');}
      catch(e){failure=e;}
    });
    call(f,first);
    assert(ran,'fixture: the earlier request must be held after consumption');
    if(failure)throw failure;
  }
  function lockAtConsumption(covered,decision) {
    const {f,base,first}=build299(covered,'denied'),grantId=grantFor(f,base),next=tagged(base,'second-299');
    let matched;
    f.sor.inject('before-consume',({c})=>{
      matched=c.grant?.id;
      // Asked for at this point: a request that was pending before would have barred the match.
      const old=linkOf(f.core.handle({...first,excludeGrants:[grantId]}));
      if(decision==='deny')decide(f,old,'deny');
      else assert.equal(f.core.handle(answered(first,'decline')).approval?.error,'approval_cancelled','fixture: the decline must cancel the earlier request');
    });
    barred(f,grantId,next,'a request with a new value, matched to the grant before the '+(decision==='deny'?'denial':'decline')+' of the earlier one was recorded,');
    assert.equal(matched,grantId,'fixture: the request must have been matched to the grant');
    assert.equal(f.core.db.prepare('SELECT count(*) n FROM used').get().n,0,'nothing must be consumed');
  }
  // The same with an earlier request that is consumed at that point and still in progress. It
  // runs in a second instance, held after consumption, while the later one consumes here.
  async function progressAtConsumption(covered) {
    const {f,base,first,size}=build299(covered,'in progress'),grantId=grantFor(f,base),next=tagged(base,'second-299');
    await withHeldInstance(f,first,async({word,go,finished})=>{
      let matched;
      f.sor.inject('before-consume',({c})=>{matched=c.grant?.id;go(1);Atomics.wait(word,0,1,15000);});
      const out=call(f,next),label='a request with a new value, matched to the grant before the earlier one was consumed,';
      assert.equal(matched,grantId,'fixture: the request must have been matched to the grant');
      assert.equal(Atomics.load(word,0),2,'fixture: the earlier request must be held after consumption');
      assert.equal(out.approval?.error,'approval_required',label+' must get the normal approval request and not run under the grant; it was answered '+answerOf(out));
      assert.equal(out.approval.grant_status,'outside',label+' must carry grant_status outside');
      assert.equal(f.count(),0,label+' must write nothing');
      assert.equal(f.core.db.prepare('SELECT count(*) n FROM used').get().n,1,'only the earlier request must be consumed');
      assert.equal(charged(f,grantId),size,'only the earlier request must be charged');
      go(2);
      const other=await finished;
      assert.equal(other.ok,true,'the earlier request must run; it was answered '+answerOf(other));
      assert.equal(f.count(),size,'only the earlier request must write');
    });
  }
  // S34: the same with an earlier request that is still open: pending, or approved and not yet
  // used. Off: grant-ignores-pending-sibling, grant-ignores-approved-sibling.
  function open299(covered,reader,kind,{earlier,principal=P}={}) {
    const built=build299(covered,kind,earlier),{f,base,first}=built;
    settings(f,{max_lifetime_seconds:60});
    if(!reader)f.sor.permission(A,P,OP,false,true);
    const held={...first,principal},token=ask(f,held);
    if(kind==='approved')decide(f,token,'approve');
    return {...built,first:held,recordId:rows(f,kind)[0].id,grantId:grantFor(f,base)};
  }
  function openSibling(covered,reader,kind,later,earlier) {
    const {f,base,first,size,grantId}=open299(covered,reader,kind,{earlier}),next=tagged(base,later);
    const label='a request that differs only in the argument from one that is '+kind;
    const token=barred(f,grantId,next,label);
    assert.match(call(f,next).approval.message,/waiting for a decision|not yet used/,'the message says why the grant does not apply');
    assert.equal(rows(f,kind).some(row=>row.principal===P&&JSON.parse(row.json).change.arguments[TAG]===first.args[TAG]),true,'the earlier request stays '+kind);
    approvedRuns(f,grantId,next,token,size,label);
    if(kind==='approved') {
      // For a covered operation the later write changed the record, so the earlier approval no
      // longer fits; with no other request open the grant then covers the earlier one.
      const out=call(f,first);
      assert.equal(out.ok,true,'the earlier request must run; it was answered '+answerOf(out));assert.equal(namesGrant(out,grantId),covered);
      runsUnderGrant(f,grantId,tagged(base,'third-299'),size,'a request with another new value, sent after both ran,');
    }
  }
  // A record that is no longer open bars nothing: expired, lapsed, closed, or used with success.
  function noLongerOpen(covered,kind,how) {
    const {f,base,first,size,created,recordId,grantId}=open299(covered,true,kind);
    if(how==='lapsed')f.time(created+61); // the maximum lifetime of 60 seconds, within the pending lifetime of 120
    else if(how==='expired')f.time(created+121);
    else if(how==='closed')f.pending.supersede(recordId,'settings_changed');
    else assert(call(f,first).ok,'fixture: the earlier request ran');
    runsUnderGrant(f,grantId,tagged(base,'second-299'),size,'a request with a new value after the earlier one was '+how);
  }
  // Within the skew an approval of an operation that is not covered can still be used (step 7), so
  // it bars another tag until 90 seconds; a covered one ends with its context at 60 (S67).
  // Off: open-sibling-judged-by-approval-alone.
  function windowEnded(covered) {
    for(const after of [59,65,91]) {
      const f=setup({preconditions:covered,pendingLifetime:60,maxLifetime:300,skew:30}),base=req(f,'tag-299'),first=tagged(base,'first-299'),next=tagged(base,'second-299'),start=f.now();
      decide(f,ask(f,first),'approve');const [{claims}]=rows(f,'approved'),grantId=grantFor(f,base);
      f.time(start+after);
      assert.equal(f.pending.lapsed(JSON.parse(claims)),after>90,'fixture: the time check of the approval itself');
      if(after<(covered?60:90))barred(f,grantId,next,'a request sent while the earlier approval can be used');
      else runsUnderGrant(f,grantId,next,1,'a request sent after the window of the earlier approval ended');
    }
  }
  // The earlier request is sent again itself: its own record does not bar it.
  function ownRecord(covered,kind) {
    const {f,first,size,grantId}=open299(covered,true,kind);
    if(kind==='pending')return runsUnderGrant(f,grantId,first,size,'the identical request');
    const out=call(f,first);assert(out.ok,answerOf(out));assert(!namesGrant(out,grantId),'it runs on the approval of the person');assert.equal(charged(f,grantId),0);
  }
  function openAtConsumption(covered,reader,kind) {
    const {f,base,first}=build299(covered,kind),grantId=grantFor(f,base),next=tagged(base,'second-299');
    if(!reader)f.sor.permission(A,P,OP,false,true);
    let matched;
    f.sor.inject('before-consume',({c})=>{
      matched=c.grant?.id;
      const asked=f.core.handle({...first,excludeGrants:[grantId]});
      assert.equal(asked.approval?.error,'approval_required','fixture: the earlier request is asked for');
      if(kind==='approved')decide(f,linkOf(asked),'approve');
    });
    barred(f,grantId,next,'a request with a new value, matched to the grant before the other one was '+kind+',');
    assert.equal(matched,grantId,'fixture: the request must have been matched to the grant');
    assert.equal(rows(f,kind).length,kind==='pending'?2:1);
    assert.equal(f.core.db.prepare('SELECT count(*) n FROM used').get().n,0,'nothing must be consumed');
  }
  // S34: the page after a grant is made does not promise that the request it was made from runs
  // under it while another one bars that, and what it says is what the request then gets.
  // Off: grant-page-promises-barred-change.
  const PROMISE=/it will be matched and charged on retry/,OWN=/The grant is made\.[^<]*this change needs its own decision/;
  async function pageAfterGrant(covered,state) {
    const {f,base,first,size}=build299(covered,state),next=tagged(base,'second-299'),bars=!['none','of another principal','succeeded','expired'].includes(state);
    const made=async()=>{
      const token=ask(f,next),b=browser(f);await b.login();await b.show(token);
      const post=()=>b.decide(token,'grant',{max_records:5,expires:f.now()+900,shape:'these_records'}),done=await post(),again=await post();
      for(const {status,body} of [done,again]) {
        assert.equal(status,200,body);assert.match(body,/Granted future changes/);
        assert.equal(PROMISE.test(body),!bars,'the page '+(bars?'promises':'does not say')+' that the change runs on retry');
        assert.equal(OWN.test(body),bars,'the page '+(bars?'does not say':'says')+' that the change needs its own decision');
      }
      const grantId=f.core.db.prepare('SELECT id FROM server_grants ORDER BY rowid DESC').get().id;
      if(bars)barred(f,grantId,next,'the request the grant was made from');else runsUnderGrant(f,grantId,next,size,'the request the grant was made from');
    };
    if(state==='none')return made();
    const token=ask(f,state==='of another principal'?{...first,principal:'agent-EXAMPLE-other'}:first);
    if(state==='expired')f.time(f.now()+121);
    if(state==='denied')decide(f,token,'deny');
    if(state==='declined')assert.equal(call(f,answered(first,'decline')).approval?.error,'approval_cancelled');
    if(['approved','unknown','succeeded','in progress'].includes(state))decide(f,token,'approve');
    if(state==='unknown')f.sor.inject('after-write',()=>{throw Error('response lost');});
    if(['unknown','succeeded'].includes(state))assert(call(f,first).ok,'fixture: the earlier request was sent');
    if(state!=='in progress')return made();
    await withHeldInstance(f,first,async({word,go,finished})=>{
      go(1);Atomics.wait(word,0,1,15000);assert.equal(Atomics.load(word,0),2,'fixture: the earlier request must be held after consumption');
      await made();go(2);assert((await finished).ok);
    });
  }
  // [words, value of the later request, value of the earlier one]
  const VALUES=[['a new value','second-299','first-299'],['no value',undefined,'first-299'],['a value where the earlier one had none','second-299',null]];
  add(299,'A new value does not pass a denial or an unknown outcome under a grant',async()=>{
    await collect([false,true].flatMap(covered=>{
      const where=covered?'covered':'not covered';
      return [
        ...EARLIER.flatMap(kind=>VALUES.map(([words,later,earlier])=>
          [`${where}, earlier request ${kind}, then ${words}`,()=>passes299(covered,kind,later,earlier)])),
        [`${where}, approved while the earlier request is held`,()=>approvedWhileHeld(covered)],
        [`${where}, earlier request succeeded`,()=>{
          const {f,base,first,size}=build299(covered,'succeeded'),grantId=grantFor(f,base);
          runsUnderGrant(f,grantId,first,size,'the earlier request');
          runsUnderGrant(f,grantId,tagged(base,'second-299'),size,'a request with a new value after a success');
        }],
        [`${where}, denial recorded before consumption`,()=>lockAtConsumption(covered,'deny')],
        [`${where}, decline recorded before consumption`,()=>lockAtConsumption(covered,'decline')],
        [`${where}, earlier request consumed before consumption and in progress`,()=>progressAtConsumption(covered)],
        ...['pending','approved','denied','declined','unknown','in progress','none','of another principal','succeeded','expired'].map(state=>
          [`${where}, the page after a grant is made, other request ${state}`,()=>pageAfterGrant(covered,state)]),
        [`${where}, earlier request approved, its window ended within the skew`,()=>windowEnded(covered)],
        ...['pending','approved'].flatMap(kind=>[
          ...[true,false].flatMap(reader=>[
            ...VALUES.map(([words,later,earlier])=>[`${where}, ${reader?'reader':'non-reader'}, earlier request ${kind}, then ${words}`,()=>openSibling(covered,reader,kind,later,earlier)]),
            [`${where}, ${reader?'reader':'non-reader'}, earlier request ${kind} from before consumption on`,()=>openAtConsumption(covered,reader,kind)],
          ]),
          ...(kind==='pending'?['expired','closed']:['lapsed','expired','closed','used']).map(how=>[`${where}, earlier request ${kind} and then ${how}`,()=>noLongerOpen(covered,kind,how)]),
          [`${where}, the ${kind} request itself sent again`,()=>ownRecord(covered,kind)],
          [`${where}, ${kind} request of another principal`,()=>{
            const {f,base,size,grantId}=open299(covered,true,kind,{principal:'agent-EXAMPLE-other'});
            runsUnderGrant(f,grantId,tagged(base,'second-299'),size,'a request that differs from one of another principal');
          }],
        ]),
      ];
    }));
  });

  // ---- 300.
  function oneWrite300(f,grantId,charges,label) {
    assert.equal(f.count(),1,label+': exactly one write must be made');
    assert.equal(charged(f,grantId),charges,label+': the grant must be charged '+(charges?'once':'nothing'));
    assert.equal(f.core.db.prepare('SELECT count(*) n FROM used').get().n,1,label+': exactly one approval must be consumed');
    assert.equal(rows(f,'consumed').length,1,label+': exactly one record must be consumed');
    assert.equal(rows(f,'pending').length,0,label+': no pending record must be left');
  }
  function heldUntilConsumed(twoInstances,byPerson) {
    const f=setup(),r=req(f,'identical-300'),label=(twoInstances?'two instances':'one instance')+(byPerson?', the other on a person\'s approval':'');
    const token=byPerson?ask(f,r):undefined,grantId=grantFor(f,r),peer=twoInstances?instance(f):f;
    try {
      let matched,other;
      f.sor.inject('before-consume',({c})=>{
        matched=c.grant?.id;
        if(byPerson)decide(f,token,'approve');
        other=peer.core.handle(r);
      });
      const held=call(f,r);
      assert.equal(matched,grantId,label+', fixture: the held request must have been matched to the grant');
      assert.equal(other?.ok,true,label+': the other request must run; it was answered '+answerOf(other??{}));
      assert(!Object.hasOwn(other.result,'recorded_outcome'),label+': the other request must be the one that wrote');
      assert.equal(namesGrant(other,grantId),!byPerson,label+': the approval the other request ran on');
      assert.equal(held.ok,true,label+': the held request must be answered with a result; it was answered '+answerOf(held));
      recorded(held,'success',label+', the held request');
      oneWrite300(f,grantId,byPerson?0:1,label);
    } finally {if(twoInstances)peer.sor.close();}
  }
  // S80: `in_progress` while the server knows that the execution runs, and otherwise unknown.
  function stillRunning(out,label) {
    const outcome=out.result?.recorded_outcome?.outcome;
    assert(['in_progress','unknown'].includes(outcome),label+' must be answered that the other is in progress, or that its outcome is not known; it was answered '+JSON.stringify(out));
    recorded(out,outcome,label);
  }
  // One instance: while the execution runs, an identical request is told so and sends nothing.
  function runningOnOneInstance(byPerson) {
    const f=setup(),r=req(f,'running-300'),token=byPerson?ask(f,r):undefined,grantId=grantFor(f,r);
    let during;
    f.sor.inject('before-consume',()=>{
      if(byPerson)decide(f,token,'approve');
      f.sor.inject('after-consume',()=>{during=f.core.handle(r);});
      f.core.handle(r);
    });
    const held=call(f,r);
    assert(during,'fixture: the other request must be held after consumption');
    stillRunning(during,'an identical request while the other still runs');
    recorded(held,'success','the held request after the other finished');
    oneWrite300(f,grantId,byPerson?0:1,'while the other still runs');
  }
  // A second instance: the request `r` runs in a worker, which stops at the point before
  // consumption (stage 1) and after consumption (stage 2) until it is let go. `run` starts
  // when it is at stage 1.
  async function withHeldInstance(f,r,run) {
    const word=new Int32Array(new SharedArrayBuffer(12)); // stage reached, go to consume, go to finish
    const code=`const {parentPort,workerData:d}=require('node:worker_threads'),word=new Int32Array(d.state);
      const stop=(stage,go)=>()=>{Atomics.store(word,0,stage);Atomics.notify(word,0);Atomics.wait(word,go,0,20000);};
      (async()=>{const {Sor}=await import(d.root+'src/sor.mjs'),{Core}=await import(d.root+'src/core.mjs'),{ServerIssued}=await import(d.root+'src/server-issued.mjs');
        const sor=new Sor(d.db),core=new Core(sor,{adminCredential:d.admin,now:()=>d.now});new ServerIssued(core);
        sor.inject('before-consume',stop(1,1));sor.inject('after-consume',stop(2,2));
        const result=core.handle(d.req);sor.close();parentPort.postMessage(result);})().catch(e=>{throw e;});`;
    const worker=new Worker(code,{eval:true,workerData:{root:new URL('../',import.meta.url).href,db:f.db,admin:f.options.adminCredential,now:f.now(),req:r,state:word.buffer}});
    const finished=new Promise((resolve,reject)=>{worker.on('message',resolve);worker.on('error',reject);worker.on('exit',c=>{if(c)reject(Error('worker exited '+c));});});
    let failed;finished.catch(e=>{failed=e;});
    const go=index=>{Atomics.store(word,index,1);Atomics.notify(word,index);};
    try {
      const deadline=Date.now()+15000;
      while(Atomics.load(word,0)<1) {
        if(failed)throw failed;
        assert(Date.now()<deadline,'fixture: the other instance did not reach the point before consumption');
        await new Promise(resolve=>setTimeout(resolve,5));
      }
      await run({word,go,finished});
    } finally {go(1);go(2);await worker.terminate();}
  }
  async function runningOnAnotherInstance() {
    const f=setup(),r=req(f,'running-300'),grantId=grantFor(f,r);
    await withHeldInstance(f,r,async({word,go,finished})=>{
      f.sor.inject('before-consume',()=>{go(1);Atomics.wait(word,0,1,15000);});
      const held=call(f,r);
      assert.equal(Atomics.load(word,0),2,'fixture: the other instance must be held after consumption');
      stillRunning(held,'the held request while the other instance still runs');
      assert.equal(f.count(),0,'the held request must send nothing while the other still runs');
      go(2);
      const other=await finished;
      assert.equal(other.ok,true,'the other request must run; it was answered '+answerOf(other));
      assert(!Object.hasOwn(other.result,'recorded_outcome'),'the other request must be the one that wrote');
      recorded(call(f,r),'success','the request sent again after the other finished');
      oneWrite300(f,grantId,1,'another instance');
    });
  }
  add(300,'Two identical requests under a grant, not covered',async()=>{
    await collect([
      ...[true,false].flatMap(two=>[false,true].map(byPerson=>[(two?'two instances':'one instance')+(byPerson?', a person\'s approval':''),()=>heldUntilConsumed(two,byPerson)])),
      ['in progress on one instance',()=>runningOnOneInstance(false)],
      ['in progress on one instance, a person\'s approval',()=>runningOnOneInstance(true)],
      ['in progress on another instance',runningOnAnotherInstance],
    ]);
  });

  // ---- 330, 331. An approval given at +100 seconds that then fails a time check. `lapse` makes
  // it fail; `revive` sets a time, or a setting, with which that approval would pass again.
  // Both clock cases lie outside the allowed skew.
  const skew=f=>f.core.settings().skew;
  const LAPSES={
    'past its expiry':{
      lapse:(f,claims)=>f.time(claims.exp+skew(f)+1),
      revive:(f,claims)=>f.time(claims.exp-1)},
    'longer than a lowered maximum lifetime':{
      lapse:(f,claims)=>{f.time(claims.iat+10);settings(f,{maxLifetime:60});},
      revive:(f,claims)=>{f.time(claims.iat+20);settings(f,{maxLifetime:300});}},
    'issued in the future':{
      lapse:(f,claims)=>f.time(claims.iat-skew(f)-10),
      revive:(f,claims)=>f.time(claims.iat+1)},
  };
  const eachLapse=(words,run)=>Object.entries(LAPSES).map(([kind,steps])=>[words+', approval '+kind,()=>run(steps)]);
  function approvedAt100(tag,extra={}) {
    const f=setup({pendingLifetime:3600,maxLifetime:300,...extra}),r=req(f,tag),created=f.now(),id=ask(f,r);
    f.time(created+100);decide(f,id,'approve');
    const claims=JSON.parse(f.pending.get(id).claims);
    assert.equal(claims.iat,created+100,'fixture: the approval is issued at 100 seconds');
    assert(claims.exp>claims.iat+60&&claims.exp<=created+400,'fixture: the approval lasts more than 60 seconds and at most the maximum lifetime of 300');
    return {f,r,id,claims,created};
  }
  const notApproved=(f,id)=>assert.notEqual(f.pending.get(id)?.status,'approved','the lapsed approval must be replaced and no longer approved');
  // The request after the lapse is a new approval request. Returns the token of its link.
  function askedAgain(f,r,oldId) {
    const writes=f.count(),out=call(f,r);
    assert.equal(out.approval?.error,'approval_required','the request after the approval lapsed must be asked for again; it was answered '+answerOf(out));
    const token=linkOf(out);
    assert.notEqual(token,oldId,'the new request must have a link of its own');
    assert(out.approval.pending_expires>f.now(),'pending_expires must be after the current time');
    const open=rows(f,'pending');
    assert.equal(open.length,1,'exactly one pending record must exist');
    assert.equal(open[0].id,token,'the link must name the pending record');
    notApproved(f,oldId);
    assert.equal(f.count(),writes,'the lapsed approval must write nothing');
    return token;
  }
  // The second request is handled whole while the first is held: after it found no usable
  // approval and before it creates a record, and separately during verification, while it reads
  // record state and before it looks for an approval. A server that does not have the first moment gets the two requests one after the other.
  const POINTS=['before-record-creation','before-get'];
  function together(f,r,oldId,label,point) {
    const peer=instance(f);
    try {
      let other;
      f.sor.inject(point,()=>{other=peer.core.handle(r);});
      const out=call(f,r);
      f.sor.hooks.delete(point);
      other??=peer.core.handle(r);
      bothAsked(f,[out,other],oldId,label);
    } finally {peer.sor.close();}
  }
  function bothAsked(f,answers,oldId,label) {
    for(const out of answers)assert.equal(out.approval?.error,'approval_required',label+': both requests must be asked for approval; one was answered '+answerOf(out));
    const open=rows(f,'pending');
    assert.equal(open.length,1,label+': exactly one pending record must exist');
    for(const out of answers)assert.equal(linkOf(out),open[0].id,label+': both answers must carry the link of the one pending record');
    if(oldId)notApproved(f,oldId);
    assert.equal(f.count(),0,label+': nothing must be written');
  }
  // The pending lifetime (60 seconds) ends the approval's own expiry too, and the allowed skew is 30.
  // Step 7 is made within the skew, so an approval of an operation that is not covered can be used
  // until 90 seconds. A covered one ends with its context at 60 (S67). Off: approval-ends-with-its-record.
  function skewed(covered,{decision='approve',at=0,grant=true}={}) {
    const f=setup({preconditions:covered,pendingLifetime:60,maxLifetime:300,skew:30}),r=req(f,'skew-330'),start=f.now(),id=ask(f,r);
    if(decision)decide(f,id,decision);
    const grantId=grant?grantFor(f,r):undefined;f.time(start+at);
    return {f,r,id,start,grantId,charges:()=>grant?charged(f,grantId):0};
  }
  function ranOnce({f,r,grantId,charges},out,byGrant,label) {
    assert.equal(out.ok,true,label+' must run; it was answered '+answerOf(out));
    assert(!Object.hasOwn(out.result,'recorded_outcome'),label+' must be a new write');
    if(grantId)assert.equal(namesGrant(out,grantId),byGrant,label+': the approval it ran on');
    recorded(call(f,r),'success',label+', sent once more');
    assert.equal(f.count(),1,label+' must write once');assert.equal(charges(),byGrant?1:0,label+': the charge');
    assert.equal(f.core.db.prepare('SELECT count(*) n FROM used').get().n,1,label+': one approval is consumed');
    assert.equal(rows(f,'approved').length,0,label+': no approval is left open');
  }
  const untouched=({f,charges},label)=>{assert.equal(f.count(),0,label+' must write nothing');assert.equal(charges(),0,label+' must charge nothing');assert.equal(f.core.db.prepare('SELECT count(*) n FROM used').get().n,0,label+' must consume nothing');};
  const WITHIN_SKEW=[
    ...[true,false].flatMap(grant=>[59,65,89].map(at=>[`an approval used at ${at} seconds, ${grant?'a live grant':'no grant'}`,()=>{
      const x=skewed(false,{at,grant});ranOnce(x,call(x.f,x.r),false,'the request');
    }])),
    ['an approval that ended with the skew, a live grant',()=>{const x=skewed(false,{at:90});ranOnce(x,call(x.f,x.r),true,'the request');}],
    ['an approval that ended with the skew, no grant',()=>{const x=skewed(false,{at:90,grant:false});askedAgain(x.f,x.r,x.id);}],
    ...[59,65].map(at=>[`a covered approval at ${at} seconds, a live grant`,()=>{const x=skewed(true,{at});ranOnce(x,call(x.f,x.r),at>60,'the request');}]),
    ['a covered approval at 65 seconds, no grant',()=>{const x=skewed(true,{at:65,grant:false}),out=call(x.f,x.r);assert.equal(out.approval?.error,'approval_required');untouched(x,'the request');}],
    // Between the match and the unit of S35.
    ...[[false,89,91],[true,59,65]].flatMap(([covered,at,later])=>[true,false].map(grant=>[`${covered?'a covered approval':'an approval'} that ends before consumption, ${grant?'a live grant':'no grant'}`,()=>{
      const x=skewed(covered,{at,grant}),{f,r,start}=x;let found;
      f.sor.inject('before-consume',({c})=>{found=c.approver.type;f.time(start+later);});
      const out=call(f,r);assert.equal(found,'person','fixture: the approval was found first');
      if(grant)return ranOnce(x,out,true,'the request');
      assert.equal(out.approval?.error,'approval_required','it was answered '+answerOf(out));untouched(x,'the request');
    }])),
    ['an approval given before consumption, the pending lifetime ended since',()=>{
      const x=skewed(false,{decision:null,at:59}),{f,r,id,start}=x;let found;
      f.sor.inject('before-consume',({c})=>{found=c.approver.type;decide(f,id,'approve');f.time(start+65);});
      const out=call(f,r);assert.equal(found,'grant','fixture: the grant was matched first');ranOnce(x,out,false,'the request');
    }],
    ...[true,false].map(covered=>['a denial before consumption, '+(covered?'covered':'not covered'),()=>{
      const x=skewed(covered,{decision:null,at:59}),{f,r,id}=x;
      f.sor.inject('before-consume',({c})=>{assert.equal(c.approver.type,'grant');decide(f,id,'deny');});
      assert.equal(call(f,r).approval?.error,'approval_denied');untouched(x,'the request');
    }]),
    ...[true,false].map(grant=>['a decline before consumption, '+(grant?'a live grant':'no grant'),()=>{
      const x=skewed(false,{at:65,grant}),{f,r,start}=x;
      f.sor.inject('before-consume',({c})=>{assert.equal(c.approver.type,'person');assert.equal(f.core.handle(answered(r,'decline')).approval.error,'approval_cancelled');});
      for(const at of [65,66,89]) {f.time(start+at);assert.equal(call(f,r).approval?.error,'approval_cancelled','at '+at+' seconds');}
      untouched(x,'the request');
    }]),
  ];
  add(330,'A lapsed approval does not block a new request',async()=>{
    const cap={pendingCap:1};
    await collect([
      ...WITHIN_SKEW,
      ...eachLapse('asked again',({lapse})=>{
        const {f,r,id,claims}=approvedAt100('lapsed-330',cap);
        lapse(f,claims);
        decide(f,askedAgain(f,r,id),'approve');
        const ran=call(f,r);
        assert.equal(ran.ok,true,'the request must run after an approval on the new page; it was answered '+answerOf(ran));
        assert(!Object.hasOwn(ran.result,'recorded_outcome'),'the approved request must be a new write');
        assert.equal(f.count(),1,'the approved request must write once');
        recorded(call(f,r),'success','the request sent once more');
        assert.equal(f.count(),1,'the request sent once more must write nothing');
      }),
      ...eachLapse('the replaced approval is never used',({lapse,revive})=>{
        const {f,r,id,claims}=approvedAt100('replaced-330',cap);
        lapse(f,claims);
        const token=askedAgain(f,r,id);
        revive(f,claims);
        const out=call(f,r);
        assert.equal(out.approval?.error,'approval_required','the first approval must not be used after it was replaced; the request was answered '+answerOf(out));
        assert.equal(linkOf(out),token,'the request must keep the link of the new pending record');
        assert.equal(f.count(),0,'the replaced approval must write nothing');
      }),
      ...eachLapse('a live grant covers the change',({lapse})=>{
        const {f,r,id,claims}=approvedAt100('granted-330',cap),grantId=grantFor(f,r);
        lapse(f,claims);
        runsUnderGrant(f,grantId,r,1,'the request after the approval lapsed');
        notApproved(f,id);
        recorded(call(f,r),'success','the request sent once more');
        assert.equal(f.count(),1,'the request must write once');
        assert.equal(charged(f,grantId),1,'the grant must be charged once');
      }),
      ...eachLapse('another request is pending at the cap',({lapse})=>{
        const {f,r,claims}=approvedAt100('capped-330',cap);
        lapse(f,claims);
        ask(f,req(f,'capped-330-other'));
        const before=rows(f).map(row=>row.id),out=call(f,r);
        assert.equal(out.approval?.error,'approval_limit_reached','the request must be refused at the cap; it was answered '+answerOf(out));
        assert.deepEqual(rows(f).map(row=>row.id).filter(id=>!before.includes(id)),[],'no approval record must be created at the cap');
        assert.equal(f.count(),0,'nothing must be written at the cap');
      }),
      // The state table, LIMIT / W0: the refusal at the cap changes no approval record, so a
      // `decline` after it still finds the approval (S30).
      ...[['the approver model changed',{approverModel:'named'}],['the account stopped allowing its type',{approverTypes:['grant']}]].map(([label,change])=>['a voided approval at the cap, '+label,()=>{
        const f=setup({...cap,operationTypes:{[CREATE]:['person']},approverTypes:['person','grant']}),r=req(f,'voided-cap-330');
        decide(f,ask(f,r),'approve');ask(f,req(f,'voided-cap-330-other'));
        settings(f,change);
        const before=store(f),out=call(f,r);
        assert.equal(out.approval?.error,'approval_limit_reached','the request must be refused at the cap; it was answered '+answerOf(out));
        assert.equal(store(f),before,'the refusal at the cap must change no approval record');
        const declined=call(f,answered(r,'decline'));
        assert.equal(declined.approval?.error,'approval_cancelled');
        assert(declined.approval.retry_after>0,'the decline must cancel the approval and lock the change');
        assert.equal(f.count(),0,'nothing must be written');
      }]),
      ['an approval voided by a change of configuration that is then undone',()=>{
        const {f,r,id}=approvedAt100('voided-330',cap);
        settings(f,{approverModel:'named'});
        const token=askedAgain(f,r,id);
        settings(f,{approverModel:'permission'});
        const out=call(f,r);
        assert.equal(out.approval?.error,'approval_required','undoing the change must not bring the first approval back; the request was answered '+answerOf(out));
        assert.equal(linkOf(out),token,'the request must keep the link of the new pending record');
        notApproved(f,id);
        assert.equal(f.count(),0,'the first approval must write nothing');
      }],
      // S56: the refusal at the cap says why a grant of the principal did not apply.
      ...[false,true].map(covered=>['a grant that does not apply, at the cap'+(covered?', covered operation':', operation that is not covered'),()=>{
        const f=setup({...cap,preconditions:covered}),seed=req(f,'cap-grant-330-seed'),grantId=grantFor(f,seed);
        f.pending.grants.revoke(A,grantId,person);
        if(!covered)ask(f,req(f,'cap-grant-330-other')); // the context of the seed counts while it is open (S70)
        const out=call(f,req(f,'cap-grant-330'));
        assert.equal(out.approval?.error,'approval_limit_reached','the request must be refused at the cap; it was answered '+answerOf(out));
        assert.equal(out.approval.grant_status,'revoked','the refusal must say why the grant did not apply');
        assert.match(out.approval.message,/revoked/,'the message must say so in plain words');
        const declined=call(f,{...req(f,'cap-grant-330'),inputResponses:{approve:{action:'decline'}}});
        assert(!Object.hasOwn(declined.approval,'grant_status'),'no answer to a decline carries grant_status');
      }]),
      // S27: the cap is checked in the atomic step that creates the record.
      ['two different requests at the same time at the cap',()=>{
        const f=setup(cap),peer=instance(f),one=req(f,'cap-race-330-one'),two=req(f,'cap-race-330-two');
        try {
          let other;
          f.sor.inject('before-record-creation',()=>{other=peer.core.handle(two);});
          const out=call(f,one);
          f.sor.hooks.delete('before-record-creation');
          other??=peer.core.handle(two);
          assert.deepEqual([out,other].map(x=>x.approval?.error).sort(),['approval_limit_reached','approval_required'],'one request must be asked for approval and the other refused at the cap');
          assert.equal(rows(f,'pending').length,1,'the cap admits one pending record');
        } finally {peer.sor.close();}
      }],
      ...POINTS.flatMap(point=>[
        ['two first requests at the same time, '+point,()=>{const f=setup(cap);together(f,req(f,'together-330'),undefined,'first requests',point);}],
        ['two first requests at the same time, in parallel threads, '+point,async()=>{
          const f=setup(cap),r=req(f,'parallel-330');
          bothAsked(f,await concurrent(f,[r,r],point),undefined,'first requests in parallel');
        }],
        ...eachLapse('two requests at the same time, '+point,({lapse})=>{
          const {f,r,id,claims}=approvedAt100('together-lapsed-330',cap);
          lapse(f,claims);together(f,r,id,'after the lapse',point);
        }),
        ['two requests at the same time in parallel threads, '+point+', approval past its expiry',async()=>{
          const {f,r,id,claims}=approvedAt100('parallel-lapsed-330',cap);
          LAPSES['past its expiry'].lapse(f,claims);
          bothAsked(f,await concurrent(f,[r,r],point),id,'after the lapse, in parallel');
        }],
      ]),
    ]);
  });

  function cancelledByDecline(out,label) {
    assert.equal(out.approval?.error,'approval_cancelled',label+' must be answered approval_cancelled; it was answered '+answerOf(out));
    assert.equal(out.approval.client_action,'decline',label+' must report the decline');
    assert.equal(out.approval.approval_stands,false,label+' must not say that an approval stands');
  }
  add(331,'A `decline` around a lapsed approval',async()=>{
    await collect([
      // An approval that can still be used within the skew can be declined: were it not, the request
      // would run after the decline. Off: decline-misses-approval-within-skew.
      ...[true,false].map(grant=>['a decline within the skew, '+(grant?'a live grant':'no grant'),()=>{
        const x=skewed(false,{at:65,grant}),{f,r,start}=x,out=call(f,answered(r,'decline'));
        cancelledByDecline(out,'the decline');assert.equal(out.approval.retry_after,25,'the lock lasts as long as the approval could be used');
        for(const at of [65,89]) {f.time(start+at);cancelledByDecline(call(f,r),'the request at '+at+' seconds');}
        untouched(x,'the request');f.time(start+91);
        if(grant)ranOnce(x,call(f,r),true,'the request after the lock');else assert.equal(call(f,r).approval?.error,'approval_required');
      }]),
      ['a decline after the skew, and one of a covered approval that ended',()=>{
        for(const [covered,at] of [[false,90],[true,65]]) {
          const x=skewed(covered,{at}),before=rows(x.f).length,out=call(x.f,answered(x.r,'decline'));
          assert.equal(out.approval?.error,'approval_cancelled');assert.equal(out.approval.retry_after,0);assert.equal(rows(x.f,'cancelled').length,0);assert.equal(rows(x.f).length,before);
        }
      }],
      ['a cancel within the skew',()=>{
        const x=skewed(false,{at:65}),before=store(x.f),out=call(x.f,answered(x.r,'cancel'));
        assert.equal(out.approval?.error,'approval_cancelled');assert.equal(out.approval.approval_stands,true,'the approval stands');assert.equal(store(x.f),before);
        ranOnce(x,call(x.f,x.r),false,'the request after it');
      }],
      ...eachLapse('cancel',({lapse})=>{
        const {f,r,id,claims}=approvedAt100('cancel-331');
        lapse(f,claims);
        const before=store(f),out=call(f,answered(r,'cancel'));
        assert.equal(out.approval?.error,'approval_cancelled','the cancel must be answered approval_cancelled; it was answered '+answerOf(out));
        assert.equal(out.approval.approval_stands,false,'a lapsed approval does not stand');
        assert.equal(store(f),before,'a cancel must change no approval record');
        assert.equal(f.count(),0,'a cancel must write nothing');
        askedAgain(f,r,id);
      }),
      ...eachLapse('decline of the lapsed approval',({lapse,revive})=>{
        const {f,r,id,claims,created}=approvedAt100('decline-331');
        lapse(f,claims);
        const declined=call(f,answered(r,'decline'));
        cancelledByDecline(declined,'the decline');
        // S30: the window of the approved record ends with its pending lifetime here, which
        // is sooner than one hour after the decline.
        assert.equal(declined.approval.retry_after,created+3600-f.now(),'the decline must lock the change until the record\'s window ends');
        assert.equal(f.pending.get(id).status,'cancelled','the decline must cancel the lapsed approval');
        const before=store(f);
        cancelledByDecline(call(f,r),'the request sent again');
        assert.equal(store(f),before,'the request sent again must create and change no record');
        revive(f,claims);
        cancelledByDecline(call(f,r),'the request sent when the first approval would be within its time');
        assert.equal(f.count(),0,'nothing must be written after the decline');
      }),
      ...eachLapse('decline of the new pending record',({lapse,revive})=>{
        const {f,r,id,claims}=approvedAt100('decline-new-331');
        lapse(f,claims);
        const token=askedAgain(f,r,id),declined=call(f,answered(r,'decline'));
        cancelledByDecline(declined,'the decline');
        assert(declined.approval.retry_after>0,'the decline must lock the change');
        const row=f.pending.get(token);
        assert.equal(row.status,'cancelled','the decline must cancel the new pending record');
        assert(row.locked_until>f.now(),'the lock of the cancelled record must run');
        notApproved(f,id);
        revive(f,claims);
        const count=rows(f).length,out=call(f,r);
        cancelledByDecline(out,'the request sent when the first approval would be within its time');
        assert(out.approval.retry_after>0,'the lock must still run');
        assert.equal(rows(f).length,count,'the locked request must create no record');
        assert.equal(f.count(),0,'the first approval must not run after the decline');
      }),
    ]);
  });

  add(336,'A tightened pending lifetime and a `decline`, covered',async()=>{
    const start=reader=>{
      const f=setup({preconditions:true,pendingLifetime:600,maxLifetime:600}),r=req(f,'tightened-336'),created=f.now();
      if(!reader)f.sor.permission(A,P,r.operation,false,true);
      const token=ask(f,r);
      f.time(created+10);
      const {recordId}=decide(f,token,'approve');
      return {f,r,created,token,recordId,tighten:()=>{f.time(created+20);settings(f,{pendingLifetime:60});}};
    };
    await collect([true,false].flatMap(reader=>{
      const who=reader?'reader':'non-reader';
      return [
        [who+', decline inside the shortened context',()=>{
          const {f,r,created,token,recordId,tighten}=start(reader);
          tighten();f.time(created+30);
          const out=call(f,answered(r,'decline'));
          cancelledByDecline(out,'the decline at 30 seconds');
          assert.equal(out.approval.retry_after,30,'the lock must end when the shortened context expires');
          assert.equal(f.pending.contextOf(token).status,'cancelled','the decline must cancel the context');
          assert.equal(f.pending.get(recordId).status,'cancelled','the decline must cancel the approved record');
          assert.equal(f.count(),0,'nothing must be written');
        }],
        [who+', decline after the shortened context expired',()=>{
          const {f,r,created,token,recordId,tighten}=start(reader);
          tighten();f.time(created+61);
          const out=call(f,answered(r,'decline'));
          cancelledByDecline(out,'the decline at 61 seconds');
          assert.equal(out.approval.retry_after,0,'a decline after the context expired must lock nothing');
          assert.notEqual(f.pending.contextOf(token)?.status,'cancelled','a decline after the context expired must not cancel the context');
          assert.notEqual(f.pending.get(recordId)?.status,'cancelled','a decline after the context expired must not cancel the approved record');
          const next=call(f,r);
          assert.equal(next.approval?.error,'approval_required','the change must not be locked; the request was answered '+answerOf(next));
          assert.equal(f.count(),0,'nothing must be written');
        }],
        [who+', decline before the lifetime is lowered',()=>{
          const {f,r,created,token,tighten}=start(reader);
          f.time(created+15);
          cancelledByDecline(call(f,answered(r,'decline')),'the decline at 15 seconds');
          tighten();f.time(created+30);
          const locked=call(f,r);
          cancelledByDecline(locked,'the request at 30 seconds');
          assert.equal(locked.approval.retry_after,30,'the running lock must be cut to the shortened context');
          f.time(created+61);
          const next=call(f,r);
          assert.equal(next.approval?.error,'approval_required','the lock must not outlive the context; the request was answered '+answerOf(next));
          assert.notEqual(linkOf(next),token,'the request must get the link of a new context');
          assert.equal(f.count(),0,'nothing must be written');
        }],
      ];
    }));
  });

  add(337,'A tightened pending lifetime ends an approved record\'s window at the approval\'s expiry',async()=>{
    const start=()=>{
      const f=setup({pendingLifetime:3600,maxLifetime:300}),r=req(f,'window-337'),created=f.now(),id=ask(f,r);
      f.time(created+10);decide(f,id,'approve');
      const claims=JSON.parse(f.pending.get(id).claims);
      assert.equal(claims.exp,created+310,'fixture: the approval expires at 310 seconds');
      f.time(created+30);settings(f,{pendingLifetime:60});
      return {f,r,created,id,claims};
    };
    await collect([
      ['the page and the decline',async()=>{
        const {f,r,created,id,claims}=start(),b=browser(f);
        f.time(created+100);
        await b.login();
        const during=await b.show(id);
        assert.equal(during.status,200,'at 100 seconds the page must show the recorded approval: '+during.body);
        assert.match(during.body,/\bapproved\b/i,'at 100 seconds the page must say that the change was approved');
        assert.match(during.body,/\buntil\b/i,'at 100 seconds the page must say until when the approval can be used');
        assert(during.body.includes(readableTime(claims.exp)),'the page must give the approval\'s own expiry');
        assert(!/<form/.test(during.body),'the page of an approved record must show no decision form');
        assert(!during.body.includes('Review change'),'the page must not present the change as still open');
        f.time(created+320);
        const after=await b.show(id);
        assert(!after.body.includes('name="decision"'),'at 320 seconds the page must offer no decision');
        assert(!after.body.includes('can be used until'),'at 320 seconds the page must not say that the approval can still be used');
        const before=store(f),out=call(f,answered(r,'decline'));
        cancelledByDecline(out,'the decline at 320 seconds');
        assert.equal(out.approval.retry_after,0,'the window has ended, so the decline must lock nothing');
        assert.equal(store(f),before,'the decline must change no approval record');
        assert.equal(f.count(),0,'nothing must be written');
      }],
      ['the approval is not cut short',()=>{
        const {f,r,created}=start();
        f.time(created+100);
        const out=call(f,r);
        assert.equal(out.ok,true,'at 100 seconds the approval must still be usable; the request was answered '+answerOf(out));
        assert.equal(f.count(),1,'the approved request must write once');
      }],
    ]);
  });
  return {tests,names,numbers};
}
