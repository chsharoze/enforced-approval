// CONFORMANCE.md tests 287 to 295 (Draft 0.4): the check before a write and the checked, not
// atomic mode (S28, S29, S64, S77, S78). Numbers 296 and 297 are not used.
//
// Fixture names these tests use beyond those of the Draft 0.3 sandbox:
//   setting `checked_not_atomic_operations` (stored as `checkedNotAtomicOperations`)
//                               the operations offered in the checked, not atomic mode
//   hook `after-check`          the last read of the check was answered; the server has not yet
//                               compared the elapsed time with its bound or started to send
//   Core.CHECK_BOUND_SECONDS    the documented bound of the check (S64)
//   Core.CHECKS_ENTRY_BY_ENTRY  true where the server checks and writes entry by entry
//   Core.STEP_2_READ_IS_CHECK   true where the server documents that, for an operation that is
//                               not covered, the read of step 2 serves as the check (S64)
// An existing hook does the rest: `after-consume` is the point after consumption, and the
// first `before-get` after it is the first read of the check.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { Worker } from 'node:worker_threads';
import { Core, OP, COPY, QUERY, ISSUER } from '../src/core.mjs';
import { Issuer } from '../src/issuer.mjs';
import { jwk } from '../src/receipt.mjs';
import { ServerIssued } from '../src/server-issued.mjs';
import { Sor } from '../src/sor.mjs';

const RECORD='rec-EXAMPLE-42', NEW='rec-NEW-287', FIRST='rec-FIRST-289', SECOND='rec-SECOND-289', OTHER='rec-OTHER-289';
const HTTP='http:PATCH:/records', DELETE='mcp:tools/call:delete_records';
const OLD={lifecycle_stage:'lead',owner:'user-EXAMPLE-3'};
const ACTIONS=[undefined,'decline','cancel'];

export function cases({helpers:{setup,req,ask,browser},call,A,P,admin}) {
  const tests=[],names=[],numbers=[];
  const add=(number,name,test)=>{numbers.push(number);names.push(name);tests.push(test);};
  const person={id:'test-person',authenticated:true};
  const bound=()=>Core.CHECK_BOUND_SECONDS??5;
  const answered=(r,action)=>action?{...r,inputResponses:{approve:{action}}}:r;
  // Every case of a test runs, and the failure names each case that failed.
  async function collect(items) {
    const failures=[];
    for(const [label,run] of items)try{await run();}catch(e){failures.push(label+': '+e.message.split('\n')[0]);}
    assert(!failures.length,failures.join(' | '));
  }

  // ---- fixtures
  // A server without the setting refuses it as unknown. The test then goes on without the
  // mode, so what it reports is the behaviour that is missing.
  function setMode(f,operations) {
    try {f.core.admin(admin,'settings',{checked_not_atomic_operations:operations});}
    catch(e) {if(!/unknown setting/.test(e.message))throw e;}
  }
  const enable=f=>setMode(f,[OP]),disable=f=>setMode(f,[]);
  function make({covered=false,conditional=false,mode=covered&&!conditional}={}) {
    const f=setup({preconditions:covered});
    f.sor.conditional=conditional;
    if(mode)enable(f);
    return f;
  }
  const nonReader=f=>f.sor.permission(A,P,OP,false,true);
  const updateOf=(f,entries)=>f.req({objectType:'contact',action:'update',records:entries.map(([id,owner])=>({id,properties:{owner}}))});
  const createOf=(f,id=NEW)=>f.req({objectType:'contact',action:'create',records:[{id,properties:{owner:'created'}}]});
  // A covered query. The fixture's record and every record a test seeds with this stage match.
  const queryOf=(f,owner='query-290')=>f.req({objectType:'contact',filter:{lifecycle_stage:'lead'},set:{owner}},{operation:QUERY});
  function pair(options) {
    const f=make(options);
    for(const id of [FIRST,SECOND,OTHER])f.sor.seed(A,id,{owner:'old-'+id});
    return {f,r:updateOf(f,[[FIRST,'new-first'],[SECOND,'new-second']])};
  }
  // Changes by another path: they leave no trace in the server's own write history.
  function elsewhere(f,id,properties) {
    const row=f.core.db.prepare('SELECT properties FROM records WHERE account=? AND id=?').get(A,id);
    f.core.db.prepare('UPDATE records SET properties=?,version=version+1 WHERE account=? AND id=?').run(JSON.stringify({...JSON.parse(row.properties),...properties}),A,id);
  }
  const remove=(f,id)=>f.core.db.prepare('DELETE FROM records WHERE account=? AND id=?').run(A,id);
  const properties=(f,id)=>JSON.parse(f.core.db.prepare('SELECT properties FROM records WHERE account=? AND id=?').get(A,id)?.properties??'null');

  // ---- approvals
  function decide(f,token,decision) {
    const session='o-'+Math.random().toString(36).slice(2),shown=f.pending.page(token,person,session);
    const act=id=>{
      if(decision!=='grant')return f.pending.decide(id,person,true,session);
      const shapes=shown.grantOffer?.shapes??[];
      return f.pending.createGrant(id,person,5,f.now()+900,session,shapes.includes('these_records')?'these_records':'any_record');
    };
    return shown.recordId?f.pending.decideNamed(token,shown.recordId,person,act):act(token);
  }
  // A person's approval of the request, or a grant that covers it.
  function authorise(f,r,by='person') {const token=ask(f,r);decide(f,token,by);return token;}

  // ---- hooks
  // Every read, or every read of one record, fails until the returned function is called.
  function failReads(f,{kind='error',only}={}) {
    const fail=context=>{
      f.sor.inject('before-get',fail);
      if(only!==undefined&&context.id!==only)return;
      if(kind==='timeout')f.time(f.now()+bound()+1);
      throw Error(kind==='timeout'?'the read timed out':'the system of record is unreachable');
    };
    f.sor.inject('before-get',fail);
    return ()=>f.sor.hooks.delete('before-get');
  }
  // The writes sent to the system of record from now on, each as the identifiers it names.
  function watchSends(f) {
    const sent=[],write=f.sor.write.bind(f.sor);
    f.sor.write=(...a)=>{sent.push(a[1].map(e=>e.id));return write(...a);};
    return sent;
  }

  // ---- answers and records
  const error=out=>out.ok?'a result: '+JSON.stringify(out.result):out.approval.error;
  const recordedOf=out=>(out.ok?out.result:out.approval).recorded_outcome;
  const n=(f,sql)=>f.core.db.prepare('SELECT count(*) n FROM '+sql).get().n;
  const used=f=>n(f,'used');
  const charged=f=>f.core.db.prepare('SELECT COALESCE(sum(charged),0) n FROM server_grants').get().n;
  const recordedEntries=f=>f.core.records().filter(x=>x.record_phase==='outcome').at(-1)?.action_detail.entries?.map(e=>e.outcome);
  const storedOutcome=f=>f.core.db.prepare('SELECT outcome FROM outcomes ORDER BY rowid DESC LIMIT 1').get()?.outcome;
  function staysConsumed(f,by,count=1) {
    assert.equal(used(f),1,'the approval stays consumed');
    if(by==='grant')assert.equal(charged(f),count,'the grant stays charged');
  }
  // The identical request is answered with the recorded outcome and sends nothing.
  function repeats(f,r,outcome,sent) {
    const before=sent.length,writes=f.count(),out=call(f,r);
    if(['conflict','execution_failed'].includes(outcome))assert.equal(error(out),outcome,'the identical request returns '+outcome);
    else assert(out.ok,'the identical request returns a result, not '+error(out));
    assert.equal(recordedOf(out)?.outcome,outcome,'the recorded outcome of the request is '+outcome);
    assert.equal(recordedOf(out).sent_now,false,'the answer says that nothing was sent now');
    assert.equal(sent.length,before,'the identical request sends nothing');
    assert.equal(f.count(),writes,'the identical request writes nothing');
    return out;
  }
  // The first answer of a request that is answered with a result. The text names no member
  // for the request's outcome there, so it is checked only where the answer has one; the
  // identical request then gives it in `recorded_outcome` (see repeats).
  function firstOutcome(out,outcome) {
    assert(out.ok,'a '+outcome+' request is answered with a result, not '+error(out));
    if(Object.hasOwn(out.result,'outcome'))assert.equal(out.result.outcome,outcome,'the first answer gives the outcome of the request');
  }
  async function pageText(b,token) {
    const body=(await b.show(token)).body;
    return {body,text:body.replace(/<style>.*?<\/style>/gs,' ').replace(/<[^>]+>/g,' ').replace(/&#39;/g,"'").replace(/\s+/g,' ')};
  }
  const modeOf=f=>f.core.admin(admin,'deploymentRecord',{account:A}).checked_not_atomic_operations;
  const placed=covered=>covered?'covered':'not covered';
  const both=[false,true],by2=['person','grant'];
  // A server whose step 2 read serves as the check has no check after consumption for an
  // operation that is not covered, and runs tests 287 and 289 only in the mode.
  const afterConsumption=Core.STEP_2_READ_IS_CHECK?[true]:both;

  // 287
  add(287,'A check before the write that fails',async()=>{
    const items=[];
    for(const covered of afterConsumption)for(const by of by2) {
      for(const kind of ['error','timeout'])items.push([`${placed(covered)}, ${by}, read ends in ${kind}`,()=>{
        const f=make({covered}),r=req(f,'checked-287');authorise(f,r,by);
        const sent=watchSends(f);let restore,reached=false;
        f.sor.inject('after-consume',()=>{reached=true;restore=failReads(f,{kind});});
        const out=call(f,r);restore?.();
        assert(reached,'fixture: the request reached the point after consumption');
        assert.equal(error(out),'execution_failed','a check that does not complete is answered execution_failed');
        assert.equal(sent.length,0,'nothing is sent without a completed check');assert.equal(f.count(),0);
        staysConsumed(f,by);
        repeats(f,r,'execution_failed',sent);
      }]);
      for(const action of ['update','create'])items.push([`${placed(covered)}, ${by}, ${action}`,()=>{
        const f=make({covered}),r=action==='create'?createOf(f):req(f,'gone-287');authorise(f,r,by);
        const sent=watchSends(f);
        f.sor.inject('after-consume',()=>{action==='create'?f.sor.seed(A,NEW,{owner:'someone-else'}):remove(f,RECORD);});
        const out=call(f,r);
        assert.equal(error(out),'conflict',action==='create'?'a create whose record now exists is a conflict':'an update whose record is gone is a conflict, not a failed read');
        assert.equal(sent.length,0,'nothing is sent');assert.equal(f.count(),0);
        assert.deepEqual(properties(f,action==='create'?NEW:RECORD),action==='create'?{owner:'someone-else'}:null,'the record is as the other path left it');
        staysConsumed(f,by);
        repeats(f,r,'conflict',sent);
      }]);
    }
    await collect(items);
  });

  // 288
  add(288,'The bound of the check',async()=>{
    const items=[];
    for(const covered of both) {
      const stopped=(f,r,sent,out)=>{
        assert.equal(error(out),'execution_failed','a write whose check is older than the bound is answered execution_failed');
        assert.equal(sent.length,0,'nothing is sent after the bound');assert.equal(f.count(),0);
        staysConsumed(f,'person');
        repeats(f,r,'execution_failed',sent);
      };
      // The check is the read of step 2: hold the server between that read and the write.
      if(!covered&&Core.STEP_2_READ_IS_CHECK) {
        const late=f=>f.time(f.now()+bound()+1);
        items.push([placed(covered)+', held between the read of step 2 and the write',()=>{
          const f=make({covered}),r=req(f,'held-288');authorise(f,r);
          const sent=watchSends(f);f.sor.inject('before-consume',()=>late(f));
          stopped(f,r,sent,call(f,r));
        }],[placed(covered)+', the read of step 2 answered after the bound',()=>{
          const f=make({covered}),r=req(f,'slow-288');authorise(f,r);
          const sent=watchSends(f);f.sor.inject('before-get',()=>late(f));
          stopped(f,r,sent,call(f,r));
        }]);
        continue;
      }
      items.push([placed(covered)+', held between the check and the write',()=>{
        const f=make({covered}),r=req(f,'held-288');authorise(f,r);
        const sent=watchSends(f);let held=false;
        f.sor.inject('after-check',()=>{held=true;f.time(f.now()+bound()+1);});
        const out=call(f,r);
        stopped(f,r,sent,out);
        assert(held,'the server was held after its check and before it sent the write');
      }],[placed(covered)+', the first read of the check answered after the bound',()=>{
        const f=make({covered}),r=req(f,'slow-288');authorise(f,r);
        const sent=watchSends(f);
        f.sor.inject('after-consume',()=>f.sor.inject('before-get',()=>f.time(f.now()+bound()+1)));
        stopped(f,r,sent,call(f,r));
      }],[placed(covered)+', the first read of the check answered after the bound, with the record deleted meanwhile',()=>{
        // S64: past the bound the entry is not sent "whatever the check found".
        const f=make({covered}),r=req(f,'slow-gone-288');authorise(f,r);
        const sent=watchSends(f);
        f.sor.inject('after-consume',()=>f.sor.inject('before-get',()=>{f.time(f.now()+bound()+1);remove(f,RECORD);}));
        stopped(f,r,sent,call(f,r));
      }]);
    }
    // The sandbox's own: the bound is real time too. An instance whose clock stands still, or is
    // set back, does not send after it.
    for(const covered of both)if(covered||!Core.STEP_2_READ_IS_CHECK)items.push([placed(covered)+', held in real time while the clock of the server stands still',()=>{
      const f=make({covered}),r=req(f,'real-time-288');authorise(f,r);
      const sent=watchSends(f),realNow=Date.now;let out;
      f.sor.inject('after-check',()=>{Date.now=()=>realNow()+(bound()+1)*1000;});
      try {out=call(f,r);} finally {Date.now=realNow;}
      assert.equal(error(out),'execution_failed','a write whose check is older than the bound is answered execution_failed');
      assert.equal(sent.length,0,'nothing is sent after the bound');assert.equal(f.count(),0);
      staysConsumed(f,'person');
    }]);
    // The sandbox's own: the bound holds for the start of each entry's write (S64). It passes
    // while the first entry of two is written.
    for(const covered of both)items.push([placed(covered)+', the bound passes between two entries',()=>{
      const {f,r}=pair({covered});authorise(f,r);
      const sent=watchSends(f);
      f.sor.inject('before-record:'+FIRST,()=>f.time(f.now()+bound()+1));
      const out=call(f,r);
      firstOutcome(out,'partial');
      assert.deepEqual(out.result.entries?.map(e=>e.outcome),['success','not_sent'],'an entry that comes up after the bound is not sent');
      assert.deepEqual(recordedEntries(f),['success','not_sent']);
      assert.equal(f.count(),1,'one entry is written');staysConsumed(f,'person');
      repeats(f,r,'partial',sent);
    }]);
    items.push(['documentation',()=>assert(Core.CHECK_BOUND_SECONDS>0&&Core.CHECK_BOUND_SECONDS<=5,'the server documents a bound of at most 5 seconds')]);
    await collect(items);
  });

  // 289
  add(289,'Outcomes where a check stops an entry',async()=>{
    const items=[];
    for(const covered of afterConsumption) {
      items.push([placed(covered)+', a conflict and a failed read',()=>{
        const {f,r}=pair({covered});authorise(f,r);
        const sent=watchSends(f);let restore;
        f.sor.inject('after-consume',()=>{remove(f,FIRST);restore=failReads(f,{only:SECOND});});
        const out=call(f,r);restore?.();
        assert.equal(error(out),'conflict','the request is answered conflict where one entry is a conflict and the read for the other failed');
        assert.deepEqual(recordedEntries(f),['conflict','not_sent'],'the entry outcomes are conflict and not_sent');
        assert.equal(sent.length,0,'nothing is sent');staysConsumed(f);
        repeats(f,r,'conflict',sent);
      }],[placed(covered)+', both reads fail',()=>{
        const {f,r}=pair({covered});authorise(f,r);
        const sent=watchSends(f);let restore;
        f.sor.inject('after-consume',()=>{restore=failReads(f);});
        const out=call(f,r);restore?.();
        assert.equal(error(out),'execution_failed','the request is answered execution_failed where no check completed');
        assert.deepEqual(recordedEntries(f),['not_sent','not_sent'],'both entries are not_sent');
        assert.equal(sent.length,0,'nothing is sent');staysConsumed(f);
        repeats(f,r,'execution_failed',sent);
      }]);
      // (c) is for a server that checks and writes entry by entry.
      if(Core.CHECKS_ENTRY_BY_ENTRY)items.push([placed(covered)+', a success and a failed read',()=>{
        const {f,r}=pair({covered});authorise(f,r);
        const sent=watchSends(f);let restore;
        f.sor.inject('before-record:'+FIRST,()=>{restore=failReads(f,{only:SECOND});});
        const out=call(f,r);restore?.();
        firstOutcome(out,'partial');
        assert.deepEqual(out.result.entries?.map(e=>e.outcome),['success','not_sent'],'the entry outcomes are success and not_sent');
        assert.equal(f.count(),1,'one entry is written');
        assert.deepEqual(repeats(f,r,'partial',sent).result.entries?.map(e=>e.outcome),['success','not_sent']);
      }]);
      // (d) The first identifier comes to resolve to another record after the check, and
      // the system of record refuses the second entry as a conflict.
      items.push([placed(covered)+', a misdirected entry and a conflict',()=>{
        const {f,r}=pair({covered});authorise(f,r);
        const sent=watchSends(f);
        f.sor.inject('before-write',()=>f.sor.merge(A,FIRST,OTHER));
        f.sor.inject('before-record:'+SECOND,()=>{throw Error('conflict');});
        const out=call(f,r);
        firstOutcome(out,'misdirected');
        assert.equal(storedOutcome(f),'misdirected','the outcome of the request is misdirected where no entry succeeded and one was misdirected');
        assert.deepEqual(out.result.entries?.map(e=>e.outcome),['misdirected','conflict'],'the entry outcomes are misdirected and conflict');
        const again=repeats(f,r,'misdirected',sent);
        assert.deepEqual(again.result.entries?.map(e=>e.outcome),['misdirected','conflict'],'the identical request returns the same entry outcomes');
      }],
      // The sandbox's own: an entry whose answer was lost. It is not sent again, its record is
      // kept while it is unknown, and only what the server learns of it settles it (S69(3)).
      [placed(covered)+', a success and a lost answer',()=>{
        const {f,r}=pair({covered});authorise(f,r);
        const sent=watchSends(f);
        f.sor.inject('before-record:'+SECOND,()=>{throw Object.assign(Error('response lost'),{lost:true});});
        const out=call(f,r);
        firstOutcome(out,'partial');
        assert.deepEqual(out.result.entries.map(e=>e.outcome),['success','unknown'],'the entry whose answer was lost is unknown');
        const again=repeats(f,r,'partial',sent).result;
        assert.deepEqual(again.entries.map(e=>e.outcome),['success','unknown']);
        assert.equal(again.outcome,out.result.outcome,'the identical request gives the outcome of the request as the first answer did');
        const hash=f.core.db.prepare('SELECT change_hash h FROM outcomes').get().h;
        f.time(f.now()+100000);f.pending.cleanup();
        assert.equal(n(f,"pending WHERE status='consumed'"),1,'the consumed record is kept while an entry is unknown');
        const settled={outcome:'partial',changed:1,entries:[{id:FIRST,outcome:'success'},{id:SECOND,outcome:'execution_failed'}]};
        f.core.learnOutcome(hash,settled);
        assert.deepEqual(repeats(f,r,'partial',sent).result.entries,settled.entries,'the learned outcome of the entry is recorded');
        f.core.learnOutcome(hash,{outcome:'success',changed:2});
        repeats(f,r,'partial',sent); // nothing unknown is left, so nothing changes any more
      }]);
    }
    await collect(items);
  });

  // 290
  add(290,'No conditional write, no write by default',async()=>{
    const refusedUntouched=(f,r)=>{
      const reads=f.sor.reads(),sent=watchSends(f),out=call(f,r);
      assert.equal(error(out),'permission_denied','the operation is refused while the mode is not enabled');
      for(const member of ['change_hash','request_key','change','approval_url'])assert(!Object.hasOwn(out.approval,member),'the refusal carries no '+member);
      assert.equal(f.sor.reads(),reads,'no record state is read');
      assert.equal(n(f,'pending'),0,'no approval record is created');assert.equal(n(f,'contexts'),0,'no approval context is created');
      assert.equal(sent.length,0,'nothing is sent');assert.equal(f.count(),0);
      return out.approval;
    };
    const items=[];
    for(const reader of [true,false])items.push([reader?'reader':'non-reader',()=>{
      const answers=[RECORD,'rec-MISSING-290'].map(id=>{
        const f=make({covered:true,mode:false});if(!reader)nonReader(f);
        return refusedUntouched(f,updateOf(f,[[id,'wanted-290']]));
      });
      assert.deepEqual(answers[1],answers[0],'the answer is the same for an existing and a missing record');
    }]);
    const copyOf=f=>f.req({objectType:'contact',source:RECORD,target:'forbidden-record'},{operation:COPY});
    items.push(['a covered query that uses `resolved` and no `preconditions`',()=>{
      const f=make({covered:true,mode:false});
      assert.equal(f.core.coveredBy(f.core.settings(),QUERY).preconditions,false,'fixture: the query uses no preconditions');
      refusedUntouched(f,queryOf(f));
    }],['an operation that copies a value from a record',()=>{
      // A copy is covered. This server's copy uses `preconditions` (Core.coveredBy), so it is
      // refused like the update; a copy that does not is asked for as a covered operation.
      const f=make({covered:true,mode:false}),r=copyOf(f);
      if(f.core.coveredBy(f.core.settings(),COPY).preconditions)refusedUntouched(f,r);
      else {
        const out=call(f,r);
        assert.equal(error(out),'approval_required','a copy that uses no preconditions gets an approval request');
        assert(Object.hasOwn(out.approval,'request_key'),'the refusal is that of a covered operation');
      }
    }],['a copy on a deployment that offers no covered operation',()=>{
      // With `preconditions` off the sandbox offers its covered query no server-issued
      // approval, and S66 gives the answer. The copy is covered too and gets the same one.
      // The write is conditional here, so S28 does not refuse either of them first.
      const f=make({conditional:true});f.sor.permission(A,P,COPY);
      assert.equal(error(call(f,queryOf(f))),'approver_not_authorized','fixture: this deployment offers no covered operation');
      const out=call(f,copyOf(f));
      assert.equal(error(out),'approver_not_authorized','the copy is not offered as an operation that is not covered');
      assert.equal(n(f,'pending'),0,'no approval record is created for the copy');
    }],['the deployment record',()=>assert.deepEqual(modeOf(make({covered:true,mode:false})),[],'the deployment record shows that no operation is in the mode')
    ],['a system of record with a conditional write',()=>{
      const f=make({covered:true,conditional:true});ask(f,req(f,'wanted-290'));
      // The sandbox's own: the hard limit of the setting (Section 11.1, S81).
      assert.throws(()=>f.core.admin(admin,'settings',{checked_not_atomic_operations:[OP]}),/checked_not_atomic_operations/,'the mode is refused where the write is conditional');
      assert.equal(f.core.records().at(-1).outcome,'refused','the refusal is recorded');
      assert.throws(()=>new Core(f.sor,{adminCredential:admin,now:f.now,settings:{checked_not_atomic_operations:[OP]}}),/makes the write conditional/,'a server does not start with the mode where the write is conditional');
      assert.deepEqual(modeOf(f),[],'no operation is in the mode');
    }]);
    await collect(items);
  });

  // 291
  add(291,'A change after consumption is found',async()=>{
    const items=[];
    function run(reader,by,change) {
      const f=make({covered:true});if(!reader)nonReader(f);
      const r=req(f,'wanted-291');authorise(f,r,by);
      const sent=watchSends(f);
      f.sor.inject('after-consume',()=>change==='deleted'?remove(f,RECORD):elsewhere(f,RECORD,{owner:'changed-291'}));
      const out=call(f,r);
      assert.equal(error(out),'conflict','a record '+change+' after consumption is a conflict');
      assert.equal(sent.length,0,'nothing is sent');assert.equal(f.count(),0);
      assert.equal(properties(f,RECORD)?.owner,change==='deleted'?undefined:'changed-291','the value the other path wrote stays');
      staysConsumed(f,by);
      const again=repeats(f,r,'conflict',sent);
      change==='deleted'?f.sor.seed(A,RECORD,OLD):elsewhere(f,RECORD,OLD);
      return [out.approval,again.approval,repeats(f,r,'conflict',sent).approval];
    }
    for(const by of by2) {
      items.push(['reader, '+by,()=>run(true,by,'changed')],['non-reader, '+by,()=>{
        const changed=run(false,by,'changed'),deleted=run(false,by,'deleted');
        assert.deepEqual(deleted,changed,'a non-reader is not told whether the record was changed or deleted');
        for(const approval of changed)assert(!Object.hasOwn(approval,'change_hash'),'a non-reader gets no change_hash');
      }]);
      for(const reader of [true,false])items.push([(reader?'reader, ':'non-reader, ')+by+', no change',()=>{
        const f=make({covered:true});if(!reader)nonReader(f);
        const r=req(f,'wanted-291');authorise(f,r,by);
        const sent=watchSends(f),out=call(f,r);
        assert(out.ok,'the write runs where nothing changed, not '+error(out));
        assert.equal(sent.length,1,'the write is sent once');assert.equal(f.count(),1,'one write');
        repeats(f,r,'success',sent);
      }]);
    }
    // S29: the state bound for each selected record is that it meets the condition by which
    // the query selected it. The check evaluates that on the record and runs no query.
    items.push(['a covered query without preconditions, one selected record no longer matches',()=>{
      const f=make({covered:true,mode:false});setMode(f,[QUERY]);
      f.sor.seed(A,SECOND,{lifecycle_stage:'lead',owner:'old-291'});
      const r=queryOf(f,'query-291');authorise(f,r);
      let queries=0;
      f.sor.inject('after-consume',()=>{
        elsewhere(f,SECOND,{lifecycle_stage:'customer'});
        const query=f.sor.query.bind(f.sor);f.sor.query=(...given)=>{queries++;return query(...given);};
      });
      call(f,r);
      const ranAgain=queries,entries=recordedEntries(f);
      assert.equal(used(f),1,'fixture: the approval of the query was consumed');
      assert.deepEqual(properties(f,SECOND),{lifecycle_stage:'customer',owner:'old-291'},'the record the query no longer selects is not written');
      assert.equal(ranAgain,0,'the query is not run again after consumption');
      // Only the changed record can be a conflict. The other is written, or not sent where the
      // server sends nothing for a request with an entry that failed its check (S77).
      assert.equal(entries?.length,2,'an outcome is recorded for each selected record: '+JSON.stringify(entries));
      assert.equal(entries.filter(e=>e==='conflict').length,1,'the entry of the record the query no longer selects is conflict: '+JSON.stringify(entries));
      const other=entries.find(e=>e!=='conflict');
      assert(['success','not_sent'].includes(other),'the other selected record is written or not_sent: '+other);
      assert.equal(f.count(),other==='success'?1:0,'the writes made are those of the recorded entry outcomes');
      assert.equal(properties(f,RECORD).owner,other==='success'?'query-291':OLD.owner,'the other selected record is as its entry outcome says');
      assert.equal(recordedOf(call(f,r))?.outcome,other==='success'?'partial':'conflict','the outcome of the request follows from its entries');
    }]);
    // The sandbox's own: a system of record with a conditional write refuses these itself.
    items.push(['a conditional write, one selected record no longer matches the query',()=>{
      const f=make({covered:true,conditional:true});
      f.sor.seed(A,SECOND,{lifecycle_stage:'lead',owner:'old-291'});
      const r=queryOf(f,'query-291');authorise(f,r);
      f.sor.inject('after-consume',()=>elsewhere(f,SECOND,{lifecycle_stage:'customer'}));
      const out=call(f,r);
      assert.deepEqual(properties(f,SECOND),{lifecycle_stage:'customer',owner:'old-291'},'the record the query no longer selects is not written');
      assert.deepEqual(out.result?.entries?.map(e=>e.outcome),['success','conflict'],'the entry is a conflict');
    }],['a conditional write, the record replaced by another with the same version',()=>{
      const f=make({covered:true,conditional:true}),r=req(f,'wanted-291');authorise(f,r);
      f.sor.inject('after-consume',()=>f.sor.seed(A,RECORD,{...OLD,owner:'replaced-291'}));
      assert.equal(error(call(f,r)),'conflict','the state that was hashed no longer holds');
      assert.equal(properties(f,RECORD).owner,'replaced-291','the value the other path wrote stays');
    }],...['update','delete','create'].map(action=>['a conditional write, the record deleted and created again with the same version while it is written, '+action,()=>{
      // The system of record compares the condition and writes in one step, so another path
      // either comes before the comparison, which then fails, or after the write.
      const f=make({covered:true,conditional:true});
      const r=action==='delete'?f.req({objectType:'contact',records:[{id:RECORD}]},{operation:DELETE}):action==='create'?createOf(f):req(f,'wanted-291');
      const id=action==='create'?NEW:RECORD;
      authorise(f,r);
      let reached=false,replaced=false;
      f.sor.inject('after-consume',()=>{
        const get=f.sor.get.bind(f.sor);
        f.sor.get=(...given)=>{
          const row=get(...given);
          if(reached)return row;
          reached=true;
          const other=new DatabaseSync(f.db);
          try {
            other.exec('PRAGMA busy_timeout=0; BEGIN IMMEDIATE');
            other.prepare('DELETE FROM records WHERE account=? AND id=?').run(A,id);
            other.prepare('INSERT INTO records VALUES(?,?,?,?,1)').run(A,id,'contact',JSON.stringify({...OLD,owner:'created-again-291'}));
            other.exec('COMMIT');replaced=true;
          } catch(e) {if(!/locked|busy/i.test(e.message))throw e;}
          finally {other.close();}
          return row;
        };
      });
      const out=call(f,r);
      assert(reached,'fixture: the system of record read the record for the write');
      if(!replaced)return assert(out.ok,'the write runs where the other path could not come between: '+error(out));
      assert.equal(properties(f,id)?.owner,'created-again-291','the record created again is not written over');
      assert.equal(error(out),'conflict','the state that was hashed no longer holds');
    }]));
    // Section 7: the message says which cause of a conflict it was, to a reader only, also
    // when it is given as the recorded outcome.
    for(const conditional of both)items.push([(conditional?'a conditional write':'the check before the write')+', the cause of a conflict',()=>{
      const messages=reader=>Object.fromEntries([['changed',f=>elsewhere(f,RECORD,{owner:'changed-291'})],['gone',f=>remove(f,RECORD)],['exists',f=>f.sor.seed(A,NEW,{owner:'someone-else'})]].map(([cause,happen])=>{
        const f=make({covered:true,conditional});if(!reader)nonReader(f);
        const r=cause==='exists'?createOf(f):req(f,'cause-291');authorise(f,r);
        f.sor.inject('after-consume',()=>happen(f));
        const first=call(f,r),again=call(f,r);
        for(const out of [first,again])assert.equal(error(out),'conflict');
        assert(again.approval.message.startsWith(first.approval.message),'the recorded outcome is given in the same words');
        return [cause,first.approval.message];
      }));
      const told=messages(true),untold=messages(false);
      assert.match(told.changed,/changed after the approval/);assert.match(told.gone,/\bgone\b/);assert.match(told.exists,/exists already/);
      assert.equal(new Set(Object.values(untold)).size,1,'a non-reader is not told which cause it was');
      assert(!Object.values(told).includes(untold.changed),'a reader is told more than a non-reader');
    }]);
    items.push(['the deployment record',()=>assert.deepEqual(modeOf(make({covered:true})),[OP],'the deployment record shows the operation in the mode')]);
    await collect(items);
  });

  // 292. The two requests run on two server instances over one database. The instance that
  // is held runs here, and its hook blocks this thread; the other runs in a worker. Both
  // write their steps, in order, to one shared list.
  const HELD=1,ANSWERED=2,CONSUMED=3,CHECK=4,SENT=5,VERIFIED=6,WROTE=7;
  // One operation of the deployment that is not covered beside the covered one.
  function uncover(core,operation) {
    const coveredBy=core.coveredBy.bind(core);
    core.coveredBy=(s,op)=>op===operation?{preconditions:false,resolved:false,copied:false,any:false}:coveredBy(s,op);
  }
  // `holdAt`: 'check', between the check and the write; 'answer', after the write was sent and
  // before its answer. `otherStarts`: 'request', the other request arrives while the first is
  // held; 'check', it has consumed its approval before and goes on to its check meanwhile.
  async function race(f,{holder,other,holdAt,otherStarts}) {
    const words=new Int32Array(new SharedArrayBuffer(4*256)),pause=new Int32Array(new SharedArrayBuffer(4));
    const push=code=>{Atomics.store(words,2+Atomics.add(words,0,1),code);};
    const steps=()=>[...words.slice(2,2+Atomics.load(words,0))];
    const sleep=ms=>Atomics.wait(pause,0,0,ms);
    const release=()=>{Atomics.store(words,1,1);Atomics.notify(words,1);};
    const code=`const {parentPort,workerData:d}=require('node:worker_threads');
      (async()=>{const {Sor}=await import(d.root+'src/sor.mjs'),{Core}=await import(d.root+'src/core.mjs'),{ServerIssued}=await import(d.root+'src/server-issued.mjs');
        const words=new Int32Array(d.shared),push=code=>{Atomics.store(words,2+Atomics.add(words,0,1),code);};
        const sor=new Sor(d.db);sor.conditional=false;
        const core=new Core(sor,{adminCredential:d.admin,now:()=>d.now});new ServerIssued(core);
        const coveredBy=core.coveredBy.bind(core);
        core.coveredBy=(s,op)=>op===d.uncovered?{preconditions:false,resolved:false,copied:false,any:false}:coveredBy(s,op);
        const wait=()=>{parentPort.postMessage({ready:true});Atomics.wait(words,1,0,20000);};
        sor.inject('after-consume',()=>{push(${CONSUMED});sor.inject('before-get',()=>push(${CHECK}));if(d.otherStarts==='check')wait();});
        sor.inject('before-write',()=>push(${SENT}));
        sor.inject('before-get',()=>push(${VERIFIED})); // the first read of its verification
        if(d.otherStarts==='request')wait();
        const result=core.handle(d.req);sor.close();parentPort.postMessage({result});})().catch(e=>{throw e;});`;
    const worker=new Worker(code,{eval:true,workerData:{root:new URL('../',import.meta.url).href,db:f.db,admin,now:f.now(),req:other,otherStarts,uncovered:HTTP,shared:words.buffer}});
    let isReady;const ready=new Promise(resolve=>{isReady=resolve;});
    const result=new Promise((resolve,reject)=>{
      worker.on('error',reject);worker.on('exit',c=>reject(Error('the second instance ended without an answer ('+c+')')));
      worker.on('message',m=>{if(m.ready)isReady();if(m.result)resolve(m.result);});
    });
    result.catch(()=>{}); // reported where it is awaited
    try {
      await Promise.race([ready,result]);
      let held=false;
      const hold=()=>{
        if(held)return;held=true;push(HELD);release();
        for(let i=0;i<150&&!steps().includes(CONSUMED);i++)sleep(10);
        sleep(300); // time in which the other request would start its check, were it allowed to
      };
      // A server that has no point between its check and its write is held as its write is
      // sent, which is inside the same window.
      if(holdAt==='check')f.sor.inject('after-check',hold);
      f.sor.inject('before-write',()=>{if(holdAt==='check')hold();push(WROTE);}); // the write of the first request is sent
      f.sor.inject('after-write',()=>{if(holdAt==='answer')hold();push(ANSWERED);});
      const first=f.core.handle(holder);release();
      const second=await result,list=steps(),at=c=>list.indexOf(c);
      assert(held,'fixture: the first request was held: '+error(first));
      assert(first.ok,'the request that was held writes: '+error(first));
      // A server that verifies the second request only after the first write was sent finds its approval
      // stale and consumes nothing.
      const reverified=at(CONSUMED)<0&&error(second)==='approval_required';
      assert(at(CONSUMED)>=0||reverified,'fixture: the second request consumed its approval: '+error(second));
      return {first,second,reverified,answered:at(ANSWERED),wrote:at(WROTE),verified:at(VERIFIED),check:at(CHECK),sent:at(SENT)};
    } finally {await worker.terminate();}
  }
  function twoApproved(secondOperation=OP) {
    const f=make({covered:true});uncover(f.core,HTTP);
    const covered=req(f,'first-292'),second=req(f,'second-292',{operation:secondOperation});
    const tokens=[ask(f,covered),ask(f,second)];
    for(const token of tokens)decide(f,token,'person');
    return {f,covered,second};
  }
  const after=(step,answer)=>step===-1||step>answer;
  function losesToFirst(out) {
    if(out.reverified)assert(out.wrote>=0&&out.verified>out.wrote,'approval_required is given only where the second request was verified after the first write was sent');
    else if(out.check===-1)assert.equal(error(out.second),'execution_failed','a check that could not start within the documented time is execution_failed');
    else assert.equal(error(out.second),'conflict','the check of the second request finds the change of the first');
    assert.equal(out.sent,-1,'the second request sends nothing');
  }
  add(292,'Two approved changes to one record',()=>collect([
    ['both covered',async()=>{
      const {f,covered,second}=twoApproved(),out=await race(f,{holder:covered,other:second,holdAt:'check',otherStarts:'request'});
      assert(after(out.check,out.answered),'the second request does not start its check while the first is between its check and the answer to its write');
      losesToFirst(out);
      assert.equal(f.count(),1,'one write');assert.equal(properties(f,RECORD).owner,'first-292','the first change stands');
    }],
    ['the second not covered',async()=>{
      const {f,covered,second}=twoApproved(HTTP),out=await race(f,{holder:covered,other:second,holdAt:'check',otherStarts:'request'});
      assert(after(out.check,out.answered),'the request that is not covered does not start its check while the first is held');
      assert(after(out.sent,out.answered),'the request that is not covered does not send its write while the first is held');
    }],
    ['a write that is not covered was sent and is not answered',async()=>{
      const {f,covered,second}=twoApproved(HTTP),out=await race(f,{holder:second,other:covered,holdAt:'answer',otherStarts:'check'});
      assert(after(out.check,out.answered),'the covered request does not start its check while another write to the record is unanswered');
      losesToFirst(out);
      assert.equal(f.count(),1,'one write');assert.equal(properties(f,RECORD).owner,'second-292','the change that was answered first stands');
    }],
    // The sandbox's own: the reservation of an instance that stopped ends at its time.
    ['a stopped instance',()=>{
      const reserved=until=>{
        const f=make({covered:true}),r=req(f,'stopped-292');authorise(f,r);
        f.core.db.prepare('INSERT INTO write_exclusions VALUES(?,?,?,?)').run(A,RECORD,'stopped',until);
        const sent=watchSends(f),reads=[];
        f.sor.inject('after-consume',()=>reads.push(f.sor.reads()));
        const out=call(f,r);reads.push(f.sor.reads());
        return {out,sent,reads};
      };
      const {out,sent,reads}=reserved(Date.now()+60000);
      assert.equal(error(out),'execution_failed','a check that cannot start in time did not complete');
      assert.equal(sent.length,0,'nothing is sent');assert.equal(reads[1],reads[0],'no check is started');
      const after=reserved(Date.now()-1);
      assert(after.out.ok,'the write runs after the reservation ended');assert.equal(after.sent.length,1);
    }],
    // The sandbox's own: all records of a request are reserved in one step, so a request that
    // must wait for one of them does not hold the others.
    ['a request for two records, one of them reserved',()=>{
      const {f,r}=pair({covered:true});authorise(f,r);
      f.core.db.prepare('INSERT INTO write_exclusions VALUES(?,?,?,?)').run(A,SECOND,'other',Date.now()+60000);
      const sent=watchSends(f),out=call(f,r);
      assert.equal(error(out),'execution_failed','a check that cannot start in time did not complete');
      assert.equal(sent.length,0,'nothing is sent');
      assert.deepEqual(f.core.db.prepare('SELECT record,holder FROM write_exclusions').all().map(x=>({...x})),[{record:SECOND,holder:'other'}],'no record of the request stays reserved');
    }],
    // The sandbox's own: the stand-in system of record answers a write with the record as that
    // write left it, read before another write can come. Off: stored-record-read-after-commit.
    ['the record that a write returns',()=>{
      const sor=new Sor(':memory:'),exec=sor.db.exec.bind(sor.db);let other=false;sor.seed(A,RECORD,OLD);
      sor.db.exec=sql=>{const out=exec(sql);if(sql==='COMMIT'&&!other){other=true;sor.seed(A,RECORD,{owner:'other-292'});}return out;};
      const out=sor.write(A,[{id:RECORD,properties:{owner:'returned-292'}}],'update','contact');sor.close();
      assert(other,'fixture: no other write came');assert.equal(out.stored[0].properties.owner,'returned-292');
    }],
    // The sandbox's own: the reservation ends with the write, however the write ends.
    ...both.flatMap(covered=>[
      ['a success',()=>{},'a result'],
      ['a conflict',f=>f.sor.inject('after-consume',()=>remove(f,RECORD)),'conflict'],
      ['a refused write',f=>f.sor.inject('before-write',()=>{throw Error('refused');}),'execution_failed'],
      ['a lost answer',f=>f.sor.inject('after-write',()=>{throw Error('response lost');}),'a result'],
      ['a check that did not complete',f=>f.sor.inject('after-consume',()=>{const restore=failReads(f);f.sor.inject('after-check',restore);}),'execution_failed'],
      ['a check past its bound',f=>f.sor.inject('after-check',()=>f.time(f.now()+bound()+1)),'execution_failed'],
    ].map(([how,arrange,expected])=>[placed(covered)+', the next write to the record after '+how,()=>{
      const f=make({covered}),r=req(f,'ended-292');authorise(f,r);arrange(f);
      assert(error(call(f,r)).startsWith(expected),'fixture: the first request ended as arranged');
      if(expected==='conflict')f.sor.seed(A,RECORD,OLD);
      const next=req(f,'next-292');authorise(f,next);
      const out=call(f,next);
      assert(out.ok,'the next approved write to the record proceeds: '+error(out));
      assert.equal(properties(f,RECORD).owner,'next-292');
    }])),
  ]));

  // 293
  add(293,'One record named twice',async()=>{
    const twice=f=>updateOf(f,[[RECORD,'one-293'],[RECORD,'two-293']]);
    const written=options=>()=>{
      const f=make(options),r=twice(f);authorise(f,r);
      const out=call(f,r);
      assert(out.ok,'neither entry fails against the write of the other: '+error(out));
      assert.equal(storedOutcome(f),'success','no entry is a conflict');
      assert.equal(out.result.changed,2,'the count is 2');assert.equal(f.count(),2,'both entries are written');
      assert.deepEqual(f.core.db.prepare('SELECT properties FROM history ORDER BY seq').all().map(x=>JSON.parse(x.properties).owner),['one-293','two-293'],'the entries are written in order');
      assert.equal(properties(f,RECORD).owner,'two-293','the later entry stands');
    };
    await collect([
      ['the mode, no change',written({covered:true})],
      ['a conditional write, no change',written({covered:true,conditional:true})],
      ['the mode, changed after consumption',()=>{
        const f=make({covered:true}),r=twice(f);authorise(f,r);
        const sent=watchSends(f);
        f.sor.inject('after-consume',()=>elsewhere(f,RECORD,{owner:'changed-293'}));
        const out=call(f,r);
        assert.equal(error(out),'conflict','a change found by the check is a conflict');
        assert.deepEqual(recordedEntries(f),['conflict','conflict'],'both entries are conflict');
        assert.equal(sent.length,0,'neither entry is sent');assert.equal(f.count(),0);
        assert.equal(properties(f,RECORD).owner,'changed-293','the value the other path wrote stays');
      }],
    ]);
  });

  // 294
  add(294,'Disabling the mode closes approvals',async()=>{
    async function started() {
      const f=make({covered:true}),b=browser(f);await b.login();
      const pending=req(f,'pending-294'),approved=req(f,'approved-294');
      const requests=[[pending,ask(f,pending)],[approved,authorise(f,approved)]];
      return {f,b,requests,approved};
    }
    const denied=(f,r,label='the request')=>{
      const out=call(f,r);
      assert.equal(error(out),'permission_denied',label+' is refused while the mode is not enabled');
      assert(!Object.hasOwn(out.approval,'request_key'),'the refusal carries no request_key');
    };
    async function pagesSayClosed(b,requests) {
      for(const [r,token] of requests) {
        const {body,text}=await pageText(b,token),owner=r.args.records[0].properties.owner;
        assert.match(text,/setting changed|setting was changed|settings changed/i,'the page of '+owner+' says that a setting changed');
        assert.doesNotMatch(body,/name="decision"/,'the page of '+owner+' offers no decision');
      }
    }
    function startsAgain(f,requests) {
      const writes=f.count();
      for(const [r] of requests) {
        const out=call(f,answered(r,'decline'));
        assert.equal(error(out),'approval_cancelled','after the mode is enabled again a decline is answered approval_cancelled');
        assert.equal(out.approval.retry_after,0,'the decline cancels and locks nothing');
      }
      assert.equal(n(f,"pending WHERE status IN ('pending','approved')"),0,'no closed record is open again');
      for(const [r] of requests) {
        const out=call(f,r);
        assert.equal(error(out),'approval_required','a request whose approval was closed needs a new approval');
        assert(out.approval.approval_url,'the new approval request has a link');
      }
      assert.equal(n(f,"pending WHERE status='pending'"),requests.length,'each request has one new pending record');
      assert.equal(f.count(),writes,'nothing is written');
    }
    const items=[['pending and approved',async()=>{
      const {f,b,requests}=await started();
      disable(f);
      assert.equal(n(f,"pending WHERE status='superseded'"),2,'the change of the setting closes both records itself');
      await pagesSayClosed(b,requests);
      const [undecided,decided]=await Promise.all(requests.map(([,token])=>pageText(b,token)));
      assert.match(decided.text,/setting changed after this approval/i,'the page of the approved request says that it was approved');
      assert.match(undecided.text,/closed without a decision/i,'the page of the pending request says that it was not decided');
      for(const action of ACTIONS)for(const [r] of requests)denied(f,answered(r,action),'a request with '+(action??'no response'));
      enable(f);
      startsAgain(f,requests);
    }],['a request consumed before',()=>{
      const f=make({covered:true}),r=req(f,'consumed-294');authorise(f,r);
      assert(call(f,r).ok,'fixture: the request ran');
      const sent=watchSends(f);disable(f);
      for(const action of ACTIONS)repeats(f,answered(r,action),'success',sent);
      // S28: only a repeat that carries no receipt is answered with the recorded outcome.
      denied(f,{...r,receipt:'receipt-294'},'a repeat that carries a receipt');
      assert.equal(sent.length,0,'nothing is sent');
      const other=req(f,'after-294');denied(f,other,'a new request');
    }]];
    // The setting cannot be read for a while; every other setting can, or none can.
    const UNREADABLE="UPDATE settings SET json=json_set(json,'$.checkedNotAtomicOperations','unreadable') WHERE id=1";
    const storedSettings=f=>f.core.db.prepare('SELECT json FROM settings WHERE id=1').get().json;
    const putBack=(f,json)=>f.core.db.prepare('UPDATE settings SET json=? WHERE id=1').run(json);
    for(const [what,damage] of [['the setting cannot be read',UNREADABLE],['no setting can be read',"UPDATE settings SET json='{not json' WHERE id=1"]])for(const action of ['decline',undefined])items.push([what+', a request with '+(action??'no response'),async()=>{
      const {f,b,requests,approved}=await started(),json=storedSettings(f);
      f.core.db.prepare(damage).run();
      try {denied(f,answered(approved,action),'the request');}
      finally {putBack(f,json);}
      await pagesSayClosed(b,requests);
      startsAgain(f,requests);
    }]);
    // S28(4), S81: an administrator's action that is refused is a step that finds the mode off too,
    // so an approval given before is not used once the row is put back. Nothing else was asked,
    // shown or decided meanwhile. Off: refused-administration-leaves-records.
    const NOTHING="UPDATE settings SET json='{not json' WHERE id=1",AS_IT_WAS='UPDATE settings SET json=json WHERE id=1';
    const elsewhereCore=f=>new Core(f.sor,{adminCredential:admin,now:f.now}); // an administrator's process without the pages
    const ACTS=[['a setting',core=>core.admin(admin,'settings',{pending_cap:3})],['the deployment record',core=>core.admin(admin,'deploymentRecord',{account:A})],
      ['a new issuer',core=>core.admin(admin,'issuer',{account:A,issuer:'https://refused.example',keys:[],operations:[OP],types:['person']})],
      ['the removal of an issuer',core=>core.admin(admin,'removeIssuer',{account:A,issuer:ISSUER})],
      ['a policy',core=>new Issuer(core).registerPolicy(admin,'policy-294','1',()=>true)]];
    for(const [what,damage,acts] of [['no setting can be read',NOTHING,ACTS],['every setting is lost','DELETE FROM settings',ACTS.slice(0,1)],
      ['the setting cannot be read',UNREADABLE,[['a value beyond its limit',core=>core.admin(admin,'settings',{pending_cap:101})],
        // Refused with an error that is not one about settings, and so not recorded, before as now.
        // Off: other-refusal-leaves-records.
        ['a key that another issuer has',core=>core.admin(admin,'issuer',{account:A,issuer:'https://other-294.example',keys:[jwk],operations:[OP],types:['person']}),[]]]]])
      for(const [act,run,recorded=['refused']] of acts)for(const apart of both)items.push([`${what}, ${act} refused to an administrator${apart?' in another process':''}`,async()=>{
        const {f,b,requests}=await started(),json=storedSettings(f),core=apart?elsewhereCore(f):f.core,records=f.core.records().length;
        f.core.db.prepare(damage).run();
        try {assert.throws(()=>run(core),/no setting can be read|pending_cap|key already registered/);}
        finally {f.core.db.prepare('INSERT OR REPLACE INTO settings VALUES(1,?)').run(json);}
        assert.deepEqual(f.core.records().slice(records).map(x=>x.outcome),recorded,'the record of the refusal');
        assert.equal(n(f,"pending WHERE status='superseded'"),2,'the refusal closes both records');
        await pagesSayClosed(b,requests);
        startsAgain(f,requests);
      }]);
    // With every setting readable the refusal closes nothing of an operation whose mode is in force.
    // An operation whose mode is off has no open record then, because the change of the setting
    // closed them, unless its records are from a time when the system of record made its writes
    // conditional. Such a record cannot be used, and the refusal, like any other step, closes it.
    items.push(['every setting can be read, an action refused, one operation in the mode and one not',()=>{
      const f=make({covered:true,conditional:true}),inMode=req(f,'in-mode-294'),off={...req(f,'off-294'),operation:HTTP};
      for(const r of [inMode,off])authorise(f,r);
      f.sor.conditional=false;
      f.core.db.prepare("UPDATE settings SET json=json_set(json,'$.checkedNotAtomicOperations',json(?)) WHERE id=1").run(JSON.stringify([OP]));
      assert.throws(()=>f.core.admin(admin,'settings',{pending_cap:101}),/pending_cap/);
      const statusOf=operation=>f.core.db.prepare("SELECT status FROM pending WHERE json_extract(json,'$.change.operation')=?").get(operation).status;
      assert.equal(statusOf(OP),'approved','the approval in the mode stands');assert.equal(statusOf(HTTP),'superseded');
      denied(f,off);assert(call(f,inMode).ok);assert.equal(f.count(),1);
    }]);
    // It closes nothing where the mode is in force or not needed, or for one who is no administrator.
    for(const [what,damage,run,conditional] of [['the mode in force',AS_IT_WAS,core=>core.admin(admin,'settings',{pending_cap:101})],
      ['another credential',NOTHING,core=>core.admin('not-'+admin,'settings',{pending_cap:3})],
      ["an agent's credential",NOTHING,core=>core.admin(admin,'settings',{pending_cap:3},{agent:true})],
      ['a conditional write',NOTHING,ACTS[0][1],true]])items.push(['an action refused, '+what,()=>{
        const f=make({covered:true,conditional:!!conditional}),r=req(f,'kept-294');authorise(f,r);const json=storedSettings(f);
        f.core.db.prepare(damage).run();
        try {assert.throws(()=>run(f.core));}finally {putBack(f,json);}
        assert.equal(n(f,"pending WHERE status='approved'"),1,'the approval stands');assert(call(f,r).ok);assert.equal(f.count(),1);
      }]);
    // The sandbox's own: the first step of a request in flight that finds the mode off is the
    // one that answers from the context. Nothing closed the records before it.
    for(const action of ACTIONS)items.push(['the setting cannot be read from the point where the context answers, a request with '+(action??'no response'),async()=>{
      const {f,b,requests,approved}=await started(),json=storedSettings(f),prelude=f.pending.coveredPrelude.bind(f.pending);
      let reached=false;
      f.pending.coveredPrelude=(...given)=>{reached=true;f.core.db.prepare(UNREADABLE).run();return prelude(...given);};
      try {denied(f,answered(approved,action),'the request in flight');}
      finally {putBack(f,json);f.pending.coveredPrelude=prelude;}
      assert(reached,'fixture: the request reached the context');
      await pagesSayClosed(b,requests);
      startsAgain(f,requests);
    }]);
    // The sandbox's own: an approval that lapsed unused is closed too, so that no answer to a
    // `decline` depends on whether a page was displayed (S30).
    for(const displayed of both)items.push(['a lapsed approval, '+(displayed?'':'not ')+'displayed before the mode was disabled',()=>{
      const f=make({covered:true}),r=req(f,'lapsed-294'),token=authorise(f,r);
      f.time(f.now()+301);
      if(displayed)f.pending.page(token,person,'lapsed-294');
      disable(f);enable(f);
      const {approval}=call(f,answered(r,'decline'));
      assert.equal(approval.error,'approval_cancelled');assert.equal(approval.retry_after,0,'the decline cancels and locks nothing');
    }]);
    // The sandbox's own (S58): a request that had expired when the mode was disabled was not
    // closed by the setting. Its links are expired links.
    items.push(['a request that had expired',async()=>{
      const f=make({covered:true}),b=browser(f);await b.login();
      const token=ask(f,req(f,'expired-294')),recordId=f.core.db.prepare('SELECT id FROM pending').get().id;
      f.time(f.now()+3601);disable(f);
      const unknown=(await b.show('0'.repeat(48))).body;
      for(const id of [token,recordId])assert.equal((await b.show(id)).body,unknown,'an expired link shows the page of an unknown link');
    }]);
    // The sandbox's own: a mode enabled at start is disabled like one enabled later, by either
    // name of the setting, also in a store written by an earlier version.
    for(const name of ['checked_not_atomic_operations','checkedNotAtomicOperations'])for(const kept of both)items.push(['the mode enabled at start by the name '+name+(kept?', the store holding that name':''),()=>{
      const f=make({covered:true,mode:false});
      const json=storedSettings(f),row=JSON.parse(json);
      if(kept) {if(name!=='checkedNotAtomicOperations')delete row.checkedNotAtomicOperations;putBack(f,JSON.stringify({...row,[name]:[OP]}));}
      else {
        // A new store: nothing of the server's own is in it.
        for(const table of ['settings','audit','deployments','issuers'])f.core.db.exec('DROP TABLE '+table);
        f.core=new Core(f.sor,{...f.options,settings:{preconditions:true,[name]:[OP]}});
        f.core.admin(admin,'settings',{grantConfig:row.grantConfig});f.pending=new ServerIssued(f.core);
      }
      const pending=req(f,'pending-294'),approved=req(f,'approved-294');
      ask(f,pending);authorise(f,approved);
      disable(f);
      assert.deepEqual(modeOf(f),[],'the deployment record shows that no operation is in the mode');
      assert.equal(n(f,"pending WHERE status='superseded'"),2,'both records are closed by the change of the setting');
      const change=f.core.records().filter(x=>x.record_phase==='settings').at(-1).action_detail.changed.checked_not_atomic_operations;
      assert.deepEqual(change,{old:[OP],new:[]},'the audit record has the old and the new value');
      denied(f,approved);
    }]);
    // An administrator's process beside the server does not know what the system of record can
    // do: taking the operation off the list closes its records all the same.
    // Off: mode-change-trusts-own-process.
    items.push(['the mode disabled by a process that has not looked at the system of record',async()=>{
      const {f,b,requests}=await started(),sor=new Sor(f.db);
      try {new Core(sor,{adminCredential:admin,now:f.options.now}).admin(admin,'settings',{checked_not_atomic_operations:[]});}finally{sor.close();}
      assert.equal(n(f,"pending WHERE status IN ('pending','approved')"),0,'the records stay open');
      enable(f);await pagesSayClosed(b,requests);startsAgain(f,requests);
    }]);
    // The same for the outcome of a context, asked for by itself. Off: context-outcome-leaves-open.
    for(const [what,damage] of [['the setting cannot be read',UNREADABLE],['no setting can be read',"UPDATE settings SET json='{not json' WHERE id=1"]])items.push(['the outcome of a context while '+what,()=>{
      const f=make({covered:true}),token=authorise(f,req(f,'context-294')),json=storedSettings(f);
      f.core.db.prepare(damage).run();
      try{assert.equal(f.pending.outcome(token).kind,'settings_changed');}finally{putBack(f,json);}
      assert.equal(n(f,"pending WHERE status='approved'"),0,'the record is closed');
    }]);
    // The same where the context, or the record, was decided: giving its outcome closes the
    // operation's other records. Off: decided-context-outcome-leaves-open,
    // granted-record-outcome-leaves-open.
    for(const [what,arrange,outcome] of [
      ['the outcome of a denied context',(f,token)=>{const d=f.pending.page(token,person,'denied-294');f.pending.decideNamed(token,d.recordId,person,id=>f.pending.decide(id,person,false,'denied-294'));return ()=>f.pending.contextOutcome(token);},'deny'],
      ['the outcome of a record on which a grant was made',(f,token)=>{const {id}=f.core.db.prepare('SELECT id FROM pending').get();decide(f,token,'grant');return ()=>f.pending.outcome(id);},'grant'],
    ])items.push([what+' while the setting cannot be read',()=>{
      const f=make({covered:true});f.sor.seed(A,SECOND,{owner:'old'});
      const show=arrange(f,ask(f,req(f,'outcome-294')));
      ask(f,updateOf(f,[[SECOND,'other-294']]));
      const json=storedSettings(f);f.core.db.prepare(UNREADABLE).run();
      try{assert.equal(show().kind,outcome);}finally{putBack(f,json);}
      assert.equal(n(f,"pending WHERE status IN ('pending','approved')"),0,'the other record stays open');
    }]);
    // S81 with S15: where no setting can be read, an operation that needs no mode is refused as
    // well, since the defaults could treat a covered one as not covered. Nothing is closed,
    // created or consumed, and the store is left as it is, also by a server that starts on it: a
    // store that has been used is no new one because its row is gone. Off: lost-settings-row-replaced.
    // Off: unreadable-settings-run-as-defaults.
    const DAMAGE=[['the row is no JSON',"UPDATE settings SET json='{not json' WHERE id=1"],['the row holds no object',"UPDATE settings SET json='null' WHERE id=1"],['there is no row','DELETE FROM settings']];
    const restore=(f,json)=>f.core.db.prepare('INSERT OR REPLACE INTO settings VALUES(1,?)').run(json);
    const recordsOf=f=>JSON.stringify(['pending','contexts','used','outcomes','server_grants','deployments'].map(t=>f.core.db.prepare('SELECT * FROM '+t).all()));
    for(const [what,damage] of DAMAGE)for(const covered of both)for(const by of [undefined,...by2])for(const again of both)items.push([`${what}, ${covered?'a covered operation with conditional writes':'an operation that is not covered'}, ${by?'authorised by a '+by:'not approved'}${again?', the server started again':''}`,()=>{
      const f=make({covered,conditional:true}),r=req(f,'unreadable-294');if(by)authorise(f,r,by);
      if(!by)call(f,req(f,'fixture-294')); // the deployment record is in the chain
      const json=storedSettings(f),before=recordsOf(f),sent=watchSends(f);
      f.core.db.prepare(damage).run();
      if(again) {f.core=new Core(f.sor,{adminCredential:admin,now:f.options.now});f.pending=new ServerIssued(f.core);}
      for(const action of ACTIONS) {
        const out=call(f,answered(r,action));
        assert.equal(error(out),'approval_unavailable','a request with '+(action??'no response'));
        assert(!Object.hasOwn(out.approval,'approval_url'),'the refusal asks for no approval');
      }
      assert.equal(sent.length,0,'nothing is sent');assert.equal(recordsOf(f),before,'an approval, a grant or a deployment record changed');
      if(damage.startsWith('UPDATE'))assert.notEqual(storedSettings(f),json,'fixture: the settings were written over');else assert.equal(n(f,'settings'),0,'a row was written');
      restore(f,json);
      const out=call(f,r);
      if(by)assert(out.ok,'the approval is used once the settings can be read: '+error(out));else assert.equal(error(out),'approval_required');
    }]);
    // An operation that needs the mode is refused, and its records closed, by a server that
    // never read the settings too.
    items.push(['no setting could be read since the server started',async()=>{
      const {f,b,requests,approved}=await started(),json=storedSettings(f);
      f.core.db.prepare(DAMAGE[0][1]).run();
      f.core=new Core(f.sor,{adminCredential:admin,now:f.options.now});f.pending=new ServerIssued(f.core);
      denied(f,approved);assert.equal(n(f,"pending WHERE status IN ('pending','approved')"),0,'the records stay open');
      putBack(f,json);
      for(const [r] of requests)assert.equal(error(call(f,answered(r,'decline'))),'approval_cancelled');
    }]);
    // The settings can stop being readable while a request is in flight.
    for(const covered of both)for(const by of [undefined,...by2])for(const point of by?['before-get','before-consume','before-grant-charge']:['before-get'])items.push([`no setting can be read from ${point} on, ${placed(covered)}, ${by??'not approved'}`,()=>{
      const f=make({covered,conditional:true}),r=req(f,'in-flight-unreadable-294');if(by)authorise(f,r,by);
      const json=storedSettings(f),pending=n(f,'pending'),sent=watchSends(f);let reached=false;
      f.sor.inject(point,()=>{reached=true;f.core.db.prepare(DAMAGE[0][1]).run();});
      const out=call(f,r);putBack(f,json);
      assert(reached,'fixture: the request reached the point');assert.equal(error(out),'approval_unavailable');
      // The refusal states no setting that nobody could read. (Within the consumption the damage is
      // rolled back with it.) Off: refusal-states-defaults.
      if(point!=='before-grant-charge')for(const member of ['audience','approver_types','max_lifetime'])assert(!Object.hasOwn(out.approval,member),'the refusal states '+member);
      assert.equal(sent.length+used(f)+charged(f),0,'something was sent, consumed or charged');assert.equal(n(f,'pending'),pending,'an approval record was created');
    }]);
    // An operation that needs the mode ends in flight as S28(4) states, and its records are closed.
    for(const by of [undefined,...by2])for(const point of by?['before-get','before-consume','before-grant-charge']:['before-get'])items.push([`no setting can be read from ${point} on, the mode was enabled, ${by??'not approved'}`,()=>{
      const f=make({covered:true}),r=req(f,'in-flight-mode-294');if(by)authorise(f,r,by);
      f.sor.seed(A,SECOND,{owner:'old'});ask(f,updateOf(f,[[SECOND,'other-294']]));
      const json=storedSettings(f),pending=n(f,'pending'),sent=watchSends(f);let reached=false;
      f.sor.inject(point,()=>{reached=true;f.core.db.prepare(DAMAGE[0][1]).run();});
      try{denied(f,r,'the request in flight');}finally{putBack(f,json);}
      assert(reached,'fixture: the request reached the point');assert.equal(sent.length+used(f)+charged(f),0,'something was sent, consumed or charged');
      assert.equal(n(f,'pending'),pending);assert.equal(n(f,"pending WHERE status IN ('pending','approved')"),0,'a record stays open');
    }]);
    // After the approval record is created too: the refusal asks for no approval under settings
    // that cannot be read, and the next request finds the record. Off: refusal-states-defaults.
    for(const covered of both)items.push(['no setting can be read once the approval record is created, '+placed(covered),()=>{
      const f=make({covered,conditional:true}),r=req(f,'created-294'),json=storedSettings(f),lookup=covered?'coveredLookup':'lookup',was=f.pending[lookup].bind(f.pending);
      f.pending[lookup]=(...given)=>{try{return was(...given);}finally{f.core.db.prepare(DAMAGE[0][1]).run();}};
      const out=call(f,r);putBack(f,json);f.pending[lookup]=was;
      assert.equal(error(out),'approval_unavailable');
      for(const member of ['audience','approver_types','max_lifetime','approval_url','change'])assert(!Object.hasOwn(out.approval,member),'the refusal has '+member);
      assert.equal(n(f,"pending WHERE status='pending'"),1);assert.equal(error(call(f,r)),'approval_required');assert.equal(n(f,'pending'),1);
    }]);
    // S81: a repeat of a consumed request is refused as well, except that of an operation that
    // needs the checked, not atomic mode, which S28 answers with its recorded outcome. Its
    // request key holds the audience, which is a setting too: the server takes the one it last
    // recorded for the account. Off: unread-audience-is-the-default.
    for(const covered of both)for(const conditional of both)for(const audience of [undefined,'https://other.example/mcp'])for(const again of both)items.push([`no setting can be read, a repeat, ${placed(covered)}, ${conditional?'conditional writes':'no conditional write'}, ${audience?'another':'the default'} audience${again?', the server started again':''}`,()=>{
      const f=make({covered,conditional}),needsMode=covered&&!conditional;
      if(audience)f.core.admin(admin,'settings',{audience});
      const r=req(f,'repeat-294');authorise(f,r);assert(call(f,r).ok,'fixture: the request ran');
      const sent=watchSends(f);
      f.core.db.prepare(DAMAGE[0][1]).run();
      if(again) {f.core=new Core(f.sor,{adminCredential:admin,now:f.options.now,settings:{preconditions:covered}});f.pending=new ServerIssued(f.core);}
      const before=recordsOf(f);
      for(const action of ACTIONS) {
        if(needsMode)repeats(f,answered(r,action),'success',sent);
        else {const out=call(f,answered(r,action));assert.equal(error(out),'approval_unavailable','a repeat with '+(action??'no response'));assert(!recordedOf(out));}
      }
      if(needsMode) {denied(f,{...r,receipt:'receipt-294'},'a repeat that carries a receipt');denied(f,req(f,'new-294'),'a new request');}
      assert.equal(sent.length,0,'nothing is sent');assert.equal(recordsOf(f),before,'a record changed');
    }]);
    // S81: nothing is created and a page records no decision while no setting can be read; the
    // defaults could name other approvers than the account does. Every entry point of the pages
    // refuses, and does its work again once the settings can be read.
    // Off: page-runs-on-defaults, record-outcome-runs-on-defaults,
    // context-outcome-runs-on-defaults; unreadable-settings-run-as-defaults for a decision.
    const pagesOf=f=>JSON.stringify(['pending','contexts','page_displays','page_offers','page_decisions','server_grants','audit'].map(t=>f.core.db.prepare('SELECT * FROM '+t).all()));
    const onPage=(f,x,act)=>x.covered?f.pending.decideNamed(x.token,x.id,person,act):act(x.id);
    const deciding=(f,x,approve)=>onPage(f,x,id=>f.pending.decide(id,person,approve,'unread-294'));
    for(const covered of both)for(const [step,arrange,act] of [
      ['an approval',()=>{},(f,x)=>deciding(f,x,true)],
      ['a denial',()=>{},(f,x)=>deciding(f,x,false)],
      ['a grant',()=>{},(f,x)=>onPage(f,x,id=>f.pending.createGrant(id,person,5,f.now()+500,'unread-294','any_record'))],
      ['the display of a page',()=>{},(f,x)=>f.pending.page(x.token,person,'other-294')],
      ['the outcome of an approved record',(f,x)=>deciding(f,x,true),(f,x)=>f.pending.outcome(x.id)],
      ['the outcome of a denied request',(f,x)=>deciding(f,x,false),(f,x)=>f.pending.outcome(x.token)],
    ])items.push([`no setting can be read, ${placed(covered)}, ${step}`,()=>{
      const f=make({covered,conditional:true}),token=ask(f,req(f,'page-294')),x={token,covered,id:f.pending.page(token,person,'unread-294').recordId??token};
      arrange(f,x);
      const json=storedSettings(f),before=pagesOf(f);
      f.core.db.prepare(DAMAGE[0][1]).run();
      try {
        assert.throws(()=>act(f,x),/approval_unavailable/,'the step runs on the defaults');
        assert.equal(pagesOf(f),before,'the step changed the store');
      } finally {putBack(f,json);}
      assert(act(f,x),'the step works once the settings can be read');
    }]);
    // S28(4), S81: for an operation that needs the mode, the page of a record that this closing
    // closes says that a setting changed. Of a request that was decided before, nothing was
    // closed, so nothing says that a setting changed, and its outcome is not given either, as
    // for every other operation. The closing of the other records stands all the same.
    // Off: decided-outcome-told-where-mode-off, closing-undone-by-refused-page.
    const decidedBy={
      'denied':(f,r)=>{const token=ask(f,r),d=f.pending.page(token,person,'n3-294');f.pending.decideNamed(token,d.recordId,person,id=>f.pending.decide(id,person,false,'n3-294'));return token;},
      'declined':(f,r)=>{const token=ask(f,r);call(f,answered(r,'decline'));return token;},
      'used':(f,r)=>{const token=authorise(f,r);assert(call(f,r).ok,'fixture: the request ran');return token;},
      'answered with a grant':(f,r)=>authorise(f,r,'grant'),
      'run under a grant':(f,r)=>{const token=authorise(f,r,'grant');assert(call(f,r).ok,'fixture: the request ran');return token;},
    };
    for(const [state,arrange] of Object.entries(decidedBy))for(const [how,show] of [
      ['the outcome of its context',(f,x)=>f.pending.outcome(x.token)],['the outcome of its record',(f,x)=>f.pending.outcome(x.id)],['its page',(f,x)=>f.pending.page(x.token,person,'n3-after-294')],
    ])items.push([`no setting can be read, the mode was enabled, a request that was ${state}, ${how}`,()=>{
      const f=make({covered:true});f.sor.seed(A,SECOND,{owner:'old'});
      const token=arrange(f,req(f,'n3-294')),{id}=f.core.db.prepare('SELECT id FROM pending ORDER BY rowid LIMIT 1').get();
      ask(f,updateOf(f,[[SECOND,'other-294']]));
      const json=storedSettings(f);f.core.db.prepare(DAMAGE[0][1]).run();
      let said;try{said=show(f,{token,id});}catch(e){said=e.message;}finally{putBack(f,json);}
      assert.equal(typeof said==='string'?said:JSON.stringify(said),'approval_unavailable');
      assert.equal(n(f,"pending WHERE status IN ('pending','approved')"),0,'the other record stays open');
    }]);
    items.push(['no setting can be read, the mode was enabled, the page of a denied request in a browser',async()=>{
      const f=make({covered:true}),b=browser(f);await b.login();
      const token=ask(f,req(f,'n3-browser-294'));await b.show(token);assert.equal((await b.decide(token,'deny')).status,200);
      const json=storedSettings(f);f.core.db.prepare(DAMAGE[0][1]).run();
      try{for(const answer of [await b.show(token),await b.decide(token,'deny'),await b.decide(token,'approve')]) {assert.equal(answer.status,403);assert.match(answer.body,/not available now/i);}}finally{putBack(f,json);}
    }]);
    // S81: whether an approval lapsed depends on two settings, so while none can be read a
    // decision sent again is refused as such, not as one on a request that changed.
    const longer=options=>{const f=make({covered:true,...options});f.core.admin(admin,'settings',{max_lifetime_seconds:600,retention_floor_seconds:600});return f;};
    for(const conditional of both)items.push([`no setting can be read, ${conditional?'conditional writes':'the mode was enabled'}, an approval longer than the default sent again`,()=>{
      const f=longer({conditional}),token=ask(f,req(f,'n4-294')),{recordId}=f.pending.page(token,person,'n4-294');
      const again=()=>f.pending.decideNamed(token,recordId,person,id=>f.pending.decide(id,person,true,'n4-294'));
      const first=again(),json=storedSettings(f);assert.deepEqual(again(),first,'fixture: the same decision gets the first result');
      f.core.db.prepare(DAMAGE[0][1]).run();
      try{assert.throws(again,conditional?/^Error: approval_unavailable$/:/^Error: expired or consumed$/);}finally{putBack(f,json);}
      assert.equal(n(f,"pending WHERE status='approved'"),conditional?1:0,conditional?'the approval stays':'the approval is closed');
      if(conditional)assert.deepEqual(again(),first);
    }]);
    // The same where the decision names another record than the approved one: that is closed first.
    // Off: approval-lapses-before-closing.
    items.push(['no setting can be read, the mode was enabled, a decision that names no record of a request with an approval',()=>{
      const f=make({covered:true}),token=authorise(f,req(f,'n4-other-294')),json=storedSettings(f);
      f.core.db.prepare(DAMAGE[0][1]).run();
      try{assert.throws(()=>f.pending.decideNamed(token,'0'.repeat(48),person,()=>assert.fail('decided')),/^Error: expired or consumed$/);}finally{putBack(f,json);}
      assert.equal(n(f,"pending WHERE status='approved'"),0,'the approval stays open');
    }]);
    // S58, S68(4): the page that answers a decision on a request that changed shows the request,
    // which it cannot do then, and says why. Off: request-changed-hides-unavailable.
    items.push(['no setting can be read, a decision that names another record, in a browser',async()=>{
      const f=make({covered:true,conditional:true}),b=browser(f);await b.login();
      const token=ask(f,req(f,'n4-browser-294'));await b.show(token);
      const json=storedSettings(f);f.core.db.prepare(DAMAGE[0][1]).run();
      try{const {status,body}=await b.decide(token,'approve',{record:'0'.repeat(48)});assert.equal(status,403);assert.match(body,/not available now/i,/<h1>(.*?)<\/h1>/.exec(body)?.[1]);}finally{putBack(f,json);}
      assert.equal(n(f,'page_decisions'),0);
    }]);
    // S58: the error page asks for the outcome too, and that can be refused by then.
    // Off: refused-outcome-breaks-error-page.
    items.push(['no setting can be read once a decision was refused, in a browser',async()=>{
      const f=make({conditional:true}),b=browser(f);await b.login();
      const token=ask(f,req(f,'n4-error-294'));await b.show(token);
      const json=storedSettings(f);f.pending.decide=()=>{f.core.db.prepare(DAMAGE[0][1]).run();throw Error('expired or decided');};
      let answer;try{answer=await b.decide(token,'approve');}finally{putBack(f,json);}
      assert.equal(answer.status,403);assert.match(answer.body,/not available now/i);
    }]);
    // S58: the browser gets a readable page, and an unknown link still looks like one.
    for(const covered of both)items.push(['no setting can be read, '+placed(covered)+', the pages in a browser',async()=>{
      const f=make({covered,conditional:true}),b=browser(f);await b.login();
      const token=ask(f,req(f,'browser-294'));await b.show(token);
      const unknown=await b.show('0'.repeat(48)),json=storedSettings(f);
      f.core.db.prepare(DAMAGE[0][1]).run();
      try {
        for(const answer of [await b.show(token),await b.decide(token,'approve'),await b.list()]) {
          assert.equal(answer.status,403);assert.match(answer.body,/not available now/i);assert.match(answer.body,/What to do next/);
          assert.doesNotMatch(answer.body,/name="decision"|browser-294/);
        }
        assert.equal((await b.show('0'.repeat(48))).body,unknown.body);
      } finally {putBack(f,json);}
      assert.equal(n(f,'page_decisions'),0);assert.equal((await b.decide(token,'approve')).status,200);
    }]);
    // S37, S81: the person who made a grant can still list and revoke it, which needs no setting.
    // Who is an administrator is a setting, so an administrator, and one who made no grant, gets
    // neither. Off: grant-pages-run-on-defaults, maker-lists-nothing-while-unread.
    for(const covered of both)items.push(['no setting can be read, '+placed(covered)+', the pages of grants',()=>{
      const f=make({covered,conditional:true}),r=req(f,'grants-294');authorise(f,r,'grant');
      const {id}=f.core.db.prepare('SELECT id FROM server_grants').get(),administrator={id:'test-admin',authenticated:true},stranger={id:'test-person-3',authenticated:true};
      const revoked=()=>f.pending.grants.get(id).revoked!==null,json=storedSettings(f);
      f.core.db.prepare(DAMAGE[0][1]).run();
      try {
        for(const who of [administrator,stranger])assert.throws(()=>f.pending.grants.list(A,who),/approval_unavailable/,'a list for '+who.id);
        assert.throws(()=>f.pending.grants.list(A,{...person,authenticated:false}),/permission_denied/);
        assert.deepEqual(f.pending.grants.list(A,person).map(g=>g.id),[id],'its maker gets the list');
        for(const [who,given] of [[administrator,id],[stranger,id],[stranger,'0'.repeat(48)]])assert.throws(()=>f.pending.grants.revoke(A,given,who),/approval_unavailable/,'a revocation by '+who.id);
        assert(!revoked());
        f.pending.grants.revoke(A,id,person);assert(revoked(),'its maker revokes it');
        assert.equal(f.core.records().at(-1).outcome,'revoked','the revocation is recorded');
        assert.deepEqual(f.pending.grants.list(A,person).map(g=>[g.id,g.revoked!==null]),[[id,true]],'the list shows it as revoked');
      } finally {putBack(f,json);}
      assert.equal(f.pending.grants.list(A,administrator).length,1);
      assert.equal(error(call(f,r)),'approval_required','the revoked grant approves nothing');
    }]);
    // An administrator who made a grant gets, then, only the grants they made; in a browser too.
    items.push(['no setting can be read, an administrator who made one of two grants, in a browser',async()=>{
      const f=make({conditional:true});f.sor.permission(A,'test-admin',OP);
      const asked=[[person,'by-person-294'],[{id:'test-admin',authenticated:true},'by-admin-294']].map(([who,name])=>[who,ask(f,req(f,name))]);
      for(const [who,token] of asked) {
        const session='grants-'+who.id;f.pending.page(token,who,session);
        f.pending.createGrant(token,who,5,f.now()+900,session,'any_record');
      }
      const ids=f.core.db.prepare('SELECT id FROM server_grants ORDER BY rowid').all().map(x=>x.id),b=browser(f);await b.login('test-admin');
      const listed=body=>ids.filter(id=>body.includes(`data-grant-id="${id}"`)),json=storedSettings(f);
      assert.deepEqual(listed((await b.list()).body),ids,'fixture: an administrator lists every grant');
      f.core.db.prepare(DAMAGE[0][1]).run();
      try {
        const page=await b.list();assert.equal(page.status,200);assert.deepEqual(listed(page.body),[ids[1]]);
        assert.equal((await b.revoke(ids[1])).status,200,'the maker revokes from that page');
        assert.equal((await b.revoke(ids[0])).status,403);
      } finally {putBack(f,json);}
    }]);
    // S28, S66, S69: which approver types the account allows is a setting too. A repeat of a
    // consumed query gets its recorded outcome while none can be read, also where S72 would refuse
    // the principal under the defaults. Off: unread-repeat-judged-by-defaults.
    for(const types of [['policy'],undefined])items.push([`no setting can be read, a repeat of a query, ${types?'no approver type of this profile allowed':'every approver type allowed'}, the read permission withdrawn`,()=>{
      const f=make({covered:true});setMode(f,[QUERY]);
      const r=queryOf(f);authorise(f,r);assert(call(f,r).ok,'fixture: the query ran');
      if(types)f.core.admin(admin,'settings',{operationTypes:{[QUERY]:types}});
      f.sor.permission(A,P,QUERY,false,true);
      const sent=watchSends(f),json=storedSettings(f);
      if(types)repeats(f,r,'success',sent); // fixture: S66 puts the repeat before S72
      f.core.db.prepare(DAMAGE[0][1]).run();
      try {
        const out=repeats(f,r,'success',sent);
        for(const member of ['change','change_hash'])assert(!Object.hasOwn(out.result,member),'a principal that may not read is given '+member);
        denied(f,queryOf(f,'new-294'),'a new query');
      } finally {putBack(f,json);}
    }]);
    // S28(4): a decision is a step that closes the operation's records whatever it is then
    // answered, also where the record it names is not the one that is open, or the request was
    // decided before. Off: named-decision-leaves-open.
    const refusedAs={'pending':'consumed','answered with a grant':'consumed','denied':'decided','declined':'decided','used':'consumed'};
    for(const [what,damage] of [['the setting cannot be read',UNREADABLE],['no setting can be read',DAMAGE[0][1]]])for(const [state,answer] of Object.entries(refusedAs))items.push([`${what}, a decision that names no record of a request that is ${state}`,()=>{
      const f=make({covered:true});f.sor.seed(A,SECOND,{owner:'old'});
      const token=(decidedBy[state]??ask)(f,req(f,'named-294'));
      ask(f,updateOf(f,[[SECOND,'other-294']]));
      const json=storedSettings(f),decisions=n(f,'page_decisions');f.core.db.prepare(damage).run();
      try{assert.throws(()=>f.pending.decideNamed(token,'0'.repeat(48),person,()=>assert.fail('decided')),new RegExp('^Error: expired or '+answer+'$'));}finally{putBack(f,json);}
      assert.equal(n(f,"pending WHERE status IN ('pending','approved')"),0,'a record stays open');assert.equal(n(f,'page_decisions'),decisions);
    }]);
    // S28(4): the page of a record by its own link says that a setting changed too, to a person who
    // may see the request (S53). Off: closed-record-page-says-decided, closed-record-page-shown-to-any.
    for(const [what,damage] of [['the setting cannot be read',UNREADABLE],['no setting can be read',DAMAGE[0][1]]])for(const approved of both)for(const permitted of both)items.push([`${what}, the page of ${approved?'an approved':'a pending'} record by its own link, a person who may ${permitted?'':'not '}see it`,()=>{
      const f=make({covered:true}),r=req(f,'own-link-294');if(approved)authorise(f,r);else ask(f,r);
      const {id}=f.core.db.prepare('SELECT id FROM pending').get(),json=storedSettings(f);f.core.db.prepare(damage).run();
      const show=()=>f.pending.page(id,permitted?person:{id:'test-person-5',authenticated:true},'own-294');
      try{if(permitted)assert.deepEqual(show(),{contextOutcome:{kind:'settings_changed',...(approved?{}:{undecided:true})}});else assert.throws(show,/^Error: expired or decided$/);}finally{putBack(f,json);}
      assert.equal(n(f,"pending WHERE status IN ('pending','approved')"),0,'the record stays open');assert.equal(n(f,"page_displays WHERE session='own-294'"),0);
    }]);
    // S58: a stored request that cannot be read back is one the server does not recognise.
    // Off: unparsable-record-breaks-page, stored-request-shape-unchecked.
    for(const bad of ['{not json','42','[]','{}','{"change":{}}'])for(const [what,damage] of [['every setting can be read',"UPDATE settings SET json=json WHERE id=1"],['the setting cannot be read',UNREADABLE],['no setting can be read',DAMAGE[0][1]]])for(const covered of both)for(const closed of covered?both:[false])items.push([`${what}, ${placed(covered)}, a ${closed?'closed':'pending'} record that stores ${bad}`,async()=>{
      const f=make({covered}),b=browser(f);await b.login();
      const token=ask(f,req(f,'no-json-294')),{id,json:was}=f.core.db.prepare('SELECT id,json FROM pending').get(),json=storedSettings(f);
      await b.show(token); // the form's anti-forgery token
      if(closed)disable(f);
      f.core.db.prepare(damage).run();f.core.db.prepare('UPDATE pending SET json=? WHERE id=?').run(bad,id);
      try {
        const unknown=await b.show('0'.repeat(48));
        for(const link of new Set([token,id])) {
          assert.equal(f.pending.outcome(link),undefined);assert.throws(()=>f.pending.page(link,person,'no-json-294'),/^Error: expired$/);assert(!f.core.db.isTransaction,'the page left a transaction open');
          for(const answer of [await b.show(link),await b.decide(link,'approve')]) {assert.equal(answer.status,unknown.status);assert.equal(answer.body,unknown.body);}
        }
        if(covered) {assert.throws(()=>f.pending.contextPage(token,person,'no-json-294'),/^Error: expired$/);assert(!f.core.db.isTransaction,'the page left a transaction open');assert.equal(f.pending.contextOutcome(token),undefined);assert.throws(()=>f.pending.decideNamed(token,id,person,()=>assert.fail('decided')),/^Error: expired$/);}
        assert.equal(f.pending.get(id),undefined);
      } finally {f.core.db.prepare('UPDATE pending SET json=? WHERE id=?').run(was,id);putBack(f,json);}
      assert.equal(n(f,'page_decisions'),0);
    }]);
    // S28(4): the closing outlasts the refusal of the page that S81 asks for, and no other failure:
    // a page that broke did nothing. Off: broken-page-commits.
    items.push(['the setting cannot be read, a page that fails after the closing',()=>{
      const f=make({covered:true});f.sor.seed(A,SECOND,{owner:'old'});
      const token=decidedBy.used(f,req(f,'broken-294')),{id,claims}=f.core.db.prepare('SELECT id,claims FROM pending').get();
      ask(f,updateOf(f,[[SECOND,'other-294']]));
      const json=storedSettings(f);f.core.db.prepare(UNREADABLE).run();
      f.core.db.prepare("UPDATE pending SET claims='{not json' WHERE id=?").run(id);
      try{assert.throws(()=>f.pending.page(token,person,'broken-294'),SyntaxError);}finally{f.core.db.prepare('UPDATE pending SET claims=? WHERE id=?').run(claims,id);}
      assert(!f.core.db.isTransaction);assert.equal(n(f,"pending WHERE status='pending'"),1,'the page that broke changed the store');
      f.pending.page(token,person,'broken-294');putBack(f,json);
      assert.equal(n(f,"pending WHERE status='pending'"),0,'the next page closes the record');
    }]);
    // S68(1), S67: a request in flight is known to be covered before a setting is asked again, so
    // its refusal has the request key and tells a principal that may not read no change hash.
    // Off: covered-known-after-settings.
    for(const reader of both)items.push([`no setting can be read from before-get on, covered, a principal that may ${reader?'':'not '}read`,()=>{
      const f=make({covered:true,conditional:true}),r=req(f,'key-294');if(!reader)nonReader(f);
      const {request_key}=call(f,r).approval,json=storedSettings(f);assert(request_key,'fixture: the refusal has the key');
      f.sor.inject('before-get',()=>f.core.db.prepare(DAMAGE[0][1]).run());
      const out=call(f,r);putBack(f,json);
      assert.equal(error(out),'approval_unavailable');assert.equal(out.approval.request_key,request_key,'the refusal has no request key');
      assert.equal(Object.hasOwn(out.approval,'change_hash'),reader,'change_hash');assert(!Object.hasOwn(out.approval,'change'));
    }]);
    // S27, S81: at the limit, with a grant that does not cover the request, the refusal says nothing
    // of the grant once its limits cannot be read. Off: limit-explains-grant-without-settings.
    for(const covered of both)items.push(['no setting can be read once the limit refused a request, '+placed(covered),()=>{
      const f=make({covered,conditional:true});authorise(f,req(f,'granted-294'),'grant');
      // The grant covers five records, so neither of these requests; the first one fills the limit.
      const six=owner=>updateOf(f,[RECORD,...Array.from({length:5},(_,i)=>'rec-ABSENT-294-'+i)].map(id=>[id,owner])),r=six('second-294');
      ask(f,six('first-294'));f.core.admin(admin,'settings',{pending_cap:1});
      const {approval}=call(f,r);assert.equal(approval.error,'approval_limit_reached');assert(approval.grant_status,'fixture: the refusal says why the grant does not cover it');
      const json=storedSettings(f),lookup=covered?'coveredLookup':'lookup',was=f.pending[lookup].bind(f.pending);
      f.pending[lookup]=(...given)=>{try{return was(...given);}finally{f.core.db.prepare(DAMAGE[0][1]).run();}};
      let out;try{out=call(f,r);}finally{putBack(f,json);f.pending[lookup]=was;}
      assert.equal(error(out),'approval_limit_reached');for(const member of ['grant_status','audience','approval_url'])assert(!Object.hasOwn(out.approval,member),'the refusal has '+member);
    }]);
    // The sandbox's own: a decision and a display are steps that can find the mode off too.
    for(const [what,damage] of [['the setting cannot be read',UNREADABLE],['no setting can be read',DAMAGE[0][1]]])for(const step of ['a decision','a display'])items.push([step+' while '+what,async()=>{
      const f=make({covered:true}),b=browser(f);await b.login();
      const r=req(f,'decided-294'),token=ask(f,r);await b.show(token);
      const {json}=f.core.db.prepare('SELECT json FROM settings WHERE id=1').get();
      f.core.db.prepare(damage).run();
      try {
        if(step==='a decision')assert.notEqual((await b.decide(token,'approve')).status,200,'the approval is not recorded');
        else assert.match((await pageText(b,token)).text,/setting changed/i,'the page says that a setting changed');
      } finally {f.core.db.prepare('UPDATE settings SET json=? WHERE id=1').run(json);}
      await pagesSayClosed(b,[[r,token]]);
      startsAgain(f,[[r,token]]);
    }]);
    for(const by of by2)items.push(['disabled at the point before consumption, '+by,()=>{
      const f=make({covered:true}),r=req(f,'in-flight-294');authorise(f,r,by);
      const records=n(f,'pending'),sent=watchSends(f);let reached=false;
      f.sor.inject('before-consume',()=>{reached=true;disable(f);});
      const out=call(f,r);
      assert(reached,'fixture: the request reached the point before consumption');
      assert.equal(error(out),'permission_denied','a request in flight stops when the mode is disabled');
      assert.equal(used(f),0,'nothing is consumed');assert.equal(charged(f),0,'nothing is charged');
      assert.equal(sent.length,0,'nothing is sent');assert.equal(f.count(),0);
      assert.equal(n(f,"pending WHERE status IN ('pending','approved')"),0,'no approval record of the operation is open');
      assert.equal(n(f,'pending'),records,'no approval record is created');
    }]);
    // The first read of record state comes after step 1 and before the pending record.
    items.push(['disabled before the pending record is created',()=>{
      const f=make({covered:true}),r=req(f,'unapproved-294');let reached=false;
      f.sor.inject('before-get',()=>{reached=true;disable(f);});
      const out=call(f,r);
      assert(reached,'fixture: the mode was disabled during the request');
      assert.equal(error(out),'permission_denied','a request verified before the mode was disabled gets no approval request');
      assert.equal(n(f,'pending'),0,'no approval record is created');assert.equal(n(f,'contexts'),0,'no approval context is created');
      assert.equal(f.count(),0);
    }]);
    await collect(items);
  });

  // 295
  add(295,'The page says what the check does not find',()=>collect([
    ['the approval page',async()=>{
      const f=make({covered:true}),b=browser(f);await b.login();
      const {body,text}=await pageText(b,ask(f,req(f,'page-295')));
      assert.match(body,/name="decision"/,'fixture: the page offers the decision');
      assert.match(text,/checked again (just|immediately) before the write/i,'the page says that the record is checked again just before the write');
      assert.match(text,/change[^.]* after (that|this|the) check[^.]* not (be )?detected/i,'the page says that a change made after that check is not detected');
      const own=await pageText(b,f.core.db.prepare('SELECT id FROM pending').get().id);
      assert.match(own.body,/name="decision"/,'fixture: the page of the record by its own link offers the decision');
      assert.match(own.text,/checked again (just|immediately) before the write/i,'the page of the record by its own link says it too');
      assert.match(own.text,/change[^.]* after (that|this|the) check[^.]* not (be )?detected/i);
    }],
    ['the documentation',()=>{
      const text=readFileSync(new URL('../README.md',import.meta.url),'utf8').replace(/\s+/g,' ');
      assert.match(text,/check\b[^.]*not atomic with the write/i,'the documentation says that the check is not atomic with the write');
    }],
  ]));

  return {tests,names,numbers};
}
