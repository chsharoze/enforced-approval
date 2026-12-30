import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Core, OP, QUERY, CREATE, COPY } from '../src/core.mjs';
import { sign } from '../src/receipt.mjs';
import { derivedMembers } from '../src/fields.mjs';
import { ServerIssued } from '../src/server-issued.mjs';
import { approvalPage } from '../src/pages.mjs';
import { Sor } from '../src/sor.mjs';
import { visibleBlocks, visibleText, shownInPlaceOf } from './visible-text.mjs';
// CONFORMANCE.md tests 310, 312 and 332 to 335 (Draft 0.4). Their numbers are not their
// registration position, so the stage returns them with the tests. Test 318 (the age of a
// sign-in assertion) needs sign-in by a proxy, which the sandbox does not have (S75).
const vectors=JSON.parse(readFileSync(new URL('../spec/vectors/vectors.json',import.meta.url)));
const DELETE='mcp:tools/call:delete_records';

export function cases({helpers:{setup,req,ask,browser},fixture,call,A,P}) {
  const tests=[],names=[],numbers=[];
  const add=(number,name,test)=>{numbers.push(number);names.push(name);tests.push(test);};
  const person={id:'test-person',authenticated:true};
  const RESPONSES=[undefined,'decline','cancel'];
  const answered=(r,action)=>action?{...r,inputResponses:{approve:{action}}}:r;
  const set=(f,settings)=>f.core.admin(f.options.adminCredential,'settings',settings);
  // S87: the hash of the deployment record of account A, whose requests these are.
  const hashOf=f=>f.core.configHash(A);
  const table=(f,name)=>f.core.db.prepare('SELECT * FROM '+name+' ORDER BY rowid').all();
  const approvalRecords=f=>({pending:table(f,'pending'),contexts:table(f,'contexts')});
  const consumptions=f=>f.core.records().filter(x=>x.record_phase==='consumption');
  const errorOf=out=>out.approval?.error??'a result';
  const recorded=out=>out.ok?out.result.recorded_outcome:out.approval.recorded_outcome;
  // Runs every case and reports each one that failed, so one defect does not hide another.
  async function collect(items) {
    const failures=[];
    for(const [label,run] of items)try{await run();}catch(e){failures.push(label+': '+e.message);}
    assert.deepEqual(failures,[],'cases that failed');
  }
  // A decision made on the approval page of `token`, by P1.
  function decide(f,token,decision,limit=5) {
    const session='cases-q-'+crypto.randomUUID(),shown=f.pending.page(token,person,session);
    const act=id=>decision==='grant'
      ?f.pending.createGrant(id,person,limit,f.now()+500,session,'these_records')
      :f.pending.decide(id,person,decision==='approve',session);
    const result=shown.recordId?f.pending.decideNamed(token,shown.recordId,person,act):act(token);
    return {token,recordId:shown.recordId??token,result};
  }
  const onlyGrant=f=>f.pending.grants.get(f.core.db.prepare('SELECT id FROM server_grants').get().id);
  // A server where P1 made a grant on the page of another change of the same record and fields.
  function granted(covered,tag,limit) {
    const f=setup({preconditions:covered});
    decide(f,ask(f,req(f,tag+'-seed')),'grant',limit);
    return {f,r:req(f,tag),grantId:onlyGrant(f).id};
  }

  add(310,'The consumption record names the settings the request was verified under',async()=>{
    // The pending cap is a setting this server does not apply to a request in flight.
    // Core.APPLIES_EVERY_SETTING_IN_FLIGHT: true where the server documents that it applies
    // every setting. It runs only the case of a request handled again.
    const CHANGE={pending_cap:20};
    const approvedRequest=(covered,tag)=>{const f=setup({preconditions:covered}),r=req(f,tag);decide(f,ask(f,r),'approve');return {f,r,next:()=>{const n=req(f,tag+'-next');decide(f,ask(f,n),'approve');return n;}};};
    const grantRequest=(covered,tag)=>{const {f,r}=granted(covered,tag);return {f,r,next:()=>req(f,tag+'-next')};};
    const signedRequest=tag=>{
      const f=fixture(),build=owner=>{const r=req(f,owner);return {...r,receipt:sign({...vectors.receipts.person.claims,jti:crypto.randomUUID(),iat:f.now(),exp:f.now()+300,change_hash:f.core.prepare(r).change_hash})};};
      return {f,r:build(tag),next:()=>build(tag+'-next')};
    };
    const inFlight=(point,{f,r,next})=>{
      const before=hashOf(f);
      f.sor.inject(point,()=>set(f,CHANGE));
      const out=call(f,r),after=hashOf(f);
      assert.notEqual(after,before,'fixture: the setting did not change while the request was in flight');
      assert.equal(out.ok,true,'the request in flight completes, but was answered '+errorOf(out));
      assert.equal(f.count(),1,'the request in flight writes once');
      assert.equal(consumptions(f).at(-1).action_detail.config_hash,before,'the consumption record carries the config_hash of the settings the request was verified under, not of those in force when the record was written');
      const again=call(f,next());
      assert.equal(again.ok,true,'the next request runs, but was answered '+errorOf(again));
      const consumption=consumptions(f).at(-1),records=f.core.records();
      assert.equal(consumption.action_detail.config_hash,after,'the consumption record of the next request carries the new config_hash');
      // S87: the record is due before a request is accepted under it, so its place relative
      // to the consumption record of the request in flight is not fixed.
      const deployment=records.findIndex(x=>x.record_phase==='deployment'&&(x.action_detail.account??A)===A&&x.action_detail.deployment_record.config_hash===after);
      assert(deployment>=0&&deployment<records.findIndex(x=>x.record_id===consumption.record_id),'the new deployment record is in the chain before the consumption record of the next request');
    };
    await collect([
      ...(Core.APPLIES_EVERY_SETTING_IN_FLIGHT===true?[]:[
      ["a person's approval, operation that is not covered",()=>inFlight('before-consume',approvedRequest(false,'version-310-person'))],
      ["a person's approval, covered operation",()=>inFlight('before-consume',approvedRequest(true,'version-310-person-covered'))],
      ['a grant, operation that is not covered',()=>inFlight('before-consume',grantRequest(false,'version-310-grant'))],
      ['a grant, covered operation',()=>inFlight('before-consume',grantRequest(true,'version-310-grant-covered'))],
      ['a signed receipt',()=>inFlight('before-consume',signedRequest('version-310-signed'))],
      // S13: the version is the one in force when verification began.
      ['a setting changed during the verification itself',()=>inFlight('before-get',approvedRequest(false,'version-310-verifying'))],
      ]),
      ['a request handled again under the changed setting',()=>{
        // The account stops allowing `person` before consumption. A server that applies this
        // setting to a request in flight handles the request again, and it then runs under the
        // grant that covers the change. One that does not completes it on the person's
        // approval, under the settings from before the change (S13).
        const f=setup({operationTypes:{[CREATE]:['person']},approverTypes:['person','grant']}),r=req(f,'version-310-again');
        decide(f,ask(f,r),'approve');decide(f,ask(f,req(f,'version-310-again-seed')),'grant');
        const before=hashOf(f);
        f.sor.inject('before-consume',()=>set(f,{approverTypes:['grant'],...CHANGE}));
        const out=call(f,r),after=hashOf(f);
        assert.notEqual(after,before,'fixture: the settings did not change while the request was in flight');
        assert.equal(out.ok,true,'the request runs, but was answered '+errorOf(out));
        const {approver_type,config_hash}=consumptions(f).at(-1).action_detail,handledAgain=approver_type==='grant';
        assert.equal(config_hash,handledAgain?after:before,'the consumption record of a request '+(handledAgain?'handled again':'completed under the earlier settings')+' carries the config_hash of the settings it was verified under');
      }],
    ]);
  });

  add(312,'Grant state is not a setting',async()=>{
    const refused=(f,r,{writes,charged,status})=>{
      const out=call(f,r);
      assert.equal(f.core.settings().pendingCap,20,'fixture: the setting did not change while the request was in flight');
      assert.equal(out.approval?.error,'approval_required','the request in flight is treated as one with no approved record, but was answered '+errorOf(out));
      assert.equal(out.approval.grant_status,status,'the refusal says why the grant did not apply');
      assert.equal(f.count(),writes,'the request in flight writes nothing');
      assert.equal(onlyGrant(f).charged,charged,'the request in flight charges nothing');
    };
    await collect([false,true].flatMap(covered=>{
      const kind=covered?', covered operation':', operation that is not covered',tag='grant-state-312-'+covered;
      return [
        ['the grant is revoked'+kind,()=>{
          const {f,r,grantId}=granted(covered,tag+'-revoked');
          f.sor.inject('before-consume',()=>{set(f,{pending_cap:20});f.pending.grants.revoke(A,grantId,person);});
          refused(f,r,{writes:0,charged:0,status:'revoked'});
        }],
        ["another request uses the grant's last record"+kind,()=>{
          const {f,r}=granted(covered,tag+'-last',1);
          let other;
          f.sor.inject('before-consume',()=>{set(f,{pending_cap:20});other=f.core.handle(req(f,tag+'-last-other'));});
          refused(f,r,{writes:1,charged:1,status:'used_up'});
          assert.equal(other.ok,true,'fixture: the other request did not run under the grant');
        }],
        ['the grant record limit is lowered to the records already charged'+kind,()=>{
          const {f,r}=granted(covered,tag+'-limit');
          assert.equal(call(f,req(f,tag+'-limit-first')).ok,true,'fixture: the first request did not run under the grant');
          f.sor.inject('before-consume',()=>set(f,{pending_cap:20,grant_charge_limit:1}));
          refused(f,r,{writes:1,charged:1,status:'used_up'});
        }],
        ['the grant lifetime is lowered to less than the time since the grant was made'+kind,()=>{
          const {f,r}=granted(covered,tag+'-lifetime');
          f.time(f.now()+100);
          assert(onlyGrant(f).expires>f.now(),'fixture: the grant expired before the setting changed');
          f.sor.inject('before-consume',()=>set(f,{pending_cap:20,grant_seconds_limit:50}));
          refused(f,r,{writes:0,charged:0,status:'expired'});
        }],
      ];
    }));
  });

  // S66: the two ways the account leaves an operation no type the server-issued profile gives.
  const BOTH=['person','grant'];
  const POLICY_ONLY=[
    ['policy only for the account',{
      start:{approverTypes:BOTH},narrow:{approverTypes:['policy']},restore:{approverTypes:BOTH}}],
    ['policy only for the operation',{
      start:{approverTypes:BOTH,operationTypes:{[OP]:BOTH,[QUERY]:BOTH}},
      narrow:{operationTypes:{[OP]:['policy'],[QUERY]:['policy']}},
      restore:{operationTypes:{[OP]:BOTH,[QUERY]:BOTH}}}],
  ];
  const notAuthorized=(out,label)=>{
    assert.equal(out.approval?.error,'approver_not_authorized',label+' is refused approver_not_authorized while the account allows no server-issued approver type, but was answered '+errorOf(out));
    assert(!Object.hasOwn(out.approval,'change_hash'),label+' carries no change_hash');
  };
  // The settings as another path left them in the store: no step of this server ran with it.
  const store=(f,settings)=>{for(const [name,value] of Object.entries(settings))f.core.db.prepare("UPDATE settings SET json=json_set(json,'$.'||?,json(?)) WHERE id=1").run(name,JSON.stringify(value));};
  // S66: every record of the operation that was open is closed, and is not matched again once
  // the account allows a type again.
  function closedForGood(f,requests,restore) {
    const open=()=>f.core.db.prepare("SELECT count(*) n FROM pending WHERE status IN ('pending','approved')").get().n;
    assert.equal(open(),0,'no approval record of the operation stays open');
    store(f,restore);
    for(const r of requests) {
      const declined=call(f,answered(r,'decline'));
      assert.equal(errorOf(declined),'approval_cancelled');assert.equal(declined.approval.retry_after,0,'the decline cancels and locks nothing');
      assert.equal(errorOf(call(f,r)),'approval_required','the earlier approval is not matched again');
    }
    assert.equal(f.count(),0,'nothing is written');
  }

  add(332,'No server-issued approver type: queries, settings and decided contexts',async()=>{
    const queryRequest=(f,principal=P)=>f.req({objectType:'contact',filter:{lifecycle_stage:'lead'},set:{owner:'query-332'}},{operation:QUERY,principal});
    await collect(POLICY_ONLY.flatMap(([variant,{start,narrow,restore}])=>[
      [variant+', a covered query',()=>{
        const f=setup({preconditions:true,...start}),other='agent-EXAMPLE-other';
        f.sor.permission(A,other,QUERY,false,true); // may write, and is not affirmed as a reader of the domain
        const query=f.sor.query.bind(f.sor);let runs=0;
        f.sor.query=(...given)=>{runs++;return query(...given);};
        set(f,narrow);
        const reads=f.sor.reads(),reader=call(f,queryRequest(f)),nonReader=call(f,queryRequest(f,other));
        notAuthorized(reader,'the query of a principal S72 permits');notAuthorized(nonReader,'the query of a principal S72 does not permit');
        const {request_key:a,...first}=reader.approval,{request_key:b,...second}=nonReader.approval;
        assert(a&&b&&a!==b,'each answer carries the request_key of its own request');
        assert.deepEqual(second,first,'the two answers are identical apart from request_key');
        assert.equal(runs,0,'the query is not run');assert.equal(f.sor.reads(),reads,'no record state is read');
        set(f,restore);
        const allowed=call(f,queryRequest(f)),denied=call(f,queryRequest(f,other));
        assert.equal(allowed.approval?.error,'approval_required','with person allowed again the query of the first principal asks for approval, but was answered '+errorOf(allowed));
        assert.equal(denied.approval?.error,'permission_denied','with person allowed again the query of the second principal is refused by S72, but was answered '+errorOf(denied));
      }],
      ...[['denied on the page','approval_denied'],['cancelled by a decline','approval_cancelled']].map(([state,code])=>[variant+', a context '+state,()=>{
        const f=setup({preconditions:true,...start}),r=req(f,'locked-332'),token=ask(f,r);
        if(code==='approval_denied')decide(f,token,'deny');else assert.equal(errorOf(call(f,answered(r,'decline'))),code,'fixture: the decline did not cancel');
        const before=approvalRecords(f);
        set(f,narrow);
        assert.deepEqual(approvalRecords(f),before,'the change of the setting leaves a denied or cancelled record as it is');
        for(const action of RESPONSES)notAuthorized(call(f,answered(r,action)),'the request with response '+(action??'none'));
        assert.deepEqual(approvalRecords(f),before,'no approval record changes');
        set(f,restore);
        const again=call(f,r);
        assert.equal(again.approval?.error,code,'with person allowed again the lock still answers, but the request was answered '+errorOf(again));
        assert(again.approval.retry_after>0,'the lock still runs');
        if(code==='approval_cancelled')assert.equal(again.approval.client_action,'decline','the lock reports the decline');
        assert.equal(f.count(),0,'nothing is written');
      }]),
      ...['success','execution_failed','unknown','success of a query'].map(kind=>[variant+', a consumed context whose outcome is '+kind,()=>{
        const f=setup({preconditions:true,...start}),outcome=kind.split(' ')[0],r=kind==='success of a query'?queryRequest(f):req(f,'consumed-332');
        decide(f,ask(f,r),'approve');
        if(outcome==='execution_failed')f.sor.inject('before-write',()=>{throw Error('failure');});
        // The system of record would accept a repeat, and nothing is sent all the same (S25).
        if(outcome==='unknown') {f.sor.idempotent=true;f.sor.inject('after-write',()=>{throw Error('response lost');});}
        call(f,r);
        assert.equal(f.core.db.prepare('SELECT outcome FROM outcomes').get()?.outcome,outcome,'fixture: the first request did not leave this outcome');
        set(f,narrow);
        const write=f.sor.write.bind(f.sor),writes=f.count();let sent=0;
        f.sor.write=(...given)=>{sent++;return write(...given);};
        const answers=RESPONSES.map(action=>call(f,answered(r,action)));
        for(const [i,out] of answers.entries()) {
          const label='the repeat with response '+(RESPONSES[i]??'none');
          assert.equal(recorded(out)?.outcome,outcome,label+' is answered with the recorded outcome, but was answered '+errorOf(out));
          assert.equal(recorded(out).sent_now,false,label+' says that nothing was sent now');
          assert.deepEqual(out,answers[0],'the answer is the same for the three kinds of request');
        }
        if(outcome==='execution_failed')assert.equal(answers[0].approval.error,outcome,'a recorded failure stays a refusal with its own error');
        assert.equal(sent,0,'nothing is sent to the system of record again');assert.equal(f.count(),writes,'nothing is written again');
      }]),
      ...['pending','approved'].flatMap(state=>{
        const build=()=>{
          const f=setup({preconditions:true,...start}),r=req(f,'open-332-'+state),token=ask(f,r);
          const recordId=state==='approved'?decide(f,token,'approve').recordId:f.core.db.prepare("SELECT id FROM pending WHERE context=? AND status='pending'").get(token).id;
          return {f,r,token,recordId};
        };
        return [
          [variant+', a record that was '+state+' when the setting changed',()=>{
            const {f,r,recordId}=build();
            set(f,narrow);
            // S66: the first atomic step that finds the condition holding closes the record.
            notAuthorized(call(f,r),'the request while the setting is in force');
            set(f,restore);
            const out=call(f,r);
            assert.equal(out.approval?.error,'approval_required','a request that was '+state+' when the setting changed gets a new approval request, but was answered '+errorOf(out));
            assert.equal(f.count(),0,'nothing is written');
            assert.equal(table(f,'used').length+table(f,'outcomes').length,0,'nothing is consumed');
            assert.equal(f.pending.get(recordId).status,'superseded','the earlier record is closed as superseded');
            const open=f.core.db.prepare("SELECT id FROM pending WHERE status='pending'").all();
            assert.equal(open.length,1,'one new pending record exists');assert.notEqual(open[0].id,recordId,'the new pending record is another one');
          }],
          [variant+', the page of a record that was '+state+' when the setting changed',async()=>{
            const {f,token,recordId}=build(),b=browser(f);await b.login();
            if(state==='pending')await b.show(token); // displayed before the change, decided after it
            set(f,narrow);
            if(state==='pending')await b.decide(token,'approve'); // records nothing: see the status below
            for(const [link,id] of [['the approval link',token],['the closed record',recordId]]) {
              const page=await b.show(id);
              assert.match(visibleText(page.body),/setting(?:s)? (?:was |were |has |have )?changed/i,'the page of '+link+' says that a setting changed');
              assert.doesNotMatch(page.body,/name="decision"/,'the page of '+link+' offers no decision');
            }
            assert.equal(f.pending.get(recordId).status,'superseded','the record is closed when the setting changes');
          }],
        ];
      }),
      // The sandbox's own: a decision and a display of either link are steps that can be the first
      // to find the condition, where the administrative surface did not close the records.
      ...['a decision','a display of the approval link','a display of the closed record'].map(step=>[variant+', '+step+' finds the setting changed',async()=>{
        const f=setup({preconditions:true,...start}),r=req(f,'found-332'),token=ask(f,r),b=browser(f);await b.login();
        const recordId=f.core.db.prepare("SELECT id FROM pending WHERE context=? AND status='pending'").get(token).id;
        await b.show(token);
        for(const [name,value] of Object.entries(narrow))f.core.db.prepare("UPDATE settings SET json=json_set(json,'$.'||?,json(?)) WHERE id=1").run(name,JSON.stringify(value));
        assert.equal(f.core.db.prepare('SELECT status FROM pending WHERE id=?').get(recordId).status,'pending','fixture: the record was closed before the step');
        const page=step==='a decision'?await b.decide(token,'approve'):await b.show(step==='a display of the approval link'?token:recordId);
        assert.match(visibleText(page.body),/setting(?:s)? (?:was |were |has |have )?changed/i,'the page says that a setting changed');
        assert.doesNotMatch(page.body,/name="decision"/,'the page offers no decision');
        assert.equal(f.core.db.prepare('SELECT status FROM pending WHERE id=?').get(recordId).status,'superseded','the step closes the record');
      }]),
      // The sandbox's own: every step of a request in flight that finds the condition closes the
      // records before it refuses. The setting changes on a path that closed nothing.
      ...[['before the request, whose input is refused',(f,change)=>change(),r=>({...r,args:{...r.args,records:[{id:'rec-EXAMPLE-42',properties:{undefined_332:'x'}}]}}),'invalid_input'],
        // Off: no-type-closed-after-shape-check.
        ['before the request, whose arguments have the wrong shape',(f,change)=>change(),r=>({...r,args:{...r.args,records:'not a list'}}),'invalid_input'],
        ['before the context answers',(f,change)=>{const prelude=f.pending.coveredPrelude.bind(f.pending);f.pending.coveredPrelude=(...given)=>{change();return prelude(...given);};}],
        ['after the context answered',(f,change)=>{const prelude=f.pending.coveredPrelude.bind(f.pending);f.pending.coveredPrelude=(...given)=>{prelude(...given);change();};},undefined,undefined,[undefined]],
        ['while record state is read',(f,change)=>f.sor.inject('before-get',change),undefined,undefined,[undefined]],
      ].flatMap(([point,arrange,altered=r=>r,code='approver_not_authorized',actions=RESPONSES])=>actions.map(action=>[variant+', the setting changes '+point+' and nothing else closed the records, response '+(action??'none'),()=>{
        const f=setup({preconditions:true,...start}),r=req(f,'step-332'),other=req(f,'step-332-other');
        decide(f,ask(f,r),'approve');ask(f,other);
        let changed=false;arrange(f,()=>{if(!changed){changed=true;store(f,narrow);}});
        const out=call(f,answered(altered(r),action));
        assert(changed,'fixture: the setting did not change while the request was in flight');
        assert.equal(errorOf(out),code,'the answer to the request in flight');
        assert(!Object.hasOwn(out.approval,'change_hash'),'the refusal carries no change_hash');
        closedForGood(f,[r,other],restore);
      }])),
      [variant+', an administrator changes the setting on an instance without the approval records',()=>{
        const f=setup({preconditions:true,...start}),r=req(f,'elsewhere-332'),other=req(f,'elsewhere-332-other');
        decide(f,ask(f,r),'approve');ask(f,other);
        const sor=new Sor(f.db);
        try {
          const elsewhere=new Core(sor,{adminCredential:f.options.adminCredential,now:f.now});
          for(const settings of [narrow,restore])elsewhere.admin(f.options.adminCredential,'settings',settings);
        } finally {sor.close();}
        closedForGood(f,[r,other],restore);
      }],
      // The sandbox's own: each step closes the records itself, with no other step to hide it.
      ...[['the change of the setting',(f,recordId)=>set(f,narrow),true],
        ['the outcome of a record',(f,recordId)=>assert.equal(f.pending.outcome(recordId).kind,'settings_changed')],
        ['the page of a record',(f,recordId)=>assert.equal(f.pending.page(recordId,person,'alone-332').contextOutcome?.kind,'settings_changed','the page of a record')],
        // Off: context-outcome-leaves-open.
        ['the outcome of a context',(f,recordId)=>assert.equal(f.pending.outcome(f.pending.get(recordId).context).kind,'settings_changed')],
      ].map(([step,run,changes])=>[variant+', '+step+' closes the records',()=>{
        const f=setup({preconditions:true,...start}),token=ask(f,req(f,'alone-332')),{id}=f.core.db.prepare('SELECT id FROM pending WHERE context=?').get(token);
        if(!changes)store(f,narrow);
        run(f,id);
        assert.equal(f.core.db.prepare('SELECT status FROM pending WHERE id=?').get(id).status,'superseded','the step closes the record');
      }]),
      [variant+', a server starts on a store whose settings leave no type',()=>{
        const f=setup({preconditions:true,...start}),r=req(f,'start-332'),other=req(f,'start-332-other');
        decide(f,ask(f,r),'approve');ask(f,other);
        store(f,narrow);
        f.pending=new ServerIssued(f.core);
        closedForGood(f,[r,other],restore);
      }],
      // The page of a record or a context that is decided already is a step too.
      // Off: record-outcome-leaves-open, decided-context-page-leaves-open.
      ...['the link of a lapsed approval','the link of a denied request'].map(step=>[variant+', a display of '+step+' closes the records',()=>{
        const f=setup({preconditions:true,...start}),r=req(f,'decided-332'),{token,recordId}=decide(f,ask(f,r),step.includes('denied')?'deny':'approve');
        f.time(f.now()+301);if(!step.includes('denied'))f.pending.page(token,person,'decided-332');
        ask(f,req(f,'decided-332-other'));store(f,narrow);
        if(step.includes('denied'))assert.equal(f.pending.page(token,person,'decided-332').contextOutcome.kind,'deny');else assert.equal(f.pending.outcome(recordId).kind,'settings_changed');
        assert.equal(f.core.db.prepare("SELECT count(*) n FROM pending WHERE status IN ('pending','approved')").get().n,0,'the step closes the records');
      }]),
      // S58: the setting closed nothing that had expired before it changed.
      [variant+', a lapsed approval whose request had expired when the setting changed',async()=>{
        const f=setup({preconditions:true,...start}),r=req(f,'expired-332'),token=ask(f,r),b=browser(f);await b.login();
        const {recordId}=decide(f,token,'approve');
        f.time(f.now()+301);f.pending.page(token,person,'expired-332');
        f.time(f.now()+3600);set(f,narrow);
        const unknown=(await b.show('0'.repeat(48))).body;
        for(const id of [token,recordId])assert.equal((await b.show(id)).body,unknown,'an expired link shows the page of an unknown link');
      }],
      // The same where a tightened pending lifetime ended the request (S84).
      // Off: tightening-leaves-lapsed-approval.
      [variant+', a lapsed approval whose request a tightened lifetime had ended when the setting changed',async()=>{
        const f=setup({preconditions:true,...start}),r=req(f,'ended-332'),token=ask(f,r),b=browser(f);await b.login();
        const {recordId}=decide(f,token,'approve');
        f.time(f.now()+400);f.pending.page(token,person,'ended-332');
        set(f,{pending_lifetime_seconds:300});set(f,narrow);
        const unknown=(await b.show('0'.repeat(48))).body;
        for(const id of [token,recordId])assert.equal((await b.show(id)).body,unknown,'an expired link shows the page of an unknown link');
      }],
      // The sandbox's own: the answer to a decline does not depend on a page display (S30), also
      // where the approval had lapsed when the condition began to hold.
      [variant+', a lapsed approval, displayed or not before the setting changed',()=>{
        const declined=[false,true].map(displayed=>{
          const f=setup({preconditions:true,...start}),r=req(f,'lapsed-332'),token=ask(f,r);
          decide(f,token,'approve');f.time(f.now()+301);
          if(displayed)f.pending.page(token,person,'lapsed-332');
          set(f,narrow);set(f,restore);
          return call(f,answered(r,'decline')).approval;
        });
        for(const approval of declined) {assert.equal(approval.error,'approval_cancelled');assert.equal(approval.retry_after,0,'the decline cancels and locks nothing');}
      }],
      // The change arrives after verification found no approval and before the pending
      // record is created: while record state is read, and at the start of the lookup whose
      // atomic step creates the record.
      ...['while record state is read','before the pending record is created'].map(point=>[variant+', the setting changes '+point,()=>{
        const f=setup({preconditions:true,...start}),r=req(f,'creation-332');
        let changed=false;const change=()=>{if(!changed){changed=true;set(f,narrow);}};
        if(point==='while record state is read')f.sor.inject('before-get',change);
        else {
          const lookup=f.pending.coveredLookup.bind(f.pending);
          f.pending.coveredLookup=(...given)=>{change();return lookup(...given);};
        }
        const out=call(f,r);
        assert(changed,'fixture: the setting did not change while the request was in flight');
        notAuthorized(out,'the request in flight');
        assert.deepEqual(approvalRecords(f),{pending:[],contexts:[]},'no approval record is created while the account allows no server-issued approver type');
        assert.equal(f.count(),0,'nothing is written');
      }]),
    ]));
  });

  add(333,'A disallowed approval closed because the change ran',async()=>{
    // What voids the approval: its type is no longer allowed, or the configuration recorded
    // with it changed (S85). The grant is made afterwards, on the page of another change.
    const VOIDS=[['its approver type is no longer allowed',{approverTypes:['grant']}],['the approver model changed',{approver_model:'named'}]];
    // The page of the person's approval after the request ran under the grant or, with
    // `stopped`, after the check before the write stopped it: the record is deleted after
    // consumption, on a system of record with no conditional write.
    const pagesAfter=async(change,covered,stopped)=>{
      const f=setup({preconditions:covered,operationTypes:{[CREATE]:['person']},approverTypes:['person','grant']}),r=req(f,'ran-333');
      if(stopped) {
        f.sor.conditional=false;
        // S28: a covered operation is then offered only in the checked, not atomic mode. A
        // server without that setting refuses it as unknown and does not run the case.
        if(covered)try{set(f,{checked_not_atomic_operations:[OP]});}catch(e){if(!/unknown setting/.test(e.message))throw e;return undefined;}
      }
      const approval=decide(f,ask(f,r),'approve');
      set(f,change);
      decide(f,ask(f,req(f,'ran-333-seed')),'grant');
      if(stopped)f.sor.inject('after-consume',()=>f.core.db.prepare('DELETE FROM records WHERE account=? AND id=?').run(A,'rec-EXAMPLE-42'));
      const out=call(f,r);
      if(stopped)assert.equal(out.approval?.error,'conflict','fixture: the check before the write did not stop it: '+errorOf(out));
      else assert.equal(out.ok,true,'the request runs under the grant, but was answered '+errorOf(out));
      assert.equal(f.count(),stopped?0:1,'the number of writes');assert.equal(onlyGrant(f).charged,1,'the grant is charged once');
      const b=browser(f),pages=[];await b.login();
      for(const id of new Set([approval.recordId,approval.token])) {
        const text=visibleText((await b.show(id)).body);
        assert.match(text,/already handled under another approval/i,'the page of the approval says that the change was already handled under another approval');
        assert.doesNotMatch(text,/ask the assistant|send the request again|request(?:ed)? (?:it |the change |this change )?again/i,'the page does not tell the person to have the change requested again');
        if(stopped)assert.doesNotMatch(text,/\balready r[au]n\b|\b(?:has|have|was) run\b|\bran (?:under|on)\b/i,'the page does not say that the change ran');
        pages.push(text);
      }
      return pages;
    };
    await collect(VOIDS.flatMap(([reason,change])=>[false,true].map(covered=>[reason+(covered?', covered operation':', operation that is not covered'),async()=>{
      // The text fixes no words for the outcome. The change, the approvals and the clock are the
      // same in the two runs, so only a page that gives the outcome differs between them.
      const failures=[],pages=[];
      for(const stopped of [false,true])try{pages.push(await pagesAfter(change,covered,stopped));}catch(e){failures.push((stopped?'the check stopped the write: ':'the change ran: ')+e.message);}
      assert.deepEqual(failures,[],'cases that failed');
      if(pages[1])for(const [i,ran] of pages[0].entries())assert.notEqual(pages[1][i],ran,'the page gives the recorded outcome: it is not the same for a write that ran and for one that was stopped');
    }])));
  });

  add(334,'The page shows every argument, and different values look different',async()=>{
    const CHANGE_TAG='tag-334',TAG=Core.DISTINGUISHING_ARGUMENT??'change_tag';
    const pageServer=settings=>{const f=setup({pending_cap:100,...settings});set(f,{grantConfig:{}});return f;}; // no grant section: only the change can make two pages differ
    // The page of a request as P1 sees it, or undefined where the schema refuses the request.
    const pageOf=async(f,b,r)=>{
      const out=call(f,r);
      if(out.approval?.error==='invalid_input')return undefined;
      assert.equal(out.approval?.error,'approval_required','fixture: the request was answered '+errorOf(out));
      const page=await b.show(out.approval.approval_url.split('/').at(-1));
      assert.equal(page.status,200,'fixture: the page did not open');
      assert.match(page.body,/name="decision"/,'fixture: the page offers no decision');
      return page.body;
    };
    const fixed={objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-42',properties:{owner:'fixed-334'}}]};
    const POSITIONS={
      'the value of a field':{build:value=>({...fixed,records:[{id:'rec-EXAMPLE-42',properties:{owner:value}}]}),types:true},
      'a nested argument':{build:value=>({...fixed,details:{inner:value}}),types:true},
      'the distinguishing argument':{build:value=>({...fixed,[TAG]:value})},
      'a record identifier':{build:id=>({...fixed,records:[{id,properties:{owner:'fixed-334'}}]})},
    };
    const long='x'.repeat(4999);
    const TEXTS=[
      ['an empty string and one space','',' '],
      ['a text with and without a trailing line break','line-334\n','line-334'],
      ['one space and two','a b','a  b'],
      ['a space and a no-break space','a b','a\u00A0b'],
      ['a space and U+2800','a b','a\u2800b'],
      ...[['U+200B','\u200B'],['U+202E','\u202E'],['U+2800','\u2800']].flatMap(([label,character])=>[
        ['a text with and without '+label+' inside it','ab','a'+character+'b'],
        ['a text with and without '+label+' at its end','ab','ab'+character]]),
      ['two texts of 5,000 characters that differ in the last one',long+'a',long+'b'],
    ];
    const TYPES=[['1 and "1"',1,'1'],['true and "true"',true,'true'],['an empty array and "[]"',[],'[]'],['null and an empty string',null,'']];
    const differ=(a,b,label)=>{
      if(a===undefined||b===undefined)return; // the schema refuses one of them
      assert.notDeepEqual(visibleBlocks(a),visibleBlocks(b),label+' are displayed differently');
    };
    const pairs=Object.entries(POSITIONS).flatMap(([position,{build,types}])=>{
      // A pair whose value the schema refuses is skipped. Each position in the change itself
      // must leave at least one pair that was compared.
      let ran=0;const compare=(x,y,label)=>{if(x!==undefined&&y!==undefined)ran++;differ(x,y,label);};
      let f,b;const open=async()=>{if(!f){f=pageServer({});b=browser(f);await b.login();}};
      const page=async value=>{await open();return pageOf(f,b,f.req(build(value)));};
      const MARKER='Zq7marker7qZ';
      // A value the page puts words in place of, against those words as an ordinary text.
      const against=async(value,label)=>{
        const reference=await page(MARKER),shown=await page(value);
        if(shown===undefined)return;
        for(const words of shownInPlaceOf(reference,MARKER,shown))compare(shown,await page(words),label+' and the text '+JSON.stringify(words));
      };
      return [
        ...[...TEXTS,...(types?TYPES:[])].map(([label,x,y])=>[position+': '+label,async()=>compare(await page(x),await page(y),label)]),
        [position+': an empty string and the text the page uses for it',()=>against('','an empty string')],
        ...(types?[[position+': null and the text the page uses for it',()=>against(null,'null')]]:[]),
        [position+': U+200B and the characters the page shows for it',async()=>{
          const held=await page('q7x\u200Bx7q');
          if(held===undefined)return;
          const words=/q7x([\s\S]*?)x7q/.exec(visibleText(held))?.[1];
          if(!words)return; // nothing is shown for it; the pairs with and without it still apply
          compare(held,await page('q7x'+words+'x7q'),'a text that holds U+200B and a text that holds '+JSON.stringify(words));
        }],
        ...(types?[[position+': at least one pair was compared',()=>assert(ran>0,'the schema refused a value of every pair, so nothing was compared')]]:[]),
      ];
    });
    const deep={inner:{deep:'nested-334'}},shows=[
      ['an update',OP,{objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-42',properties:{owner:'owner-334',profile:{name:'profile-334'}}}],[TAG]:CHANGE_TAG,details:deep},
        ['objectType','action','owner','name',TAG,'details','inner','deep'],['contact','update','rec-EXAMPLE-42','owner-334','profile-334',CHANGE_TAG,'nested-334']],
      ['a create',CREATE,{objectType:'contact',id:'rec-new-334',properties:{owner:'owner-334'},[TAG]:CHANGE_TAG,details:deep},
        ['objectType','owner',TAG,'details','inner','deep'],['contact','rec-new-334','owner-334',CHANGE_TAG,'nested-334']],
    ],coveredShows=[
      ['a query',QUERY,{objectType:'contact',filter:{lifecycle_stage:'lead'},set:{owner:'owner-334'},[TAG]:CHANGE_TAG},
        ['objectType','lifecycle_stage','owner',TAG],['contact','lead','owner-334',CHANGE_TAG]],
      // S4: the value the copy takes from its source is an argument of the change too.
      ['a copy',COPY,{objectType:'contact',source:'rec-EXAMPLE-42',target:'rec-target-334',[TAG]:CHANGE_TAG},
        ['objectType','source','target',TAG,...derivedMembers(COPY)],['contact','rec-EXAMPLE-42','rec-target-334',CHANGE_TAG,'user-EXAMPLE-3']],
    ];
    await collect([
      ...[false,true].flatMap(covered=>[...shows,...(covered?coveredShows:[])].map(([label,operation,args,argumentNames,values])=>[label+(covered?', covered operation':', operation that is not covered')+': every argument is shown',async()=>{
        const f=pageServer({preconditions:covered}),b=browser(f);await b.login();
        f.sor.seed(A,'rec-target-334',{owner:'before-334'});
        const shown=await pageOf(f,b,f.req(args,{operation}));
        assert(shown!==undefined,'fixture: the schema refused the request');
        const text=visibleText(shown);
        for(const [what,value] of [['operation',operation],['account',A],['principal',P]])assert(text.includes(value),'the page shows the '+what);
        const missing=[...argumentNames.filter(name=>!text.toLowerCase().includes(name.toLowerCase())).map(name=>'the name '+name),...values.filter(value=>!text.includes(value)).map(value=>'the value '+value)];
        assert.deepEqual(missing,[],'the page shows every argument of the change by name and value');
      }])),
      ['equal values give equal pages, so a difference comes from the values',async()=>{
        const shown=[];
        for(let i=0;i<2;i++){const f=pageServer({}),b=browser(f);await b.login();shown.push(visibleBlocks(await pageOf(f,b,f.req(fixed))));}
        assert.deepEqual(shown[1],shown[0],'fixture: two servers show the same change differently');
      }],
      ...pairs,
      ...[['top-level arguments',(name)=>({...fixed,[name]:'x'})],['fields',(name)=>({...fixed,records:[{id:'rec-EXAMPLE-42',properties:{[name]:'x'}}]})]].map(([label,build])=>['two names of '+label+' that differ only in U+200B',async()=>{
        const f=pageServer({}),b=browser(f);await b.login();
        for(const name of ['memo','me\u200Bmo'])f.sor.defineProperty('contact',name);
        differ(await pageOf(f,b,f.req(build('memo'))),await pageOf(f,b,f.req(build('me\u200Bmo'))),'two names that differ only in U+200B');
      }]),
      ...[false,true].map(covered=>['a person who may not read a field an argument sets'+(covered?', covered operation':', operation that is not covered'),async()=>{
        const f=pageServer({preconditions:covered}),b=browser(f);await b.login('test-person-5');
        // A change this person may see gives the session a valid form token, so only S51 and
        // S53 can refuse the decision below.
        const visible=ask(f,f.req({...fixed,records:[{id:'rec-EXAMPLE-42',properties:{lifecycle_stage:'customer'}}]}));
        assert.match((await b.show(visible)).body,/name="decision"/,'fixture: this person is offered no decision on a change they may see');
        const token=ask(f,req(f,'hidden-334')),recordId=f.core.db.prepare('SELECT id FROM pending ORDER BY rowid DESC LIMIT 1').get().id;
        const page=await b.show(token);
        assert.doesNotMatch(page.body,/name="decision"/,'a page that may not show an argument offers no decision');
        assert(!page.body.includes('hidden-334'),'the page shows nothing from the change');
        const decisions=()=>f.core.records().filter(x=>x.record_phase==='decision').length,before=decisions();
        for(const decision of ['approve','deny'])await b.decide(token,decision,covered?{record:recordId}:{});
        assert.equal(f.pending.get(recordId).status,'pending','a decision posted all the same is refused');
        assert.equal(decisions(),before,'no decision is recorded');
        // The sandbox's own: the step that records a decision refuses it itself, also from a
        // person who was shown the change before the read permission was taken away.
        const p5={id:'test-person-5',authenticated:true},session='shown-334';
        f.sor.fieldPermission(A,p5.id,OP,'/owner',true,'read');f.pending.page(token,p5,session);
        f.sor.fieldPermission(A,p5.id,OP,'/owner',false,'read');
        for(const approve of [true,false])assert.throws(()=>f.pending.decide(recordId,p5,approve,session),/permission_denied/,'the step that records a decision refuses it');
        assert.equal(f.pending.get(recordId).status,'pending');assert.equal(decisions(),before,'no decision is recorded');
      }]),
      // The sandbox's own: the part of the page that shows each record and what it is set to
      // shows the write, whatever another argument names. Off: page-follows-another-argument.
      ...[['a query with records',true,QUERY,{objectType:'contact',filter:{lifecycle_stage:'lead'},set:{owner:'written-334'},records:[{id:'rec-other-334',properties:{notes:'unwritten-334'}}]},'rec-EXAMPLE-42'],
        ['a create with set',false,CREATE,{objectType:'contact',id:'rec-new-334',set:{notes:'unwritten-334'},properties:{owner:'written-334'}},'rec-new-334'],
        ['a create with records',false,CREATE,{objectType:'contact',id:'rec-new-334',records:[{id:'rec-other-334',properties:{notes:'unwritten-334'}}],properties:{owner:'written-334'}},'rec-new-334'],
        // A delete sets no field. Off: delete-shows-its-properties.
        ...[false,true].flatMap(covered=>[[DELETE,{}],[OP,{action:'delete'}]].map(([operation,extra])=>['a delete with properties by '+operation+(covered?', covered':''),covered,operation,{objectType:'contact',...extra,records:[{id:'rec-EXAMPLE-42',properties:{owner:'unwritten-334'}}]},'rec-EXAMPLE-42','No fields are being set'])),
      ].map(([label,covered,operation,args,record,words='written-334'])=>[label+': the record changes shown are the ones made',async()=>{
        const f=pageServer({preconditions:covered}),b=browser(f);await b.login();
        const shown=await pageOf(f,b,f.req(args,{operation}));
        const [changes,rest]=visibleText(shown).split('Every argument of this change');
        for(const value of [record,words])assert(changes.includes(value),'the record changes show '+value);
        for(const value of ['rec-other-334','unwritten-334'])assert(!changes.includes(value),'the record changes show '+value+', which is not written');
        assert(rest.includes('unwritten-334'),'the argument is shown with the others');
      }]),
      // The sandbox's own: a name every JavaScript object has is shown like any other name.
      ...['constructor','toString','valueOf'].map(name=>['an argument and a field named '+name,async()=>{
        const f=pageServer({}),b=browser(f);await b.login();f.sor.defineProperty('contact',name);
        const shown=await pageOf(f,b,f.req({...fixed,[name]:'argument-334',records:[{id:'rec-EXAMPLE-42',properties:{[name]:'field-334'}}]}));
        const text=visibleText(shown);
        assert.equal(text.toLowerCase().split(name.toLowerCase()).length-1>=2,true,'the page shows both names');
        for(const value of ['argument-334','field-334'])assert(text.includes(value),'the page shows '+value);
        assert.doesNotMatch(text,/native code|function/,'the page shows the name and not what the language keeps under it');
      }]),
      // The same for a record with such a name: the page says that it exists or is missing (S64).
      // Off: inherited-name-hides-notice.
      ...[false,true].flatMap(covered=>['__proto__','constructor'].flatMap(id=>[true,false].map(create=>['the notice of a record named '+id+(create?' that a create names':' that does not exist')+(covered?', covered':''),async()=>{
        const f=pageServer({preconditions:covered}),b=browser(f);await b.login();if(create)f.sor.seed(A,id,{});
        const text=visibleText(await pageOf(f,b,f.req({objectType:'contact',action:create?'create':'update',records:[{id,properties:{owner:'n'}}]})));
        assert(text.includes(create?'already exists in the system of record':'does not exist in the system of record'),'the page does not say it');
      }]))),
      // Off: page-reads-inherited-names.
      ['an old value and a notice that the page was not given',()=>{
        const records=['__proto__','constructor'].map(id=>({id,properties:{name:'n',toString:'n'}}));
        const body=approvalPage({change:{operation:OP,account:A,principal:P,arguments:{objectType:'contact',records}},current:{},notices:{},now:0},'csrf');
        assert.equal(visibleText(body).split('Not set').length-1,4,'an old value is shown that no record holds');
      }],
    ]);
  });

  add(335,"`approver_types` is that of the operation",async()=>{
    const settings={approverTypes:['person','grant'],operationTypes:{[OP]:['person']}};
    const types=(f,operation)=>{
      const out=call(f,req(f,'types-335',{operation}));
      assert.equal(out.approval?.error,'approval_required','fixture: the request was answered '+errorOf(out));
      return [...out.approval.approver_types].sort();
    };
    await collect([
      ['operation that is not covered',()=>setup(settings)],
      ['covered operation',()=>setup({...settings,preconditions:true})],
      ['a server without the server-issued profile',()=>fixture(settings)],
    ].map(([label,build])=>[label,()=>{
      const f=build();
      assert.deepEqual(types(f,DELETE),['grant','person'],"an operation with no setting of its own lists the account's approver types");
      assert.deepEqual(types(f,OP),['person'],'an operation with its own setting lists exactly the approver types set for it');
    }]));
  });
  return {tests,names,numbers};
}
