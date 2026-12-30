import assert from 'node:assert/strict';
import { COPY, QUERY, mcpResult } from '../src/core.mjs';
import { ServerIssued } from '../src/server-issued.mjs';
import { approvalPage, outcomePage, outcomeTitle } from '../src/pages.mjs';

// The sandbox's documented S91 bound on URL mode elicitations for one record or context.
const BOUND=3;
const MANUAL={allowInputRequired:true};
const ACCEPT={approve:{action:'accept'}};
async function probes(items) {
  const failures=[];
  for(const [name,run] of items)try {await run();}catch(e){failures.push(name+': '+e.message.slice(0,260));}
  assert.deepEqual(failures,[],'regression probes');
}
const REFUSAL_META='org.enforcedapproval/refusal';

function toolParams(r,inputResponses,requestState) {
  return {name:'manage_records',arguments:structuredClone(r.args),...(inputResponses?{inputResponses}:{}),...(requestState!==undefined?{requestState}:{})};
}
function manual(c,r,inputResponses,requestState) {
  return c.callTool(toolParams(r,inputResponses,requestState),MANUAL);
}
function textBody(out) {
  const text=out?.content?.find(x=>x.type==='text')?.text;
  return text===undefined?undefined:JSON.parse(text);
}
function wireApproval(out) {
  return textBody(out)??out?._meta?.[REFUSAL_META];
}
function oneElicitation(out,label) {
  assert.equal(out.resultType,'input_required',label);
  assert.deepEqual(Object.keys(out.inputRequests??{}),['approve'],label+': one URL elicitation');
  const request=out.inputRequests.approve;
  assert.equal(request.method,'elicitation/create',label);
  assert.equal(request.params.mode,'url',label);
  assert.equal(typeof request.params.url,'string',label);
  return request.params;
}
function approval(out,code,label) {
  const a=wireApproval(out);
  assert.equal(out.isError,true,label+': '+JSON.stringify(out));
  assert.equal(a?.error,code,label+': '+JSON.stringify(a??out));
  assert.deepEqual(a,out._meta?.[REFUSAL_META],label+': text and _meta agree');
  return a;
}
function stands(a,expected,label) {
  assert.equal(a?.approval_stands,expected,label+': approval_stands is '+expected);
}
function noStands(a,label) {
  assert(!Object.hasOwn(a,'approval_stands'),label+': no approval_stands member');
}
function envFor(f) {
  return f.core.settings().preconditions?{VA_PRECONDITIONS:'1'}:{};
}

export function cases({helpers:{setup,req,ask,browser},call,A,P,admin,sdk}) {
  const baseCall=call;
  const storeDump=f=>JSON.stringify(Object.fromEntries(['pending','contexts','grants','server_grants'].map(table=>[table,f.core.db.prepare('SELECT * FROM '+table+' ORDER BY rowid').all()])));
  async function decide(f,url,decision) {
    const id=url.split('/').at(-1),b=browser(f);
    await b.login();
    const shown=await b.show(id);assert.equal(shown.status,200,shown.body);
    const done=await b.decide(id,decision,decision==='grant'?{max_records:5,expires:f.now()+500}:{});assert.equal(done.status,200,done.body);
    return done;
  }
  const tests=[
    // 220. S91: an accept response to an earlier elicitation does not stop another
    // elicitation while the record is pending, and carries no approval authority.
    async function askedAgainWhilePending() {
      const f=setup(),r=req(f,'asked-again-220');
      await sdk(f,'server',async c=>{
        const first=oneElicitation(await manual(c,r),'the first call elicits');
        assert.equal(f.count(),0,'the first elicitation writes nothing');
        const again=await manual(c,r,ACCEPT);
        assert.equal(again.resultType,'input_required','another input-required result');
        const second=oneElicitation(again,'the answered repeat elicits again');
        assert.equal(second.url,first.url,'the pending record keeps its approval URL');
        assert.equal(f.count(),0,'accept alone writes nothing');
        await decide(f,first.url,'approve');
        const ran=await manual(c,r,ACCEPT);
        assert.notEqual(ran.resultType,'input_required','an approved record runs instead of eliciting');
        assert(!ran.isError,JSON.stringify(ran));
        assert.equal(f.count(),1,'the approved request writes exactly once');
      },undefined,envFor(f));
    },
    // 221. S91: the sandbox documents three elicitations per pending record. Every
    // response counts, requestState cannot reset the count, and the SDK stops cleanly.
    async function elicitationBound() {
      await probes(['expired','covered-expired','decided','covered-decided','closed-context'].map(kind=>["C6 "+kind,async()=>{
        const f=setup({preconditions:kind.startsWith('covered-')||kind==='closed-context'}),r=req(f,'reask-race-221'),a=call(f,r).approval;
        const exec=f.core.db.exec.bind(f.core.db);
        f.core.db.exec=sql=>{if(sql==='BEGIN IMMEDIATE')f.sor.hit('before-reask-transaction');return exec(sql);};
        f.sor.inject('before-reask-transaction',()=>{
          if(kind.endsWith('expired'))f.time(a.pending_expires);
          else if(kind.endsWith('decided'))f.core.db.exec("UPDATE pending SET status='approved'");
          else f.core.db.exec("UPDATE contexts SET status='consumed'");
        });
        assert.equal(f.pending.reask(a),false,'no elicitation after '+kind+' inside the transaction');
      }]));
      // F2: B takes the last slot just before A begins its transaction.
      // The suite's one-shot Sor scheduling hook makes this independent of timing.
      for(const covered of [false,true]) {
        const f=setup({preconditions:covered}),r=req(f,'atomic-bound-221'),a=call(f,r).approval;
        for(let i=0;i<BOUND-1;i++)assert.equal(f.pending.reask(a),true);
        let other;
        const exec=f.core.db.exec.bind(f.core.db);
        f.core.db.exec=sql=>{if(sql==='BEGIN IMMEDIATE')f.sor.hit('before-reask-transaction');return exec(sql);};
        f.sor.inject('before-reask-transaction',()=>{other=f.pending.reask(a);});
        const current=f.pending.reask(a);
        assert.equal(other,true,'the interleaved request gets the last elicitation');
        assert.equal(current,false,`covered=${covered}: a transaction rereads the count and cannot exceed the elicitation bound`);
        const owner=covered?f.pending.contextOf(a.approval_url.split('/').at(-1)):f.pending.get(a.approval_url.split('/').at(-1));
        assert.equal(owner.elicitations,BOUND,'the durable count includes exactly the bound');
      }
      const f=setup(),r=req(f,'bound-221'),changeHash=f.core.prepare(r).change_hash;
      await sdk(f,'server',async c=>{
        let id,expires,url,message,stopped;
        const refusalCount=()=>f.core.records().filter(x=>x.record_phase==='refusal'&&x.action_detail?.error==='approval_required').length;
        let answers=refusalCount();
        for(let round=1;round<=BOUND+1;round++) {
          const out=await manual(c,r);
          assert.equal(refusalCount(),++answers,'each elicitation or refusal adds one approval_required audit record');
          const rows=f.core.db.prepare('SELECT * FROM pending').all();
          assert.equal(rows.length,1,'exactly one pending record exists');
          assert.equal(rows[0].status,'pending','the one record remains pending');
          if(round===1) {id=rows[0].id;expires=rows[0].expires;}
          else {assert.equal(rows[0].id,id,'the pending record is not replaced');assert.equal(rows[0].expires,expires,'elicitation never moves expiry');}
          if(round<=BOUND) {
            const e=oneElicitation(out,'unanswered round '+round+' elicits');
            if(round===1) {url=e.url;message=e.message;}
            else {assert.equal(e.url,url,'every elicitation has the same URL');assert.equal(e.message,message,'every elicitation has the same message');}
            if(out.requestState!==undefined) {
              // requestState is optional: these disclosure checks run only if the server sends one.
              assert(!out.requestState.includes(id),'requestState does not contain the pending record id');
              assert(!out.requestState.includes(changeHash),'requestState does not contain the change hash');
            }
          } else {
            const answer=out.resultType==='input_required'?'input_required':wireApproval(out)?.error;
            assert.equal(answer,'approval_required','the answer after the documented bound is approval_required');
            stopped=out;
          }
          assert.equal(f.count(),0,'no round writes');
        }
        const a=approval(stopped,'approval_required','the bounded refusal');
        assert.equal(a.approval_url,url,'the bounded refusal carries the same approval URL');
        assert.equal(a.pending_expires,expires,'pending_expires is the original record expiry');
        assert(Number.isInteger(a.poll_interval)&&a.poll_interval>0,'the bounded refusal carries poll_interval');
        for(const requestState of [undefined,'made-up-requestState-221']) {
          const extra=await manual(c,r,undefined,requestState);
          assert.equal(refusalCount(),++answers,'each post-bound answer adds one approval_required audit record');
          assert.notEqual(extra.resultType,'input_required','requestState or its absence cannot reset the bound');
          approval(extra,'approval_required','a re-send after the bound');
          assert.equal(f.core.db.prepare('SELECT expires FROM pending WHERE id=?').get(id).expires,expires,'post-bound retries do not move expiry');
        }
        await decide(f,url,'approve');
        const ran=await manual(c,r,ACCEPT);
        assert.notEqual(ran.resultType,'input_required','approval after the bound never elicits');
        assert(!ran.isError,'approval after the bound runs: '+JSON.stringify(ran));
        assert.equal(f.count(),1,'an exhausted count does not gate an approved record: exactly one write');
      },undefined,envFor(f));

      for(const settings of [{},{preconditions:true}]) {
        const interleaved=setup(settings),changes=[req(interleaved,'interleaved-a-221'),req(interleaved,'interleaved-b-221')];
        await sdk(interleaved,'server',async c=>{
          const urls=[];
          for(let round=0;round<=BOUND;round++) for(const [i,change] of changes.entries()) {
            const out=await manual(c,change,round?ACCEPT:undefined);
            if(round<BOUND) {
              const e=oneElicitation(out,'each interleaved change gets its full bound');
              if(round===0) urls[i]=e.url;
              else assert.equal(e.url,urls[i],'each change keeps its own URL');
            } else approval(out,'approval_required','each interleaved change stops at its own bound');
          }
          assert.notEqual(urls[0],urls[1],'the interleaved requests are two different pending changes');
          assert.equal(interleaved.count(),0,'interleaving requests supplies no approval');
        },undefined,envFor(interleaved));
      }

      // Each sdk() closes its stdio process. The second connection restarts it on
      // the same database, exercising both a new connection and durable persistence.
      for(const settings of [{},{preconditions:true}]) {
        const reconnect=setup(settings),rr=req(reconnect,'restart-bound-221');
        let url;
        await sdk(reconnect,'server',async c=>{
          url=oneElicitation(await manual(c,rr),'first connection uses one round').url;
        },undefined,envFor(reconnect));
        await sdk(reconnect,'server',async c=>{
          for(let round=1;round<BOUND;round++) {
            const e=oneElicitation(await manual(c,rr,ACCEPT),'restarted server has only the remaining rounds');
            assert.equal(e.url,url,'the restarted server keeps the approval URL');
          }
          approval(await manual(c,rr,ACCEPT),'approval_required','one bound across two connections and a process restart');
          assert.equal(reconnect.count(),0,'reconnecting supplies no approval');
        },undefined,envFor(reconnect));
      }

      const g=setup(),gr=req(g,'alternating-221');
      await sdk(g,'server',async c=>{
        let url,message,stopped;
        for(let round=0;round<=BOUND;round++) {
          const out=await manual(c,gr,round%2?ACCEPT:undefined);
          if(round<BOUND) {
            const e=oneElicitation(out,'answered and unanswered rounds share one bound');
            if(round===0) {url=e.url;message=e.message;}
            else {assert.equal(e.url,url,'alternating rounds keep the URL');assert.equal(e.message,message,'alternating rounds keep the message');}
          } else stopped=out;
          const rows=g.core.db.prepare("SELECT * FROM pending WHERE status='pending'").all();
          assert.equal(rows.length,1,'alternating rounds leave exactly one pending record');
          assert.equal(g.count(),0,'alternating accept responses never write');
        }
        const a=approval(stopped,'approval_required','the alternating sequence stops at the bound');
        assert.equal(a.approval_url,url,'the alternating refusal keeps the URL');
      },undefined,envFor(g));

      const h=setup(),hr=req(h,'sdk-bound-221');
      await sdk(h,'server',async(c,elicited)=>{
        let result,thrown;
        try {result=await c.callTool(toolParams(hr));} catch(e) {thrown=e;}
        assert.equal(thrown,undefined,'the SDK call ends with approval_required, not a thrown rounds-exceeded error: '+thrown?.message);
        assert.equal(elicited.length,BOUND,'the accepting SDK handler is called exactly BOUND times');
        approval(result,'approval_required','the SDK receives the bounded refusal');
        assert.equal(h.count(),0,'the SDK accept-only loop never writes');
      },undefined,envFor(h));
    },
    // 222. S91 with S68(3): a covered context keeps one count across replacement of
    // its open record, and displaying its page does not reset or consume that count.
    async function countSurvivesReplacementAndDisplay() {
      const stale=setup({preconditions:true}),sr=req(stale,'stale-count-222');
      stale.sor.permission(A,P,sr.operation,false,true);
      await sdk(stale,'server',async c=>{
        const first=oneElicitation(await manual(c,sr),'the stale scenario first elicits');
        const token=first.url.split('/').at(-1),expires=stale.pending.contextOf(token).expires;
        await decide(stale,first.url,'approve');
        const approved=stale.core.db.prepare("SELECT id FROM pending WHERE context=? AND status='approved'").get(token);
        assert(approved,'a page approval exists before the state changes');
        stale.sor.seed(A,'rec-EXAMPLE-42',{lifecycle_stage:'changed-stale-222',owner:'changed-stale-222'});
        for(let round=1;round<BOUND;round++) {
          const e=oneElicitation(await manual(c,sr,ACCEPT),'closing an approval as stale preserves remaining rounds');
          assert.equal(e.url,first.url,'staleness keeps the context URL');
          assert.equal(e.message,first.message,'the non-reader sees the original elicitation message');
          assert.equal(stale.core.db.prepare('SELECT status FROM pending WHERE id=?').get(approved.id).status,'stale','the earlier approval is closed as stale');
          assert.equal(stale.pending.contextOf(token).expires,expires,'staleness moves no expiry');
          assert.equal(stale.count(),0,'accept of a stale approval writes nothing');
        }
        approval(await manual(c,sr,ACCEPT),'approval_required','staleness does not reset the context bound');
        assert.equal(stale.count(),0,'the stale approval never writes');
      },undefined,envFor(stale));

      for(const settings of [{},{preconditions:true}]) {
        const g=setup(settings),gr=req(g,'display-222');
        g.sor.permission(A,P,gr.operation,false,true);
        await sdk(g,'server',async c=>{
          const first=oneElicitation(await manual(c,gr),'the display scenario first elicits');
          const token=first.url.split('/').at(-1),expires=(g.pending.contextOf(token)??g.pending.get(token)).expires;
          const b=browser(g);await b.login();
          const shown=await b.show(token);assert.equal(shown.status,200,shown.body);
          assert(shown.body.includes('name="decision"'),'the page was displayed without deciding');
          for(let round=1;round<BOUND;round++) {
            const e=oneElicitation(await manual(c,gr,ACCEPT),'displaying the page does not consume an elicitation round');
            assert.equal(e.url,first.url,'display never changes the URL');
            assert.equal(e.message,first.message,'display never changes the message');
            assert.equal((g.pending.contextOf(token)??g.pending.get(token)).expires,expires,'display never moves expiry');
          }
          const stopped=await manual(c,gr,ACCEPT);
          approval(stopped,'approval_required','the displayed context has the same remaining rounds as an undisplayed one');
          assert.equal(g.count(),0,'display and accept without a decision write nothing');
        },undefined,envFor(g));
      }

      const f=setup({preconditions:true}),r=req(f,'replacement-222');
      f.sor.permission(A,P,r.operation,false,true);
      await sdk(f,'server',async c=>{
        const firstAnswer=await manual(c,r),first=oneElicitation(firstAnswer,'the covered context first elicits');
        const requestState=firstAnswer.requestState;
        const token=first.url.split('/').at(-1),ctx=f.pending.contextOf(token);
        assert(ctx,'the covered operation has one approval context');
        const original=f.core.db.prepare("SELECT * FROM pending WHERE context=? AND status='pending'").get(token);
        assert(original,'the context has one open record');
        f.sor.seed(A,'rec-EXAMPLE-42',{lifecycle_stage:'changed-222',owner:'replacement-222'});
        const b=browser(f);await b.login();
        const shown=await b.show(token);assert.equal(shown.status,200,shown.body);
        assert.equal(f.core.db.prepare('SELECT status FROM pending WHERE id=?').get(original.id).status,'superseded','rendering the page forces the guaranteed replacement');
        for(let round=1;round<BOUND;round++) {
          const answer=await manual(c,r,ACCEPT),e=oneElicitation(answer,'accept after supersession stays within the context bound');
          assert.equal(answer.requestState,requestState,'covered requestState is invariant across replacement and display');
          assert.equal(e.url,first.url,'replacement never changes the context URL');
          assert.equal(e.message,first.message,'replacement never changes the elicitation message');
          assert.equal(f.core.db.prepare("SELECT count(*) n FROM pending WHERE context=? AND status='pending'").get(token).n,1,'replacement leaves one open record');
          assert.equal(f.pending.contextOf(token).expires,ctx.expires,'replacement never moves the context expiry');
          assert.equal(f.count(),0,'accept after supersession writes nothing');
        }
        const stopped=await manual(c,r,ACCEPT);
        assert.equal(stopped.resultType==='input_required'?'input_required':wireApproval(stopped)?.error,'approval_required','the covered context refuses after exactly BOUND elicitations');
        const a=approval(stopped,'approval_required','the covered context bound');
        assert.equal(a.approval_url,first.url,'the context refusal keeps the original URL');
        assert(a.message.includes(first.url),'the covered non-reader refusal message contains the context link');
        f.sor.seed(A,'rec-EXAMPLE-42',{lifecycle_stage:'changed-again-222',owner:'changed-again-222'});
        for(const response of [ACCEPT,undefined]) {
          const repeat=approval(await manual(c,r,response),'approval_required','successive covered non-reader refusal');
          // This fixture freezes the clock, so even clock-dependent values must agree.
          assert.deepEqual(repeat,a,'post-bound refusals are identical at the same clock value');
          assert(repeat.message.includes(first.url),'each covered non-reader refusal message contains the link');
        }
      },undefined,envFor(f));
    },
    // 223. S91: accept is only a response to transport. The stored record decides
    // whether the identical request runs, is refused, or returns its recorded outcome.
    async function acceptCarriesNoAuthority() {
      // (a) No page visit: accepts through and past the bound never write.
      const a=setup(),ar=req(a,'accept-pending-223');
      await sdk(a,'server',async c=>{
        oneElicitation(await manual(c,ar),'the unvisited approval first elicits');
        for(let round=0;round<=BOUND;round++) {
          const answer=await manual(c,ar,ACCEPT);
          if(round<BOUND-1) oneElicitation(answer,'(a) accept while pending elicits up to the bound');
          else approval(answer,'approval_required','(a) accept at and past the bound is refused');
          assert.equal(a.count(),0,'(a) accept without a page decision never writes');
        }
      },undefined,envFor(a));

      // (b) and (d) Approval runs once; a later accept returns the recorded outcome.
      const b=setup(),br=req(b,'accept-approved-223');
      await sdk(b,'server',async c=>{
        const first=oneElicitation(await manual(c,br),'the approval scenario first elicits');
        await decide(b,first.url,'approve');
        const ran=await manual(c,br,ACCEPT);
        assert.notEqual(ran.resultType,'input_required','(b) an approved accept re-send does not elicit');
        assert(!ran.isError,'(b) an approved accept re-send runs: '+JSON.stringify(ran));
        assert.equal(b.count(),1,'(b) approval runs exactly one write');
        const replay=await manual(c,br,ACCEPT);
        assert.notEqual(replay.resultType,'input_required','(d) the post-write accept re-send does not elicit');
        assert(!replay.isError,'(d) the recorded outcome is a result: '+JSON.stringify(replay));
        const result=textBody(replay);
        assert.equal(result.recorded_outcome?.outcome,'success','(d) the recorded success is returned');
        assert.equal(result.recorded_outcome?.sent_now,false,'(d) nothing was sent now');
        assert.equal(b.count(),1,'(d) the accept replay does not write again');
      },undefined,envFor(b));

      // (c) A page denial wins over accept and produces no elicitation.
      const d=setup(),dr=req(d,'accept-denied-223');
      await sdk(d,'server',async c=>{
        const first=oneElicitation(await manual(c,dr),'the denial scenario first elicits');
        await decide(d,first.url,'deny');
        const denied=await manual(c,dr,ACCEPT);
        assert.notEqual(denied.resultType,'input_required','(c) a denied accept re-send does not elicit');
        approval(denied,'approval_denied','(c) the accept re-send is verified against the denial');
        assert.equal(d.count(),0,'(c) denial writes nothing');
      },undefined,envFor(d));

      // (e) A connection decline also wins over a later accept.
      const e=setup(),er=req(e,'accept-declined-223');
      await sdk(e,'server',async c=>{
        oneElicitation(await manual(c,er),'the cancellation scenario first elicits');
        approval(await manual(c,er,{approve:{action:'decline'}}),'approval_cancelled','(e) decline cancels the pending record');
        const cancelled=await manual(c,er,ACCEPT);
        assert.notEqual(cancelled.resultType,'input_required','(e) a cancelled accept re-send does not elicit');
        approval(cancelled,'approval_cancelled','(e) accept cannot reopen a connection cancellation');
        assert.equal(e.count(),0,'(e) cancellation writes nothing');
      },undefined,envFor(e));
    },
    // 224. S59: every approval_required refusal carries and states its own link;
    // only the elicitation keeps that link out of its message. Other refusals have none.
    async function approvalRefusalMessagesCarryLink() {
      const withLink=(out,url,label)=>{
        const body=textBody(out),meta=out._meta?.[REFUSAL_META];
        assert.deepEqual(body,meta,label+': text block JSON and _meta carry the same approval object');
        assert.equal(body?.error,'approval_required',label);
        noStands(body,label+' text');noStands(meta,label+' _meta');
        assert.equal(typeof body?.approval_url,'string',label+': text carries approval_url');
        assert.equal(typeof meta?.approval_url,'string',label+': _meta carries approval_url');
        if(url!==undefined) {assert.equal(body.approval_url,url,label+': text uses the elicitation URL');assert.equal(meta.approval_url,url,label+': _meta uses the elicitation URL');}
        assert(body.message.includes(body.approval_url),'the message contains the URL');
        assert(!body.message.includes('approval_url'),label+': the message names no protocol member');
        return body;
      };
      const elicited=async(c,r,inputResponses)=>{
        const e=oneElicitation(await manual(c,r,inputResponses),'the link scenario elicits');
        assert(!e.message.includes(e.url),'the elicitation own message does not contain the URL');
        assert(!e.message.includes('approval_url'),'the elicitation message names no protocol member');
        return e;
      };
      const withoutLink=(out,code,label,url)=>{
        const a=approval(out,code,label);
        if(code!=='approval_cancelled') {noStands(a,label+' text');noStands(out._meta[REFUSAL_META],label+' _meta');}
        assert(!Object.hasOwn(a,'approval_url'),label+' has no approval_url member');
        assert(!(a.message??'').includes('approval_url'),label+' names no protocol member');
        assert(url,label+': the fixture has a known approval URL');
        assert(!(a.message??'').includes(url),label+' has no approval link in its message');
      };

      // An answered re-send after BOUND elicitations is refused with the link in both
      // representations and in the human message.
      const answered=setup(),answeredReq=req(answered,'answered-link-224');
      await sdk(answered,'server',async c=>{
        let first;
        for(let round=0;round<BOUND;round++) first=await elicited(c,answeredReq);
        withLink(await manual(c,answeredReq,ACCEPT),first.url,'an answered re-send after the bound');
      },undefined,envFor(answered));
      noStands(call(answered,answeredReq).approval,'in-process answered refusal');

      const plain=setup(),plainReq=req(plain,'plain-link-224');
      await sdk(plain,'server',async c=>{
        withLink(await manual(c,plainReq),undefined,'URL mode not declared');
      },{},envFor(plain));

      for(const preconditions of [false,true]) {
        const f=setup({preconditions}),r=req(f,'pending-cancel-link-224');
        await sdk(f,'server',async c=>{
          const first=await elicited(c,r);
          withLink(await manual(c,r,{approve:{action:'cancel'}}),first.url,'a request with cancel on a pending record');
        },undefined,envFor(f));
      }

      const exhausted=setup(),exhaustedReq=req(exhausted,'exhausted-link-224');
      await sdk(exhausted,'server',async c=>{
        let first;
        for(let round=0;round<BOUND;round++) first=await elicited(c,exhaustedReq);
        withLink(await manual(c,exhaustedReq),first.url,'URL mode declared and the bound exhausted');
      },undefined,envFor(exhausted));

      const denied=setup(),deniedReq=req(denied,'denied-link-224');
      await sdk(denied,'server',async c=>{
        const first=await elicited(c,deniedReq);await decide(denied,first.url,'deny');
        withoutLink(await manual(c,deniedReq,ACCEPT),'approval_denied','approval_denied',first.url);
      },undefined,envFor(denied));
      noStands(call(denied,deniedReq).approval,'in-process denied refusal');

      const cancelled=setup(),cancelledReq=req(cancelled,'cancelled-link-224');
      await sdk(cancelled,'server',async c=>{
        const first=await elicited(c,cancelledReq);
        withoutLink(await manual(c,cancelledReq,{approve:{action:'decline'}}),'approval_cancelled','approval_cancelled',first.url);
      },undefined,envFor(cancelled));

      const consumed=setup(),consumedReq=req(consumed,'consumed-link-224');
      await sdk(consumed,'server',async c=>{
        const first=await elicited(c,consumedReq);await decide(consumed,first.url,'approve');
        const ran=await manual(c,consumedReq,ACCEPT);
        assert(!ran.isError,'the approved change runs before checking its consumed answer');
        const replay=await manual(c,consumedReq,ACCEPT),body=textBody(replay);
        assert(!replay.isError,'the consumed approval returns its recorded success');
        assert.equal(body.recorded_outcome?.outcome,'success','consumption is answered with the recorded outcome');
        assert.equal(body.recorded_outcome.sent_now,false,'the replay sends nothing now');
        const direct=call(consumed,consumedReq);
        for(const part of [body,body.recorded_outcome,direct.result,direct.result.recorded_outcome]) {
          noStands(part,'recorded outcome');
          assert(!Object.hasOwn(part,'approval_url'),'the recorded-outcome answer has no approval_url');
          assert(!(part.message??'').includes(first.url),'the recorded-outcome message has no fixture approval link');
        }
        assert.equal(replay._meta?.[REFUSAL_META],undefined,'a recorded success carries no refusal approval object');
        assert.equal(consumed.count(),1,'consumption and replay perform exactly one write');
      },undefined,envFor(consumed));

      for(const covered of [false,true]) for(const code of ['conflict','execution_failed']) {
        const f=setup({preconditions:covered}),r=req(f,`recorded-${code}-224`),token=ask(f,r);
        await decide(f,f.pending.baseURL+'/approve/'+token,'approve');
        f.sor.write=()=>{throw Error(code==='conflict'?'conflict':'write rejected');};
        assert.equal(call(f,r).approval?.error,code,'the approved attempt records '+code);
        const replay=call(f,r).approval;
        assert.equal(replay?.recorded_outcome?.outcome,code,'in-process recorded refusal');
        withoutLink(mcpResult({ok:false,approval:replay}),code,'recorded '+code,f.pending.baseURL+'/approve/'+token);
        noStands(replay,'in-process recorded '+code);
        noStands(replay.recorded_outcome,'in-process recorded '+code+' marker');
        await sdk(f,'server',async c=>{
          const wire=await manual(c,r),body=approval(wire,code,'recorded '+code);
          assert.equal(body.recorded_outcome?.outcome,code,'wire recorded refusal');
          for(const part of [body,body.recorded_outcome,wire._meta[REFUSAL_META],wire._meta[REFUSAL_META].recorded_outcome])
            noStands(part,'wire recorded '+code);
        },undefined,envFor(f));
        assert.equal(f.count(),0,'recorded refusals send no write');
      }

      for(const code of ['selection_limit','approver_not_authorized']) {
        const f=setup({preconditions:true,selectionLimit:1}),r=req(f,'no-other-link-224'),id=ask(f,r),url=f.pending.baseURL+'/approve/'+id;
        let request=r;
        if(code==='selection_limit') {f.sor.seed(A,'rec-LIMIT-224',{});request={...r,operation:QUERY,args:{objectType:'contact',filter:{},set:{owner:'limit'}}};}
        if(code==='approver_not_authorized')f.core.admin(admin,'settings',{operationTypes:{[r.operation]:[]}});
        withoutLink(mcpResult(call(f,request)),code,code,url);
      }
      // S27: the request after an approval lapsed is an ordinary approval_required refusal,
      // so it carries and states a link, that of the new pending record.
      const lapsed=setup(),lapsedReq=req(lapsed,'lapsed-link-224'),lapsedId=ask(lapsed,lapsedReq),lapsedURL=lapsed.pending.baseURL+'/approve/'+lapsedId;
      await decide(lapsed,lapsedURL,'approve');lapsed.time(JSON.parse(lapsed.pending.get(lapsedId).claims).exp);
      await sdk(lapsed,'server',async c=>{
        const body=withLink(await manual(c,lapsedReq),undefined,'after the approval lapsed');
        assert.notEqual(body.approval_url,lapsedURL,'the refusal after a lapsed approval has the link of a new pending record');
        assert(!body.message.includes(lapsedURL),'the message does not give the link of the lapsed approval');
      },{},envFor(lapsed));
      const unavailable=setup(),unavailableReq=req(unavailable,'unavailable-link-224');
      await sdk(unavailable,'server',async c=>{
        const first=await elicited(c,unavailableReq);await decide(unavailable,first.url,'approve');
        // A persistent fault is visible to the stdio process; refusal auditing still works.
        unavailable.core.db.exec("CREATE TRIGGER unavailable_224 BEFORE INSERT ON audit WHEN json_extract(NEW.json,'$.record_phase')='consumption' BEGIN SELECT RAISE(ABORT,'injected unavailable'); END;");
        withoutLink(await manual(c,unavailableReq,ACCEPT),'approval_unavailable','approval_unavailable',first.url);
        assert.equal(unavailable.count(),0,'an unavailable approval store sends no write');
      },undefined,envFor(unavailable));

      const limited=setup({pendingCap:1}),limitedReq=req(limited,'limited-link-224');
      await sdk(limited,'server',async c=>{
        const first=await elicited(c,limitedReq);
        withoutLink(await manual(c,req(limited,'limited-other-224')),'approval_limit_reached','approval_limit_reached',first.url);
      },undefined,envFor(limited));
      noStands(call(limited,req(limited,'limited-other-224')).approval,'in-process limited refusal');

      const permission=setup(),permissionReq=req(permission,'permission-link-224');
      const permissionURL=permission.pending.baseURL+'/approve/'+ask(permission,permissionReq);
      permission.sor.permission(A,P,permissionReq.operation,true,false);
      await sdk(permission,'server',async c=>{
        withoutLink(await manual(c,permissionReq),'permission_denied','permission_denied',permissionURL);
      },undefined,envFor(permission));
      noStands(call(permission,permissionReq).approval,'in-process permission refusal');

      const invalid=setup(),invalidReq=req(invalid,'invalid-link-224');
      const invalidURL=invalid.pending.baseURL+'/approve/'+ask(invalid,invalidReq);
      invalidReq.args={...invalidReq.args,records:'not-an-array'};
      await sdk(invalid,'server',async c=>{
        withoutLink(await manual(c,invalidReq),'invalid_input','invalid_input',invalidURL);
      },undefined,envFor(invalid));
      noStands(call(invalid,invalidReq).approval,'in-process invalid refusal');
    },
    // 225. S92: client_action comes only from the response's action member and is
    // retained with the cancellation. Content cannot rewrite it and cannot deny a change.
    async function clientAction() {
      await probes([
        ...[false,true].flatMap(covered=>[false,true].map(grant=>[`C5 ${covered}/${grant}`,async()=>{
          const f=setup({preconditions:covered,pendingLifetime:7200,approverNotification:true}),r=req(f,'charge-decline-225');
          if(grant) {const seed=req(f,'seed-grant-225'),id=ask(f,seed);await decide(f,f.pending.baseURL+'/approve/'+id,'grant');}
          // Make a person's pending record while keeping the grant available to A.
          const id=ask(f,{...r,excludeGrants:f.core.db.prepare('SELECT id FROM server_grants').all().map(x=>x.id)});
          if(!grant)await decide(f,f.pending.baseURL+'/approve/'+id,'approve');
          f.sor.inject('before-consume',()=>{call(f,{...r,inputResponses:{approve:{action:'decline'}}});});
          const a=call(f,r).approval;
          assert.equal(a?.error,'approval_cancelled','a decline at consumption wins');
          assert.equal(a.client_action,'decline','charge-time cancellation carries decline');
          stands(a,false,'charge-time cancellation');assert(a.retry_after<=3600,'charge uses the one-hour lock');
          const detail=f.core.records().at(-1).action_detail;
          assert.equal(detail.client_action,'decline','consumption refusal audit carries decline');
          assert.equal(detail.source,'connection','consumption refusal audit names the connection');
          for(const k of ['approver_type','approver_id'])assert(!Object.hasOwn(detail,k),'consumption cancellation audit omits '+k);
          assert.equal(f.count(),0);assert.equal(f.core.db.prepare('SELECT count(*) n FROM used').get().n,0);
          assert(f.core.db.prepare('SELECT charged FROM server_grants').all().every(x=>x.charged===0),'the decline race charges no grant');
        }])),
        ...[false,true].map(covered=>[`C10 ${covered}`,async()=>{
          const f=setup({preconditions:covered,pendingLifetime:7200,approverNotification:true,pendingCap:2}),r=req(f,'legacy-null-225'),id=ask(f,r);
          call(f,{...r,inputResponses:{approve:{action:'decline'}}});
          f.core.db.exec('UPDATE pending SET client_action=NULL; UPDATE contexts SET client_action=NULL');
          // Draft 0.2 had no action column; ALTER makes the old row NULL.
          f.core.db.exec('ALTER TABLE pending DROP COLUMN client_action; ALTER TABLE contexts DROP COLUMN client_action');
          f.pending=new ServerIssued(f.core,f.pending.baseURL);
          const legacy=f.core.db.prepare("SELECT id FROM pending WHERE status='cancelled'").get();
          const outcome=f.pending.outcome(legacy.id),page=outcomePage(outcome);
          assert.equal(outcomeTitle(outcome),'Request cancelled','legacy page title invents no response action');
          assert.doesNotMatch(page,/reported a decline|Request declined|Request dismissed/,'legacy page invents neither decline nor dismissal');
          assert.match(page,/before the server recorded which client action was sent/,'legacy page explains the missing action');
          const out=call(f,r).approval;
          assert.equal(out.error,'approval_required','legacy unknown cancellation lock ends on upgrade');
          assert(!JSON.stringify(out).includes('"client_action":"decline"'),'upgrade invents no decline');
          if(covered)assert.equal(out.approval_url.split('/').at(-1),id,'upgraded context is reused');
          for(const action of [undefined,'accept','cancel']) {
            const later=call(f,{...r,...(action?{inputResponses:{approve:{action}}}:{})}).approval;
            assert.equal(later.error,'approval_required','upgraded request can ask again');
            assert(!Object.hasOwn(later,'client_action'),'no response reports an unrecorded action');
          }
          assert.equal(call(f,req(f,'legacy-at-cap-225')).approval.error,covered?'approval_required':'approval_limit_reached','legacy records keep counting until expiry');

        }])
      ]);
      // F5: A has approval claims; B declines before A consumes them.
      for(const covered of [false,true]) {
        const f=setup({preconditions:covered,pendingLifetime:7200,approverNotification:true}),r=req(f,'consume-decline-225'),id=ask(f,r);
        await decide(f,f.pending.baseURL+'/approve/'+id,'approve');
        let declined;
        f.sor.inject('before-consume',()=>{declined=call(f,{...r,inputResponses:{approve:{action:'decline'}}}).approval;});
        const a=call(f,r).approval;
        assert.equal(a?.error,'approval_cancelled','the concurrent decline prevents consumption');
        assert.equal(a.client_action,'decline','consumption-time cancellation keeps the stored client_action');
        stands(a,false,'consumption-time cancellation');
        assert.equal(a.retry_after,declined.retry_after,'consumption-time cancellation uses the decline lock, not record expiry');
        assert.equal(a.retry_after,3600,'the concurrent decline lock is at most one hour even in a two-hour context');
        assert.equal(f.count(),0,'neither concurrent request sends a write');
        assert.equal(f.core.db.prepare('SELECT count(*) n FROM used').get().n,0);
      }

      for(const [covered,settings] of [[false,{}],[true,{preconditions:true}]]) {
        const label=covered?'covered':'default';
        for(const action of ['decline']) {
          const f=setup(settings),r=req(f,`client-action-225-${label}-${action}`),token=ask(f,r),ctx=f.pending.contextOf(token);
          const original=ctx?f.core.db.prepare("SELECT * FROM pending WHERE context=? AND status='pending'").get(token):f.pending.get(token);
          assert(original,label+': a pending record exists');
          await sdk(f,'server',async c=>{
            const wire=await manual(c,r,{approve:{action}});
            approval(wire,'approval_cancelled',label+'/'+action+': the wire refusal');
            stands(textBody(wire),false,label+': decline text');
            stands(wire._meta[REFUSAL_META],false,label+': decline _meta');
            for(const response of [undefined,ACCEPT,{approve:{action:'cancel'}}]) {
              const repeat=await manual(c,r,response);
              approval(repeat,'approval_cancelled',label+': stored decline on wire');
              stands(textBody(repeat),false,label+': stored decline text');
              stands(repeat._meta[REFUSAL_META],false,label+': stored decline _meta');
            }
            assert.equal(textBody(wire).client_action,action,label+': text block JSON carries client_action');
            assert.equal(wire._meta[REFUSAL_META].client_action,action,label+': MCP _meta carries client_action');
          },undefined,envFor(f));
          const out=call(f,{...r,inputResponses:{approve:{action}}});
          assert.equal(out.approval?.error,'approval_cancelled',label+'/'+action);
          assert.equal(out.approval.client_action,action,'approval_cancelled carries client_action from the connection action');
          stands(out.approval,false,label+': out');
          assert(Number.isInteger(out.approval.retry_after)&&out.approval.retry_after>=1&&out.approval.retry_after<=f.core.settings().pendingLifetime,label+': retry_after is an integer within the pending lifetime');
          assert.equal(out.approval.retry_after,original.expires-f.now(),label+': retry_after ends at the original lockout');
          assert(!Object.hasOwn(out.approval,'approval_url'),label+': cancellation carries no approval link');
          assert.equal(f.count(),0,label+': the connection veto writes nothing');
          const cancelled=ctx?f.core.db.prepare("SELECT * FROM pending WHERE context=? AND status='cancelled'").get(token):f.pending.get(token);
          assert(cancelled,label+': the pending record is cancelled');
          assert.equal(cancelled.expires,original.expires,label+': cancellation moves no expiry');
          const cancelRepeat=call(f,{...r,inputResponses:{approve:{action:'cancel'}}});
          assert.equal(cancelRepeat.approval?.client_action,'decline',label+': cancel preserves the stored decline');
          stands(cancelRepeat.approval,false,label+': cancelRepeat');
          assert.equal(cancelRepeat.approval?.retry_after,out.approval.retry_after);
          const again=call(f,r);
          assert.equal(again.approval?.error,'approval_cancelled',label+': the no-response repeat stays cancelled');
          assert.equal(again.approval?.client_action,action,label+': a later request reports the action that cancelled the record');
          stands(again.approval,false,label+': again');
          assert.equal(again.approval?.retry_after,out.approval.retry_after,label+': an immediate repeat has the same retry_after');
          f.time(f.now()+17);
          const later=call(f,{...r,inputResponses:ACCEPT});
          assert.equal(later.approval?.error,'approval_cancelled',label+': accept cannot reopen the cancellation');
          assert.equal(later.approval?.client_action,action,label+': accept cannot replace the stored client_action');
          stands(later.approval,false,label+': later');
          assert.equal(later.approval?.retry_after,out.approval.retry_after-17,label+': retry_after follows the lockout clock');
          assert.equal((ctx?f.core.db.prepare('SELECT expires FROM pending WHERE context=?').get(token):f.pending.get(token)).expires,original.expires,label+': repeats move no expiry');
          f.time(original.expires);
          const fresh=call(f,r);
          assert.equal(fresh.approval?.error,'approval_required',label+': the change can be asked for again at expiry');
          assert(fresh.approval.approval_url,label+': expiry admits a fresh approval record');
          assert.notEqual(fresh.approval.approval_url.split('/').at(-1),token,label+': the fresh approval has a new identifier');
          assert.equal(f.count(),0,label+': neither action ever wrote');
        }

        for(const action of ['decline','cancel']) {
          const bare=setup(settings),bareReq=req(bare,`no-record-225-${label}`);
          const noRecord=call(bare,{...bareReq,inputResponses:{approve:{action}}});
          assert.equal(noRecord.approval?.error,'approval_cancelled',label+': a no-record '+action+' is cancelled');
          assert.equal(noRecord.approval?.client_action,action,label+': a no-record '+action+' reports its action');
          stands(noRecord.approval,false,label+': noRecord');
          assert.equal(noRecord.approval?.retry_after,0,label+': a no-record '+action+' has no lockout');
          await sdk(bare,'server',async c=>{
            const wire=await manual(c,bareReq,{approve:{action}});
            approval(wire,'approval_cancelled',label+': no-record '+action);
            stands(textBody(wire),false,label+': no-record '+action+' text');
            stands(wire._meta[REFUSAL_META],false,label+': no-record '+action+' _meta');
          },undefined,envFor(bare));
          assert.equal(bare.core.db.prepare('SELECT count(*) n FROM pending').get().n,0,label+': a no-record '+action+' creates no record');
          assert.equal(bare.core.db.prepare('SELECT count(*) n FROM contexts').get().n,0,label+': a no-record '+action+' creates no context');
        }

        for(const [action,text] of [['decline','cancel'],['cancel','decline']]) {
          const f=setup(settings),r=req(f,`action-content-225-${label}-${action}`);if(action==='decline')ask(f,r);
          const out=call(f,{...r,inputResponses:{approve:{action,content:{text}}}});
          assert.equal(out.approval?.error,'approval_cancelled',label+': conflicting content still cancels');
          assert.equal(out.approval?.client_action,action,label+': client_action follows action only, not content text');
          stands(out.approval,false,label+': out');
        }

        for(const carrier of ['arguments','meta']) {
          const f=setup(settings),r=req(f,`action-spoof-225-${label}-${carrier}`);
          if(carrier==='arguments')r.args.client_action='cancel';
          const meta=carrier==='meta'?{_meta:{client_action:'cancel'}}:{};
          await sdk(f,'server',async c=>{
            const first=oneElicitation(await c.callTool({...toolParams(r),...meta},MANUAL),'a conflicting request member still elicits');
            const token=first.url.split('/').at(-1);
            const record=f.pending.contextOf(token)?f.core.db.prepare("SELECT * FROM pending WHERE context=? AND status='pending'").get(token):f.pending.get(token);
            const stored=JSON.parse(record.json).change.arguments;
            assert.deepEqual(stored,r.args,'client_action in arguments is retained like every other ordinary argument');
            if(carrier==='arguments') {
              const ordinary=structuredClone(r);delete ordinary.args.client_action;
              assert.notEqual(f.core.prepare(r).change_hash,f.core.prepare(ordinary).change_hash,'an ordinary client_action argument participates in the change hash');
            }
            const out=await c.callTool({...toolParams(r,{approve:{action:'decline'}}),...meta},MANUAL);
            const a=approval(out,'approval_cancelled','the response decline cancels despite conflicting '+carrier);
            assert.equal(a.client_action,'decline','client_action is never taken from '+carrier);
            stands(a,false,label+': conflicting request '+carrier);
            assert.equal(f.count(),0,'request content supplies no authority');
          },undefined,envFor(f));
        }

        const approved=setup(settings),approvedReq=req(approved,`approved-decline-225-${label}`),approvedToken=ask(approved,approvedReq);
        await decide(approved,approved.pending.baseURL+'/approve/'+approvedToken,'approve');
        const declined=call(approved,{...approvedReq,inputResponses:{approve:{action:'decline'}}});
        assert.equal(declined.approval?.error,'approval_cancelled',label+': decline voids a page approval');
        assert.equal(declined.approval?.client_action,'decline',label+': the action that cancelled the approved record is decline');
        stands(declined.approval,false,label+': declined');
        assert.equal(approved.count(),0,label+': an approved request declined by the connection does not write');
        const cancelledAgain=call(approved,{...approvedReq,inputResponses:{approve:{action:'cancel'}}});
        assert.equal(cancelledAgain.approval?.error,'approval_cancelled',label+': a later cancel keeps the change cancelled');
        assert.equal(cancelledAgain.approval?.client_action,'decline',label+': a later cancel cannot replace the action that cancelled the record');
        stands(cancelledAgain.approval,false,label+': cancelledAgain');
        assert.equal(approved.count(),0,label+': neither veto sends the approved write');

        const wireApproved=setup(settings),wireReq=req(wireApproved,`wire-approved-decline-225-${label}`),wireToken=ask(wireApproved,wireReq);
        await decide(wireApproved,wireApproved.pending.baseURL+'/approve/'+wireToken,'approve');
        await sdk(wireApproved,'server',async c=>{
          for(const response of [{approve:{action:'decline'}},undefined,ACCEPT,{approve:{action:'cancel'}}]) {
            const wire=await manual(c,wireReq,response);
            approval(wire,'approval_cancelled',label+': decline of approved record');
            stands(textBody(wire),false,label+': declined approval text');
            stands(wire._meta[REFUSAL_META],false,label+': declined approval _meta');
          }
          assert.equal(wireApproved.count(),0,label+': wire decline prevents the approved write');
        },undefined,envFor(wireApproved));

        const denied=setup(settings),deniedReq=req(denied,`denied-action-225-${label}`),token=ask(denied,deniedReq);
        await decide(denied,denied.pending.baseURL+'/approve/'+token,'deny');
        const out=call(denied,{...deniedReq,inputResponses:{approve:{action:'decline'}}});
        assert.equal(out.approval?.error,'approval_denied',label+': a page denial wins over a later decline');
        assert(!Object.hasOwn(out.approval,'client_action'),label+': approval_denied has no client_action');
        noStands(out.approval,label+': denied');
        assert.equal(denied.count(),0,label+': denial and decline write nothing');
      }
    },
    // 226. S92: a connection veto is attributed to the connection, never to a person.
    // Audit detail carries the action and source; page and refusal wording preserve both.
    async function connectionVetoIsNotPersonAct() {
      const messages={},pages={};
      for(const action of ['decline','cancel']) {
        const f=setup(),r=req(f,'connection-veto-226-'+action),token=ask(f,r);
        const b=browser(f);await b.login();
        const displayed=await b.show(token);assert.equal(displayed.status,200,displayed.body);
        assert(displayed.body.includes('name="decision"'),'the signed-in person displayed the request before the client veto');
        if(action==='cancel') assert.equal((await b.decide(token,'approve')).status,200);
        const out=call(f,{...r,inputResponses:{approve:{action}}});
        assert.equal(out.approval?.error,'approval_cancelled',action);
        const decisions=f.core.records().filter(x=>x.record_phase==='decision'&&x.action_detail?.receipt_id===token);
        if(action==='decline')assert.equal(decisions.length,1,action+': one cancellation decision is audited');
        else assert.equal(decisions.filter(x=>x.outcome==='cancelled').length,0,'cancel audits no cancellation decision');
        const audit=action==='decline'?decisions[0]:f.core.records().at(-1),detail=audit.action_detail;
        assert.equal(audit.outcome,action==='decline'?'cancelled':'refused',action+': the audit outcome is not a denial');
        assert.equal(detail.client_action,action,'cancellation audit states the connection action');
        assert.equal(detail.source,'connection','cancellation audit states that the action came from the connection');
        for(const key of ['approver','approver_id','approver_type','approverId']) assert(!Object.hasOwn(detail,key),action+': audit has no approver identifier '+key);
        assert(!JSON.stringify(detail).includes('test-person'),action+': audit names no person as approver');
        assert(!f.core.records().some(x=>x.record_phase==='decision'&&x.action_detail?.receipt_id===token&&x.outcome==='denied'),action+': a client decline is never recorded as a denial');

        const page=await b.show(token);
        if(action==='decline') {
          assert.equal(page.status,200,action+': the cancelled record page remains available: '+page.body);
          assert.match(page.body,/\bclient\b[^.]*\breported\b/i,action+': the page says the client reported it');
          assert.match(page.body,action==='decline'?/\bdeclin/i:/\bdismiss/i,action+': the page uses the action-specific wording');
          assert.doesNotMatch(page.body,/\b(?:denied|denial)\b/i,action+': the page never uses denial wording');
          assert(!page.body.includes('test-person'),action+': the page names no person as having declined');
          pages[action]=page.body;
        } else {
          assert.match(page.body,/Change approved/,'cancel leaves the approved page intact');
          assert.match(out.approval.message,/approval still stands/i);
        }

        const message=action==='decline'?call(f,r).approval.message:out.approval.message;messages[action]=message;
        assert.match(message,/\bclient\b[^.]*\breported\b/i,action+': the refusal says the client reported it');
        assert.match(message,action==='decline'?/\bdeclin/i:/\bdismiss/i,action+': the refusal uses the action-specific wording');
        assert.doesNotMatch(message,/\b(?:denied|denial)\b/i,action+': the refusal never uses denial wording');
        assert(!message.includes('test-person'),action+': the refusal names no signed-in person');
        assert.equal(f.count(),0,action+': the connection veto writes nothing');
      }
      assert.doesNotMatch(pages.decline,/\bdismiss/i,'the decline page does not use dismissal wording');
      assert.doesNotMatch(messages.decline,/\bdismiss/i,'the decline message does not use dismissal wording');
      assert.doesNotMatch(messages.cancel,/\bdeclin/i,'the cancel message does not use decline wording');
    },
    // 227. S30/S34/S91: cancellation dismisses only this call, without a decision.
    async function clientCancelIsNotDecision() {
      await decisionTable();
      const call=(f,r)=>{
        const before=r?.inputResponses?.approve?.action==='cancel'?storeDump(f):undefined;
        const out=baseCall(f,r);
        if(before!==undefined)assert.equal(storeDump(f),before,'cancel leaves pending, contexts and grant tables byte-for-byte unchanged');
        return out;
      };
      const CANCEL={approve:{action:'cancel'}};
      await probes([
        ...['pending','approved','denied','declined'].flatMap(state=>['revoked','merged'].map(kind=>['scope '+state+'/'+kind,async()=>{
          const f=setup({preconditions:true}),r=req(f,'scope-actions-227'),id=ask(f,r);
          if(state==='approved')await decide(f,f.pending.baseURL+'/approve/'+id,'approve');
          if(state==='denied')await decide(f,f.pending.baseURL+'/approve/'+id,'deny');
          if(state==='declined')call(f,{...r,inputResponses:{approve:{action:'decline'}}});
          f.sor.recordWriteScope(A,P);f.sor.recordPermission(A,P,'rec-EXAMPLE-42',false,true);
          if(kind==='revoked')f.sor.recordPermission(A,P,'rec-EXAMPLE-42',false,false);
          else {f.sor.seed(A,'rec-OTHER-SCOPE-227',{});f.sor.merge(A,'rec-EXAMPLE-42','rec-OTHER-SCOPE-227');}
          const before=storeDump(f);
          for(const action of ['decline',undefined,'cancel']) {
            assert.equal(call(f,{...r,...(action?{inputResponses:{approve:{action}}}:{})}).approval?.error,'permission_denied','step 1 precedes '+state+' prelude for '+action);
            assert.equal(storeDump(f),before,'failed step 1 cancels nothing');
          }
        }])),
        ...['pending','approved','denied','declined'].map(state=>['expired cancel '+state,async()=>{
          const f=setup({preconditions:true}),r=req(f,'expired-context-227'),id=ask(f,r);
          if(state==='approved')await decide(f,f.pending.baseURL+'/approve/'+id,'approve');
          if(state==='denied')await decide(f,f.pending.baseURL+'/approve/'+id,'deny');
          if(state==='declined')call(f,{...r,inputResponses:{approve:{action:'decline'}}});
          f.time(f.pending.contextOf(id).expires);
          const out=call(f,{...r,inputResponses:CANCEL}).approval;
          assert.equal(out.error,'approval_cancelled');stands(out,false,'expired context');assert.equal(out.retry_after,0);
        }]),
        ...['decline','deny'].map(decision=>['ended-lock cancel '+decision,async()=>{
          const f=setup({preconditions:true,pendingCap:1,pendingLifetime:86400,approverNotification:true}),r=req(f,'ended-lock-227'),id=ask(f,r);
          if(decision==='decline')call(f,{...r,inputResponses:{approve:{action:'decline'}}});
          else await decide(f,f.pending.baseURL+'/approve/'+id,'deny');
          f.time(f.now()+3601);
          const other=req(f,'at-cap-227');assert.equal(call(f,other).approval.error,'approval_limit_reached');
          const out=call(f,{...r,inputResponses:CANCEL}).approval;
          assert.equal(out.error,'approval_cancelled');stands(out,false,'ended lock');assert.equal(out.retry_after,0);
          assert.equal(call(f,other).approval.error,'approval_limit_reached','cancel frees no cap place');
          assert.equal(call(f,r).approval.approval_url.split('/').at(-1),id,'ordinary request reuses context');
        }]),
        ...[false,true].flatMap(covered=>['revoked','merged','operation'].map(kind=>[`C1 ${covered}/${kind}`,async()=>{
          const f=setup({preconditions:covered}),r=req(f,'step-one-227'),id=ask(f,r);
          f.sor.recordWriteScope(A,P);f.sor.recordPermission(A,P,'rec-EXAMPLE-42',false,true);
          if(kind==='revoked')f.sor.recordPermission(A,P,'rec-EXAMPLE-42',false,false);
          if(kind==='merged') {f.sor.seed(A,'rec-OTHER-227',{});f.sor.merge(A,'rec-EXAMPLE-42','rec-OTHER-227');}
          if(kind==='operation')f.sor.permission(A,P,r.operation,false,false);
          const baseline=call(f,r);assert.equal(baseline.approval.error,'permission_denied');
          assert.deepEqual(call(f,{...r,inputResponses:CANCEL}),baseline,'cancel must get the same step 1 permission_denied');
          assert.equal(f.count(),0);
        }])),
        ...['none','approved','expired','binding','granted','pending-expired','pending'].map(kind=>['C2 '+kind,async()=>{
          const f=setup(),r=req(f,'stands-227-'+kind);let id;
          if(kind!=='none')id=ask(f,r);
          if(['approved','expired','binding'].includes(kind))await decide(f,f.pending.baseURL+'/approve/'+id,'approve');
          if(kind==='granted')await decide(f,f.pending.baseURL+'/approve/'+id,'grant');
          if(kind==='expired')f.time(JSON.parse(f.pending.get(id).claims).exp);
          if(kind==='pending-expired')f.time(f.pending.get(id).expires);
          if(kind==='binding')f.core.admin(admin,'settings',{approverModel:'named'});
          const check=()=>{
            const before=f.core.db.prepare('SELECT count(*) n FROM pending').get().n;
            const out=call(f,{...r,inputResponses:CANCEL}).approval;
            assert.equal(out.error,kind==='pending'?'approval_required':'approval_cancelled','cancel error for '+kind);
            if(kind!=='pending'){stands(out,kind==='approved','cancel '+kind);assert.equal(out.retry_after,0);}
            assert.equal(f.core.db.prepare('SELECT count(*) n FROM pending').get().n,before,'cancel creates or deletes no row');
            return out;
          };
          const first=check();if(id){const b=browser(f);await b.login();await b.show(id);}
          assert.deepEqual(check(),first,'cancel answer is independent of page display');assert.equal(f.count(),0);
        }]),
        // S30(d): even readers get the context's non-reader refusal on cancel.
        ...['manage','query','copy'].flatMap(kind=>['pending','approved','stale','lapsed',...(kind==='manage'?['granted']:[])].map(status=>[`C3 reader ${kind}/${status}`,async()=>{
          const f=setup({preconditions:true});let r=req(f,'covered-reader-227');
          if(kind==='query')r={...r,operation:QUERY,args:{objectType:'contact',filter:{owner:'user-EXAMPLE-3'},set:{owner:'next-227'}}};
          if(kind==='copy') {
            f.sor.seed(A,'rec-SOURCE-227',{owner:'source-owner'});
            r={...r,operation:COPY,args:{objectType:'contact',source:'rec-SOURCE-227',target:'rec-EXAMPLE-42'}};
          }
          const first=call(f,r).approval,url=first.approval_url,token=url.split('/').at(-1);
          assert.equal(first.error,'approval_required');
          for(const member of ['change','change_hash'])assert(Object.hasOwn(first,member),kind+': reader no-response request carries '+member);
          const check=()=>{
            const rows=f.core.db.prepare('SELECT * FROM pending').all(),reads=f.sor.reads();
            const out=call(f,{...r,inputResponses:CANCEL}).approval;
            assert.equal(out.error,'approval_required');
            for(const member of ['change','change_hash'])assert(!Object.hasOwn(out,member),kind+': reader cancel withholds '+member);
            assert.equal(f.sor.reads(),reads,'reader cancel reads no state beyond step 1');
            assert.deepEqual(f.core.db.prepare('SELECT * FROM pending').all(),rows,'reader cancel replaces and closes nothing');
            // Clock values may differ; all other refusal members must stay identical.
            const {pending_expires,retry_after,...stable}=out;
            return stable;
          };
          const baseline=check(),b=browser(f);await b.login();
          if(['approved','stale','lapsed'].includes(status))await decide(f,url,'approve');
          if(status==='granted')await decide(f,url,'grant');
          if(status==='lapsed'){
            const row=f.core.db.prepare("SELECT claims FROM pending WHERE context=? AND status='approved'").get(token);
            f.time(JSON.parse(row.claims).exp);
          }
          for(const changed of [false,true]) {
            if(changed) {
              f.sor.seed(A,'rec-EXAMPLE-42',{owner:'changed-227'});
              if(kind==='query')f.sor.seed(A,'rec-SECOND-227',{owner:'user-EXAMPLE-3'});
              if(kind==='copy')f.sor.seed(A,'rec-SOURCE-227',{owner:'changed-source-227'});
            }
            assert.deepEqual(check(),baseline,'reader cancel is independent of record changes');
            const before=f.core.db.prepare("SELECT id FROM pending WHERE context=? AND status IN ('pending','approved')").get(token)?.id;
            assert.equal((await b.show(token)).status,200);
            if(changed&&status==='pending')assert.notEqual(f.core.db.prepare("SELECT id FROM pending WHERE context=? AND status='pending'").get(token)?.id,before,'page display replaces the changed open record');
            assert.deepEqual(check(),baseline,'reader cancel is independent of page display and replacement');
            if(status==='pending') {
              const ordinary=call(f,r).approval;
              for(const member of ['change','change_hash'])assert(Object.hasOwn(ordinary,member),kind+': reader no-response request still carries '+member+' after display');
              if(changed)assert.notEqual(ordinary.change_hash,first.change_hash,'the replacement has a different change hash');
            }
          }
          assert.equal(f.count(),0,'reader cancel never writes');
        }])),
        ...['manage','copy'].flatMap(kind=>['pending','approved','stale','lapsed',...(kind==='manage'?['granted']:[])].map(status=>[`C3 ${kind}/${status}`,async()=>{
          const f=setup({preconditions:true});let r=req(f,'covered-context-227');
          if(kind==='copy') {
            f.sor.seed(A,'rec-SOURCE-227',{owner:'source-owner'});
            r={...r,operation:COPY,args:{objectType:'contact',source:'rec-SOURCE-227',target:'rec-EXAMPLE-42'}};
            f.sor.recordPermission(A,P,'rec-SOURCE-227',false,true);
          } else f.sor.permission(A,P,r.operation,false,true);
          const baseline=call(f,r).approval,url=baseline.approval_url,id=url.split('/').at(-1);
          const b=browser(f);await b.login();
          if(['approved','stale','lapsed'].includes(status))await decide(f,url,'approve');
          if(status==='granted')await decide(f,url,'grant');
          if(status==='lapsed'){const row=f.core.db.prepare("SELECT claims FROM pending WHERE context=? AND status='approved'").get(id);f.time(JSON.parse(row.claims).exp);}
          for(const display of [false,true]) {
            if(display)await b.show(id);
            for(const changed of [false,true]) {
              if(changed)f.sor.seed(A,'rec-EXAMPLE-42',{owner:'changed-227'});
              const rows=f.core.db.prepare('SELECT * FROM pending').all(),reads=f.sor.reads();
              const out=call(f,{...r,inputResponses:CANCEL}).approval;
              assert.deepEqual(out,baseline,'covered cancel is the context refusal for '+status);
              assert.equal(f.sor.reads(),reads,'covered cancel reads no state beyond step 1');
              assert.deepEqual(f.core.db.prepare('SELECT * FROM pending').all(),rows,'covered cancel replaces and closes nothing');
              for(const k of ['approval_stands','client_action','grant_status'])assert(!Object.hasOwn(out,k),'context refusal omits '+k);
            }
          }
          assert.equal(f.count(),0);
        }])),
        ...['manage','copy','query'].flatMap(kind=>[false,true].map(reader=>[`C3 no-context ${kind}/${reader}`,async()=>{
          const f=setup({preconditions:true});let r=req(f,'no-context-227');
          if(kind==='query')r={...r,operation:QUERY,args:{objectType:'contact',filter:{owner:'user-EXAMPLE-3'},set:{owner:'new-owner'}}};
          if(kind==='copy')r={...r,operation:COPY,args:{objectType:'contact',source:'rec-EXAMPLE-42',target:'rec-EXAMPLE-42'}};
          f.sor.permission(A,P,r.operation,reader,true);
          const reads=f.sor.reads();
          for(let i=0;i<BOUND+2;i++) {
            const a=call(f,{...r,inputResponses:CANCEL}).approval;
            assert.equal(a.error,kind==='query'&&!reader?'permission_denied':'approval_cancelled');
            if(a.error==='approval_cancelled'){stands(a,false,'no-context cancel');assert.equal(a.retry_after,0);}
          }
          assert.equal(f.sor.reads(),reads,'cancel without a context reads no state');
          for(const table of ['pending','contexts'])assert.equal(f.core.db.prepare('SELECT count(*) n FROM '+table).get().n,0,'cancel creates no '+table);
        }])),
        ...[false,true].map(covered=>['C4 '+covered,async()=>{
          const f=setup({preconditions:covered}),seed=req(f,'grant-status-seed-227'),id=ask(f,seed);
          await decide(f,f.pending.baseURL+'/approve/'+id,'grant');
          const r=req(f,'grant-status-227');ask(f,{...r,excludeGrants:f.core.db.prepare('SELECT id FROM server_grants').all().map(x=>x.id)});
          f.time(f.now()+501);
          const ordinary=call(f,r).approval;
          assert.equal(ordinary.grant_status,'expired','ordinary refusal explains the expired grant');
          const out=call(f,{...r,inputResponses:CANCEL}).approval;
          assert(!Object.hasOwn(out,'grant_status'),'no cancel answer carries grant_status');
          assert.doesNotMatch(out.message,/newest standing grant has expired/i,'cancel also suppresses the grant reason');assert.equal(f.count(),0);
        }])
      ]);
      // F3: a veto on a consumed change sends nothing, also to a system of record that
      // would treat a repeat as the same write (S25, S30).
      for(const covered of [true,false]) for(const action of ['cancel','decline']) for(const idempotent of [true,false]) {
        const f=setup({preconditions:covered}),r=req(f,`unknown-veto-227-${action}-${idempotent}`),id=ask(f,r);
        f.sor.idempotent=idempotent;
        await decide(f,f.pending.baseURL+'/approve/'+id,'approve');
        f.sor.inject('after-write',()=>{throw Error('response lost');});
        assert.equal(call(f,r).result?.outcome,'unknown','the original response is lost');
        let sends=0;const write=f.sor.write.bind(f.sor);
        f.sor.write=(...args)=>{sends++;return write(...args);};
        const reads=f.sor.reads(),out=call(f,{...r,inputResponses:{approve:{action}}});
        assert.equal(sends,0,`${covered}/${action}/${idempotent}: the veto sends no write, including an idempotent repeat`);
        assert.equal(out.result?.recorded_outcome?.outcome,'unknown','a consumed veto returns the recorded unknown outcome');
        assert.equal(out.result.recorded_outcome.sent_now,false);
        assert.equal(f.sor.reads(),reads,'the recorded answer reads no record state');
        assert.equal(f.count(),1);
      }

      for(const covered of [false,true]) for(const wire of [false,true]) {
        const settings={preconditions:covered,pendingCap:1};
        const label=`${covered?'covered':'default'}/${wire?'wire':'in-process'}`;
        const exercise=async(f,scenario,nonreader=false)=>{
          const run=async c=>{
            let changedApproved=false;
            const dispatch=async(r,response)=>{
              if(!wire)return call(f,{...r,...(response?{inputResponses:response}:{})});
              const out=await manual(c,r,response);
              if(out.resultType==='input_required')return {elicitation:oneElicitation(out,label)};
              if(out.isError) {
                const a=approval(out,textBody(out).error,label);
                if(a.error==='approval_cancelled') {
                  const expected=scenario==='approved'||(scenario==='changed'&&changedApproved);
                  stands(textBody(out),expected,label+': '+scenario+' text');
                  stands(out._meta[REFUSAL_META],expected,label+': '+scenario+' _meta');
                } else {noStands(textBody(out),label+' text');noStands(out._meta[REFUSAL_META],label+' _meta');}
                return {approval:a};
              }
              return {ok:true};
            };
            const send=async(r,response)=>{
              // The suite's read counter belongs to this Sor instance, so measure
              // in-process calls; wire cases check the same refusal and record states.
              const before=response?.approve?.action==='cancel'?storeDump(f):undefined;
              const reads=f.sor.reads(),out=await dispatch(r,response);
              if(before!==undefined)assert.equal(storeDump(f),before,label+': wire cancel leaves store byte-for-byte unchanged');
              if(!wire&&response?.approve?.action==='cancel')assert.equal(f.sor.reads(),reads,label+': cancel reads no record state');
              return out;
            };
            const urlOf=out=>out.elicitation?.url??out.approval?.approval_url;
            const snapshot=()=>({records:f.core.db.prepare('SELECT * FROM pending ORDER BY rowid').all(),contexts:f.core.db.prepare('SELECT * FROM contexts ORDER BY rowid').all()});
            const pendingAnswer=(out,url,expiry)=>{
              assert(!out.elicitation,label+': cancel never elicits');
              assert.equal(out.approval?.error,'approval_required',label+': pending cancel is approval_required');
              assert.equal(out.approval.approval_url,url,label+': the approval link stays the same');
              assert.equal(out.approval.pending_expires,expiry,label+': pending expiry stays fixed');
              assert(out.approval.poll_interval>0&&out.approval.poll_interval<f.core.settings().maxLifetime,label+': the refusal carries a polling interval');
              assert(!Object.hasOwn(out.approval,'client_action'),label+': approval_required has no client_action');
              noStands(out.approval,label+': approval_required');
              if(wire)assert(out.approval.message.includes(url),label+': pending cancel includes the link in its message');
            };
            const cancelledAnswer=(out,expected=false)=>{
              assert(!out.elicitation,label+': a dismissal never elicits');
              assert.equal(out.approval?.error,'approval_cancelled',label);
              assert.equal(out.approval.client_action,'cancel',label);
              stands(out.approval,expected,label+': '+scenario);
              assert.equal(out.approval.retry_after,0,label+': cancel has no lock');
              assert(!Object.hasOwn(out.approval,'approval_url'),label+': cancellation has no link');
              assert.match(out.approval.message,/client reported that the request was dismissed/i);
              assert.match(out.approval.message,/this request did not run/i);
              if(expected)assert.match(out.approval.message,/same request sent again is checked against that approval/i,label+': a retry checks the standing approval');
              assert.doesNotMatch(out.approval.message,/test-person|\bdenied\b|approval was cancelled/i);
              const audit=f.core.records().at(-1);
              assert.equal(audit.record_phase,'refusal');assert.equal(audit.action_detail.client_action,'cancel');
              assert.equal(audit.action_detail.source,'connection');
              for(const key of ['approver','approver_id','approver_type','approverId'])assert(!Object.hasOwn(audit.action_detail,key),label+': cancel refusal names no approver');
            };
            const r=req(f,`cancel-227-${scenario}`);
            if(scenario==='bare') {
              for(let i=0;i<BOUND+2;i++) {
                cancelledAnswer(await send(r,CANCEL));
                cancelledAnswer(await send(req(f,'bare-'+i),CANCEL));
              }
              assert.deepEqual(snapshot(),{records:[],contexts:[]},label+': repeated cancels create no records or contexts');
              const first=await send(r);assert(urlOf(first),label+': cancels did not consume the cap');
              const before=snapshot();
              cancelledAnswer(await send(req(f,'bare-at-cap'),CANCEL));
              assert.deepEqual(snapshot(),before,label+': no-record cancel at the cap creates nothing');
            } else if(scenario==='grant') {
              const url=urlOf(await send(r));await decide(f,url,'grant');
              const grant=f.core.db.prepare('SELECT * FROM server_grants').get();assert(grant);
              const before=snapshot();
              for(const request of [r,req(f,'cancel-under-grant-new')]) {
                const out=await send(request,CANCEL);
                if(covered&&request===r)pendingAnswer(out,url,f.pending.contextOf(url.split('/').at(-1)).expires);
                else cancelledAnswer(out);
                assert.equal(f.pending.grants.get(grant.id).charged,0,label+': cancel charges no grant');
                assert.equal(f.count(),0,label+': cancel under a grant never writes');
                assert.deepEqual(snapshot(),before,label+': cancel under a grant changes no context or record');
              }
            } else {
              const url=urlOf(await send(r)),token=url.split('/').at(-1);
              if(scenario==='pending') {
                const before=snapshot(),expiry=covered?f.pending.contextOf(token).expires:f.pending.get(token).expires;
                for(let i=0;i<2;i++)pendingAnswer(await send(r,CANCEL),url,expiry);
                assert.deepEqual(snapshot(),before,label+': cancel changes neither the record, context, expiry nor S91 count');
                assert.equal(f.count(),0,label+': pending cancel never writes');
                if(wire) {
                  for(let i=1;i<BOUND;i++)assert.equal((await send(r)).elicitation?.url,url,label+': all remaining elicitations are still available');
                  pendingAnswer(await send(r),url,expiry);
                }
                await decide(f,url,'approve');
                assert((await send(r)).ok,label+': page approval after cancel still runs');
                assert.equal(f.count(),1,label+': exactly one write after pending cancel');
              } else if(scenario==='approved') {
                await decide(f,url,'approve');
                const before=snapshot();
                const out=await send(r,CANCEL);
                if(covered)pendingAnswer(out,url,f.pending.contextOf(token).expires);
                else {
                  cancelledAnswer(out,true);
                  assert.match(out.approval.message,/approval still stands/i,label+': cancel explains that the approval survives');
                }
                assert.deepEqual(snapshot(),before,label+': approved record and context stay usable');
                assert.equal(f.count(),0,label+': approved cancel never executes');
                assert((await send(r)).ok,label+': the identical request with no response runs');
                assert.equal(f.count(),1,label+': exactly one approved write');
              } else if(scenario==='denied') {
                await decide(f,url,'deny');const before=snapshot();
                const denial=await send(r);assert.equal(denial.approval?.error,'approval_denied');
                const out=await send(r,CANCEL);assert.equal(out.approval?.error,'approval_denied',label+': denial takes precedence');
                assert(denial.approval.retry_after>0);
                assert.equal(out.approval.retry_after,denial.approval.retry_after,label+': denied cancel keeps the denial retry_after');
                assert(!Object.hasOwn(out.approval,'client_action'));noStands(out.approval,label+': denied');assert.deepEqual(snapshot(),before);
              } else if(scenario==='declined') {
                const decline=await send(r,{approve:{action:'decline'}}),before=snapshot();
                stands(decline.approval,false,label+': initial decline');
                for(const response of [undefined,ACCEPT]) {
                  const repeat=await send(r,response);
                  assert.equal(repeat.approval?.error,'approval_cancelled');
                  stands(repeat.approval,false,label+': stored decline');
                }
                const out=await send(r,CANCEL);assert.equal(out.approval?.error,'approval_cancelled');
                assert.equal(out.approval.client_action,'decline',label+': cancel preserves a decline lock');
                stands(out.approval,false,label+': cancel after decline');
                assert.equal(out.approval.retry_after,decline.approval.retry_after);assert(out.approval.retry_after>0);
                assert.deepEqual(snapshot(),before);
              } else if(scenario==='changed') {
                // A displayed context must not be superseded, or an approval closed as
                // stale, merely because cancel arrived after record state changed.
                const b=browser(f);await b.login();await b.show(token);
                const original=await send(r,CANCEL);
                if(wire)for(let i=1;i<=BOUND;i++)await send(r);
                for(const approved of [false,true]) {
                  if(approved)await decide(f,url,'approve');
                  changedApproved=approved;
                  const before=snapshot();f.sor.seed(A,'rec-EXAMPLE-42',{owner:'changed-'+approved,lifecycle_stage:'changed'});
                  const reads=f.sor.reads(),out=await send(r,CANCEL);
                  if(!wire)assert.equal(f.sor.reads(),reads,label+': cancel reads no record state');
                  pendingAnswer(out,url,f.pending.contextOf(token).expires);
                  if(!approved)assert.deepEqual(out,original,label+': pending non-reader refusal is unchanged after record state changes');
                  assert.deepEqual(snapshot(),before,label+': cancel never supersedes or closes a covered record');
                  if(approved) {
                    const approvedRow=before.records.find(x=>x.status==='approved');assert(approvedRow);
                    assert.equal(f.pending.get(approvedRow.id).status,'approved',label+': cancel leaves the approval approved');
                    assert.equal(snapshot().records.filter(x=>x.status==='pending').length,0,label+': cancel opens no pending record');
                    const repeat=await send(r);
                    if(!wire)assert(f.sor.reads()>reads,label+': no-response retry reads record state');
                    assert.equal(f.pending.get(approvedRow.id).status,'stale',label+': no-response retry makes the earlier approval stale');
                    assert.equal(snapshot().records.filter(x=>x.status==='pending').length,1,label+': no-response retry creates one pending record');
                    if(nonreader)assert.deepEqual(repeat,original,label+': the non-reader gets its pre-approval answer');
                    else assert.equal(repeat.approval?.error,'approval_required',label+': the reader gets a new approval request');
                  }
                }
              }
            }
            if(!['pending','approved'].includes(scenario))assert.equal(f.count(),0,label+': cancelled call never writes');
          };
          if(wire)await sdk(f,'server',run,undefined,envFor(f));else await run();
        };
        for(const scenario of ['pending','approved','grant','denied','declined','bare',...(covered?['changed']:[])]) for(const nonreader of scenario==='changed'?[false,true]:[false]) {
          const f=setup(settings);
          if(nonreader)f.sor.permission(A,P,req(f).operation,false,true);
          await exercise(f,scenario,nonreader);
        }
      }
      // F1: target read permission does not permit reading a copy's source.
      for(const kind of ['preconditions','resolved','copy','copy-target','copy-field']) for(const reader of [false,true]) {
        const f=setup({preconditions:true});
        let r=req(f,`cancel-scope-227-${kind}-${reader}`);
        if(kind.startsWith('copy')) {
          f.sor.seed(A,'rec-PRIVATE-227',{owner:'private-owner-227'});
          r={...r,operation:COPY,args:{objectType:'contact',source:'rec-PRIVATE-227',target:'rec-EXAMPLE-42'}};
          f.sor.recordPermission(A,P,kind==='copy-target'?'rec-EXAMPLE-42':'rec-PRIVATE-227',reader,true);
          if(kind==='copy-field') {
            f.sor.recordPermission(A,P,'rec-PRIVATE-227',true,true);
            f.sor.fieldPermission(A,P,COPY,'/owner',reader,'read');
          }
        } else {
          if(kind==='resolved')r={...r,operation:QUERY,args:{objectType:'contact',filter:{owner:'user-EXAMPLE-3'},set:{owner:'next-227'}}};
          f.sor.permission(A,P,r.operation,reader,true);
        }
        const first=call(f,r);
        if(kind==='resolved'&&!reader) {
          assert.equal(first.approval?.error,'permission_denied','S72 refuses a query non-reader before any context');
          assert.deepEqual(call(f,{...r,inputResponses:CANCEL}),first,'cancel reveals nothing beyond the same query refusal');
          f.sor.permission(A,P,r.operation,true,true);
          const url=call(f,r).approval.approval_url;
          for(const approved of [false,true]) {
            if(approved)await decide(f,url,'approve');
            f.sor.permission(A,P,r.operation,false,true);
            const reads=f.sor.reads(),before=f.core.db.prepare('SELECT * FROM pending').all();
            assert.deepEqual(call(f,{...r,inputResponses:CANCEL}),call(f,r),'S72 also protects a pending or approved query after read permission is withdrawn');
            assert.equal(f.sor.reads(),reads,'the refused query cancel reads no record state');
            assert.deepEqual(f.core.db.prepare('SELECT * FROM pending').all(),before);
            f.sor.permission(A,P,r.operation,true,true);
          }
          continue;
        }
        assert.equal(first.approval?.error,'approval_required');
        if(!reader)for(const member of ['change','change_hash'])assert(!Object.hasOwn(first.approval,member),kind+': the no-response baseline withholds '+member);
        const url=first.approval.approval_url,token=url.split('/').at(-1);
        const b=browser(f);await b.login();assert.equal((await b.show(token)).status,200);
        for(const approved of [false,true]) {
          if(approved)await decide(f,url,'approve');
          const reads=f.sor.reads(),before=f.core.db.prepare('SELECT * FROM pending').all();
          const out=call(f,{...r,inputResponses:CANCEL}).approval;
          assert.equal(f.sor.reads(),reads,kind+': cancel reads no record state');
          assert.equal(out.error,'approval_required','S30(d): every open covered context gives its refusal');
          for(const member of ['change','change_hash']) {
            assert(!Object.hasOwn(out,member),`${kind}/${approved}: cancel withholds ${member} for readers too`);
          }
          assert.deepEqual(f.core.db.prepare('SELECT * FROM pending').all(),before,'cancel leaves stored records unchanged');
          assert.equal(f.count(),0);
        }
      }
      // Answer-shape audit: vetoes reveal no extra state or link on any retained
      // outcome, including failures and a write observed while still in progress.
      for(const covered of [false,true]) for(const reader of [false,true]) for(const outcome of ['success','conflict','execution_failed','partial','in_progress']) {
        const f=setup({preconditions:covered}),r=req(f,'veto-outcome-227');
        if(!reader)f.sor.permission(A,P,r.operation,false,true);
        if(outcome==='partial') {
          f.sor.seed(A,'rec-SECOND-227',{owner:'before'});
          r.args.records.push({id:'rec-SECOND-227',properties:{owner:'after'}});
        }
        const id=ask(f,r);await decide(f,f.pending.baseURL+'/approve/'+id,'approve');
        if(['conflict','execution_failed'].includes(outcome))f.sor.write=()=>{throw Error(outcome==='conflict'?'conflict':'rejected');};
        if(outcome==='partial')f.sor.inject('before-record:rec-SECOND-227',()=>{throw Error('rejected');});
        const check=()=>{
          const baseline=call(f,r),reads=f.sor.reads();
          for(const action of ['cancel','decline']) {
            const out=call(f,{...r,inputResponses:{approve:{action}}});
            assert.deepEqual(out,baseline,`${covered}/${reader}/${outcome}/${action}: response reveals no additional members`);
            const body=out.approval??out.result;
            assert.equal(body.recorded_outcome.outcome,outcome);
            assert(!Object.hasOwn(body,'change'),'no recorded outcome carries change');
            if(covered&&!reader)assert(!Object.hasOwn(body,'change_hash'),'covered non-reader gets no recorded hash');
            assert(!Object.hasOwn(body,'approval_url'),'no recorded outcome carries a link');
            assert(!JSON.stringify(out).includes('/approve/'),'no message carries an approval link');
          }
          assert.equal(f.sor.reads(),reads,'veto replays read no record state');
        };
        let hookError,hookRan=false;
        if(outcome==='in_progress')f.sor.inject('after-consume',()=>{hookRan=true;try{check();}catch(e){hookError=e;}});
        call(f,r);
        if(outcome==='in_progress') {assert(hookRan,'the in-progress schedule ran');if(hookError)throw hookError;}
        if(outcome!=='in_progress')check();
      }
      const f=setup(),r=req(f,'cancel-expired-227'),id=ask(f,r);
      await decide(f,f.pending.baseURL+'/approve/'+id,'approve');
      stands(call(f,{...r,inputResponses:CANCEL}).approval,true,'an unexpired default approval stands');
      const claims=JSON.parse(f.pending.get(id).claims);
      f.time(claims.exp+f.core.expirySkew(claims));
      stands(call(f,{...r,inputResponses:CANCEL}).approval,false,'an expired default approval does not stand');

      async function decisionTable() {
        const person={id:'test-person',authenticated:true};
        const actions=[undefined,'accept','decline','cancel'];
        const consumed=new Set(['success','conflict','execution_failed','unknown','in_progress','expired-context'].map(x=>'consumed-'+x));
        const open=new Set(['pending','approved','approved-expired','tightened','binding','granted','stale','open-superseded']);
        const ended=new Set(['denied-ended','cancelled-ended','denied-ended-grant','cancelled-ended-grant']);
        const noDeclineWrite=new Set(['none','denied','denied-ended','cancelled','cancelled-ended','denied-ended-grant','cancelled-ended-grant','granted','no-operation','scope-withdrawn','identifier-merged',...consumed]);
        const response=(r,action)=>({...r,...(action?{inputResponses:{approve:{action}}}:{})});
        const snapshot=f=>JSON.stringify(Object.fromEntries(['pending','contexts','used','grants','server_grants','outcomes'].map(table=>[table,f.core.db.prepare('SELECT * FROM '+table+' ORDER BY rowid').all()])));
        const showAndDecide=(f,id,decision)=>{
          f.pending.page(id,person);
          const row=f.core.db.prepare(f.core.settings().preconditions?"SELECT id FROM pending WHERE context=? AND status='pending'":"SELECT id FROM pending WHERE id=? AND status='pending'").get(id);
          const act=rid=>decision==='grant'?f.pending.createGrant(rid,person,5,f.now()+500,person.id,'any_record'):f.pending.decide(rid,person,decision==='approve');
          return f.core.settings().preconditions?f.pending.decideNamed(id,row.id,person,act):act(id);
        };
        const states=['no-operation','scope-withdrawn','identifier-merged','none','at-cap','pending','pending-expired','context-expired','approved','approved-expired','tightened','binding','granted','denied','denied-ended','cancelled','cancelled-ended','denied-ended-grant','cancelled-ended-grant',...consumed,'stale','open-superseded'];
        const kindOf=state=>state.startsWith('consumed-')?state:state;
        async function build(state,covered,reader,display) {
          const f=setup({preconditions:covered,pendingLifetime:7200,approverNotification:true}),r=req(f,'decision-table-227');
          f.sor.permission(A,P,r.operation,reader,true);
          let id;
          if(state!=='none'&&state!=='at-cap')id=ask(f,r);
          if(state==='at-cap') {f.core.admin(admin,'settings',{pendingCap:1});ask(f,req(f,'table-cap-holder-227'));}
          if(display&&id)f.pending.page(id,person);
          if(state==='no-operation')f.sor.permission(A,P,r.operation,reader,false);
          if(state==='scope-withdrawn'||state==='identifier-merged') {
            f.sor.recordWriteScope(A,P);f.sor.recordPermission(A,P,'rec-EXAMPLE-42',reader,state==='scope-withdrawn'?false:true);
            if(state==='identifier-merged'){f.sor.seed(A,'rec-TABLE-MERGED-227',{});f.sor.merge(A,'rec-EXAMPLE-42','rec-TABLE-MERGED-227');}
          }
          if(['approved','approved-expired','tightened','binding','granted','denied','denied-ended','denied-ended-grant','cancelled','cancelled-ended','cancelled-ended-grant','stale',...consumed].includes(state)) {
            if(state==='granted')showAndDecide(f,id,'grant');
            else if(state==='denied'||state.startsWith('denied-ended'))showAndDecide(f,id,'deny');
            else if(state==='cancelled'||state.startsWith('cancelled-ended'))baseCall(f,response(r,'decline'));
            else showAndDecide(f,id,'approve');
          }
          if(state==='approved-expired')f.time(JSON.parse((covered?f.core.db.prepare("SELECT claims FROM pending WHERE context=? AND status='approved'").get(id):f.pending.get(id)).claims).exp);
          if(state==='tightened')f.core.admin(admin,'settings',{maxLifetime:60});
          if(state==='binding')f.core.admin(admin,'settings',{approverModel:'named'});
          if(state==='pending-expired'||state==='context-expired')f.time(covered?f.pending.contextOf(id).expires:f.pending.get(id).expires);
          if(ended.has(state)) {
            f.time(f.now()+3601);
            if(state.endsWith('-grant'))showAndDecide(f,ask(f,req(f,'decision-table-grant-maker-227')),'grant');
          }
          if(state==='stale'||state==='open-superseded') {
            f.sor.seed(A,'rec-EXAMPLE-42',{owner:'changed-decision-table-227',lifecycle_stage:'changed'});
            if(state==='open-superseded')f.pending.page(id,person);
          }
          if(consumed.has(state)) {
            const outcome=state==='consumed-expired-context'?'success':state.slice('consumed-'.length);
            if(outcome==='conflict'||outcome==='execution_failed')f.sor.write=()=>{throw Error(outcome==='conflict'?'conflict':'rejected');};
            if(outcome==='unknown')f.sor.inject('after-write',()=>{throw Error('response lost');});
            if(outcome!=='in_progress')baseCall(f,r);
            if(state==='consumed-expired-context')f.time(covered?f.pending.contextOf(id).expires+1:f.pending.get(id).expires+1);
            return {f,r,id,outcome};
          }
          return {f,r,id};
        }
        function expected(state,covered,reader,action) {
          if(state==='identifier-merged'&&reader)state='pending';
          if(['no-operation','scope-withdrawn','identifier-merged'].includes(state))return {error:'permission_denied',reads:state==='no-operation'?0:1,noStore:true};
          if(consumed.has(state))return {outcome:state==='consumed-expired-context'?'success':state.slice('consumed-'.length),reads:0,noStore:true};
          if(state==='at-cap'&&!['cancel','decline'].includes(action))return {error:'approval_limit_reached',reads:1,noStore:true};
          if((action==='decline'||action==='cancel')&&state==='denied')return {error:'approval_denied',retry:'lock',reads:0,noStore:true};
          if(action==='cancel'&&state==='cancelled')return {error:'approval_cancelled',client:'decline',stands:false,retry:'lock',reads:0,noStore:true};
          if((action==='decline'||action==='cancel')&&ended.has(state))return {error:'approval_cancelled',client:action,stands:false,retry:0,reads:0,noStore:true};
          if(action==='cancel'&&covered&&open.has(state))return {error:'approval_required',contextCancel:true,reads:0,noStore:true};
          if(action==='cancel'&&state==='pending'&&!covered)return {error:'approval_required',change:true,hash:true,url:true,reads:0,noStore:true};
          if(action==='decline'&&open.has(state)&&state!=='granted')return {error:'approval_cancelled',client:'decline',stands:false,retry:'lock',reads:0,decision:true};
          if(action==='decline'||action==='cancel')return {error:'approval_cancelled',client:state==='cancelled'?'decline':action,stands:!covered&&action==='cancel'&&state==='approved',retry:state==='cancelled'?'lock':0,reads:0,noStore:state==='at-cap'||noDeclineWrite.has(state)};
          if(state==='denied')return {error:'approval_denied',retry:'lock',reads:covered?0:1,noStore:true};
          if(state==='cancelled')return {error:'approval_cancelled',client:'decline',stands:false,retry:'lock',reads:covered?0:1,noStore:true};
          if(state==='approved'||state==='granted'||state.endsWith('-grant'))return {run:true,reads:1};
          return {error:'approval_required',change:!covered||reader,hash:!covered||reader,url:true,reads:1,newPending:state!=='pending'&&state!=='open-superseded',noStore:state==='pending'&&!['identifier-merged'].includes(arguments[0])||state==='open-superseded'};
        }
        function assertMembers(out,e,covered,reader,state,action,label,f) {
          const approval=out.approval;
          if(e.run) {
            assert(out.ok,label+': executes under the ordinary approval/grant: '+JSON.stringify(out));
            assert.equal(out.result.changed,1,label+': exactly one record changed');
            assert.equal(Object.hasOwn(out,'grant'),state==='granted'||state.endsWith('-grant'),label+': grant information');
            for(const member of ['client_action','approval_stands','retry_after','approval_url','change','grant_status']) {
              assert(!Object.hasOwn(out.result,member),label+': result omits '+member);
              assert(!Object.hasOwn(out,member),label+': envelope omits '+member);
            }
            return;
          }
          if(e.outcome) {
            const mark=(out.result??out.approval)?.recorded_outcome;
            assert.equal(mark?.outcome,e.outcome,label+': retained outcome');
            assert.equal(mark.sent_now,false,label+': no write sent now');
            assert(Number.isInteger(mark.at),label+': recorded time');assert.equal(typeof mark.message,'string',label+': recorded message');
            const failed=['conflict','execution_failed'].includes(e.outcome);
            assert.equal(out.ok,!failed,label+': result/refusal mapping');
            if(failed) {assert.equal(out.approval.error,e.outcome);assert.equal(out.approval.message,mark.message);}
            assert.equal(Object.hasOwn(out.result??out.approval,'request_key'),covered,label+': replay request key');
            for(const member of ['approval_url','client_action','approval_stands','retry_after','grant_status','change'])assert(!Object.hasOwn(out.result??out.approval,member),label+': no '+member);
            if(covered)assert.equal(Object.hasOwn((out.result??out.approval),'change_hash'),reader,label+': stored hash reader visibility');
            return;
          }
          assert.equal(out.ok,false,label+': refusal');assert.equal(approval.error,e.error,label+': error');
          const required=approval.error==='approval_required';
          assert.equal(Object.hasOwn(approval,'request_key'),covered&&state!=='no-operation',label+': request key after computation');
          assert.equal(Object.hasOwn(approval,'approval_url'),required,label+': approval_url');
          assert.equal(Object.hasOwn(approval,'client_action'),approval.error==='approval_cancelled',label+': client_action presence');
          assert.equal(Object.hasOwn(approval,'approval_stands'),approval.error==='approval_cancelled',label+': approval_stands presence');
          assert.equal(Object.hasOwn(approval,'retry_after'),['approval_cancelled','approval_denied','approval_limit_reached'].includes(approval.error),label+': retry_after presence');
          if(approval.error==='approval_limit_reached') {assert.equal(approval.open,1);assert.equal(approval.limit,1);assert.equal(approval.retry_after,7200);}
          for(const member of ['pending_expires','poll_interval'])assert.equal(Object.hasOwn(approval,member),required,label+': '+member);
          if(required) {
            const owner=covered?f.core.db.prepare("SELECT token AS id,expires FROM contexts WHERE status='open' ORDER BY rowid DESC LIMIT 1").get()
              :f.core.db.prepare("SELECT id,expires FROM pending WHERE status='pending' ORDER BY rowid DESC LIMIT 1").get();
            assert.equal(approval.approval_url,f.pending.baseURL+'/approve/'+owner.id,label+': stored link');
            assert.equal(approval.pending_expires,owner.expires,label+': stored expiry');
            assert(Number.isInteger(approval.poll_interval)&&approval.poll_interval>0&&approval.poll_interval<f.core.settings().maxLifetime,label+': polling interval');
          }
          assert(!Object.hasOwn(approval,'grant_status'),label+': no grant_status');
          if(approval.error==='approval_cancelled') {
            assert.equal(approval.client_action,e.client,label+': client_action');assert.equal(approval.approval_stands,e.stands,label+': approval_stands');
            if(e.retry==='lock')assert(approval.retry_after>0&&approval.retry_after<=3600,label+': remaining decision lock');
            else assert.equal(approval.retry_after,0,label+': retry_after 0');
          }
          if(approval.error==='approval_denied')assert(approval.retry_after>0&&approval.retry_after<=3600,label+': denial lock');
          const wantsChange=required&&!covered||required&&covered&&reader&&!e.contextCancel;
          const wantsHash=!covered&&approval.error!=='permission_denied'||(required||approval.error==='approval_limit_reached')&&covered&&reader&&!e.contextCancel;
          assert.equal(Object.hasOwn(approval,'change'),wantsChange,label+': change visibility');
          assert.equal(Object.hasOwn(approval,'change_hash'),wantsHash,label+': change_hash visibility');
        }
        function verifyStore(before,after,f,state,action,e,recordsBefore,label) {
          const audit=f.core.records().slice(recordsBefore);
          const error=e.error??(['conflict','execution_failed'].includes(e.outcome)?e.outcome:undefined);
          if(error) {
            const refusal=audit.filter(x=>x.record_phase==='refusal').at(-1);
            assert(refusal,label+': refusal audited');assert.equal(refusal.outcome,'refused');
            assert.equal(refusal.action_detail.error,error);assert.equal(refusal.principal,P);
            if(error==='approval_cancelled') {assert.equal(refusal.action_detail.client_action,e.client);assert.equal(refusal.action_detail.source,'connection');}
            else for(const member of ['client_action','approval_stands'])assert(!Object.hasOwn(refusal.action_detail,member),label+': audit omits '+member);
            if(error==='approval_cancelled'||error==='approval_denied')for(const member of ['approver_id','approver_type'])assert(!Object.hasOwn(refusal.action_detail,member),label+': refusal names no approver');
            if(label.includes('/covered/')&&state!=='no-operation') {
              const ctx=(JSON.parse(before).contexts.concat(JSON.parse(after).contexts))[0];
              assert(refusal.action_detail.request_key,label+': refusal audit carries request key');
              if(ctx&&state!=='at-cap')assert.equal(refusal.action_detail.request_key,ctx.request_key);
            }
          }
          if(action==='cancel'||e.noStore)assert.equal(after,before,label+': store byte-for-byte unchanged');
          if(action==='decline'&&e.decision) {
            const old=JSON.parse(before),next=JSON.parse(after);
            for(const row of old.pending)if(['pending','approved'].includes(row.status)) {
              row.status='cancelled';row.client_action='decline';row.locked_until=Math.min(row.expires,f.now()+3600);
            }
            for(const ctx of old.contexts)if(ctx.status==='open') {ctx.status='cancelled';ctx.client_action='decline';ctx.locked_until=Math.min(ctx.expires,f.now()+3600);}
            assert.deepEqual(next,old,label+': exactly the declared cancellation writes');
            const decisions=f.core.records().slice(recordsBefore).filter(x=>x.record_phase==='decision'&&x.outcome==='cancelled');
            assert.equal(decisions.length,1,label+': one cancellation decision');
            assert.equal(decisions[0].action_detail.client_action,'decline');assert.equal(decisions[0].action_detail.source,'connection');
            assert.equal(decisions[0].action_detail.issuer,'server');assert(decisions[0].action_detail.receipt_id);assert(decisions[0].action_detail.change_hash);
            for(const member of ['approver_id','approver_type'])assert(!Object.hasOwn(decisions[0].action_detail,member),label+': no approver '+member);
            const rows=f.core.db.prepare("SELECT * FROM pending WHERE status='cancelled'").all();assert(rows.length>=1,label+': a stored record is cancelled');
          }
          if(action==='decline'&&!e.decision)assert.equal(f.core.records().slice(recordsBefore).filter(x=>x.record_phase==='decision'&&x.outcome==='cancelled').length,0,label+': no-record decline records no decision');
          if(action==='cancel')assert.equal(f.core.records().slice(recordsBefore).filter(x=>x.record_phase==='decision').length,0,label+': cancel records no decision');
        }
        const cells=[];
        for(const state of states)for(const covered of [false,true]) {
          if(['context-expired','stale','open-superseded'].includes(state)&&!covered)continue;
          for(const reader of [false,true])for(const display of [false,true])for(const action of actions) {
            const label=`B8 ${kindOf(state)}/${covered?'covered':'default'}/reader=${reader}/display=${display}/${action??'none'}`;
            cells.push([label,async()=>{
              let initial;
              try {
                initial=await build(state,covered,reader,display);
                const {f,r}=initial,e=expected(state,covered,reader,action);
                if(state==='identifier-merged'&&reader)e.reads=1;
                const recordsBefore=f.core.records().length;
                if(state==='consumed-in_progress') {
                  let nestedError,ran=false;
                  f.sor.inject('after-consume',()=>{
                    ran=true;
                    try {
                      const before=snapshot(f),baseline=baseCall(f,r),reads=f.sor.reads(),out=baseCall(f,response(r,action));
                      if(action!==undefined)assert.deepEqual(out,baseline,label+': no response-only disclosure');
                      const actualReads=f.sor.reads()-reads;
                      if(e.reads===0)assert.equal(actualReads,0,label+': record-state reads');else assert(actualReads>0,label+': ordinary record-state reads');
                      assertMembers(out,e,covered,reader,state,action,label,f);verifyStore(before,snapshot(f),f,state,action,e,recordsBefore,label);
                    } catch(error) {nestedError=error;}
                  });
                  baseCall(f,r);assert(ran,label+': held execution interleaving ran');if(nestedError)throw nestedError;
                  return;
                }
                let baseline;
                if(consumed.has(state)&&action!==undefined)baseline=baseCall(f,r);
                const before=snapshot(f),reads=f.sor.reads(),out=baseCall(f,response(r,action));
                if(baseline)assert.deepEqual(out,baseline,label+': cancel/decline reveals nothing beyond no response');
                const actualReads=f.sor.reads()-reads;
                if(e.reads===0)assert.equal(actualReads,0,label+': record-state reads');else assert(actualReads>0,label+': ordinary record-state reads');
                assertMembers(out,e,covered,reader,state,action,label,f);verifyStore(before,snapshot(f),f,state,action,e,recordsBefore,label);
                if(['decline','cancel'].includes(action)&&['denied','cancelled'].includes(state))assert.deepEqual(baseCall(f,r),out,label+': no response-only disclosure on a live lock');
                if(e.run) {
                  assert.equal(f.core.db.prepare("SELECT count(*) n FROM pending WHERE status='consumed'").get().n,1,label+': one consumed record');
                  assert.equal(f.core.db.prepare('SELECT count(*) n FROM used').get().n,1,label+': one used identifier');
                  const grant=state==='granted'||state.endsWith('-grant');
                  assert.equal(f.core.db.prepare('SELECT coalesce(sum(charged),0) n FROM server_grants').get().n,grant?1:0,label+': exactly one grant charge when applicable');
                  if(grant)assert.equal(out.grant.charged,1,label+': returned grant count');
                  for(const phase of ['consumption','outcome']) {
                    const entries=f.core.records().slice(recordsBefore).filter(x=>x.record_phase===phase),entry=entries[0];
                    assert.equal(entries.length,1,label+': one '+phase+' audit record');
                    assert(entry,label+': '+phase+' audited');
                    for(const member of ['receipt_id','issuer','approver_id','approver_type','config_hash','change_hash'])assert(entry.action_detail[member],label+': '+phase+'/'+member);
                    if(covered)assert(entry.action_detail.request_key,label+': '+phase+'/request_key');
                    assert.equal(entry.action_detail.approver_type,grant?'grant':'person');
                    if(grant) {assert.equal(entry.action_detail.grant_id,out.grant.id);assert.equal(entry.action_detail.grant_shape,'any_record');}
                  }
                }
                if(e.newPending)assert(f.core.db.prepare("SELECT 1 FROM pending WHERE status='pending'").get(),label+': a fresh pending record exists');
                // S27: the new pending record replaces the approval that failed a time check.
                if(e.newPending&&!covered&&['approved-expired','tightened'].includes(state)) {
                  assert.notEqual(f.pending.get(initial.id)?.status,'approved',label+': the lapsed approval is replaced');
                  assert.equal(f.core.db.prepare("SELECT count(*) n FROM pending WHERE status='pending'").get().n,1,label+': exactly one pending record');
                }
              } finally {
                // Each cell owns its fixture. Release SQLite's caches before the next
                // one; the runner still removes every fixture directory at test end.
                initial?.f.sor.close();
              }
            }]);
          }
        }
        assert.equal(cells.length,816,'every state/action/reader/display cell is registered');
        cells.push(['B8 stored answers precede record-state reads',async()=>{
          for(const state of ['pending','approved','denied','cancelled'])for(const action of actions)for(const reader of [false,true]) {
            if(!['denied','cancelled'].includes(state)&&!['decline','cancel'].includes(action))continue;
            const {f,r}=await build(state,true,reader,false),before=snapshot(f),reads=f.sor.reads();
            f.sor.inject('before-get',()=>{throw Error('SOR unavailable, stored answer must win');});
            const out=baseCall(f,response(r,action));
            assert.equal(out.approval?.error,expected(state,true,reader,action).error,`${state}/${action}: stored answer wins over a failed read`);
            assert.equal(f.sor.reads(),reads,'no record read began');
            if(action!=='decline'||['denied','cancelled'].includes(state))assert.equal(snapshot(f),before);
          }
        }]);
        cells.push(['B8 reopening is atomic with its new record or grant consumption',async()=>{
          for(const state of ['denied-ended','cancelled-ended'])for(const failure of ['read','insert','grant']) {
            const {f,r,id}=await build(state,true,false,false),before=snapshot(f);
            if(failure==='read')f.sor.inject('before-get',()=>{throw Error('SOR unavailable');});
            if(failure==='insert')f.core.db.exec("CREATE TRIGGER block_reopen BEFORE INSERT ON pending BEGIN SELECT RAISE(ABORT,'insertion failed'); END");
            if(failure==='grant') {
              showAndDecide(f,ask(f,req(f,'reopen-grant-maker-227')),'grant');
              const grantBefore=snapshot(f),consume=f.core.consume.bind(f.core);
              f.sor.inject('grant-charge',()=>{throw Error('charge failed');});
              // Observe rollback before ordinary fallback is allowed to open a record.
              f.core.consume=(...args)=>{try{return consume(...args);}catch(error){assert.equal(snapshot(f),grantBefore,'grant charge rollback leaves ended context untouched');throw error;}};
            }
            const out=baseCall(f,r);
            if(failure!=='grant') {
              assert.equal(out.approval?.error,'approval_unavailable');assert.equal(snapshot(f),before,'failed preparation/insertion does not reopen');
              const cancelled=baseCall(f,response(r,'cancel')).approval;
              assert.equal(cancelled.error,'approval_cancelled','no dead approval link after failed reopening');assert.equal(cancelled.retry_after,0);
            } else {assert.equal(out.approval?.error,'approval_required');assert.equal(f.pending.contextOf(id).status,'open');}
          }
        }]);
        cells.push(['B8 non-covered refusal keeps its transaction URL and expiry',async()=>{
          for(const state of ['none','pending'])for(const action of state==='none'?[undefined]:[undefined,'cancel'])for(const race of ['expire','decline','deny']) {
            const {f,r}=await build(state,false,true,false),refusal=f.core.refusal.bind(f.core);
            let saved;
            f.core.refusal=(request,error,p,...rest)=>{
              if(error==='approval_required'&&!saved) {
                saved={...p.approvalInfo};assert(saved.id,'lookup returned the link identity');
                if(race==='expire')f.time(saved.expires);
                if(race==='decline')baseCall(f,response(r,'decline'));
                if(race==='deny')showAndDecide(f,saved.id,'deny');
              }
              return refusal(request,error,p,...rest);
            };
            const out=baseCall(f,response(r,action)).approval;
            assert.equal(out.error,'approval_required');assert.equal(out.approval_url,f.pending.baseURL+'/approve/'+saved.id,'URL belongs to the lookup transaction');
            assert.equal(out.pending_expires,saved.expires,'expiry belongs to the same transaction');
          }
        }]);
        cells.push(['B8 HTTP record paths retain the new-write hint',async()=>{
          for(const path of ['/records/rec-EXAMPLE-42','/records?view=all']) {
            const f=setup(),r={...req(f,'http-tag-hint-227'),operation:'http:PATCH:'+path};
            f.sor.permission(A,P,r.operation,true,true);f.sor.permission(A,person.id,r.operation,true,true);
            const id=ask(f,r);showAndDecide(f,id,'approve');baseCall(f,r);
            assert.match(baseCall(f,r).result.recorded_outcome.message,/new value of the change_tag argument/,'HTTP subpaths and queries explain how to request a new write');
          }
        }]);
        cells.push(['B8 future-issued approval does not stand',async()=>{
          const {f,r}=await build('approved',false,true,false);f.time(f.now()-1);
          const out=baseCall(f,response(r,'cancel')).approval;
          assert.equal(out.approval_stands,false,'step 7 rejects an approval issued in the future');
        }]);
        cells.push(['B8 new decline wins over historical ended denial at grant charge',async()=>{
          const {f,r,id}=await build('denied-ended',true,false,false);
          ask(f,r);showAndDecide(f,ask(f,req(f,'race-grant-maker-227')),'grant');
          f.sor.inject('before-consume',()=>{baseCall(f,response(r,'decline'));});
          const out=baseCall(f,r).approval;
          assert.equal(out.error,'approval_cancelled');assert.equal(out.client_action,'decline');assert.equal(out.retry_after,Math.min(3600,f.pending.contextOf(id).expires-f.now()),'the new decline lock is capped by context expiry');
          assert.equal(f.count(),0);assert(f.core.db.prepare('SELECT charged FROM server_grants').all().every(x=>x.charged===0));
        }]);
        cells.push(['B8 consumed copy keeps the source permission on every replay',async()=>{
          const f=setup({preconditions:true}),source='rec-REPLAY-SOURCE-227';
          f.sor.seed(A,source,{owner:'private-source-owner'});
          f.sor.recordPermission(A,P,source,false,true);
          const r={...req(f,'copy-replay-reader-227'),operation:COPY,args:{objectType:'contact',source,target:'rec-EXAMPLE-42'}};
          const id=ask(f,r);showAndDecide(f,id,'approve');assert(baseCall(f,r).ok);
          const before=snapshot(f),reads=f.sor.reads(),baseline=baseCall(f,r);
          assert(!Object.hasOwn(baseline.result,'change_hash'),'reading the target does not permit the copied source hash');
          for(const action of ['accept','decline','cancel'])assert.deepEqual(baseCall(f,response(r,action)),baseline,'a consumed copy reveals no extra member for '+action);
          assert.equal(f.sor.reads(),reads,'copy replays rebuild no record state');assert.equal(snapshot(f),before,'copy replays change no approval state');
        }]);
        cells.push(['B8 consumption winning during step 1 precedes every response decision',async()=>{
          for(const covered of [false,true])for(const action of actions) {
            const {f,r}=await build('approved',covered,false,false);
            f.sor.recordWriteScope(A,P);f.sor.recordPermission(A,P,'rec-EXAMPLE-42',false,true);
            let ran=false;
            f.sor.inject('before-get',()=>{ran=true;assert(baseCall(f,r).ok,'the interleaved request consumes first');});
            const out=baseCall(f,response(r,action));
            assert(ran,'the step-1 interleaving ran');
            assert.deepEqual(out,baseCall(f,r),`${covered}/${action}: consumption wins before the response decision transaction`);
            assert.equal(out.result?.recorded_outcome?.outcome,'success');assert.equal(f.count(),1);
          }
        }]);
        cells.push(['B8 in-progress replay keeps its recorded time across a clock jump',async()=>{
          for(const covered of [false,true]) {
            const {f,r}=await build('approved',covered,true,false),at=f.now();let failure,ran=false;
            f.sor.inject('after-consume',()=>{
              ran=true;f.time(at+5);
              try {
                const before=snapshot(f),reads=f.sor.reads();
                for(const action of actions) {
                  const out=baseCall(f,response(r,action)),mark=out.result?.recorded_outcome;
                  assert.equal(mark?.outcome,'in_progress');assert.equal(mark.at,at,'in-progress time is the stored consumption time');
                  assert.equal(mark.sent_now,false);
                }
                assert.equal(f.sor.reads(),reads);assert.equal(snapshot(f),before);
              } catch(error) {failure=error;}
            });
            const out=baseCall(f,r);assert(ran,'the held execution was observed');if(failure)throw failure;assert(out.ok);
          }
        }]);
        cells.push(['B8 grant-only lookup cannot create a veto lock or grow the cap',async()=>{
          for(const covered of [false,true])for(const action of ['decline','cancel'])for(const cap of [1,2]) {
            const f=setup({preconditions:covered,pendingCap:cap,pendingLifetime:7200,approverNotification:true});
            const seed=req(f,'grant-only-seed-227');showAndDecide(f,ask(f,seed),'grant');
            if(!covered) {const holder=req(f,'grant-only-holder-227');holder.args.records[0].properties.notes='outside the grant';ask(f,holder);}
            const live=()=>f.core.db.prepare("SELECT (SELECT count(*) FROM contexts WHERE status IN ('open','denied','cancelled') AND expires>?)+(SELECT count(*) FROM pending WHERE context IS NULL AND status IN ('pending','denied','cancelled') AND expires>?) n").get(f.now(),f.now()).n;
            assert.equal(live(),1,'one live approval fills the cap or leaves one place');
            const r=req(f,'grant-only-target-227');let failure,ran=false;
            f.sor.inject('before-consume',()=>{
              ran=true;
              try {
                const before=snapshot(f),out=baseCall(f,response(r,action)).approval;
                assert.equal(out.error,'approval_cancelled','a grant-only lookup created no pending approval for a veto');
                assert.equal(out.client_action,action);assert.equal(out.approval_stands,false);assert.equal(out.retry_after,0);
                assert.equal(snapshot(f),before,'the response changes no approval state');
                assert.equal(live(),1,'a grant-only lookup admits no extra open context at the cap');
                assert.equal(f.core.db.prepare("SELECT count(*) n FROM pending WHERE status='pending' AND json_extract(json,'$.grantMatch')=1").get().n,0,'no grant-only pending record is staged outside consumption');
              } catch(error) {failure=error;}
            });
            const out=baseCall(f,r);assert(ran,'the grant preparation interleaving ran');if(failure)throw failure;
            assert(out.ok,JSON.stringify(out));assert.equal(out.grant.charged,1);assert.equal(f.count(),1);assert.equal(live(),1);
          }
        }]);
        cells.push(['B8 consumed delete/replay/record-scope order',async()=>{
          for(const covered of [false,true])for(const action of actions) {
            const f=setup({preconditions:covered}),r=req(f,'consumed-delete-order-227',{operation:'mcp:tools/call:delete_records'});
            f.sor.recordWriteScope(A,P);f.sor.recordPermission(A,P,'rec-EXAMPLE-42',false,true);f.sor.permission(A,P,r.operation,false,true);
            const id=ask(f,r);showAndDecide(f,id,'approve');f.sor.inject('after-write',()=>{throw Error('response lost');});
            assert.equal(baseCall(f,r).result?.outcome,'unknown','the consumed delete has a lost outcome');
            const before=snapshot(f),reads=f.sor.reads(),baseline=baseCall(f,r),out=baseCall(f,response(r,action));
            assert.deepEqual(out,baseline,`${covered}/${action}: the consumed replay precedes later record-scope state`);
            assert.equal(out.result?.recorded_outcome?.outcome,'unknown');assert.equal(f.sor.reads(),reads,'no replay reads whether the delete landed');
            assert.equal(snapshot(f),before,'the consumed replay changes no approval or grant state');
          }
        }]);
        const failures=[];
        for(const [name,run] of cells)try {await run();}catch(e){failures.push(name+': '+e.message.slice(0,260));}
        console.error('B8 failure inventory',JSON.stringify(failures));
        assert.deepEqual(failures,[],'regression probes');
      }
    },
  ];
  // 228. S69(4) applies in full to a default operation that offers grants.
  tests.push(async function distinguishingArgumentOnDefaultOperation() {
    const tagConformance=(properties,expected,terms)=>{
      assert.deepEqual(properties,expected,'conformance: the tag does not change what is written');
      assert(!JSON.stringify(terms).includes('change_tag'),'conformance: the tag is not part of grant terms');
    };
    await probes([
      ['C7 identical after lock',async()=>{
        const f=setup({pendingLifetime:7200,approverNotification:true}),r=req(f,'same-tag-228'),id=ask(f,r);
        await decide(f,f.pending.baseURL+'/approve/'+id,'deny');f.time(f.now()+3601);
        const next=ask(f,r),b=browser(f);await b.login();const page=await b.show(next);
        assert.doesNotMatch(page.body,/An earlier request[^<]*differing only in its change tag/i,'identical requests are not tag siblings');
      }],
      ['C7 in progress',async()=>{
        const f=setup(),r=req(f,'running-sibling-228'),id=ask(f,r);await decide(f,f.pending.baseURL+'/approve/'+id,'approve');
        const next=ask(f,{...r,args:{...r.args,change_tag:'new-228'}});
        let page;f.sor.inject('after-consume',()=>{page=approvalPage(f.pending.page(next,{id:'test-person',authenticated:true}),'test-csrf');});
        call(f,r);
        assert.match(page,/write is still being carried out/,'a running default write is shown as in progress');
        assert.doesNotMatch(page,/outcome of that earlier write is not known/,'a running default write is not shown as unknown');
      }],
      // S50: the page of the approval itself, or of the grant, describes the state when viewed.
      ...[false,true].flatMap(covered=>['approve','grant'].map(decision=>['the page of a running write, '+decision+(covered?', covered':''),async()=>{
        const f=setup({preconditions:covered}),r=req(f,'running-page-228'),id=ask(f,r),b=browser(f);await b.login();await b.show(id);
        const recordId=f.core.db.prepare('SELECT id FROM pending').get().id;
        assert.equal((await b.decide(id,decision,decision==='grant'?{max_records:5,expires:f.now()+500}:{})).status,200);
        const pages=[];f.sor.inject('after-consume',()=>{for(const link of new Set([id,recordId]))pages.push(outcomePage(f.pending.outcome(link)));});
        assert(call(f,r).ok);assert(pages.length,'fixture: the page was shown while the write ran');
        for(const page of pages) {assert.match(page,/still being carried out/,'a running write is shown as in progress');assert.doesNotMatch(page,/not known whether/,'a running write is not shown as unknown');}
      }])),
      ['C9 recorded wording',async()=>{
        const f=setup(),r=req(f,'wording-228'),id=ask(f,r);await decide(f,f.pending.baseURL+'/approve/'+id,'approve');call(f,r);
        assert.match(call(f,r).result.recorded_outcome.message,/new value of the change_tag argument/,'default replay directs a new distinguishing value');
      }]
    ]);
    const f=setup(),r=req(f,'tagged-write-228');
    const tagged=(r,tag)=>({...r,args:{...structuredClone(r.args),change_tag:tag}});
    const observeWrites=f=>{
      const write=f.sor.write.bind(f.sor),calls=[];
      f.sor.write=(...args)=>{calls.push(structuredClone(args));return write(...args);};
      return calls;
    };
    const writes=observeWrites(f);
    const approve=async(f,r)=>{const id=ask(f,r);await decide(f,f.pending.baseURL+'/approve/'+id,'approve');return id;};
    const replay=(f,r,count)=>{
      const out=call(f,r),mark=out.result?.recorded_outcome;
      assert(out.ok,JSON.stringify(out));assert.equal(mark?.outcome,'success','the consumed request returns its recorded success');
      assert.equal(mark.sent_now,false);assert.match(mark.message,/earlier attempt/i);assert.match(mark.message,/Nothing was sent now/);
      assert.equal(f.count(),count,'a consumed request writes nothing');return out;
    };
    const absent=f.core.prepare(r),a=tagged(r,'a-228'),b=tagged(r,'b-228');
    assert(!absent.change.preconditions,'this operation is not covered');
    const pa=f.core.prepare(a),pb=f.core.prepare(b);
    assert.equal(pa.change.arguments.change_tag,'a-228','the argument is accepted and retained in the change');
    assert.notEqual(pa.change_hash,pb.change_hash,'different distinguishing values give different change hashes');
    assert.notEqual(pa.change_hash,absent.change_hash,'absence gives a different change hash');
    assert.notEqual(pb.change_hash,absent.change_hash,'either value differs from absence');
    const initial=f.sor.get(A,'rec-EXAMPLE-42').properties;
    await approve(f,r);assert(call(f,r).ok);assert.equal(f.count(),1);
    const undo={...r,args:{...structuredClone(r.args),records:[{id:'rec-EXAMPLE-42',properties:initial}]}};
    await approve(f,undo);assert(call(f,undo).ok);assert.equal(f.count(),2);
    assert.deepEqual(f.sor.get(A,'rec-EXAMPLE-42').properties,initial,'the second change undoes the first');
    replay(f,r,2);assert.equal(writes.length,2,'the repeat sends no write to the system of record');
    const id=ask(f,a),browserA=browser(f);await browserA.login();const shown=await browserA.show(id);
    assert.equal(shown.status,200,shown.body);
    assert.match(shown.body,/earlier request[^<]*differing only in its change tag[^<]*already ran/i,'the default approval page reports the consumed sibling');
    assert.equal((await browserA.decide(id,'approve')).status,200);
    assert(call(f,a).ok);assert.equal(f.count(),3,'a new distinguishing value gets an approval and one write');
    assert.deepEqual(f.sor.get(A,'rec-EXAMPLE-42').properties,r.args.records[0].properties,'the tag does not change what is written');
    // Sandbox implementation checks: omission is permitted, not required by S69(4).
    assert.deepEqual(writes[2],writes[0],'tagged and untagged writes send exactly the same arguments to the system of record');
    assert(!JSON.stringify(writes).includes('change_tag'),'the distinguishing argument is never sent to the system of record');
    replay(f,a,3);assert.equal(writes.length,3,'the same distinguishing value is replayed without a send');

    const g=setup(),gr=req(g,'grant-tag-228'),gwrites=observeWrites(g),seed=tagged(gr,'grant-seed-228');
    const gid=ask(g,seed),gb=browser(g);await gb.login();const page=await gb.show(gid);
    assert.equal(page.status,200,page.body);assert.match(page.body,/Create standing grant/,'a tagged request still offers a grant');
    // S33, S69(4): the form of the grant says what the argument means for it, only where the
    // operation accepts the argument and a grant is offered. Off: grant-form-silent-on-change-tag.
    const SAYS=/<section><h2>Grant future changes<\/h2>.*Requests that differ only in the change tag \(change_tag\) are separate changes: each one that runs under this grant is charged to it\..*<\/section>/s;
    assert.match(page.body,SAYS,'the form says that each request is charged');
    const form=g.pending.page(gid,{id:'test-person',authenticated:true}),pageOf=d=>approvalPage({...d,now:g.now()},'csrf-228'),plain='mcp:tools/call:run_cleanup';
    assert.match(pageOf(form),SAYS);
    const other=pageOf({...form,change:{...form.change,operation:plain},grantOffer:{...form.grantOffer,operation:plain}});
    assert.match(other,/Create standing grant/,'fixture: a grant is offered');assert.doesNotMatch(other,/differ only in the change tag/,'an operation without the argument');
    assert.doesNotMatch(pageOf({...form,grantOffer:undefined}),/differ only in the change tag/,'no grant is offered');
    assert.equal((await gb.decide(gid,'grant',{max_records:5,expires:g.now()+500,shape:'these_records'})).status,200);
    const grantId=g.core.db.prepare('SELECT id FROM server_grants').get().id;
    const terms=g.pending.grants.get(grantId);
    assert.deepEqual(terms.selectors,{objectType:gr.args.objectType,action:gr.args.action},'the distinguishing argument is not a selector');
    assert.deepEqual(terms.fields,['/lifecycle_stage','/owner'],'the distinguishing argument is not a field');
    assert.deepEqual(terms.records,['rec-EXAMPLE-42'],'the distinguishing argument is not a record identifier');
    assert(!JSON.stringify(terms).includes('change_tag'),'grant terms derived from a tagged request omit the argument');
    tagConformance(f.sor.get(A,'rec-EXAMPLE-42').properties,r.args.records[0].properties,terms);
    for(const [i,request] of [seed,tagged(gr,'new-grant-tag-228'),gr].entries()) {
      const ran=call(g,request);
      assert(ran.ok,JSON.stringify(ran));assert.equal(ran.grant?.id,grantId,'any value or absence matches the grant');
      assert.equal(g.count(),i+1);assert.equal(g.pending.grants.get(grantId).charged,i+1,'each new change charges one record');
      replay(g,request,i+1);assert.equal(g.pending.grants.get(grantId).charged,i+1,'the identical repeat does not charge');
      assert.equal(gwrites.length,i+1,'the identical repeat sends nothing');
      assert.deepEqual(g.sor.get(A,'rec-EXAMPLE-42').properties,gr.args.records[0].properties);
    }
    assert(!JSON.stringify(gwrites).includes('change_tag'),'grant writes also omit the argument');
    assert.deepEqual(gwrites[0],gwrites[1]);assert.deepEqual(gwrites[1],gwrites[2]);

    // A system-of-record adapter may forward the distinguishing argument inertly.
    const inert=setup(),ir=req(inert,'inert-forwarding-228'),iid=ask(inert,ir);
    await decide(inert,inert.pending.baseURL+'/approve/'+iid,'grant');
    const inertGrant=inert.core.db.prepare('SELECT id FROM server_grants').get().id;
    let forwardedTag;const forwarded=[],write=inert.sor.write.bind(inert.sor);
    inert.sor.write=(...args)=>{
      if(forwardedTag!==undefined)args[5]={...args[5],change_tag:forwardedTag};
      forwarded.push(structuredClone(args));return write(...args);
    };
    assert(call(inert,ir).ok);
    forwardedTag='inert-tag-228';assert(call(inert,tagged(ir,forwardedTag)).ok);
    assert.equal(forwarded[1][5].change_tag,forwardedTag,'the adapter actually forwards the inert tag');
    tagConformance(inert.sor.get(A,'rec-EXAMPLE-42').properties,ir.args.records[0].properties,inert.pending.grants.get(inertGrant));
    assert.equal(inert.pending.grants.get(inertGrant).charged,2,'forwarding an inert tag still matches and charges the grant');

    for(const decision of ['deny','decline']) {
      const h=setup(),hr=req(h,'sibling-228-'+decision),old=ask(h,hr);
      if(decision==='deny')await decide(h,h.pending.baseURL+'/approve/'+old,'deny');
      else assert.equal(call(h,{...hr,inputResponses:{approve:{action:'decline'}}}).approval?.error,'approval_cancelled');
      const fresh=ask(h,tagged(hr,'after-'+decision)),hb=browser(h);await hb.login();const p=await hb.show(fresh);
      assert.equal(p.status,200,p.body);
      assert.match(p.body,decision==='deny'?/earlier request[^<]*change tag[^<]*was denied/i:/earlier request[^<]*change tag[^<]*was declined in the client/i,'the default page reports the '+decision+' sibling');
      assert.equal(h.count(),0);
      const unrelated=ask(h,tagged(req(h,'different-arguments-228'),'unrelated'));
      assert.doesNotMatch((await hb.show(unrelated)).body,/An earlier request/,'different write arguments are not siblings');
    }
    for(const extra of [{principal:'agent-EXAMPLE-other'},{account:'acct-EXAMPLE-0002'}]) {
      const h=setup(),hr=req(h,'isolated-228'),foreign={...hr,...extra},old=ask(h,foreign);
      await decide(h,h.pending.baseURL+'/approve/'+old,'deny');
      const fresh=ask(h,tagged(hr,'isolated')),hb=browser(h);await hb.login();
      assert.doesNotMatch((await hb.show(fresh)).body,/An earlier request/,'sibling notices stay within the same principal and account');
    }
  });
  // 229. S80: only knowledge of that execution can settle its unknown outcome.
  tests.push(async function unknownOutcomeIsNotDecidedByRecordState() {
    for(const reader of [true,false])for(const idempotent of [false,true]) {
      const f=setup(),r=req(f,'lost-outcome-229');
      f.sor.idempotent=idempotent; // S25: no repeat is sent, also where it would be accepted
      if(!reader)f.sor.permission(A,P,r.operation,false,true);
      const hash=f.core.prepare(r).change_hash,id=ask(f,r);
      await decide(f,f.pending.baseURL+'/approve/'+id,'approve');
      f.sor.inject('after-write',()=>{throw Error('response lost');});
      const first=call(f,r);
      assert(first.ok,JSON.stringify(first));assert.equal(first.result.outcome,'unknown');
      assert.equal(f.pending.get(id).status,'consumed');assert.equal(f.count(),1);
      const rows=f.core.db.prepare('SELECT count(*) n FROM pending').get().n;
      let previous;
      for(const owner of ['lost-outcome-229','another-path-229']) {
        f.sor.write(A,[{id:'rec-EXAMPLE-42',properties:{owner}}],'update','contact');
        const count=f.count(),write=f.sor.write;let sends=0;
        f.sor.write=(...given)=>{sends++;return write.apply(f.sor,given);};
        const out=call(f,r),mark=out.result?.recorded_outcome;
        f.sor.write=write;
        assert(out.ok,JSON.stringify(out));
        assert.equal(sends,0,'the identical request sends nothing: idempotent='+idempotent);
        assert.equal(mark?.outcome,'unknown','later record state cannot decide the unknown outcome: '+owner);
        assert.equal(mark.sent_now,false);assert.match(mark.message,/not known/);assert.match(mark.message,/Nothing was sent now/);
        assert(!Object.hasOwn(out.result,'changed'),'an unknown outcome claims no changed count');
        assert.equal(f.core.outcomeByHash(hash).outcome,'unknown','the stored outcome remains unknown');
        assert.equal(f.count(),count,'the identical request writes nothing after an external change');
        assert.equal(f.core.db.prepare('SELECT count(*) n FROM pending').get().n,rows,'no new approval record');
        if(previous)assert.deepEqual(out,previous,'both later states give the same unknown answer');previous=out;
      }
      const count=f.count();f.core.learnOutcome(hash,{outcome:'success',changed:1});
      const learned=call(f,r);
      assert(learned.ok);assert.equal(learned.result.recorded_outcome.outcome,'success','learning the execution outcome settles it');
      assert.equal(learned.result.changed,1);assert.equal(learned.result.recorded_outcome.sent_now,false);
      assert.match(learned.result.recorded_outcome.message,/earlier attempt/);assert.equal(f.count(),count);
      assert.equal(f.sor.get(A,'rec-EXAMPLE-42').properties.owner,'another-path-229','learning the outcome does not change current state');
    }
  });
  // 230. S80 extends S69(3)'s retention and unknown-outcome notice to default operations.
  tests.push(async function unknownOutcomeIsKeptAndShownOnDefaultOperation() {
    await probes([
      ['C8 without tag',async()=>{
        const period=86400,f=setup({retentionFloor:period});
        // The generic guarded-operation fixture declares no distinguishing argument.
        const r={...req(f,'no-tag-230'),operation:'mcp:tools/call:run_cleanup'};
        const id=ask(f,r);await decide(f,f.pending.baseURL+'/approve/'+id,'approve');
        f.sor.inject('after-write',()=>{throw Error('lost');});
        const first=call(f,r);assert.equal(first.result?.outcome,'unknown');assert.equal(f.count(),1,'the guarded operation sent its write');
        const at=f.now();f.time(at+period-1);f.pending.cleanup();
        assert.equal(f.pending.get(id)?.status,'consumed','unknown record without tag is kept for the documented period');
        assert.equal(call(f,r).result?.recorded_outcome?.outcome,'unknown');
      }],
      ['C7 cleanup retained unknown',async()=>{
        const f=setup(),r=req(f,'cleanup-230'),id=ask(f,r);await decide(f,f.pending.baseURL+'/approve/'+id,'approve');
        f.sor.inject('after-write',()=>{throw Error('lost');});call(f,r);
        f.time(f.pending.get(id).expires+1);f.pending.cleanup();
        assert.equal(call(f,r).result?.recorded_outcome?.outcome,'unknown');
        assert.equal(f.pending.get(id)?.status,'consumed','cleanup keeps the pending-table row supplying the replayed unknown notice');
      }],
      // S69(4): the argument belongs to every request target of the HTTP mapping, not only the
      // plain one. Off: default-unknown-http-tag-hint-missing.
      ['C9 unknown wording, another target of the HTTP mapping',async()=>{
        const f=setup(),operation='http:PATCH:/records?view=230',r={...req(f,'wording-http-230'),operation};
        for(const who of [r.principal,'test-person'])f.sor.permission(r.account,who,operation);
        const id=ask(f,r);await decide(f,f.pending.baseURL+'/approve/'+id,'approve');
        f.sor.inject('after-write',()=>{throw Error('lost');});
        assert.match(call(f,r).result.message,/new value of the change_tag argument/);
        assert.match(call(f,r).result.recorded_outcome.message,/new value of the change_tag argument/);
      }],
      ['C9 unknown wording',async()=>{
        const f=setup(),r=req(f,'wording-230'),id=ask(f,r);await decide(f,f.pending.baseURL+'/approve/'+id,'approve');
        f.sor.inject('after-write',()=>{throw Error('lost');});
        assert.match(call(f,r).result.message,/new value of the change_tag argument/,'the first unknown answer directs a new distinguishing value');
        assert.match(call(f,r).result.recorded_outcome.message,/new value of the change_tag argument/,'default unknown directs a new distinguishing value');
      }]
    ]);
    const period=86400,f=setup({retentionFloor:period}),r=req(f,'lost-outcome-230');
    const prepared=f.core.prepare(r);assert(!prepared.change.preconditions&&!prepared.change.resolved,'the operation is not covered');
    const id=ask(f,r);await decide(f,f.pending.baseURL+'/approve/'+id,'approve');
    f.sor.inject('after-write',()=>{throw Error('response lost');});
    const first=call(f,r),consumedAt=f.now();
    assert(first.ok,JSON.stringify(first));assert.equal(first.result.outcome,'unknown');
    assert.equal(f.pending.get(id).status,'consumed');assert.equal(f.count(),1);
    assert.equal(f.core.settings().retentionFloor,period,'use the documented retention setting');
    const fresh=tag=>({...r,args:{...structuredClone(r.args),change_tag:tag}});
    const b=browser(f);await b.login();
    for(const elapsed of [0,f.core.settings().pendingLifetime+1,period-1,period+1,period+123]) {
      f.time(consumedAt+elapsed);f.pending.cleanup();
      const held=f.pending.get(id);
      if(elapsed<period) {
        assert.equal(held?.status,'consumed','the unknown consumed record is kept through the documented period: +'+elapsed);
        assert(held.expires>=consumedAt+period,'the stored expiry covers the documented unknown-outcome period');
      }
      const replay=call(f,r);
      assert.equal(replay.result?.recorded_outcome?.outcome,'unknown','the retained request remains unknown');
      assert.equal(replay.result.recorded_outcome.sent_now,false);
      const next=ask(f,fresh('new-230-'+elapsed)),page=await b.show(next);
      assert.equal(page.status,200,page.body);
      assert.match(page.body,/the outcome of that earlier write is not known/i,'the default approval page reports the earlier unknown outcome');
      assert.doesNotMatch(page.body,/already ran/i,'an unknown write is not presented as a known success');
      assert.match(page.body,/name="decision"/,'the new intended write gets the normal approval form');
      assert.equal(f.count(),1,'neither repeat nor a new approval request writes');
    }
  });
  const names=['Asked again while pending','The bound','The count survives a replaced record and a displayed page','accept carries no authority and is verified like any other request','The link','client_action','A connection veto is not a person act','A client cancel is not a decision','Distinguishing argument on an operation that is not covered','Unknown outcome is not decided by record state','An unknown outcome is kept and shown, on an operation that is not covered'];
  return {tests,names};
}
