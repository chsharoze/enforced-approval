import crypto from 'node:crypto';
import { ServerGrants } from './server-grants.mjs';
import { hash, jcsTotal, object } from './json.mjs';
import { actionFor, mutated, acceptsChangeTag } from './core.mjs';
import { checked, copySource, requestArguments } from './fields.mjs';
import { authorize, resolveIdentifier } from './authorize.mjs';
import { approvedWindowEnd, lockIsRunning, responseDecision } from './connection-response.mjs';
export const ELICITATION_BOUND = 3;
export class ServerIssued {
  constructor(core, baseURL='http://127.0.0.1:8787') {
    this.core=core; this.db=core.db; this.baseURL=baseURL;
    // One transaction looks at the tables and changes them, so that of two servers that start at
    // once the second finds the columns that the first one added.
    // Off: approval-tables-migrated-outside-transaction.
    if (mutated('approval-tables-migrated-outside-transaction')) this.#tables();
    else {
      this.db.exec('BEGIN IMMEDIATE');
      try { this.#tables(); this.db.exec('COMMIT'); } catch (e) { this.db.exec('ROLLBACK'); throw e; }
    }
    this.grants=new ServerGrants(core);core.pending=this;
    // A store whose settings already leave no type (S66).
    if (!mutated('no-type-start-leaves-open')) core.closeWithoutServerIssuedType();
  }
  #tables() {
    this.db.exec('CREATE TABLE IF NOT EXISTS displays(id TEXT PRIMARY KEY, at INTEGER)');
    this.db.exec(`CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, hash TEXT UNIQUE, principal TEXT, expires INTEGER, status TEXT, json TEXT, claims TEXT, elicitations INTEGER DEFAULT 0, client_action TEXT);`);
    // S67: the approval records of one request key are grouped into an approval context.
    // A context has an unguessable token, a creation time and an expiry, all fixed when
    // its first record is created, and holds at most one open (pending) record. The
    // partial indexes make the one-context and one-open-record rules atomic.
    this.db.exec(`CREATE TABLE IF NOT EXISTS contexts(token TEXT PRIMARY KEY, request_key TEXT, principal TEXT, created INTEGER, expires INTEGER, status TEXT, elicitations INTEGER DEFAULT 0, client_action TEXT)`);
    const ctxCols=this.db.prepare('PRAGMA table_info(contexts)').all().map(r=>r.name);
    // S30/S31 with S68(5), S70 (item 12): the moment a denial or a cancellation on a
    // context stops locking the change: one hour after the decision, or the context's own
    // expiry where that is sooner. A row from before this column keeps its own expiry.
    if (!ctxCols.includes('locked_until')) this.db.prepare('ALTER TABLE contexts ADD COLUMN locked_until INTEGER').run();
    if (!ctxCols.includes('elicitations')) this.db.prepare('ALTER TABLE contexts ADD COLUMN elicitations INTEGER DEFAULT 0').run();
    if (!ctxCols.includes('client_action')) {
      this.db.prepare('ALTER TABLE contexts ADD COLUMN client_action TEXT').run();
      // Draft 0.2 did not distinguish decline from cancel. End unknown locks,
      // retaining the context and its expiry for S27/S70 rather than inventing an act.
      if (!mutated('legacy-cancel-reports-decline')) this.db.prepare("UPDATE contexts SET locked_until=min(expires,?) WHERE status='cancelled' AND client_action IS NULL").run(this.core.now());
    }
    this.db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS contexts_live ON contexts(request_key) WHERE status IN ('open','denied','cancelled')`);
    const cols=this.db.prepare('PRAGMA table_info(pending)').all().map(r=>r.name);
    if (!cols.includes('context')) this.db.prepare('ALTER TABLE pending ADD COLUMN context TEXT').run();
    // S30/S31 (item 4): a denial or a cancellation locks the change for at most one hour,
    // independent of the pending lifetime setting. `locked_until` is fixed when the record
    // is denied or cancelled; a row from before this column keeps its own expiry.
    if (!cols.includes('locked_until')) this.db.prepare('ALTER TABLE pending ADD COLUMN locked_until INTEGER').run();
    if (!cols.includes('elicitations')) this.db.prepare('ALTER TABLE pending ADD COLUMN elicitations INTEGER DEFAULT 0').run();
    if (!cols.includes('client_action')) {
      this.db.prepare('ALTER TABLE pending ADD COLUMN client_action TEXT').run();
      if (!mutated('legacy-cancel-reports-decline')) this.db.prepare("UPDATE pending SET locked_until=min(expires,?) WHERE status='cancelled' AND client_action IS NULL").run(this.core.now());
    }
    // Off: reask-count-on-restart discards persisted counts when an instance starts.
    if(mutated('reask-count-on-restart'))this.db.exec('UPDATE pending SET elicitations=0; UPDATE contexts SET elicitations=0');
    this.db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS pending_one_open ON pending(context) WHERE status='pending'`);
    this.db.exec('CREATE TABLE IF NOT EXISTS page_displays(record TEXT, session TEXT,person TEXT,at INTEGER,PRIMARY KEY(record,session))');
    this.db.exec('CREATE TABLE IF NOT EXISTS page_offers(record TEXT,session TEXT,shapes TEXT,PRIMARY KEY(record,session))');
    this.db.exec('CREATE TABLE IF NOT EXISTS page_decisions(record TEXT PRIMARY KEY, fingerprint TEXT, result TEXT)');
    // S27/S81: the approver is told, on a channel the agent's credential cannot read, that
    // a pending record is open when the pending lifetime is longer than one hour. The
    // channel is this table: no MCP tool, refusal or result reads it.
    this.db.exec('CREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY AUTOINCREMENT, record TEXT, person TEXT, account TEXT, at INTEGER, message TEXT)');
    this.db.exec('CREATE UNIQUE INDEX IF NOT EXISTS notifications_once ON notifications(record, person)');
    // S67: a counter that orders reads of record state against the
    // creation, rendering and decision of approval records, across instances. `touched`
    // is the counter's value when the record was last created, rendered or decided.
    if (!cols.includes('touched')) this.db.prepare('ALTER TABLE pending ADD COLUMN touched INTEGER DEFAULT 0').run();
    this.db.exec('CREATE TABLE IF NOT EXISTS read_epoch(id INTEGER PRIMARY KEY CHECK(id=1), n INTEGER)');
    this.db.prepare('INSERT OR IGNORE INTO read_epoch VALUES(1,0)').run();
  }
  epoch() { return this.db.prepare('SELECT n FROM read_epoch WHERE id=1').get().n; }
  touch(id) { this.db.prepare('UPDATE read_epoch SET n=n+1 WHERE id=1').run(); const n=this.epoch(); if(id)this.db.prepare('UPDATE pending SET touched=? WHERE id=?').run(n,id); return n; }
  // S67: "No pending or approved record outlives its context". There is no timer in the
  // sandbox, so every entry into the profile (a request, a page, a decision, a lookup of a
  // record), except a cancel (S30), first closes what is due: each context past its expiry leaves the live index,
  // and its pending and approved records are closed as expired and kept, giving up their
  // change hash as a superseded record does. No caller can observe an open record of an
  // expired context through this class.
  expireDue() {
    const now=this.core.now();
    if (!this.db.prepare("SELECT 1 FROM contexts WHERE expires<=? AND status IN ('open','denied','cancelled') LIMIT 1").get(now)) return;
    this.db.prepare("UPDATE contexts SET status='expired' WHERE expires<=? AND status IN ('open','denied','cancelled')").run(now);
    this.db.prepare("UPDATE pending SET status=CASE WHEN status IN ('pending','approved') THEN 'expired' ELSE status END, hash=hash||'#'||id WHERE instr(hash,'#')=0 AND context IN (SELECT token FROM contexts WHERE status='expired')").run();
  }
  get(id) { if(!mutated('context-expiry-lazy'))this.expireDue(); const r=this.db.prepare('SELECT * FROM pending WHERE id=?').get(id),display=r&&this.stored(r.json); return display && {...r,display}; }
  // The request a record stores, or undefined where it cannot be read back: the server then does
  // not recognise the record's links (S58). JSON without the members that every caller reads is no
  // request either. Off: unparsable-record-breaks-page, stored-request-shape-unchecked.
  stored(json) {
    let held; try { held=JSON.parse(json); } catch(e) { if(mutated('unparsable-record-breaks-page'))throw e; return undefined; }
    const c=held?.change,usable=object(c)&&['account','principal','operation'].every(m=>typeof c[m]==='string')&&object(c.arguments)&&(held.records==null||Array.isArray(held.records));
    return usable||mutated('stored-request-shape-unchecked')?held:undefined;
  }
  contextOf(token) { return this.db.prepare('SELECT * FROM contexts WHERE token=?').get(token); }
  // S91: the server's durable count, per pending record by change hash or per covered
  // context, decides whether another URL elicitation is returned. It is incremented only
  // by an actual return, never by display or expiry. Off: reask-unbounded,
  // reask-bound-answered-only, reask-count-per-record, reask-count-from-request-state,
  // reask-depends-on-display, reask-extends-expiry, reask-on-approved.
  reask(approval,answered,requestState) {
    const token=approval.approval_url?.split('/').at(-1);
    const outside=mutated('reask-count-outside-transaction')?this.contextOf(token):undefined;
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const ctx=mutated('reask-count-outside-transaction')?outside:this.contextOf(token);
      let record=this.db.prepare(`SELECT * FROM pending WHERE ${ctx?'context':'id'}=? AND status='pending'`).get(token);
      if(!record&&mutated('reask-on-approved'))record=this.db.prepare(`SELECT * FROM pending WHERE ${ctx?'context':'id'}=? AND status='approved'`).get(token);
      const perRecord=!ctx||mutated('reask-count-per-record'),owner=perRecord?record:ctx;
      let count=owner?.elicitations??0;
      // Off: reask-count-per-connection shares the budget between different changes.
      if(mutated('reask-count-per-connection'))count=this.connectionElicitations??0;
      if(mutated('reask-count-from-request-state')&&requestState!==undefined)count=Number.isSafeInteger(requestState)?requestState:0;
      const displayed=record&&this.db.prepare('SELECT 1 FROM page_displays WHERE record=?').get(record.id);
      const bounded=!mutated('reask-unbounded')&&!(mutated('reask-bound-answered-only')&&!answered);
      const live=mutated('reask-on-expired')||(record?.expires>this.core.now()&&!this.lockRunning(ctx??record)&&(!ctx||(ctx.status==='open'&&ctx.expires>this.core.now())));
      const send=live&&!!record&&(record.status==='pending'||mutated('reask-on-approved'))&&!(mutated('reask-depends-on-display')&&displayed)&&(!bounded||count<ELICITATION_BOUND);
      if(send) {
        if(mutated('reask-count-per-connection'))this.connectionElicitations=count+1;
        this.db.prepare(`UPDATE ${perRecord?'pending':'contexts'} SET elicitations=? WHERE ${perRecord?'id':'token'}=?`).run(count+1,perRecord?record.id:ctx.token);
        if(mutated('reask-extends-expiry')) {
          this.db.prepare('UPDATE pending SET expires=expires+1 WHERE id=?').run(record.id);
          if(ctx)this.db.prepare('UPDATE contexts SET expires=expires+1 WHERE token=?').run(ctx.token);
        }
      }
      this.db.exec('COMMIT');return send;
    } catch(e) { this.db.exec('ROLLBACK');throw e; }
  }
  // S53/S58/S70: whether this signed-in person may see the request a token stands for.
  // The answer comes from the stored request and the permission model alone, never from
  // current record values or the record's existence (S53). An unknown token
  // and a person who may not see the request are one case for every page (S53, S58).
  visible(token,person) {
    const r=this.get(token);
    let display=r?.display;
    if (!r) {
      const ctx=this.contextOf(token); if (!ctx) return false;
      const base=this.db.prepare('SELECT json FROM pending WHERE context=? ORDER BY rowid DESC LIMIT 1').get(token); if (!base) return false;
      display=this.stored(base.json); if (!display) return false;
      if (mutated('context-page-without-permission')) return true;
    } else if (mutated('page-view-without-permission')) return true;
    if (mutated('page-outcome-without-permission')) return true;
    return authorize(this.core.sor,person,{change:display.change,records:display.records},'view').allowed;
  }
  // A context that has passed its expiry leaves the live index, so a later request for
  // the same request key may open a new context (S27/S70); a consumed context stays.
  expireContext(ctx) { if (ctx && ctx.expires<=this.core.now() && !['consumed','expired'].includes(ctx.status)) this.db.prepare("UPDATE contexts SET status='expired' WHERE token=?").run(ctx.token); }
  // S67/S68(2) (cold read, finding 3): the context of a request key is its live one.
  // A key can have had earlier contexts that expired; they are history and are never
  // the answer. Every lapsed context of the key leaves the live index first, then the
  // one live context (open, denied or cancelled; the partial unique index allows one)
  // is returned, or else a consumed one, which blocks a new context for the key while
  // its record is kept (S69(1)). Called inside the caller's atomic step.
  contextFor(request_key, housekeeping=true) {
    if (mutated('context-lookup-oldest')) { const ctx=this.db.prepare('SELECT * FROM contexts WHERE request_key=?').get(request_key); if(housekeeping)this.expireContext(ctx); return ctx; }
    if(housekeeping)this.db.prepare("UPDATE contexts SET status='expired' WHERE request_key=? AND expires<=? AND status IN ('open','denied','cancelled')").run(request_key,this.core.now());
    // S67: "No pending or approved record outlives its context." The records of an
    // expired context are closed and kept, and every record of it gives up its change
    // hash (moved aside, as for a superseded record), so that the next context's first
    // record can carry the same hash when record state has not changed. Without this
    // the first request after an expiry collides on the unique hash and is answered
    // approval_unavailable.
    if(housekeeping)this.db.prepare("UPDATE pending SET status=CASE WHEN status IN ('pending','approved') THEN 'expired' ELSE status END, hash=hash||'#'||id WHERE instr(hash,'#')=0 AND context IN (SELECT token FROM contexts WHERE request_key=? AND status='expired')").run(request_key);
    return this.db.prepare("SELECT * FROM contexts WHERE request_key=? AND status<>'expired' ORDER BY (status='consumed'), rowid DESC LIMIT 1").get(request_key);
  }
  // S67 (cold read, finding 8): "an approval is usable until the earlier of its own
  // expiry and the context's expiry". The test is the one step 7 of Section 6 applies. The
  // skew judged is the one in force now unless the approval records a smaller one, so a
  // later skew never revives a lapsed approval (S84, item 3).
  lapsed(claims) {
    if(mutated('approval-stands-ignores-time-bounds'))return this.core.now()>=claims.exp+this.core.expirySkew(claims);
    return !this.core.approvalTimeValid(claims);
  }
  // S27 with step 7 of Section 6: an approval of an operation that is not covered can be used until
  // it fails a time check, which is made within the allowed skew. The end of the pending lifetime
  // is no such check, so it does not end the approval earlier; a covered one ends with its context
  // (S67). The lookup, a sibling's match (stillOpen) and the unit of S35 all judge it so.
  // Off: approval-ends-with-its-record.
  usablePastRecord(row) {
    return row?.status==='approved'&&!row.context&&!mutated('approval-ends-with-its-record')&&!this.lapsed(JSON.parse(row.claims));
  }
  // S67: "When an approved record expires unused inside its context, a non-reader is
  // answered as before the approval and a reader as S63 provides, a new pending record
  // is created in the context on the next request, and the context still counts under
  // S70." The expired approval is closed and kept; its hash is moved aside so that the
  // next pending record can carry it. Called inside the caller's atomic step.
  closeLapsed(token,operation,settings) {
    if (mutated('covered-expired-approval-refused')) return;
    for (const row of this.db.prepare("SELECT id,claims FROM pending WHERE context=? AND status='approved'").all(token)) {
      let claims; try { claims=JSON.parse(row.claims); } catch { continue; }
      // On the request path, a disallowed approval is retired as a settings change.
      if (settings && this.lookupDisallowsApproval(claims,operation,settings)) continue;
      if (claims && this.approvalBinds(claims) && this.lapsed(claims)) this.db.prepare("UPDATE pending SET status='expired', hash=hash||'#'||id WHERE id=?").run(row.id);
    }
  }
  // S92: only the response action supplies client_action. Off: client-action-missing
  // omits it from refusals and audit details.
  clientAction(action) { return mutated('client-action-missing')?{}:{client_action:mutated('legacy-cancel-reports-decline')?(action??'decline'):action}; }
  // S30/S92: a standing approval is an unexpired approval record, not a claim
  // that the requested write will still match record state on a later request.
  approvalStands(row,operation) {
    if (row?.status!=='approved') return false;
    const claims=JSON.parse(row.claims);
    // Off: report a live, bound approval as standing even when its type is disallowed.
    if (!mutated('approval-stands-ignores-approver-type') &&
        !this.core.approverTypeAllowed(this.core.settings(),operation,claims.approver?.type)) return false;
    if (this.lapsed(claims)) return false;
    if (!mutated('approval-stands-ignores-binding')&&!this.approvalBinds(claims))return false;
    if (mutated('approval-stands-follows-display')&&this.db.prepare('SELECT 1 FROM page_displays WHERE record=?').get(row.id))return false;
    return true;
  }
  // Off hooks let a dismissal take the forbidden execution/creation paths.
  cancelPasses(row) {
    return (mutated('cancel-executes-approved') && row?.status==='approved')
      || (mutated('cancel-matches-grant') && this.db.prepare('SELECT 1 FROM server_grants WHERE revoked IS NULL LIMIT 1').get())
      || (mutated('cancel-creates-record') && !row);
  }
  responsePrepared(context,row,request_key) {
    if(!row)return undefined;
    const display=JSON.parse(row.json);
    return {...display,change_hash:row.hash.split('#')[0],covered:true,request_key,contextToken:context.token};
  }
  connectionResponse(req,{covered,context,record,request_key,change_hash,forcedLock,omitLockedAction=false,ignoreRunningLock=false,deferRunningLock=false}) {
    const consumed=!mutated('consumption-cancel-misses-replay')&&this.core.consumedOutcome({covered,request_key,p:{change_hash}});
    if(consumed)throw Object.assign(Error('recorded'),{recorded:consumed});
    const responseAction=req.inputResponses?.approve?.action;
    const action=mutated('client-action-from-arguments')?(req.args?.client_action??responseAction)
      :mutated('client-action-from-meta')?(req.meta?.client_action??responseAction)
      :mutated('client-action-from-content')?(req.inputResponses?.approve?.content?.text??responseAction):responseAction;
    // S30: a decline can cancel an approval even when its type no longer matches.
    // Off: treat a disallowed approval as absent for a decline.
    if(mutated('decline-ignores-disallowed-approver-type') && action==='decline' && ['approved','expired'].includes(record?.status) &&
        !this.core.approverTypeAllowed(this.core.settings(),req.operation,JSON.parse(record.claims??'{}')?.approver?.type)) record=undefined;
    let owner=forcedLock??context??record;
    const now=this.core.now();
    if(responseAction==='cancel'&&!mutated('cancel-voids')&&this.cancelPasses(record))return;
    if(!covered&&responseAction==='decline'&&record?.status==='approved'&&mutated('ignore-decline'))return;
    if(!covered&&responseAction==='decline'&&record?.status==='denied'&&mutated('decline-erases-denial')) {
      this.db.prepare('DELETE FROM pending WHERE id=?').run(record.id);record=undefined;
    }
    if(!covered&&responseAction==='decline'&&!record&&mutated('veto-creates-pending'))return;
    if(!['decline','cancel'].includes(responseAction)&&owner?.status==='cancelled'&&mutated('cancel-not-sticky')&&!covered) {
      this.db.prepare('DELETE FROM pending WHERE id=?').run(record.id);record=undefined;
    }
    owner=forcedLock??context??record;
    const keepsLock=!(covered&&((owner?.status==='denied'&&mutated('covered-denial-not-sticky'))||(owner?.status==='cancelled'&&mutated('covered-cancellation-not-sticky'))));
    const lockEnd=owner?this.lockoutEnd(owner):0,locked=!!forcedLock||(!ignoreRunningLock&&keepsLock&&this.lockRunning(owner));
    if(locked&&deferRunningLock)return;
    const followDisplay=covered&&mutated('covered-cancel-follows-display')&&record&&this.db.prepare('SELECT 1 FROM page_displays WHERE record=?').get(record.id);
    // S30: a decline voids an approval as long as it can be used, also within the skew. Off:
    // decline-misses-approval-within-skew.
    const approval=!covered&&action==='decline'&&!mutated('decline-misses-approval-within-skew')&&this.usablePastRecord(record)?JSON.parse(record.claims):undefined;
    const decision=responseDecision({usableUntil:approval?approval.exp+this.core.expirySkew(approval):0,action,covered,context,record,now,locked,retry:locked?Math.max(0,lockEnd-now):0,
      standing:!covered&&action==='cancel'&&this.approvalStands(record,req.operation),
      prepared:covered&&action==='cancel'?this.responsePrepared(context,record,request_key):undefined,
      cancelVoids:responseAction==='cancel'&&mutated('cancel-voids'),replaceAction:mutated('client-action-replaced'),
      showApproval:covered&&mutated('covered-cancel-shows-approval'),followDisplay,omitLockedAction});
    if(!decision)return;
    if(decision.effect?.replaceAction) {
      if(context)this.db.prepare('UPDATE contexts SET client_action=? WHERE token=?').run(action,context.token);
      else this.db.prepare('UPDATE pending SET client_action=? WHERE id=?').run(action,record.id);
    }
    let retry=decision.retry;
    if(decision.effect?.cancelUntil!==undefined) {
      const end=decision.effect.cancelUntil,until=Math.min(end,now+ServerIssued.LOCKOUT_SECONDS);
      retry=until-now;
      const storedAction=mutated('client-action-not-stored')?null:action;
      const attribution=mutated('veto-recorded-as-person')?{approver_type:'person',approver_id:'test-person'}:{source:'connection'};
      const hash=record.hash.split('#')[0];
      this.db.prepare("UPDATE pending SET status='cancelled', hash=?, expires=?, locked_until=?, client_action=? WHERE id=?").run(hash,end,until,storedAction,record.id);
      // Off: also mark the context's stale or superseded history as cancelled.
      if(context&&responseAction==='decline'&&mutated('decline-cancels-replaced-records'))
        this.db.prepare("UPDATE pending SET status='cancelled' WHERE context=? AND status IN ('stale','superseded')").run(context.token);
      if(context)this.db.prepare("UPDATE contexts SET status='cancelled', locked_until=?, client_action=? WHERE token=?").run(until,storedAction,context.token);
      this.core.audit('decision',{principal:req.principal,operation:req.operation},{change_hash:hash,...(covered?{request_key}:{}),issuer:'server',receipt_id:record.id,...attribution,...this.clientAction(action)},'cancelled');
    }
    const details={...(retry!==undefined?{retry_after:retry}:{}),...(decision.client!==undefined?this.clientAction(decision.client):{}),
      ...(decision.code==='approval_cancelled'?{__approved:decision.stands}:{}),...(record?{__hash:record.hash.split('#')[0]}:{})};
    throw Object.assign(Error(decision.code),{code:decision.code,details,...(decision.prepared?{prepared:decision.prepared}:{})});
  }
  // S30/S68(5)/S70: ordinary locked answers and response decisions share the covered
  // and not-covered decision table above, before any further record-state read.
  coveredPrelude(req, request_key) {
    this.db.exec('BEGIN IMMEDIATE');
    try { this.preludeLocked(req, request_key); this.db.exec('COMMIT'); }
    catch(e) { this.db.exec(e.modeOff||['approval_required','approval_denied','approval_cancelled','approver_not_authorized'].includes(e.code)?'COMMIT':'ROLLBACK'); throw e; }
  }
  // S28(4): a request in flight stops where this atomic step finds that the checked, not
  // atomic mode is no longer enabled. The step commits: it closed the operation's records.
  stopWhereModeOff(operation) {
    if (!mutated('mode-off-ignored-in-flight') && this.core.closeWhereModeOff(operation)) throw this.core.modeOffRefusal();
  }
  preludeLocked(req, request_key) {
    const responseAction=req.inputResponses?.approve?.action;
    let ctx=this.contextFor(request_key,responseAction==='decline'||mutated('cancel-housekeeping-writes'));
    if(!this.core.consumedOutcome({covered:true,request_key})) {
      this.stopWhereModeOff(req.operation);
      // S66: the same where the account no longer allows a type this profile can give.
      const s=this.core.settings();
      if(!mutated('no-type-ignored-in-flight')&&this.core.lacksServerIssuedType(req.operation,s)) {
        this.core.closeWithoutServerIssuedType();
        throw this.core.serverIssuedTypeRefusal();
      }
    }
    if(ctx&&(ctx.expires<=this.core.now()||ctx.status==='consumed'))ctx=null;
    // Off: free a still-counting ended context, or reopen it before preparation.
    if(ctx&&['denied','cancelled'].includes(ctx.status)&&!this.lockRunning(ctx)) {
      if(mutated('covered-lock-end-frees-cap')||(responseAction==='cancel'&&mutated('cancel-closes-ended-lock'))) {
        this.db.prepare("UPDATE contexts SET status='expired' WHERE token=?").run(ctx.token);ctx=null;
      } else if(mutated('covered-prelude-reopens-ended-lock')) {this.reopenEnded(ctx);ctx=this.contextOf(ctx.token);}
    }
    const row=ctx?this.db.prepare("SELECT * FROM pending WHERE context=? ORDER BY (status IN ('pending','approved')) DESC, rowid DESC LIMIT 1").get(ctx.token):undefined;
    // Off: defer only the running lock answer until after the record-state read.
    this.connectionResponse(req,{covered:true,context:ctx,record:row,request_key,deferRunningLock:mutated('covered-lock-answer-after-state-read')});
  }
  // S85, "Binding": "Effect-changing configuration ... gets a version
  // stored with each approval record. A changed version means no approval." Each approval
  // record stores `effect_hash`; a record made under a different value of a setting that
  // changes what the write does or who may approve is not an approval, and the normal
  // approval request follows (S34: "When no grant matches, the request is treated as one
  // with no approved record"; S68(3) for a covered operation). A record from before the
  // binding existed carries none and matches, so an upgrade does not retire it.
  approvalBinds(claims) {
    if (mutated('binding-ignored')) return true;
    const made = claims?.effect_hash;
    return made === undefined || made === this.core.effectHash();
  }
  // Off: keep a disallowed approval eligible for the ordinary lookup checks.
  lookupDisallowsApproval(claims,operation,settings) {
    return !mutated('lookup-ignores-approver-type') &&
      !this.core.approverTypeAllowed(settings,operation,claims?.approver?.type);
  }
  // S85: close an approval of a disallowed type with the settings-change reason.
  supersedeDisallowedApproval(row,operation,settings) {
    if (row?.status!=='approved') return false;
    const claims=JSON.parse(row.claims);
    if (this.core.approverTypeAllowed(settings,operation,claims?.approver?.type)) return false;
    this.supersede(row.id,'settings_changed');
    return true;
  }
  // S28(4), S66: whether a setting now stops every approval of the operation. Where it does,
  // the operation's records are closed, in the caller's atomic step or in one of its own.
  // `modeSwitch` names the mutation switch of the caller's step for the mode. Off:
  // no-type-page-or-decision-ignored leaves S66 to the other steps.
  closeWhereStopped(operation,modeSwitch) {
    const own=!this.db.isTransaction;
    if (own) this.db.exec('BEGIN IMMEDIATE');
    try {
      const modeOff=!mutated(modeSwitch)&&this.core.closeWhereModeOff(operation),types=this.core.settings('types');
      const noType=!mutated('no-type-page-or-decision-ignored')&&!!types&&this.core.lacksServerIssuedType(operation,types);
      if (noType) this.core.closeWithoutServerIssuedType();
      if (own) this.db.exec('COMMIT');
      return modeOff||noType;
    } catch(e) { if (own) this.db.exec('ROLLBACK'); throw e; }
  }
  // S67: the lookup of an approved record in the request key's context, the one
  // open-record rule, supersession and staleness (S68(3)), and grant matching (S34).
  coveredLookup(req,p) {
    this.db.exec('BEGIN IMMEDIATE');
    try { const claims=this.coveredLocked(req,p); this.db.exec('COMMIT'); return claims; }
    catch(e) { this.db.exec(e.modeOff||['approval_required','approval_denied','approval_cancelled','approval_limit_reached','approver_not_authorized'].includes(e.code)?'COMMIT':'ROLLBACK'); throw e; }
  }
  // S67: "The server MUST NOT replace or close a record on the strength
  // of a read of record state that began before the latest of: the creation of that
  // record, its last rendering for a decision (S68(3)), and the recording of its
  // decision; it reads again." A record touched after the read began is not replaced;
  // the caller reads record state again.
  fresherThan(row,p) {
    if (mutated('late-read-replaces-record')) return false;
    return (row.touched??0)>(p.readEpoch??Infinity);
  }
  // S35: these claims are provisional. No grant-only pending record or context
  // exists until charge rechecks the live state in the consumption transaction.
  grantClaims(req,p,grant,ctx,disallowedApproval) {
    // Off: close the disallowed approval before consumption can see a decline.
    if (disallowedApproval && mutated('disallowed-approval-superseded-at-lookup'))
      this.supersede(disallowedApproval.id,'settings_changed');
    const now=this.core.now(),s=this.core.settings(),id=crypto.randomBytes(24).toString('hex');
    if(mutated('grant-charge-stages-pending')) {
      if(p.covered&&!ctx) {
        ctx={token:crypto.randomBytes(24).toString('hex'),request_key:p.request_key,principal:req.principal,created:now,expires:now+s.pendingLifetime,status:'open'};
        this.db.prepare('INSERT INTO contexts(token,request_key,principal,created,expires,status) VALUES(?,?,?,?,?,?)').run(ctx.token,ctx.request_key,ctx.principal,ctx.created,ctx.expires,ctx.status);
        p.contextToken=ctx.token;
      }
      if(!this.db.prepare("SELECT 1 FROM pending WHERE hash=? OR (context=? AND status='pending')").get(p.change_hash,ctx?.token??null))
        this.db.prepare("INSERT INTO pending(id,hash,principal,expires,status,json,context) VALUES(?,?,?,?,'pending',?,?)").run(id,p.change_hash,req.principal,ctx?.expires??now+s.pendingLifetime,JSON.stringify({change:p.change,current:p.current,records:p.records??null,grantMatch:true}),ctx?.token??null);
    }
    return {iss:'server',jti:id,iat:now,exp:Math.min(ctx?.expires??Infinity,now+s.maxLifetime),change_hash:p.change_hash,approver:{type:'grant',id:grant.granted_by},grant:{id:grant.id,shape:grant.shape,max_records:grant.max_records,expires:grant.expires}};
  }
  // S27/S70: pending, denied and cancelled uncovered records each count once;
  // covered records count only through their unexpired, unconsumed context.
  pendingUnits(principal, now, {legacyUncovered=false, replacedId=null}={}) {
    const statuses=mutated('cap-counts-pending-only') ? "status='pending'" : "status IN ('pending','denied','cancelled')";
    const contextStatuses=mutated('covered-cap-counts-consumed') ? "('open','denied','cancelled','consumed')" : "('open','denied','cancelled')";
    const approvedFilter=mutated('covered-cap-ignores-approved')
      ? "AND NOT EXISTS (SELECT 1 FROM pending WHERE context=contexts.token AND status='approved')" : '';
    return this.db.prepare(`SELECT count(*) AS count, min(expires) AS first FROM (
      SELECT expires FROM pending WHERE principal=? AND expires>? AND ${statuses}
        AND (? OR context IS NULL) AND (? IS NULL OR id<>?)
      UNION ALL
      SELECT expires FROM contexts WHERE principal=? AND expires>? AND status IN ${contextStatuses}
        AND NOT ? ${approvedFilter}
    )`).get(principal,now,+legacyUncovered,replacedId,replacedId,principal,now,+legacyUncovered);
  }
  coveredLocked(req,p) {
    const now=this.core.now(), rk=p.request_key;
    const refuse=(code,details)=>{throw Object.assign(Error(code),{code,details});};
    let ctx=this.contextFor(rk,false);
    if (ctx && ctx.expires<=now && ctx.status!=='consumed') ctx=null;
    if (ctx?.status==='consumed' && !mutated('covered-replay-executes')) // the replay in Core.handle normally answers first
      throw Object.assign(Error('recorded'),{recorded:this.core.outcomeByRequestKey(rk)??{outcome:'unknown',at:now,change_hash:p.change_hash}});
    if (ctx?.status==='consumed') ctx=null; // covered-replay-executes: a new context, a new write
    this.stopWhereModeOff(req.operation);
    const s=this.core.settings();
    // S66: also for a request verified before the setting changed. Off: create the record.
    if (this.core.lacksServerIssuedType(req.operation,s) && !mutated('no-type-record-created')) {
      this.core.closeWithoutServerIssuedType();
      throw this.core.serverIssuedTypeRefusal();
    }
    // A decision can have arrived since the prelude, while record state was read.
    if(ctx)this.connectionResponse(req,{covered:true,context:ctx,record:this.db.prepare('SELECT * FROM pending WHERE context=? ORDER BY rowid DESC LIMIT 1').get(ctx.token),request_key:rk});
    if(ctx&&mutated('covered-cap-repeats-count-again')&&this.pendingUnits(req.principal,now).count>=s.pendingCap)ctx=null;
    if (!ctx) {
      // S27/S70: the limit is checked only when admitting another context. Replacing
      // a record inside a live context adds nothing to its count (test 113). A context
      // counts from creation until consumption or expiry, whatever its record state
      // (including approved but unconsumed, test 125).
      const {count,first}=this.pendingUnits(req.principal,now);
      // S34/S35/S27: grant matching precedes the cap. A request that a
      // grant covers creates no approval request: its context is consumed in the same
      // request and never counts ("A context counts toward the limit from its creation
      // until it is consumed", S70), so the cap does not refuse it.
      const grant=this.grants.match(p.change,p.records,req.excludeGrants);
      if(grant&&(count<s.pendingCap||!mutated('cap-before-grant-match')))return this.grantClaims(req,p,grant);
      if (count>=s.pendingCap) {
        if (mutated('cap-refuses-as-required')) refuse('approval_required');
        refuse('approval_limit_reached',{open:count,limit:s.pendingCap,retry_after:Math.max(0,(first??now+s.pendingLifetime)-now)});
      }
      this.contextFor(rk);
      ctx={token:crypto.randomBytes(24).toString('hex'),request_key:rk,principal:req.principal,created:now,expires:now+s.pendingLifetime,status:'open'};
      this.db.prepare('INSERT INTO contexts(token,request_key,principal,created,expires,status) VALUES(?,?,?,?,?,?)').run(ctx.token,ctx.request_key,ctx.principal,ctx.created,ctx.expires,ctx.status);
    }
    p.contextToken=ctx.token;
    // S67 (finding 8): an approval that expired unused is closed before the lookup, so
    // the request is answered as one with no approved record, never approval_expired.
    // Off: answer a matching approval that fails step 7 with approval_expired.
    if(mutated('covered-step-seven-answers-expired')) {
      const row=this.db.prepare("SELECT claims FROM pending WHERE context=? AND hash=? AND status='approved'").get(ctx.token,p.change_hash);
      if(row&&this.lapsed(JSON.parse(row.claims)))refuse('approval_expired');
    }
    this.closeLapsed(ctx.token,req.operation,s);
    // An approved, unconsumed record of the context is matched by its change hash
    // (S68(3)); where the hash differs it is closed as stale and kept.
    let approved=this.db.prepare("SELECT * FROM pending WHERE context=? AND status='approved' AND expires>?").get(ctx.token,now);
    const claims=approved&&JSON.parse(approved.claims);
    const disallowed=approved&&this.lookupDisallowsApproval(claims,req.operation,s);
    const voided=approved&&(disallowed||!this.approvalBinds(claims));
    if (approved && !voided && approved.hash===p.change_hash) return claims;
    // S68(3) replaces an unmatched approval only where no grant matches. Closing
    // it earlier would leave a changed context if consumption later failed.
    const grant=this.grants.match(p.change,p.records,req.excludeGrants);
    if(grant)return this.grantClaims(req,p,grant,ctx,disallowed?approved:undefined);
    if (approved && this.fresherThan(approved,p)) throw Object.assign(Error('read again'),{reread:true});
    if (voided) {this.supersede(approved.id,'settings_changed');approved=null;}
    if (approved && !mutated('no-supersede-on-state-change')) this.db.prepare("UPDATE pending SET status='stale', hash=hash||'#'||id WHERE id=?").run(approved.id);
    // S68(7): a stale record is never matched again, also when record state returns.
    if (mutated('stale-record-matches')) {
      const stale=this.db.prepare("SELECT * FROM pending WHERE context=? AND status='stale' AND expires>?").get(ctx.token,now);
      if (stale && stale.hash.split('#')[0]===p.change_hash) return JSON.parse(stale.claims);
    }
    // The context's one open record. A record on which a grant was made is decided
    // (S70): it is closed with that outcome and kept, and a new record is created. The
    // decision closes it in its own transaction (see decision); this covers a record
    // decided before that was so.
    let open=this.db.prepare("SELECT * FROM pending WHERE context=? AND status='pending'").get(ctx.token);
    if (open && this.db.prepare('SELECT 1 FROM page_decisions WHERE record=?').get(open.id)) {
      this.db.prepare("UPDATE pending SET status='granted', hash=hash||'#'||id WHERE id=?").run(open.id); open=null;
    }
    // S68(3): whenever the computed hash differs from the open record's, the open
    // record is closed as superseded and a new one is created in the same context.
    if (open && open.hash!==p.change_hash && this.fresherThan(open,p)) throw Object.assign(Error('read again'),{reread:true});
    if (open && open.hash!==p.change_hash && !mutated('no-supersede-on-state-change')) { this.supersede(open.id); open=null; }
    if (!open) {
      if(['denied','cancelled'].includes(ctx.status))this.reopenEnded(ctx);
      const id=crypto.randomBytes(24).toString('hex');
      const display={change:p.change,current:p.current,records:p.records??null,covered:true};
      this.db.prepare('INSERT INTO pending(id,hash,principal,expires,status,json,claims,context) VALUES(?,?,?,?,?,?,?,?)').run(id,p.change_hash,req.principal,ctx.expires,'pending',JSON.stringify(display),null,ctx.token);
      this.touch(id);
      this.notify(req.account,id,req.principal,ctx.expires);
    }
    refuse('approval_required');
  }
  // S27: finding no usable approval, the cap and the creation of the pending record are one
  // atomic step: the whole lookup is one transaction, so another request cannot act between
  // them, and one that acted before is found here.
  lookup(req,p) {
    // Off: count toward the cap before, and not inside, the step that creates the record.
    if(mutated('cap-outside-creation-step')) {
      p.earlyUnits=this.pendingUnits(req.principal,this.core.now());
      this.core.sor.hit('before-record-creation',{req,p});
    }
    this.db.exec('BEGIN IMMEDIATE');
    try {const claims=this.lookupLocked(req,p);this.db.exec('COMMIT');return claims;}
    catch(e) {
      this.db.exec(['approval_required','approval_denied','approval_cancelled','approval_limit_reached'].includes(e.code)?'COMMIT':'ROLLBACK');throw e;
    }
  }
  // S30/S31 (item 4): the latest moment a denial or a cancellation locks its change is one
  // hour after the decision, or the record's own expiry where that is sooner. The pending
  // lifetime setting never extends it past one hour.
  static LOCKOUT_SECONDS = 3600;
  lockoutEnd(row) {
    if (mutated('lockout-follows-expiry')||(row?.request_key!==undefined&&mutated('covered-lockout-follows-expiry'))) return row.expires;
    return Math.min(row.expires, row.locked_until ?? row.expires);
  }
  lockRunning(row) { return lockIsRunning(row,row?this.lockoutEnd(row):0,this.core.now()); }
  reopenEnded(ctx) {
    this.db.prepare("UPDATE contexts SET status='open', locked_until=NULL, client_action=NULL WHERE token=?").run(ctx.token);
    this.db.prepare("UPDATE pending SET hash=hash||'#'||id WHERE context=? AND status IN ('denied','cancelled') AND instr(hash,'#')=0").run(ctx.token);
  }
  releaseEndedLock(record) {
    this.db.prepare("UPDATE pending SET hash=hash||'#'||id WHERE id=? AND instr(hash,'#')=0").run(record.id);
  }
  lookupLocked(req,p) {
    const responseAction=req.inputResponses?.approve?.action;
    const now=this.core.now(),s=this.core.settings();
    // Off: count covered rows directly and move an ended lock aside before checking the cap.
    const legacyCap=mutated('cap-uses-legacy-uncovered-lookup');
    let retire, deleteRetired=false;
    let r=this.db.prepare('SELECT * FROM pending WHERE hash=?').get(p.change_hash);
    // A dismissal must leave the store alone; approvalStands checks the type separately.
    const disallowed=responseAction!=='cancel' && responseAction!=='decline' && r?.status==='approved' &&
      this.lookupDisallowsApproval(JSON.parse(r.claims),req.operation,s);
    if (disallowed) {retire=r;r=null;}
    const retained=r?.status==='consumed'&&JSON.parse(r.claims??'{}').grant;
    if(mutated('grant-double-execution')&&r?.status==='consumed'&&JSON.parse(r.claims??'{}').grant){this.db.prepare('DELETE FROM pending WHERE id=?').run(r.id);r=null;}
    const keepExpiredApproval=approvedWindowEnd(r)>now||this.usablePastRecord(r);
    if (r && r.expires<=now&&!retained&&!keepExpiredApproval&&responseAction!=='decline') {
      if(responseAction!=='cancel') {retire=r;deleteRetired=true;}
      r=null;
    }
    if(r)p.approvalInfo={id:r.id,expires:r.expires};
    const createOnVeto=(responseAction==='decline'||(responseAction==='cancel'&&mutated('cancel-voids')))&&!r&&mutated('veto-creates-pending');
    this.connectionResponse(req,{covered:false,record:r,change_hash:p.change_hash});
    if (r && ['denied','cancelled'].includes(r.status) && !this.lockRunning(r)) {
      if (legacyCap) this.releaseEndedLock(r);
      else retire=r;
      r=null;
    }
    const refuse=(code,details)=>{ throw Object.assign(Error(code),{code,details}); };
    // S80/S69(1): a change whose approval was consumed never opens an approval record and
    // never matches a grant again; the repeat is answered with the recorded outcome.
    if (!mutated('replay-bare-approval-used') && !mutated('grant-double-execution')) {
      const prior=this.core.outcomeByHash(p.change_hash);
      if (prior) throw Object.assign(Error('recorded'),{recorded:prior});
    }
    // S85, "Binding": a person's approval made under a different
    // value of a setting that changes what the write does or who may approve is no
    // approval. The record is closed as superseded (kept, S50) and the request is treated as
    // one with no approved record; if a grant matches it still runs under the grant.
    if (r?.status==='approved' && !this.approvalBinds(JSON.parse(r.claims??'{}'))) {
      retire=r;r=null;
    }
    // S27: an approval that fails a time check of step 7 is no approved record. It is closed
    // only where the new pending record replaces it or a grant consumes the change; until
    // then a raised maximum lifetime makes it usable again (S84).
    // Off: lapsed-approval-not-replaced hands it on, to be answered approval_expired.
    const lapsed=r?.status==='approved' && !mutated('lapsed-approval-not-replaced') &&
      !mutated('skip-expiry') && this.lapsed(JSON.parse(r.claims));
    if (lapsed) {retire=r;r=null;}
    // Off: match a replaced approval again when it would pass every check.
    if (mutated('replaced-approval-matches-again') && r?.status==='pending') {
      const old=this.db.prepare("SELECT claims FROM pending WHERE hash LIKE ?||'#%' AND status IN ('expired','superseded') AND claims IS NOT NULL").all(p.change_hash)
        .map(row=>JSON.parse(row.claims)).find(claims=>!this.lapsed(claims)&&this.approvalBinds(claims));
      if (old) return old;
    }
    // Off: reask-on-approved wrongly gates a page approval on the elicitation path.
    if (r?.status==='approved' && r.elicitations>=ELICITATION_BOUND && req.inputResponses?.approve?.action==='accept' && mutated('reask-on-approved')) refuse('approval_required',{});
    if (r?.status==='approved'||r?.status==='consumed') return JSON.parse(r.claims);
    if(mutated('grant-from-connection')&&(req.args?.grant||req.inputResponses?.approve?.content?.grant)) {
      const change=structuredClone(p.change);delete change.arguments.grant;const who={id:'test-person',authenticated:true};
      if(this.grants.offer(change,who))this.grants.create(change,who,2,this.core.now()+100,this.core.now());
    }
    const grant=this.grants.match(p.change,p.records,req.excludeGrants);
    if(grant) {
      // S35/S50: existing records are superseded only with consumption.
      if (mutated('supersede-at-lookup') && r?.status==='pending') {
        mutated('supersede-deletes-record') ? this.db.prepare('DELETE FROM pending WHERE id=?').run(r.id) : this.supersede(r.id);
      }
      return this.grantClaims(req,p,grant,undefined,disallowed?retire:undefined);
    }
    // A grant decision sealed its page without approving the shown change.
    if(r?.status==='pending'&&this.db.prepare('SELECT 1 FROM page_decisions WHERE record=?').get(r.id)){retire=r;deleteRetired=true;r=null;}

    if (mutated('accept-connection-accept') && (req.inputResponses?.approve?.action==='accept' || req.args?.confirmation)) return {iss:'server',jti:crypto.randomUUID(),iat:this.core.now(),exp:this.core.now()+300,change_hash:p.change_hash,approver:{type:'person',id:'connection'}};
    if (!r) {
      const {count,first}=p.earlyUnits??this.pendingUnits(req.principal,now,{
        legacyUncovered:legacyCap,replacedId:deleteRetired?retire.id:null,
      });
      // Off: let another request act between the lookup and the creation of the record.
      if (mutated('record-creation-not-atomic')) {
        this.db.exec('COMMIT');this.core.sor.hit('before-record-creation',{req,p});this.db.exec('BEGIN IMMEDIATE');
      }
      // Off: lapsed-replacement-skips-cap admits the replacement of a lapsed approval at the cap.
      if (count<s.pendingCap || (lapsed&&mutated('lapsed-replacement-skips-cap'))) {
        if (deleteRetired) this.db.prepare('DELETE FROM pending WHERE id=?').run(retire.id);
        // S27: replaced for good. The hash moves aside, so no later request finds it.
        else if (lapsed) this.db.prepare("UPDATE pending SET status='expired', hash=hash||'#'||id WHERE id=?").run(retire.id);
        else if (retire?.status==='approved') this.supersede(retire.id,'settings_changed');
        else if (retire) this.releaseEndedLock(retire);
        const id=crypto.randomBytes(24).toString('hex'); const display={change:p.change,current:p.current,records:p.records ?? null};
        const expiry=now+s.pendingLifetime;
        this.db.prepare("INSERT INTO pending(id,hash,principal,expires,status,json) VALUES(?,?,?,?,'pending',?)").run(id,p.change_hash,req.principal,expiry,JSON.stringify(display));
        this.notify(req.account,id,req.principal,expiry);
      } else {
        // The refusal at the cap changes no approval record, a voided one included (S27; the
        // state table, LIMIT / W0). Off: cap-refusal-closes-disallowed-approval.
        if (disallowed && mutated('cap-refusal-closes-disallowed-approval')) this.supersede(retire.id,'settings_changed');
        if (!mutated('cap-refuses-as-required')) // S27: at the cap say so, never "approval required"
          refuse('approval_limit_reached',{open:count,limit:s.pendingCap,retry_after:Math.max(0,first-now)});
      }
    }
    const pending=this.db.prepare("SELECT id,expires FROM pending WHERE hash=? AND status='pending'").get(p.change_hash);
    if(pending)p.approvalInfo=pending;
    const code=createOnVeto ? 'approval_cancelled' : 'approval_required';
    throw Object.assign(Error(code),{code});
  }
  url(change_hash) { const r=this.db.prepare("SELECT id FROM pending WHERE hash=? AND expires>? AND status IN ('pending','approved')").get(change_hash,this.core.now()); return r ? `${this.baseURL}/approve/${r.id}` : undefined; }
  // S90: the expiry the `approval_required` refusal reports. For a covered operation it is
  // the context's expiry (S68(2)); otherwise it is the pending record's own expiry.
  pendingExpiry(change_hash) { return this.db.prepare("SELECT expires FROM pending WHERE hash=? AND expires>? AND status IN ('pending','approved','denied','cancelled')").get(change_hash,this.core.now())?.expires; }
  contextExpiry(token) { return this.contextOf(token)?.expires; }
  // S27/S81: one logged notification per new pending record, to the approvers the account
  // names, on a channel the agent's credential cannot read, when the pending limit is longer
  // than one hour. A repeat of the same request does not notify again.
  notify(account, record, principal, expires) {
    if (mutated('notification-omitted')) return;
    const s=this.core.settings();
    if (!s.approverNotification || (s.pendingLifetime ?? 0) <= 3600) return;
    const named=[...(s.approvers?.[account] ?? []), ...(s.pageAdministrators?.[account] ?? [])];
    const people=[...new Set(named)];
    for (const person of (people.length ? people : ['account administrator'])) {
      this.db.prepare('INSERT OR IGNORE INTO notifications(record,person,account,at,message) VALUES(?,?,?,?,?)')
        .run(record,person,account,this.core.now(),`An approval request from ${principal} in ${account} is open until ${expires}.`);
    }
  }
  // S50/S68(6): close a record as superseded, keeping it and its page; its hash is
  // moved aside so the change hash can belong to the consuming record.
  supersede(id, reason) {
    this.db.prepare("UPDATE pending SET status='superseded', hash=CASE WHEN instr(hash,'#')=0 THEN hash||'#'||id ELSE hash END, json=CASE WHEN ? IS NULL THEN json ELSE json_set(json,'$.superseded_reason',?) END WHERE id=?").run(reason??null,reason??null,id);
  }
  // S22 with S76: whether this signed-in person may decide the request.
  // S22 is unchanged in every model: the person must hold, in the account, the permission
  // to make the change (a grant applies the same rule at S46). The approver model only
  // decides which people are consulted at all:
  //   named           the people the account names as approvers, and its administrators;
  //                   where the account names none, the model decides, as before.
  //   administrators  only the account's administrators.
  //   permission      the documented permission model (S76) alone.
  // Every branch still asks Core.mayApprove, which applies S22.
  approverAllowed(person, r, purpose) {
    return this.core.mayApprove(person, { account:r.display.change.account, operation:r.display.change.operation, change:r.display.change, records:r.display.records }, purpose);
  }
  decision(id,person,kind,terms,session,act) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const r=this.get(id);
      // S28(4), S66: no record of the operation is approved while the mode is not enabled or
      // the account allows no type this profile can give.
      if(r&&this.closeWhereStopped(r.display.change.operation,'mode-off-decision-recorded')) {this.db.exec('COMMIT');throw Error('expired or consumed');}
      if(!r||r.expires<=this.core.now()||['consumed','superseded'].includes(r.status))throw Error('expired or consumed');
      // S81: "a page records no decision" while no setting can be read: who may approve is one.
      // S22: "The approving person MUST hold, in the account, the permission to make the
      // change themselves." The same decision is made for a grant (S33, S46).
      if(!person?.authenticated||!this.approverAllowed(person,r,kind==='grant'?'grant':'approve'))throw Error('permission_denied');
      // S51: no decision from a person the page may not show the whole change to (S53).
      if(!mutated('page-view-without-permission')&&!mutated('decision-without-view-check')&&!authorize(this.core.sor,person,{change:r.display.change,records:r.display.records},'view').allowed)throw Error('permission_denied');
      // S78: a record whose identifier resolves to another record offers no approval and
      // no grant; the page says so and a decision posted to it records nothing.
      if(!mutated('page-offers-approval-on-merge')&&this.resolutionsOf(r.display.change).length)throw Error('record resolved');
      const shown=this.db.prepare('SELECT at FROM page_displays WHERE record=? AND session=? AND person=?').get(id,session,person.id);
      if(!shown&&!mutated('page-decision-without-display'))throw Error('change must be displayed to this session');
      const fingerprint=hash({person:person.id,kind,terms}),prior=this.db.prepare('SELECT * FROM page_decisions WHERE record=?').get(id);
      if(prior) {
        if(prior.fingerprint!==fingerprint)throw Object.assign(Error('first decision is final'),{standing:this.outcome(id)});
        if(!mutated('decision-replay-creates-second')) {this.db.exec('COMMIT');return JSON.parse(prior.result);}
      }else if(r.status!=='pending')throw Error('expired or decided');
      const result=act(r,shown?.at??this.core.now());
      this.db.prepare('INSERT OR IGNORE INTO page_decisions VALUES(?,?,?)').run(id,fingerprint,JSON.stringify(result));
      // S50: "Recording a decision or a grant is one atomic step in the same domain as
      // S13". S70: "A record on which a grant was made is decided (S50): it is closed with
      // that outcome and kept, and it is not open." S50, S70: this holds in
      // the default mode as well as for a covered operation, so the record is closed here,
      // in the transaction that records the grant, and never lazily on the next request.
      // Its hash is moved aside so the change hash can belong to the record that consumes
      // the grant. Off: grant-decision-leaves-record-open.
      if(kind==='grant'&&!prior&&!mutated('grant-decision-leaves-record-open'))this.db.prepare("UPDATE pending SET status='granted', hash=hash||'#'||id WHERE id=? AND status='pending'").run(id);
      this.touch(id);
      this.db.exec('COMMIT');return result;
    }catch(e){if(this.db.isTransaction)this.db.exec('ROLLBACK');throw e;}
  }
  // S67: "The audit record carries it." The request key of the context a record is in.
  requestKeyOf(r) { const key=r?.context?this.contextOf(r.context)?.request_key:undefined; return key!==undefined&&!mutated('audit-omits-request-key')?{request_key:key}:{}; }
  // S78: the named records that now resolve to a record with another identifier.
  // For a covered copy (finding 1) these are its target, which it names, and its
  // source, which it only refers to: where either resolves to another record the write
  // is not sent (S78), so the page says so and offers no approval.
  resolutionsOf(change) {
    const copy=copySource(change),named=copy?(mutated('copy-follows-merged-source')?[]:[...checked(change),{id:copy.record}]):checked(change);
    return named.filter(e=>typeof e?.id==='string').map(e=>{const found=resolveIdentifier(this.core.sor,change.account,e.id);return found.redirected?{id:e.id,to:found.resolved}:null;}).filter(Boolean);
  }
  decide(id,person,approve,session=person?.id) {
    return this.decision(id,person,approve?'approve':'deny',{},session,(r,displayed_at)=>{
      // S85, "Binding": the approval stores the value of every
      // setting that changes what the write does or who may approve (`effect_hash`). If
      // that changes before consumption the approval no longer matches and the normal
      // approval request follows (see approvalBinds). It is never part of the change hash,
      // so the agent's change object and change hash are unaffected.
      const c={iss:'server',jti:r.id,iat:this.core.now(),exp:r.context&&mutated('covered-approval-outlives-context')?this.core.now()+this.core.settings().maxLifetime:Math.min(r.expires,this.core.now()+this.core.settings().maxLifetime),change_hash:r.hash,approver:{type:'person',id:person.id},effect_hash:this.core.effectHash(),
        // S84: the skew in force when the approval was made. A later, larger skew never
        // revives an approval that had already expired under the smaller one (item 3).
        skew_at:this.core.settings().skew};
      this.db.prepare('UPDATE pending SET status=?,claims=?,locked_until=? WHERE id=?').run(approve?'approved':'denied',JSON.stringify(c),approve?null:Math.min(r.expires,this.core.now()+ServerIssued.LOCKOUT_SECONDS),id);
      // S68(5): a denial marks the whole context; identical requests are answered from
      // it until the lockout ends, whether or not record state changes. S30/S31 with S70
      // (item 12): the lockout is one hour from the decision, or the context's expiry where
      // that is sooner, whatever the pending lifetime is.
      if (!approve && r.context) this.db.prepare("UPDATE contexts SET status='denied', locked_until=? WHERE token=?").run(Math.min(r.expires,this.core.now()+ServerIssued.LOCKOUT_SECONDS),r.context);
      this.core.audit('decision',{principal:person.id,operation:r.display.change.operation},{change_hash:r.hash,...this.requestKeyOf(r),issuer:'server',receipt_id:r.id,displayed_at,decided_at:this.core.now()},approve?'approved':'denied');
      return {approved:!!approve,usable_until:c.exp};
    });
  }
  recordGrant(id,person,max_records,terms,expiry,session,shape) {
    return this.decision(id,person,'grant',{max_records,...terms,shape},session,(r,displayed_at)=>{const offered=JSON.parse(this.db.prepare('SELECT shapes FROM page_offers WHERE record=? AND session=?').get(id,session)?.shapes??'[]');if(!offered.includes(shape))throw Error('shape not offered on this page');return {...this.grants.create(r.display.change,person,max_records,expiry(),displayed_at,shape,r.display.records,this.requestKeyOf(r)),change_hash:r.hash};});
  }
  createGrant(id,person,max_records,expires,session=person?.id,shape='any_record') {return this.recordGrant(id,person,max_records,{expires},()=>expires,session,shape);}
  createGrantMinutes(id,person,max_records,minutes,session,shape) {
    const seconds=Math.round(minutes*60);if(!Number.isFinite(minutes)||minutes<=0||!Number.isSafeInteger(seconds)||seconds<1)throw Error('invalid duration');
    return this.recordGrant(id,person,max_records,{seconds},()=>this.core.now()+seconds,session,shape);
  }
  // S13, S35: "A consumed record may be discarded after the period S13
  // requires ... Should a longer minimum apply to operations a grant can approve?" The
  // panel decided yes: a consumed record a grant could approve again is kept for at least
  // the longer of the S13/S35 period (maxLifetime + skew) and the pending lifetime, so an
  // identical retry never matches the grant and writes again while the grant could still
  // apply. The registry's `retention_floor_seconds` can only raise it. A consumed record
  // keeps whatever expiry S35 already gave it, or this floor, whichever is later; the floor
  // is applied to the stored row at consumption (Core.consume), so `expires` alone decides
  // when cleanup may discard it.
  retentionSeconds() {
    const s = this.core.settings();
    return Math.max(Number.isSafeInteger(s.retentionFloor) ? s.retentionFloor : 0, (s.maxLifetime ?? 0) + (s.skew ?? 0), s.pendingLifetime ?? 0);
  }
  cleanup() {
    // A consumed record is kept at least until its stored expiry, which consumption set to
    // the retention floor (S13, S35). A grant-consumed record is kept until its grant
    // expires, as S35 requires, and a consumed context's record until its context ends.
    for(const row of this.db.prepare('SELECT id,status,expires,claims,json,context FROM pending WHERE expires<=?').all(this.core.now())) {
      if(!row.context&&approvedWindowEnd(row)>this.core.now())continue;
      // Outcomes are retained beyond the floor. Keep the request that supplies the
      // sibling notice for as long as its retained outcome, or that of an entry, is
      // unknown (S80/S69(3)).
      if(row.status==='consumed' && !mutated('unknown-notice-follows-pending') && !(mutated('unknown-dropped-without-tag')&&!acceptsChangeTag(JSON.parse(row.json).change.operation)) && this.core.outcomeUnsettled(this.core.outcomeByJti('server',row.id)))continue;
      if(!JSON.parse(row.claims??'{}').grant) this.db.prepare('DELETE FROM pending WHERE id=?').run(row.id);
    }
  }
  // S50: what was decided for a record, and what state that decision is in now.
  // A grant-decided link says whether the shown change has run under the grant, and an
  // approval says when it was used. Use moments come from the consumption audit row
  // (person approvals, keyed by receipt id) and the retained consumed pending row (the
  // shown change's hash and the grant id), so they survive record cleanup.
  outcome(id) {
    // S50: a write that this instance is still carrying out is shown as such, not as one
    // whose outcome is not known. Off: used-page-hides-running-write.
    const now=row=>row&&!mutated('used-page-hides-running-write')&&this.core.isRunning(row)?'in_progress':row?.outcome;
    // S67: a covered link is the context token; its standing outcome is the context's.
    let r=this.get(id);
    if (!r) { const o=this.contextOutcome(id); if (o) return o; }
    const prior=this.db.prepare('SELECT result FROM page_decisions WHERE record=?').get(id);
    if (!r && !prior) return undefined;
    // S28(4), S66: the page of a record is a step that closes the open records of its operation,
    // itself or others, whatever its own state. Off: granted-record-outcome-leaves-open.
    const stopped=!!r?.context && !mutated('record-outcome-leaves-open') && !(prior && mutated('granted-record-outcome-leaves-open')) && this.closeWhereStopped(r.display.change.operation,'mode-off-page-offers-decision');
    if (stopped) r=this.get(id);
    const unread=this.whileUnread(stopped,r,!!r && r.expires<=this.core.now(),'record-outcome-runs-on-defaults');
    if (unread) return unread.outcome;
    if (prior) {try {const g=JSON.parse(prior.result);if (g && typeof g==='object' && g.id && g.made_at!==undefined){const usedAt=this.grantUsedAt(g);return {kind:'grant',at:g.made_at,...(usedAt===undefined?{}:{usedAt,outcome:now(this.core.outcomeByHash(g.change_hash))})};}}catch {}}
    if (!r) return undefined;
    // S68(6)/S70: a record closed at consumption says that the change was already handled
    // under another approval, with its recorded outcome; it is never matched or decided again.
    if (r.status==='superseded') return this.closedOutcome(r);
    // S70: the page of a stale record says that the request changed. Off: stale-page-unknown.
    if (r.status==='stale' && !mutated('stale-page-unknown')) return {kind:'replaced'};
    let c={};try {c=JSON.parse(r.claims??'{}');}catch {}
    if (r.status==='approved' &&
        !this.core.approverTypeAllowed(this.core.settings(),r.display.change.operation,c?.approver?.type)) return {kind:'settings_changed'};
    if (c.grant && ['approved','consumed'].includes(r.status)) {const g=this.grants.get(c.grant.id);return {kind:'grant',at:g?.made_at??c.iat,...(mutated('grant-outcome-stale')?{}:{usedAt:c.iat,outcome:now(this.core.outcomeByJti('server',id))})};}
    if (r.expires<=this.core.now()) return undefined;
    // S85: an approval made under other configuration is not shown as usable either. The same
    // decision posted again still gets its first result (S50), so the outcome names it.
    if (r.status==='approved' && this.shownAsVoided(c)) return {kind:'settings_changed',decided:'approve'};
    // S27/S50: an approval that lapsed unused, replaced or not yet, is not shown as usable.
    // A covered request sent again keeps its link, that of the context (S67).
    if ((!r.context||!mutated('covered-lapsed-record-page-unknown')) && c.approver?.type==='person' && (r.status==='expired'||(r.status==='approved'&&this.lapsed(c)))) return {kind:'lapsed',at:c.iat,until:c.exp,...(r.context?{}:{newLink:true})};
    if (r.status==='approved'||r.status==='consumed') return {kind:'approve',at:c.iat,until:c.exp,used:r.status==='consumed',...(r.status==='consumed'?{usedAt:this.consumedAt(id),outcome:now(this.core.outcomeByJti('server',id))}:{})};
    if (r.status==='denied') return {kind:'deny',at:c.iat};
    if (r.status==='cancelled') return {kind:'cancelled',client_action:r.client_action};
    return undefined;
  }
  // S81: what a page says of a record or a context while no setting can be read. S28(4) gives one
  // answer, for a record this closing closes: "its page says that a setting changed". An
  // expired link says what an unknown one does (S58). Nothing else is said: of a request that was
  // decided before, nothing was closed, and its outcome is refused for an operation that needs
  // the checked, not atomic mode as for any other. Returns undefined where the settings can be
  // read. Off: the caller's `off`; decided-outcome-told-where-mode-off.
  whileUnread(stopped,row,expired,off) {
    if (this.core.settings('page')) return undefined;
    if (stopped && row?.status==='superseded' && JSON.parse(row.json).superseded_reason==='settings_changed') return {outcome:this.closedOutcome(row)};
    if (expired) return {outcome:undefined};
    if (!(stopped && mutated('decided-outcome-told-where-mode-off'))) this.core.requireSettings(off);
    return undefined;
  }
  // Off: voided-approval-shown-as-usable.
  shownAsVoided(claims) { return !mutated('voided-approval-shown-as-usable') && !this.approvalBinds(claims); }
  // Why a record was closed as superseded, and whether a person had decided it before.
  closedOutcome(row) {
    const kind=JSON.parse(row.json).superseded_reason;
    if (!kind) return this.handledOutcome(row.context,row.hash.split('#')[0]);
    return {kind,...(kind==='settings_changed'&&row.claims==null?{undecided:true}:{})};
  }
  // S35/S68(6): the page of a record closed because its change was handled under another
  // approval gives the outcome recorded for that approval. Where none was consumed, the
  // record was replaced because the request changed (S68(3), S70).
  handledOutcome(token,change_hash) {
    const ctx=token?this.contextOf(token):undefined,request_key=ctx?.request_key;
    const row=request_key!==undefined?this.core.outcomeByRequestKey(request_key):this.core.outcomeByHash(change_hash);
    if (!row) return ctx?.status==='consumed'?{kind:'superseded',outcome:'unknown'}:{kind:'replaced'};
    const running=this.core.inFlight.has(request_key!==undefined?'rk:'+request_key:row.iss+':'+row.jti);
    return {kind:'superseded',outcome:running?'in_progress':row.outcome,recordedAt:row.at};
  }
  // When the shown change of a page-made grant ran under that grant, if it did.
  grantUsedAt(g) {
    if (mutated('grant-outcome-stale')||g.change_hash===undefined) return undefined;
    const row=this.db.prepare("SELECT claims FROM pending WHERE hash=? AND status='consumed'").get(g.change_hash);
    if (!row) return undefined;
    try {const c=JSON.parse(row.claims??'{}');if (c.grant?.id===g.id) return c.iat;}catch {}
    return undefined;
  }
  // When a person approval was consumed, from the consumption audit row.
  consumedAt(id) {
    for (const row of this.db.prepare('SELECT json FROM audit ORDER BY seq').all()) {try {const a=JSON.parse(row.json);if (a.record_phase==='consumption'&&a.action_detail?.receipt_id===id) return a.timestamp;}catch {}}
    return undefined;
  }
  page(id,person,session=person?.id) {
    const r=this.get(id);
    // S28(4), S66: displaying a page is a step that can find the setting changed.
    if (r?.context && !mutated('record-page-leaves-open') && this.closeWhereStopped(r.display.change.operation,'mode-off-page-offers-decision')) {
      // "and its page says that a setting changed", as the page of the context does, to a person
      // who may see the request (S53). Off: closed-record-page-says-decided, closed-record-page-shown-to-any.
      const now=this.get(id),sees=mutated('closed-record-page-shown-to-any')||(!!person?.authenticated&&authorize(this.core.sor,person,{change:r.display.change,records:r.display.records},'view').allowed);
      const closed=sees&&now?.status==='superseded'&&now.expires>this.core.now()&&!mutated('closed-record-page-says-decided')?this.closedOutcome(now):undefined;
      if (closed?.kind==='settings_changed') return {contextOutcome:closed};
      throw Error('expired or decided');
    }
    // S67: the approval link of a covered operation is the context token.
    if (!r) return this.contextPage(id,person,session);
    if(r.expires<=this.core.now())throw Error('expired');
    if(r.status!=='pending')throw Error('expired or decided'); // S50: only a pending record is shown as open
    this.core.requireSettings('page-runs-on-defaults'); // S81: a display is recorded, and shows limits
    return {...this.renderRecord(r,person,session),checkedNotAtomic:!mutated('record-page-silent-on-check')&&this.core.checkedNotAtomic(r.display.change.operation),siblings:this.earlierRequests(r.display.change)};
  }
  renderRecord(r,person,session) {
    // S53: "Before rendering a change, the server MUST check that the signed-in person
    // belongs to the account and may read the records and fields shown." The decision is
    // made from the stored change and the permission model, never from current values.
    if(!person?.authenticated||(!mutated('page-view-without-permission')&&!authorize(this.core.sor,person,{change:r.display.change,records:r.display.records},'view').allowed))throw Error('permission_denied');
    this.db.prepare('INSERT OR REPLACE INTO page_displays VALUES(?,?,?,?)').run(r.id,session,person.id,this.core.now());
    this.touch(r.id); // rendered for a decision (S67, S68(3))
    // S78: where the identifier a request names resolves to another record, the page
    // offers no approval or grant. It says which record the identifier now refers to, and
    // that it refers to another record at all, only to a person permitted to read that
    // other record too (S53); any other person is told only that the
    // change can no longer be decided here.
    const resolutions=this.resolutionsOf(r.display.change);
    if(resolutions.length&&!mutated('page-offers-approval-on-merge')) {
      const visible=new Set(resolutions.filter(x=>mutated('page-resolution-shown-to-all')||authorize(this.core.sor,person,{change:r.display.change,records:[x.to]},'view').allowed).map(x=>x.id));
      return {...r.display,resolution:resolutions.map(x=>({id:x.id,...(visible.has(x.id)?{to:x.to}:{}),shown:visible.has(x.id)}))};
    }
    // S64: the page tells the approver that a record the change names is missing, or that
    // a record a create names already exists.
    const a=r.display.change.arguments,create=actionFor(r.display.change.operation,a)==='create';
    // Keyed by record identifier, like `current` in Core.prepare. Off: inherited-name-hides-notice.
    const notices=mutated('inherited-name-hides-notice')?{}:Object.create(null);
    // S70/S64 (finding 1): a covered copy names its target; the page says whether it
    // exists, and whether the source the value is copied from exists.
    const copy=copySource(r.display.change);
    const copyNote=copy?{source:copy.record,target:copy.target,sourceMissing:!resolveIdentifier(this.core.sor,r.display.change.account,copy.record).exists}:undefined;
    for(const e of checked(r.display.change)) {
      if(typeof e?.id!=='string')continue;
      const old=resolveIdentifier(this.core.sor,r.display.change.account,e.id).exists;
      // S64: a create whose identifier is free is missing nothing and exists nowhere; a
      // create whose record exists is told so, and an update whose record is gone is told
      // it is missing.
      if(mutated('page-create-notice-inverted')){if(!old)notices[e.id]=create?'exists':'missing';else if(create)notices[e.id]='exists';}
      else if(create){if(old)notices[e.id]='exists';}
      else if(!old)notices[e.id]='missing';
    }
    const grantOffer=this.grants.offer(r.display.change,person,r.display.records);
    this.db.prepare('INSERT OR REPLACE INTO page_offers VALUES(?,?,?)').run(r.id,session,JSON.stringify(grantOffer?.shapes??[]));
    return {...r.display,notices,grantOffer,...(copyNote?{copy:copyNote}:{})};
  }
  // The grant made from a record of this context, if any (S70: the earlier grant is
  // history the page shows). Its outcome comes from the record's stored decision, so it
  // says whether the shown change has since run under it (S50).
  grantOutcomeOf(token) {
    for (const row of this.db.prepare('SELECT id FROM pending WHERE context=?').all(token)) {
      const prior=this.db.prepare('SELECT result FROM page_decisions WHERE record=?').get(row.id);
      if (!prior) continue;
      let g; try { g=JSON.parse(prior.result); } catch {}
      if (g && typeof g==='object' && g.id && g.made_at!==undefined) return this.outcome(row.id);
    }
    return undefined;
  }
  // What a context's page shows when the context has no open record (S50, S70).
  contextOutcome(token) {
    const ctx=this.contextOf(token);
    if (!ctx) return undefined;
    // S28(4), S66: giving the outcome of a context, decided or not, is a step that closes the
    // operation's open records, as giving that of a record is. Off: context-outcome-leaves-open,
    // decided-context-outcome-leaves-open; decided-context-page-leaves-open removes it here too,
    // since the page of a decided context gives its outcome.
    const last=this.db.prepare('SELECT json FROM pending WHERE context=? ORDER BY rowid DESC LIMIT 1').get(token),held=last&&this.stored(last.json);
    if (last && !held) return undefined; // S58: a request that cannot be read back
    const stopped=(ctx.status==='open'||!(mutated('decided-context-outcome-leaves-open')||mutated('decided-context-page-leaves-open'))) && !mutated('context-outcome-leaves-open') &&
      held && this.closeWhereStopped(held.change.operation,'mode-off-page-offers-decision');
    const latest=this.db.prepare('SELECT status,claims,json,hash,context FROM pending WHERE context=? ORDER BY rowid DESC LIMIT 1').get(token);
    const unread=this.whileUnread(!!stopped,ctx.status==='open'?latest:undefined,ctx.status==='expired','context-outcome-runs-on-defaults');
    if (unread) return unread.outcome;
    // A grant-decided record keeps its S50 outcome page also after the change ran
    // under the grant; "already ran under another approval" is for the rest.
    if (ctx.status==='consumed') {
      // S50: where the approval this context's page recorded is the one that was used, the
      // page says so; "handled under another approval" is for the rest.
      const used=this.db.prepare("SELECT id,claims FROM pending WHERE context=? AND status='consumed'").get(token);
      const own=used&&!JSON.parse(used.claims??'{}').grant?this.outcome(used.id):undefined;
      return own ?? this.grantOutcomeOf(token) ?? this.handledOutcome(token);
    }
    if (ctx.status==='denied') {
      let at; try { at=JSON.parse(this.db.prepare("SELECT claims FROM pending WHERE context=? AND status='denied' ORDER BY rowid DESC LIMIT 1").get(token)?.claims??'{}').iat; } catch {}
      return {kind:'deny',at};
    }
    if (ctx.status==='cancelled') return {kind:'cancelled',client_action:ctx.client_action};
    // An open context can still hold the decision the page recorded: an approved
    // record, or a grant-decided one (S50's repeated-decision rule applies first, S68(4)).
    const approved=this.db.prepare("SELECT claims,json FROM pending WHERE context=? AND status='approved' ORDER BY rowid DESC LIMIT 1").get(token);
    if (approved) {
      let c; try { c=JSON.parse(approved.claims); } catch {}
      if (c) {
        if (!this.core.approverTypeAllowed(this.core.settings(),JSON.parse(approved.json).change.operation,c.approver?.type) || this.shownAsVoided(c)) return {kind:'settings_changed'};
        // S67/S50 (finding 8): an approval that expired unused is not shown as usable.
        if (this.lapsed(c) && !mutated('covered-expired-approval-refused')) return {kind:'lapsed',at:c.iat,until:c.exp};
        return {kind:'approve',at:c.iat,until:c.exp,used:false};
      }
    }
    // S67: the context's latest record is an approval closed as expired unused, and no
    // later request has created the next pending record yet.
    if (latest?.status==='expired') { try { const c=JSON.parse(latest.claims); return {kind:'lapsed',at:c.iat,until:c.exp}; } catch {} }
    // S28(4), S85: the latest record was closed because a setting changed, and no later
    // request has created the next one yet.
    if (latest?.status==='superseded' && !mutated('context-page-forgets-closed-approval')) { const closed=this.closedOutcome(latest); if (closed.kind==='settings_changed') return closed; }
    return this.grantOutcomeOf(token);
  }
  // S67/S68(3): whenever the approval page of a covered operation renders, the server
  // first reads record state and applies supersession and staleness, then renders the
  // resulting stored record (S42).
  contextPage(token,person,session=person?.id) {
    this.db.exec('BEGIN IMMEDIATE');
    try { const d=this.contextPageLocked(token,person,session); this.db.exec('COMMIT'); return d; }
    catch(e) { this.db.exec(e.closed?'COMMIT':'ROLLBACK'); throw e; }
  }
  contextPageLocked(token,person,session) {
    const now=this.core.now();
    const ctx=this.contextOf(token);
    this.expireContext(ctx);
    if (!ctx || ctx.expires<=now) throw Error('expired');
    const base=this.db.prepare('SELECT * FROM pending WHERE context=? ORDER BY rowid DESC LIMIT 1').get(token);
    if (!base) throw Error('expired');
    const baseDisplay=this.stored(base.json);
    if (!baseDisplay) throw Error('expired');
    const permitted=!!person?.authenticated&&authorize(this.core.sor,person,{change:baseDisplay.change,records:baseDisplay.records},'view').allowed;
    // S53/S70/S58: the person's permission is checked before anything the record state
    // decides. A person not permitted to see the request gets the unknown-link wording
    // whether the approval still matches the record or the record has changed since.
    if (!permitted && !mutated('context-page-without-permission')) throw Error('expired');
    // S28(4), S66: a display closes the operation's open records, also where this context is
    // decided. Off: decided-context-page-leaves-open.
    const stopped=(ctx.status==='open'||!mutated('decided-context-page-leaves-open'))&&this.closeWhereStopped(baseDisplay.change.operation,'mode-off-page-offers-decision');
    // Where the outcome is refused (S81), nothing but that closing was done, and it stands: "it is
    // an effect of the setting" (S28(4)). Off: closing-undone-by-refused-page. After any other
    // failure nothing of the page stands, and the next step closes. Off: broken-page-commits.
    const says=()=>{ try { return this.contextOutcome(token); } catch(e) { throw stopped&&(e.code==='approval_unavailable'||mutated('broken-page-commits'))&&!mutated('closing-undone-by-refused-page')?Object.assign(e,{closed:true}):e; } };
    if (ctx.status!=='open') {
      // S70/S58: a valid token whose context has no open record gets the unknown-link
      // wording for a person not permitted to see the request.
      if (!permitted) throw Error('expired');
      const o=says();
      if (!o) throw Error('expired');
      return {contextOutcome:o};
    }
    // S28(4), S66: while the mode is not enabled, or the account allows no type this profile
    // can give, the page creates no record and says that a setting changed.
    if (stopped)
      return {contextOutcome:says()??{kind:'settings_changed',undecided:true}};
    // S70/S50: the context's open record was decided by a grant. It is closed with that
    // outcome and kept; until a later request creates the context's next record, the
    // page shows the recorded outcome, not a decision form and not a new record.
    const decidedOpen=this.db.prepare("SELECT * FROM pending WHERE context=? AND status='pending'").get(token);
    if (decidedOpen && this.db.prepare('SELECT 1 FROM page_decisions WHERE record=?').get(decidedOpen.id)) {
      this.db.prepare("UPDATE pending SET status='granted', hash=hash||'#'||id WHERE id=?").run(decidedOpen.id);
      return {contextOutcome:this.outcome(decidedOpen.id)};
    }
    const change0=baseDisplay.change;
    // The request is rebuilt from its own arguments (S67: "before any value derived from
    // record state is copied in"); a value copied in earlier is read again, and one with
    // no RFC 8785 form is not mistaken for the request's input (S67).
    const p=this.core.prepare({account:change0.account,principal:change0.principal,operation:change0.operation,args:mutated('page-rebuilds-from-copied-value')?change0.arguments:requestArguments(change0)});
    // A settings change takes precedence over lapse or staleness on the page as well.
    let approved=this.db.prepare("SELECT * FROM pending WHERE context=? AND status='approved'").get(token);
    let replaced=this.supersedeDisallowedApproval(approved,change0.operation,this.core.settings());
    // S67 (finding 8): an approval that expired unused is closed, and is not shown as usable.
    this.closeLapsed(token);
    approved=this.db.prepare("SELECT * FROM pending WHERE context=? AND status='approved' AND expires>?").get(token,now);
    if (approved) {
      const claims=JSON.parse(approved.claims);
      const binds=this.approvalBinds(claims);
      if (!binds && !mutated('page-voided-approval-goes-stale')) this.supersede(approved.id,'settings_changed');
      else if (binds && approved.hash===p.change_hash)
        return {contextOutcome:{kind:'approve',at:claims.iat,until:claims.exp,used:false}};
      else this.db.prepare("UPDATE pending SET status='stale', hash=hash||'#'||id WHERE id=?").run(approved.id);
      replaced=true;
    }
    let open=this.db.prepare("SELECT * FROM pending WHERE context=? AND status='pending'").get(token);
    // The read above was made inside this atomic step, so no record it would replace can
    // have been created, rendered or decided after it began (S67).
    if (open && this.db.prepare('SELECT 1 FROM page_decisions WHERE record=?').get(open.id)) {
      this.db.prepare("UPDATE pending SET status='granted', hash=hash||'#'||id WHERE id=?").run(open.id); open=null;
    }
    if (open && open.hash!==p.change_hash && !mutated('no-supersede-on-state-change')) { this.supersede(open.id); open=null; replaced=true; }
    // S67/S70 (findings 8 and 9): the page opens a record only to replace one under
    // S68(3). After an approval expired unused "a new pending record is created in the
    // context on the next request", and after a grant "where a later request is not
    // matched by the grant"; until that request comes the page shows the recorded
    // outcome, offers no decision and opens nothing. A person not permitted to see the
    // request gets the unknown-link wording (S58, S70).
    if (!open && !replaced && !mutated('context-page-opens-record')) {
      const o=permitted?this.contextOutcome(token):undefined;
      if (!o) throw Error('expired');
      return {contextOutcome:o};
    }
    if (!open) {
      const id=crypto.randomBytes(24).toString('hex');
      this.db.prepare('INSERT INTO pending(id,hash,principal,expires,status,json,claims,context) VALUES(?,?,?,?,?,?,?,?)').run(id,p.change_hash,change0.principal,ctx.expires,'pending',JSON.stringify({change:p.change,current:p.current,records:p.records??null,covered:true}),null,token);
      this.notify(p.change.account,id,p.change.principal,ctx.expires);
      open=this.db.prepare('SELECT * FROM pending WHERE id=?').get(id);
    }
    const r={...open,display:JSON.parse(open.json)};
    const d=this.renderRecord(r,person,session);
    // S70: the page tells the approver that an earlier approval was not used because it
    // no longer matched, and shows the current request for a decision.
    const staleNotice=this.db.prepare(`SELECT status FROM pending WHERE context=?
      AND (status='stale' OR (status='superseded' AND json_extract(json,'$.superseded_reason')='settings_changed'))
      ORDER BY rowid DESC LIMIT 1`).get(token)?.status==='stale';
    // S70: the page shows the new pending record for a decision and the earlier grant
    // as history.
    const grantHistory=this.grantOutcomeOf(token);
    // S69(4): the page tells the approver when a request of the same principal in the
    // same account that differs only in the distinguishing argument was denied,
    // cancelled or consumed and the server still holds that record.
    const siblings=this.earlierRequests(r.display.change);
    return {...d,recordId:open.id,contextToken:token,covered:true,checkedNotAtomic:this.core.checkedNotAtomic(r.display.change.operation),staleNotice,grantHistory,siblings};
  }
  // S34: whether a request of the same principal in the same account that differs only in
  // the distinguishing argument is held as denied or cancelled while its lock lasts, or as
  // consumed where its outcome, or that of an entry, is unknown or still in progress. An
  // execution in progress has the outcome unknown from its consumption on (S13). The same where it
  // is held as pending, or as approved and not yet consumed: a person has that change in hand. Off:
  // grant-ignores-pending-sibling, grant-ignores-approved-sibling.
  earlierRequestBars(change) {
    if (!acceptsChangeTag(change.operation)) return false;
    const without=c=>{const a=requestArguments(c);delete a.change_tag;return jcsTotal(a);};
    const mine=without(change),own=jcsTotal(requestArguments(change));
    return this.db.prepare("SELECT * FROM pending WHERE principal=? AND status IN ('pending','approved','denied','cancelled','consumed')").all(change.principal).some(row=>{
      const undecided=['pending','approved'].includes(row.status);
      if (undecided&&!this.stillOpen(row)) return false;
      if (row.status==='pending'?mutated('grant-ignores-pending-sibling'):row.status==='approved'&&mutated('grant-ignores-approved-sibling')) return false;
      const c=JSON.parse(row.json).change;
      if (c.account!==change.account||c.operation!==change.operation||without(c)!==mine||jcsTotal(requestArguments(c))===own) return false;
      if (undecided) return true;
      if (row.status==='consumed') {const recorded=this.core.outcomeByJti('server',row.id);return !recorded||this.core.outcomeUnsettled(recorded);}
      return this.lockRunning(row.context?this.contextOf(row.context):row);
    });
  }
  // Whether the time of a pending or an approved record still runs: a pending one until it
  // expires, an approved one while its approval passes the time checks, and for a covered
  // operation no longer than its context (S27, S67).
  stillOpen(row) {
    const now=this.core.now();
    // Off: open-sibling-judged-by-approval-alone.
    if ((row.status==='pending'||(row.context&&!mutated('open-sibling-judged-by-approval-alone')))&&row.expires<=now) return false;
    return row.status==='pending'||!this.lapsed(JSON.parse(row.claims));
  }
  earlierRequests(change) {
    // Reuse the existing sibling lookup and its Off hook for default pages too.
    if (mutated('covered-earlier-requests-hidden') || (!this.core.settings().preconditions && mutated('default-tag-page-silent'))) return [];
    // S69(4): "a request from the same principal in the same account that differs only in
    // this argument". The comparison is on the request's own arguments (S67: "before any
    // value derived from record state is copied in"), so a copy whose source changed in
    // between is still the same request apart from its change tag, and a copied value
    // that has no RFC 8785 form cannot fail the page (S67).
    const strip=c=>{const a=mutated('sibling-compares-copied-value')?structuredClone(c.arguments):requestArguments(c);delete a.change_tag;return jcsTotal(a);};
    const mine=strip(change),out=[];
    for (const row of this.db.prepare("SELECT id,context,json,claims,status,client_action FROM pending WHERE status IN ('denied','cancelled','consumed')").all()) {
      try {
        const c=JSON.parse(row.json).change;
        if (!c || c.account!==change.account || c.principal!==change.principal || c.operation!==change.operation) continue;
        if (strip(c)!==mine || jcsTotal(requestArguments(c))===jcsTotal(requestArguments(change))) continue;
        let at; try { at=JSON.parse(row.claims??'{}').iat; } catch {}
        const item={status:row.status,at};
        if (row.status==='cancelled') {
          const decision=this.db.prepare(`SELECT json_extract(json,'$.timestamp') AS at FROM audit
            WHERE json_extract(json,'$.record_phase')='decision' AND json_extract(json,'$.outcome')='cancelled'
            AND json_extract(json,'$.action_detail.receipt_id')=? ORDER BY seq DESC LIMIT 1`).get(row.id);
          item.client_action=row.client_action;
          // Off: leave the approval issue time on the cancellation notice.
          if(!mutated('sibling-notice-uses-issue-time'))item.at=decision?.at;
        }
        // S69(3) (cold read, finding 11): "the approval page for a request that differs
        // only in the distinguishing argument MUST say that an earlier write's outcome
        // is not known." A consumed record is reported with the outcome recorded for
        // it, and as not known where none is recorded and the server cannot tell that
        // the execution is still running (S69(5)); it is never presented as a write
        // that ran unless a success is recorded.
        if (row.status==='consumed' && !mutated('covered-sibling-outcome-ignored')) {
          const recorded=this.core.outcomeByJti('server',row.id);
          const key=row.context?this.contextOf(row.context)?.request_key:undefined;
          // The outcome is recorded as unknown from the moment of consumption; while this
          // instance knows the execution is running, the page says so (S69(5)). The outcome
          // of an entry that is not known is told as well (S69(3)).
          item.outcome=this.core.inFlight.has(key!==undefined?'rk:'+key:'server:'+row.id)?'in_progress':this.core.outcomeUnsettled(recorded)?'unknown':recorded?.outcome ?? 'unknown';
          if (recorded?.at!==undefined) item.at=recorded.at;
        }
        out.push(item);
      } catch {}
    }
    return out;
  }
  // S68(4)/S50/S70 (cold read, finding 9): the decision that stands against a decision
  // posted to a context's page is the one recorded for the record the form names, not
  // one recorded for an earlier record of the context. A grant made from an earlier
  // record is history (S70) and does not stop a decision on the context's new pending
  // record. A context that is denied, cancelled or consumed answers as a whole.
  decidedRecord(token,recordId) {
    const named=recordId?this.db.prepare('SELECT * FROM pending WHERE id=? AND context=?').get(recordId,token):undefined;
    if (!named || !this.db.prepare('SELECT 1 FROM page_decisions WHERE record=?').get(named.id)) return undefined;
    if (named.status==='pending' || named.status==='granted') return named; // a grant was made on it
    if (named.status!=='approved') return undefined; // stale, expired or superseded: the request changed (S70)
    // S28(4), S66: where a setting stops the operation, that closes the approval before any setting
    // is asked whether it lapsed; the decision, or the outcome of the record, then says so.
    // Off: approval-lapses-before-closing.
    if (!mutated('approval-lapses-before-closing') && this.closeWhereStopped(JSON.parse(named.json).change.operation,'mode-off-decision-recorded')) return named;
    let claims; try { claims=JSON.parse(named.claims); } catch { return undefined; }
    return claims && !(this.lapsed(claims) && !mutated('covered-expired-approval-refused')) ? named : undefined;
  }
  standingFor(token,recordId) {
    const ctx=this.contextOf(token);
    if (!ctx) return undefined;
    if (ctx.status!=='open' || mutated('context-standing-from-earlier-grant')) return this.contextOutcome(token);
    const named=this.decidedRecord(token,recordId);
    return named ? this.outcome(named.id) : undefined;
  }
  // S68(4): a decision posted from an approval page names the record the page
  // displayed. If the named record is no longer the context's open record the decision
  // is refused, nothing is recorded, and the current request is shown.
  decideNamed(token,recordId,person,act) {
    const ctx=this.contextOf(token);
    if (!ctx) throw Error('expired');
    // S28(4), S66: a decision is a step that closes the operation's records, whatever it is then
    // answered. Off: named-decision-leaves-open; approval-lapses-before-closing removes it here too.
    const last=this.db.prepare('SELECT json FROM pending WHERE context=? ORDER BY rowid DESC LIMIT 1').get(token),held=last&&this.stored(last.json);
    if (last && !held) throw Error('expired'); // S58: a request that cannot be read back
    const stopped=held && !mutated('named-decision-leaves-open') && !mutated('approval-lapses-before-closing') && this.closeWhereStopped(held.change.operation,'mode-off-decision-recorded');
    // S50: a denial, or a grant that was used since, posted again returns its first result; the
    // context is closed by then. Off: closed-context-refuses-repeat.
    const repeated=recordId&&!mutated('closed-context-refuses-repeat')?this.db.prepare("SELECT status FROM pending WHERE id=? AND context=? AND id IN (SELECT record FROM page_decisions)").get(recordId,token):undefined;
    if ((ctx.status==='denied'&&repeated?.status==='denied')||(ctx.status==='consumed'&&repeated?.status==='granted')) return act(recordId);
    if (ctx.status==='consumed') throw Error('expired or consumed');
    if (['denied','cancelled'].includes(ctx.status)) throw Error('expired or decided');
    if (stopped) throw Error('expired or consumed');
    // S68(4) (finding 9): "S50's rule for a repeated decision applies first." A record
    // of this context that carries a recorded decision takes the posted decision under
    // S50 (the same decision returns the first result, another one is refused), also
    // where the context has since been given a new pending record.
    if (!mutated('context-standing-from-earlier-grant') && this.decidedRecord(token,recordId)) return act(recordId);
    const open=this.db.prepare("SELECT id FROM pending WHERE context=? AND status='pending'").get(token);
    const latest=open?undefined:this.db.prepare("SELECT id,status,claims FROM pending WHERE context=? AND status IN ('approved','granted') ORDER BY rowid DESC LIMIT 1").get(token);
    // S67 (finding 8): an approval that expired unused takes no decision; the page
    // shows what the context holds now.
    let claims; if (latest?.status==='approved' && !mutated('covered-expired-approval-refused')) try { claims=JSON.parse(latest.claims); } catch {}
    if (claims && this.lapsed(claims)) throw Error('request changed');
    const current=open?.id ?? latest?.id;
    if (!current || current!==recordId) throw Error('request changed');
    return act(recordId);
  }
}
