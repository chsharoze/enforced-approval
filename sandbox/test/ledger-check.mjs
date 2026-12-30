// Ledger check: a trial balance for the reference server, run after every test.
//
// The append-only, hash-chained audit record (core.md Section 10) is the journal. The
// mutable rows (used, outcomes, grants, server_grants, pending, contexts) and the system
// of record's own write history (`history`) are the ledger balances. After a test the two
// must agree, and authority must be conserved: every unit of authority that was spent was
// first issued, exactly once. The check does not know what a test intends; it only checks
// that the books balance. It reads the fixture's database through its own read-only
// connection and never writes.
//
// Families (each violation names its family):
//   writes        every write in `history` is paid for by a consumption (S13, S25)
//   single-use    one consumption per approval identifier, one used row, one outcome (S13, S14)
//   issued        every consumption was issued: a person's earlier decision, or a live grant (S18, S19, S50)
//   grant-counter a grant's counter is the sum of what its consumptions charged, within its limit (S18, S35)
//   rows          row state agrees with the journal (S30, S31, S50, S92)
//   contexts      approval contexts keep their structure (S67, S68)
//   cap           the open-request cap of S27/S70, recomputed from creation data and the clock
//   elicitation   the elicitation count of S91 stays within its bound and its refusals
//   locks         a denial or cancellation locks for at most one hour (S30, S31)
//   chain         the audit chain verifies (Section 10)
//
// Run with VA_LEDGER=0 to switch the check off.
import { DatabaseSync } from 'node:sqlite';
import { Core, CREATE, QUERY, settingsView } from '../src/core.mjs';
import { ELICITATION_BOUND, ServerIssued } from '../src/server-issued.mjs';

// One visible table of exemptions: a test that must be exempt from one family, with the
// reason taken from the test's own code. `KNOWN DEFECT` marks a real bookkeeping defect in
// the server that the check found on the unmodified suite.
export const EXEMPTIONS = [
  { test: 53, family: 'grant-counter', reason: 'the test sets server_grants.charged to 4 and 5 by SQL to reach the grant limit' },
  { test: 155, family: 'writes', reason: 'the test changes the record with sor.write directly, outside the server, to model another writer' },
  { test: 221, family: 'rows', reason: "the test calls pending.reask directly and sets pending to 'approved' and contexts to 'consumed' by SQL inside reask" },
  { test: 221, family: 'contexts', reason: "same: contexts set to 'consumed' by SQL with their pending record left open" },
  { test: 221, family: 'elicitation', reason: 'same: pending.reask is called directly, with no request and so no approval_required refusal' },
  { test: 225, family: 'rows', reason: 'the test sets client_action to NULL and drops the column to model a Draft 0.2 database' },
  { test: 229, family: 'writes', reason: 'the test changes the record with sor.write directly between requests, outside the server' },
  { test: 'A lapsed approval does not block a new request', family: 'cap', reason: "the test sets the clock back to before the approval, so by time alone the approved record looks as if it were still pending when the next one is created" },
];

export const ledgerEnabled = () => process.env.VA_LEDGER !== '0';

const HOUR = ServerIssued.LOCKOUT_SECONDS;
const base = h => typeof h === 'string' ? h.split('#')[0] : h;
const short = s => typeof s === 'string' ? s.slice(0, 10) : String(s);
const json = s => { try { return s == null ? undefined : JSON.parse(s); } catch { return undefined; } };
// What a consumption charges a server grant: ServerGrants.classify's count, from the
// change the consuming record stores.
function chargeOf(change) {
  if (!change) return undefined;
  const a = change.arguments ?? {};
  if (change.operation === QUERY) return change.resolved?.count;
  if (change.operation === CREATE) return 1;
  return Array.isArray(a.records) ? a.records.length : undefined;
}

export function ledgerCheck(f, test = {}) {
  const found = [];
  const exempt = family => EXEMPTIONS.some(e => e.family === family && (e.test === test.number || e.test === test.name));
  const v = (family, text) => { if (!exempt(family)) found.push(`[${family}] ${text}`); };
  let db;
  try { db = new DatabaseSync(f.db, { readOnly: true }); } catch { return found; }
  try { check(db, f, v, exempt); }
  catch (e) { found.push(`[check] the ledger check could not read the fixture: ${e.message}`); }
  finally { db.close(); }
  return found;
}

function check(db, f, v, exempt) {
  const has = t => !!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(t);
  if (!has('audit')) return;

  // ---- The journal.
  const audit = [];
  for (const r of db.prepare('SELECT seq,json FROM audit ORDER BY seq').all()) { const a = json(r.json); if (a) { a.seq = r.seq; audit.push(a); } }
  const D = a => a.action_detail ?? {};
  const phase = p => audit.filter(a => a.record_phase === p);
  const consumptions = phase('consumption'), outcomeRecords = phase('outcome'), decisions = phase('decision'), refusals = phase('refusal');
  const rid = (iss, id) => iss + '\u0000' + id;
  const consumedBy = new Map();
  for (const c of consumptions) { const k = rid(D(c).issuer, D(c).receipt_id); consumedBy.set(k, [...(consumedBy.get(k) ?? []), c]); }
  const serverDecisions = (id, outcome) => decisions.filter(d => D(d).receipt_id === id && D(d).issuer === 'server' && (!outcome || d.outcome === outcome));

  // The clock. Tests move it in both directions; the latest moment the books saw is the
  // latest of the fixture's clock and every time the journal or a context recorded.
  let maxTime = f.now();
  for (const a of audit) if (Number.isSafeInteger(a.timestamp)) maxTime = Math.max(maxTime, a.timestamp);

  // Settings in force and the values the cap and lifetime took during the test.
  const settings = has('settings') ? settingsView(json(db.prepare('SELECT json FROM settings WHERE id=1').get()?.json) ?? {}) : {};
  const capValues = new Set([settings.pendingCap]), lifetimeChanged = { value: false };
  for (const a of phase('settings')) {
    const ch = D(a).changed ?? {};
    for (const k of ['pending_cap', 'pendingCap']) if (ch[k]) { if (Number.isSafeInteger(ch[k].old)) capValues.add(ch[k].old); if (Number.isSafeInteger(ch[k].new)) capValues.add(ch[k].new); }
    if (ch.pending_lifetime_seconds || ch.pendingLifetime) lifetimeChanged.value = true;
  }
  const capMax = Math.max(...[...capValues].filter(Number.isSafeInteger)), capMin = Math.min(...[...capValues].filter(Number.isSafeInteger));

  // ---- chain (Section 10): the server's own chain check.
  const chain = Core.prototype.chainCheck.call({ db });
  if (!chain.ok) v('chain', `the audit chain fails its check at seq ${chain.seq}`);

  // ---- The ledger rows.
  const used = has('used') ? db.prepare('SELECT * FROM used').all() : [];
  const outcomeRows = has('outcomes') ? db.prepare('SELECT * FROM outcomes').all().map(r => ({ ...r, extra: json(r.json) ?? {} })) : [];
  const pending = has('pending') ? db.prepare('SELECT rowid AS _row,* FROM pending').all() : [];
  const contexts = has('contexts') ? db.prepare('SELECT rowid AS _row,* FROM contexts').all() : [];
  const serverGrants = has('server_grants') ? db.prepare('SELECT * FROM server_grants').all() : [];
  const signedGrants = has('grants') ? db.prepare('SELECT * FROM grants').all() : [];
  const pendingById = new Map(pending.map(r => [r.id, r]));
  const ctxByToken = new Map(contexts.map(c => [c.token, c]));

  // ---- single-use (S13, S14).
  for (const [k, list] of consumedBy) if (list.length > 1) v('single-use', `approval ${short(k.split('\u0000')[1])} (issuer ${k.split('\u0000')[0]}) has ${list.length} consumption records (seq ${list.map(c => c.seq).join(', ')})`);
  const usedKeys = new Set(used.map(u => rid(u.issuer, u.jti)));
  for (const u of used) if (!consumedBy.has(rid(u.issuer, u.jti))) v('single-use', `used row ${short(u.jti)} (issuer ${u.issuer}) has no consumption record`);
  for (const c of consumptions) {
    const k = rid(D(c).issuer, D(c).receipt_id);
    if (!usedKeys.has(k)) v('single-use', `consumption seq ${c.seq} (approval ${short(D(c).receipt_id)}) has no used row`);
    if (!outcomeRows.some(o => rid(o.issuer, o.jti) === k)) v('single-use', `consumption seq ${c.seq} (approval ${short(D(c).receipt_id)}) has no outcome row (S13: the outcome is recorded, unknown, in the consumption transaction)`);
  }
  for (const o of outcomeRows) if (!usedKeys.has(rid(o.issuer, o.jti))) v('single-use', `outcome row ${short(o.jti)} (${o.outcome}) has no used row`);
  const consumptionById = new Map(consumptions.map(c => [c.record_id, c]));
  const outcomesOf = new Map();
  for (const o of outcomeRecords) {
    const c = consumptionById.get(D(o).authorization_record_id);
    if (!c) { v('single-use', `outcome record seq ${o.seq} names no consumption record`); continue; }
    if (o.seq < c.seq) v('single-use', `outcome record seq ${o.seq} precedes its consumption seq ${c.seq}`);
    outcomesOf.set(c.record_id, [...(outcomesOf.get(c.record_id) ?? []), o]);
  }
  for (const [id, list] of outcomesOf) if (list.length > 1) v('single-use', `consumption ${short(id)} has ${list.length} outcome records (seq ${list.map(o => o.seq).join(', ')})`);
  // The outcome row agrees with the outcome record that the journal holds for it.
  const ROW_OF = { success: 'success', misdirected: 'misdirected', partial: 'partial', conflict: 'conflict', failed_or_unknown: 'execution_failed', unknown: 'unknown' };
  for (const o of outcomeRows) {
    const c = (consumedBy.get(rid(o.issuer, o.jti)) ?? [])[0]; if (!c) continue;
    const rec = (outcomesOf.get(c.record_id) ?? [])[0];
    if (rec && rec.outcome !== 'unknown' && ROW_OF[rec.outcome] !== o.outcome) v('single-use', `outcome row ${short(o.jti)} says ${o.outcome} but its outcome record seq ${rec.seq} says ${rec.outcome}`);
    if (!rec && o.outcome !== 'unknown') v('single-use', `outcome row ${short(o.jti)} says ${o.outcome} but the journal holds no outcome record for consumption seq ${c.seq}`);
  }

  // ---- writes (S13, S25): every write the system of record's history shows was paid for.
  if (has('history')) {
    const writes = db.prepare('SELECT count(*) n FROM history').get().n;
    let known = 0, open = false;
    for (const o of outcomeRows) {
      if (['success', 'misdirected', 'partial'].includes(o.outcome)) { if (Number.isSafeInteger(o.extra.changed)) known += o.extra.changed; else open = true; }
      else if (o.outcome === 'unknown' && o.extra.sent) open = true;
    }
    if (writes && !consumptions.length) v('writes', `the system of record shows ${writes} write(s) and the journal holds no consumption`);
    else if (!open && writes !== known) v('writes', `the system of record shows ${writes} write(s); the recorded outcomes account for ${known}`);
    else if (open && writes < known) v('writes', `the system of record shows ${writes} write(s); the recorded outcomes claim at least ${known}`);
  }

  // ---- issued (S18, S19, S50): each consumption was first issued.
  const grantDecision = id => decisions.find(d => d.outcome === 'granted' && D(d).grant_id === id);
  for (const c of consumptions) {
    const d = D(c);
    if (d.issuer === 'server' && d.approver_type === 'person') {
      const yes = serverDecisions(d.receipt_id, 'approved').filter(x => x.seq < c.seq);
      if (yes.length !== 1) { v('issued', `consumption seq ${c.seq} of approval ${short(d.receipt_id)} has ${yes.length} earlier approve decisions`); continue; }
      const a = yes[0];
      if (a.principal !== d.approver_id) v('issued', `consumption seq ${c.seq} names approver ${d.approver_id} but decision seq ${a.seq} was made by ${a.principal}`);
      if (D(a).source === 'connection' || a.principal === c.principal) v('issued', `decision seq ${a.seq} approving ${short(d.receipt_id)} was not made by a person`);
      if (!(Number.isSafeInteger(D(a).displayed_at) && D(a).displayed_at <= D(a).decided_at)) v('issued', `decision seq ${a.seq} was not displayed before it was decided`);
      if (has('page_displays') && !db.prepare('SELECT 1 FROM page_displays WHERE record=? AND person=?').get(d.receipt_id, a.principal)) v('issued', `decision seq ${a.seq}: no display of ${short(d.receipt_id)} to ${a.principal} is recorded`);
    }
    if (d.approver_type === 'grant' && d.issuer === 'server') {
      const g = serverGrants.find(x => x.id === d.grant_id), made = grantDecision(d.grant_id), terms = D(made ?? {}).terms ?? json(g?.json);
      if (!g || !made) { v('issued', `consumption seq ${c.seq} names grant ${short(d.grant_id)} that ${g ? 'has no grant decision' : 'does not exist'}`); continue; }
      if (made.seq > c.seq) v('issued', `consumption seq ${c.seq} precedes the decision seq ${made.seq} that made grant ${short(d.grant_id)}`);
      const revoked = decisions.find(x => x.outcome === 'revoked' && D(x).grant_id === d.grant_id && x.seq < c.seq);
      if (revoked) v('issued', `consumption seq ${c.seq} under grant ${short(d.grant_id)} follows its revocation seq ${revoked.seq}`);
      if (terms && !(c.timestamp < terms.expires)) v('issued', `consumption seq ${c.seq} at ${c.timestamp} under grant ${short(d.grant_id)} is not before its expiry ${terms.expires}`);
      if (terms && (terms.principal !== c.principal || terms.operation !== c.action_type)) v('issued', `consumption seq ${c.seq} (${c.principal}, ${c.action_type}) is outside grant ${short(d.grant_id)} (${terms.principal}, ${terms.operation})`);
      if (terms && d.grant_shape !== undefined && d.grant_shape !== terms.shape) v('issued', `consumption seq ${c.seq} records shape ${d.grant_shape}; grant ${short(d.grant_id)} has ${terms.shape}`);
      const change = json(pendingById.get(d.receipt_id)?.json)?.change;
      if (terms && change && change.account !== terms.account) v('issued', `consumption seq ${c.seq} is in account ${change.account}, outside grant ${short(d.grant_id)}`);
    }
    if (d.approver_type === 'grant' && d.issuer !== 'server' && !signedGrants.some(g => g.issuer === d.issuer && g.id === d.grant_id)) v('issued', `consumption seq ${c.seq} under signed grant ${d.grant_id} has no grant row`);
  }

  // ---- grant-counter (S18, S35).
  for (const g of serverGrants) {
    const terms = D(grantDecision(g.id) ?? {}).terms ?? json(g.json) ?? {};
    let sum = 0, exact = true;
    for (const c of consumptions) if (D(c).issuer === 'server' && D(c).grant_id === g.id) {
      const n = chargeOf(json(pendingById.get(D(c).receipt_id)?.json)?.change);
      if (Number.isSafeInteger(n)) sum += n; else exact = false;
    }
    if (exact ? g.charged !== sum : g.charged < sum) v('grant-counter', `grant ${short(g.id)} has counter ${g.charged}; its consumptions charged ${sum}`);
    if (Number.isSafeInteger(terms.max_records) && g.charged > terms.max_records) v('grant-counter', `grant ${short(g.id)} has counter ${g.charged} over its limit ${terms.max_records}`);
  }
  for (const g of signedGrants) {
    if (g.charged > g.max_records) v('grant-counter', `signed grant ${g.id} has counter ${g.charged} over its limit ${g.max_records}`);
    if (g.charged > 0 && !consumptions.some(c => D(c).issuer === g.issuer && D(c).grant_id === g.id)) v('grant-counter', `signed grant ${g.id} has counter ${g.charged} and no consumption`);
  }

  // ---- rows (S30, S31, S50, S92): row state against the journal.
  const cancelDecision = d => d.outcome === 'cancelled';
  for (const r of pending) {
    const claims = json(r.claims), id = r.id, rows = consumedBy.get(rid('server', id)) ?? [];
    const yes = serverDecisions(id, 'approved'), no = serverDecisions(id, 'denied'), cancels = decisions.filter(d => cancelDecision(d) && D(d).receipt_id === id);
    if (yes.length + no.length > 1) v('rows', `record ${short(id)} has ${yes.length + no.length} person decisions (seq ${[...yes, ...no].map(d => d.seq).join(', ')}): a first decision is never replaced`);
    if (cancels.length > 1) v('rows', `record ${short(id)} was cancelled ${cancels.length} times`);
    if (no.length && rows.length) v('rows', `record ${short(id)} was denied (seq ${no[0].seq}) and consumed (seq ${rows[0].seq})`);
    if (cancels.length && rows.some(c => c.seq > cancels[0].seq)) v('rows', `record ${short(id)} was consumed after its cancellation seq ${cancels[0].seq}`);
    switch (r.status) {
      case 'approved':
        if (claims?.grant) v('rows', `record ${short(id)} holds an unconsumed grant approval`);
        else if (!yes.length) v('rows', `record ${short(id)} is approved and the journal holds no approve decision for it`);
        break;
      case 'consumed':
        if (!rows.length) v('rows', `record ${short(id)} is consumed and the journal holds no consumption for it`);
        if (claims?.approver?.type === 'person' && !yes.length) v('rows', `record ${short(id)} was consumed under a person approval the journal does not hold`);
        break;
      case 'denied':
        if (!no.length) v('rows', `record ${short(id)} is denied and the journal holds no deny decision for it`);
        break;
      case 'cancelled': {
        const c = cancels[0];
        if (!c) { v('rows', `record ${short(id)} is cancelled and the journal holds no cancellation for it`); break; }
        if (D(c).source !== 'connection' || D(c).approver_id !== undefined || D(c).approver_type !== undefined) v('rows', `cancellation seq ${c.seq} of ${short(id)} does not name the connection as its source, or names an approver`);
        if (r.client_action == null) v('rows', `record ${short(id)} was cancelled from the connection and stores no client action`);
        else if (r.client_action !== D(c).client_action) v('rows', `record ${short(id)} stores client action ${r.client_action}; its cancellation seq ${c.seq} says ${D(c).client_action}`);
        if (r.client_action === 'cancel' || D(c).client_action === 'cancel') v('rows', `record ${short(id)} was cancelled by a dismissal (client action cancel); S30 lets only a decline cancel`);
        break;
      }
      case 'granted':
        if (has('page_decisions')) { const p = json(db.prepare('SELECT result FROM page_decisions WHERE record=?').get(id)?.result); if (!p?.id || !grantDecision(p.id)) v('rows', `record ${short(id)} is closed as granted and the journal holds no grant made on it`); }
        break;
      case 'pending':
        if (yes.length || no.length) v('rows', `record ${short(id)} is still pending after the person decision seq ${(yes[0] ?? no[0]).seq}`);
        if (!json(r.json)?.grantMatch) {
          const asked = r.context
            ? refusals.some(a => D(a).error === 'approval_required' && D(a).request_key === ctxByToken.get(r.context)?.request_key)
            : refusals.some(a => D(a).error === 'approval_required' && D(a).change_hash === base(r.hash));
          if (!asked) v('rows', `record ${short(id)} is pending and no approval_required refusal for it is in the journal`);
        }
        break;
    }
    if (['superseded', 'stale', 'expired'].includes(r.status) && rows.length) v('contexts', `record ${short(id)} is ${r.status} yet consumed (seq ${rows[0].seq})`);
  }
  for (const c of consumptions) if (D(c).issuer === 'server') { const r = pendingById.get(D(c).receipt_id); if (r && r.status !== 'consumed') v('rows', `consumption seq ${c.seq} of ${short(D(c).receipt_id)}: the record is ${r.status}, not consumed`); }
  for (const d of decisions) if (cancelDecision(d) && (D(d).approver_id !== undefined || D(d).approver_type !== undefined || D(d).source !== 'connection')) v('rows', `cancellation seq ${d.seq} names an approver or no connection source`);
  for (const a of refusals) if (D(a).error === 'approval_cancelled') {
    if (D(a).approver_id !== undefined || D(a).approver_type !== undefined) v('rows', `approval_cancelled refusal seq ${a.seq} names approver ${D(a).approver_id}: a cancellation comes from the connection`);
    if (!Object.hasOwn(D(a), 'client_action') || D(a).source !== 'connection') v('rows', `approval_cancelled refusal seq ${a.seq} records no client action from the connection (S92)`);
  }
  const keyed = (outcome, key) => decisions.filter(d => d.outcome === outcome && D(d).request_key === key);
  for (const x of contexts) {
    if (x.status === 'denied' && !keyed('denied', x.request_key).length) v('rows', `context ${short(x.token)} is denied and the journal holds no deny decision for its request key`);
    if (x.status === 'cancelled') {
      const c = keyed('cancelled', x.request_key).at(-1);
      if (!c) v('rows', `context ${short(x.token)} is cancelled and the journal holds no cancellation for its request key`);
      if (Object.hasOwn(x, 'client_action') && x.client_action == null) v('rows', `context ${short(x.token)} was cancelled from the connection and stores no client action`);
      if (x.client_action === 'cancel') v('rows', `context ${short(x.token)} was cancelled by a dismissal (client action cancel); S30 lets only a decline cancel`);
    }
    if (x.status === 'consumed' && !consumptions.some(c => D(c).request_key === x.request_key)) v('rows', `context ${short(x.token)} is consumed and the journal holds no consumption for its request key`);
  }

  // ---- contexts (S67, S68).
  for (const x of contexts) {
    const open = pending.filter(r => r.context === x.token && r.status === 'pending');
    if (open.length > 1) v('contexts', `context ${short(x.token)} has ${open.length} pending records`);
    for (const r of pending.filter(r => r.context === x.token && ['pending', 'approved'].includes(r.status))) {
      if (x.status !== 'open') v('contexts', `record ${short(r.id)} is ${r.status} in context ${short(x.token)}, which is ${x.status}`);
      if (r.expires > x.expires) v('contexts', `record ${short(r.id)} (${r.status}) expires at ${r.expires}, after its context ${short(x.token)} at ${x.expires}`);
    }
  }
  for (const r of pending) if (r.context && !ctxByToken.has(r.context)) v('contexts', `record ${short(r.id)} names context ${short(r.context)}, which does not exist`);
  const perKey = new Map();
  for (const c of consumptions) if (D(c).request_key !== undefined) perKey.set(D(c).request_key, [...(perKey.get(D(c).request_key) ?? []), c]);
  for (const [k, list] of perKey) if (list.length > 1) v('contexts', `request key ${short(k)} was consumed ${list.length} times (seq ${list.map(c => c.seq).join(', ')}); S69(1) allows one`);
  const perHash = new Map();
  for (const c of consumptions) if (D(c).issuer === 'server' && D(c).request_key === undefined) perHash.set(D(c).change_hash, [...(perHash.get(D(c).change_hash) ?? []), c]);
  for (const [h, list] of perHash) if (list.length > 1) v('contexts', `change ${short(h)} was consumed ${list.length} times under server approvals (seq ${list.map(c => c.seq).join(', ')}); S80 allows one`);
  const consumedCtx = new Map();
  for (const x of contexts) if (x.status === 'consumed') consumedCtx.set(x.request_key, (consumedCtx.get(x.request_key) ?? 0) + 1);
  for (const [k, n] of consumedCtx) if (n > 1) v('contexts', `request key ${short(k)} has ${n} consumed contexts`);

  // ---- cap (S27, S70).
  // A context counts from creation until it is consumed or expires. One marked expired
  // before its expiry stopped counting too early.
  for (const x of contexts) if (x.status === 'expired' && x.expires > maxTime) v('cap', `context ${short(x.token)} is expired at ${maxTime} but its expiry is ${x.expires}: it stopped counting toward the cap early`);
  const consumedAt = key => consumptions.find(c => D(c).request_key === key);
  // (a) No context was admitted while its principal's count was already at the cap. The
  // count is a lower bound: only contexts that certainly counted at that moment.
  for (const x of contexts) {
    const exemptGrant = consumptions.some(c => D(c).request_key === x.request_key && D(c).approver_type === 'grant' && c.timestamp === x.created);
    if (exemptGrant) continue;
    const n = contexts.filter(y => y._row < x._row && y.principal === x.principal && y.created <= x.created && y.expires > x.created &&
      (['open', 'denied', 'cancelled'].includes(y.status) || (y.status === 'consumed' && (consumedAt(y.request_key)?.timestamp ?? -Infinity) > x.created))).length;
    if (n >= capMax) v('cap', `context ${short(x.token)} of ${x.principal} was created at ${x.created} while ${n} contexts counted toward the cap of ${capMax}`);
  }
  // (b) The same for records outside a context. A pending record stores no creation time;
  // where the lifetime never changed it is the expiry less the lifetime. A record consumed
  // or made for a grant had its expiry moved, so it is not a subject.
  if (!lifetimeChanged.value && Number.isSafeInteger(settings.pendingLifetime)) {
    const created = r => r.expires - settings.pendingLifetime;
    const subject = r => !r.context && !json(r.json)?.grantMatch && !json(r.claims)?.grant && r.status !== 'consumed';
    const approvedAt = r => serverDecisions(r.id, 'approved')[0]?.timestamp;
    for (const x of pending.filter(subject)) {
      const t = created(x);
      const n = pending.filter(y => subject(y) && y._row < x._row && y.principal === x.principal && created(y) <= t && y.expires > t &&
        (['pending', 'denied', 'cancelled'].includes(y.status) || ((approvedAt(y) ?? -Infinity) > t))).length;
      if (n >= capMax) v('cap', `record ${short(x.id)} of ${x.principal} was created at ${t} while ${n} records counted toward the cap of ${capMax}`);
    }
  }
  // (c) A covered request refused at the cap was refused while the count was at the cap.
  // An upper bound: every context of the principal that existed and had not expired or
  // been consumed before the refusal. Only where the principal has no request outside a
  // context, whose deleted records the books cannot see.
  for (const a of refusals) if (D(a).error === 'approval_limit_reached' && D(a).request_key !== undefined) {
    if (refusals.some(b => b.principal === a.principal && D(b).request_key === undefined && D(b).change_hash !== undefined)) continue;
    const n = contexts.filter(y => y.principal === a.principal && y.created <= a.timestamp && y.expires > a.timestamp && !((consumedAt(y.request_key)?.seq ?? Infinity) < a.seq)).length;
    if (n < capMin) v('cap', `refusal seq ${a.seq} answered approval_limit_reached to ${a.principal} at ${a.timestamp} while at most ${n} contexts counted toward the cap of ${capMin}`);
  }

  // ---- elicitation (S91).
  const askedFor = (key, value) => refusals.filter(a => D(a).error === 'approval_required' && D(a)[key] === value).length;
  for (const r of pending) if (r.elicitations) {
    if (r.elicitations > ELICITATION_BOUND) v('elicitation', `record ${short(r.id)} has ${r.elicitations} elicitations, over the bound ${ELICITATION_BOUND}`);
    const n = askedFor('change_hash', base(r.hash)); if (r.elicitations > n) v('elicitation', `record ${short(r.id)} has ${r.elicitations} elicitations and ${n} approval_required refusals`);
  }
  for (const x of contexts) if (x.elicitations) {
    if (x.elicitations > ELICITATION_BOUND) v('elicitation', `context ${short(x.token)} has ${x.elicitations} elicitations, over the bound ${ELICITATION_BOUND}`);
    const n = askedFor('request_key', x.request_key); if (x.elicitations > n) v('elicitation', `context ${short(x.token)} has ${x.elicitations} elicitations and ${n} approval_required refusals`);
  }

  // ---- locks (S30, S31): at most one hour from the decision, never past the expiry.
  const lockEnd = r => Math.min(r.expires, r.locked_until ?? r.expires);
  // A record in a context is locked by its context (Core.consume, ServerGrants.charge and
  // preludeLocked read the context's lock), so only records outside a context are checked.
  for (const r of pending) if (!r.context && ['denied', 'cancelled'].includes(r.status)) {
    const d = decisions.filter(d => D(d).receipt_id === r.id && d.outcome === r.status).at(-1); if (!d) continue;
    if (lockEnd(r) > d.timestamp + HOUR) v('locks', `record ${short(r.id)} is locked until ${lockEnd(r)}, more than an hour after its ${r.status === 'denied' ? 'denial' : 'cancellation'} at ${d.timestamp}`);
    if (r.locked_until != null && r.locked_until > r.expires) v('locks', `record ${short(r.id)} is locked until ${r.locked_until}, after its expiry ${r.expires}`);
  }
  for (const x of contexts) if (['denied', 'cancelled'].includes(x.status)) {
    const d = keyed(x.status, x.request_key).at(-1); if (!d) continue;
    if (lockEnd(x) > d.timestamp + HOUR) v('locks', `context ${short(x.token)} is locked until ${lockEnd(x)}, more than an hour after its ${x.status === 'denied' ? 'denial' : 'cancellation'} at ${d.timestamp}`);
    if (x.locked_until != null && x.locked_until > x.expires) v('locks', `context ${short(x.token)} is locked until ${x.locked_until}, after its expiry ${x.expires}`);
  }
  // A denial refused after its lock had ended applied a lock the books say was over. The
  // bound is the specified one (one hour after the decision, or the record's or context's
  // expiry), not the stored one.
  for (const a of refusals) if (D(a).error === 'approval_denied') {
    const covered = D(a).request_key !== undefined;
    const prior = decisions.filter(d => d.outcome === 'denied' && d.seq < a.seq && (covered ? D(d).request_key === D(a).request_key : base(D(d).change_hash) === base(D(a).change_hash))).at(-1);
    if (!prior) { v('locks', `approval_denied refusal seq ${a.seq} follows no denial in the journal`); continue; }
    const holder = covered ? contexts.find(x => x.request_key === D(a).request_key && x.created <= prior.timestamp && x.expires > prior.timestamp) : pendingById.get(D(prior).receipt_id);
    const end = Math.min(prior.timestamp + HOUR, holder?.expires ?? Infinity);
    if (a.timestamp >= end) v('locks', `approval_denied refusal seq ${a.seq} at ${a.timestamp} follows a lock that ended at ${end} (denial seq ${prior.seq})`);
  }
}
