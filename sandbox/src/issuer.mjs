import crypto from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { hash, jcs, object } from './json.mjs';
import { sign } from './receipt.mjs';
import { ISSUER, mutated } from './core.mjs';
import { authorize } from './authorize.mjs';
import { actionFor, recordCount, writes } from './fields.mjs';
// S47: the arguments that choose the kind of write are selectors, as in ServerGrants.classify().
// The kind is the one the server's own write has (actionFor), never one the request only states.
const selectorsOf = change => ({ ...(change.arguments.objectType === undefined ? {} : { objectType:change.arguments.objectType }), action:actionFor(change.operation, change.arguments) });
// The terms that displayGrant() showed with a kind of write, by the display object it returned. A
// mark on the object could be copied or written by hand; an entry here cannot.
const SHOWN = new WeakMap();
export class Issuer {
  constructor(core) {
    this.core = core; this.db = core.db;
    this.db.exec(`CREATE TABLE IF NOT EXISTS decisions(issuer TEXT, receipt_id TEXT PRIMARY KEY, json TEXT);
      CREATE TABLE IF NOT EXISTS issuer_grants(id TEXT PRIMARY KEY, json TEXT, charged INTEGER);
      CREATE TABLE IF NOT EXISTS policies(id TEXT PRIMARY KEY, json TEXT);`);
    this.policyFunctions = new Map();
  }
  display(change, {current,records} = {}) {
    // I5/Section 5: this issuer implements only change objects of version 2.
    if (change.v !== 2 && !mutated('issuer-accepts-v1')) throw Error('unsupported change object version');
    jcs(change);
    this.#requireSettings();
    // S66: a covered operation (preconditions or resolved) cannot be approved through
    // an organization's issuer; the current and records members are withdrawn and the
    // issuer holds no key for the S61 hashes, so it could not check them anyway.
    if (change.preconditions || change.resolved) throw Error('covered operations have no issuer');
    return {change:structuredClone(change),current,records,displayed_at:this.core.now()};
  }
  // S22: "The approving person MUST hold, in the account, the permission to make the
  // change themselves." S53 for what the issuer shows that person. The sandbox's issuer
  // answers from the same permission model as the server, through the same authorize():
  // membership, field write, record write (and a record write scope), and the read of
  // the records and fields displayed, not the operation permission alone.
  authorized(person, change, records) {
    if (mutated('issuer-operation-permission-only')) return person?.authenticated === true && authorize(this.core.sor, { id:person.id }, { account:change.account, operation:change.operation }, 'write').allowed;
    return authorize(this.core.sor, person, { account:change.account, operation:change.operation, change:{ account:change.account, operation:change.operation, arguments:change.arguments ?? {} }, records }, 'issuer').allowed;
  }
  record(receipt_id, data) { this.core.audit('decision',{principal:data.change?.principal ?? data.terms?.principal ?? 'person',operation:data.change?.operation ?? 'grant'},{...data,issuer:ISSUER,receipt_id},data.decision); this.db.prepare('INSERT INTO decisions VALUES(?,?,?)').run(ISSUER,receipt_id,jcs({...data,issuer:ISSUER,receipt_id})); }
  decision(issuer, id) { const r = this.db.prepare('SELECT json FROM decisions WHERE issuer=? AND receipt_id=?').get(issuer,id); return r && JSON.parse(r.json); }
  #mint(change, approver, extras = {}, displayTime = this.core.now()) {
    const c = {iss:ISSUER,aud:change.audience,iat:this.core.now(),exp:this.core.now()+this.core.settings().maxLifetime,jti:crypto.randomUUID(),change_hash:hash(change),approver,...extras};
    this.record(c.jti,{change,approver,displayed_at:displayTime,decided_at:this.core.now(),decision:'approved'});
    return sign(c);
  }
  decide(display, person, approve) {
    if (!this.authorized(person,display.change,display.records)) throw Error('permission_denied');
    // Revalidate old values and selection against the displayed object, never a caller's summary/hash.
    this.display(display.change,display);
    if (approve !== true) { const id=crypto.randomUUID(); this.record(id,{change:display.change,displayed_at:display.displayed_at,decided_at:this.core.now(),decision:'denied',person:person.id}); return {denied:true,receipt_id:id}; }
    return this.#mint(display.change,{type:'person',id:person.id},{},display.displayed_at);
  }
  #deny(data,message) {const receipt_id=crypto.randomUUID();this.record(receipt_id,{...data,decision:'denied',decided_at:this.core.now()});throw Object.assign(Error(message),{receipt_id});}
  request() { return {error:'person_action_required'}; }
  // I3, S47: a grant is made from a change, and its terms record that change's kind of write and
  // object type, so the person sees them with the other terms. They come from the change alone: a
  // kind that the terms bring along is left out. The change is one the terms describe.
  // Off: issuer-grant-kind-from-terms, issuer-grant-from-another-change.
  // Terms or a change that cannot be read are refused as bad terms are.
  // Off: issuer-grant-malformed-terms-accepted, issuer-grant-change-without-arguments.
  displayGrant(terms, change) {
    if (!object(terms) && !mutated('issuer-grant-malformed-terms-accepted')) throw Error('grant terms');
    if (change !== undefined && !object(change?.arguments) && !mutated('issuer-grant-change-without-arguments')) throw Error('grant terms');
    const {selectors:stated,...rest}=structuredClone(terms), selectors=mutated('issuer-grant-kind-from-terms') && stated ? stated : change && selectorsOf(change);
    if (change && (['principal','audience','account'].some(k=>change[k]!==rest[k]) || !rest.operations?.includes(change.operation)) && !mutated('issuer-grant-from-another-change')) throw Error('grant terms');
    const display={terms:{...rest,...(selectors ? {selectors} : {})},displayed_at:this.core.now()};
    if (selectors) SHOWN.set(display,structuredClone(display.terms));
    return display;
  }
  // S81: this issuer runs on the server's settings (the maximum lifetime of a receipt). While
  // none can be read it decides, records, charges and mints nothing. Every decision but that on
  // a grant's terms goes through display(). Off: issuer-runs-on-defaults.
  #requireSettings() { this.core.requireSettings('issuer-runs-on-defaults'); }
  createGrant(display, person, approve) {
    this.#requireSettings();
    const t=display.terms;
    // I3: a kind of write in the terms is the one displayGrant() showed, in the terms it showed.
    // Off: issuer-grant-trusts-stated-selectors.
    if ((Object.hasOwn(t,'selectors') || SHOWN.has(display)) && !isDeepStrictEqual(t,SHOWN.get(display)) && !mutated('issuer-grant-trusts-stated-selectors')) throw Error('grant terms');
    // S33: the maker of a grant holds the permission to change each field of its terms. The
    // fields are put in every argument that one of its operations writes from.
    // Off: maker-checked-for-other-arguments.
    const granted = Object.fromEntries((t.fields ?? []).map(f => [f, null]));
    if (!person?.authenticated || !t.operations.every(operation => authorize(this.core.sor, person, { account:t.account, operation, arguments:{ records:[{ properties:granted }], properties:granted, ...(mutated('maker-checked-for-other-arguments') ? {} : { set:granted }) } }, 'grant').allowed)) throw Error('permission_denied');
    if (approve!==true) this.#deny({terms:t,displayed_at:display.displayed_at},'grant denied');
    if (!t.id || !t.fields?.length || !Number.isSafeInteger(t.max_records) || t.max_records < 1 || t.expires <= this.core.now()) throw Error('grant terms');
    const terms = {...t,granted_by:person.id}; this.db.prepare('INSERT INTO issuer_grants VALUES(?,?,0)').run(t.id,jcs(terms));
    this.record(crypto.randomUUID(),{decision:'grant_created',terms,displayed_at:display.displayed_at,decided_at:this.core.now()}); return terms;
  }
  underGrant(id, change, proof = {}) {
    this.display(change,proof);
    const row=this.db.prepare('SELECT * FROM issuer_grants WHERE id=?').get(id); if (!row) throw Error('unknown grant'); const t=JSON.parse(row.json);
    // Off: issuer-receipt-change-without-arguments.
    if (!object(change.arguments) && !mutated('issuer-receipt-change-without-arguments')) this.#deny({change,grant_id:id,displayed_at:this.core.now()},'grant terms');
    const count=recordCount(change);
    // The fields that are written. Off: issuer-grant-fields-from-another-argument.
    const a=change.arguments, fields=mutated('issuer-grant-fields-from-another-argument') ? Object.keys(a.set ?? a.properties ?? Object.assign({},...(a.records ?? []).map(r=>r.properties)))
      : writes(change).flatMap(e=>Object.keys(e.properties ?? {}));
    // I3, S47: the kind of write and the object type of the grant. A grant that records none, as
    // one made before they were recorded, covers updates only: its fields limit nothing in a delete.
    // Off: issuer-grant-ignores-kind-of-write, issuer-grant-ignores-object-type,
    // issuer-grant-without-kind-covers-any.
    const of=selectorsOf(change), otherKind=t.selectors
      ? (of.action!==t.selectors.action && !mutated('issuer-grant-ignores-kind-of-write')) || (of.objectType!==t.selectors.objectType && !mutated('issuer-grant-ignores-object-type'))
      : of.action!=='update' && !mutated('issuer-grant-without-kind-covers-any');
    if (otherKind || ['principal','audience','account'].some(k=>change[k]!==t[k]) || !t.operations.includes(change.operation) || fields.some(f=>!t.fields.includes(f)) || this.core.now()<t.not_before || this.core.now()>=t.expires || count === undefined || row.charged+count>t.max_records) this.#deny({change,grant_id:id,displayed_at:this.core.now()},'grant terms');
    // S46 at the issuer: a receipt under a grant is issued only for a write its maker is
    // permitted to make at that moment, on those records.
    if (!authorize(this.core.sor, { id:t.granted_by, authenticated:true }, { account:change.account, operation:change.operation, change, records:proof?.records }, 'grant').allowed) this.#deny({change,grant_id:id,displayed_at:this.core.now()},'grant terms');
    this.db.prepare('UPDATE issuer_grants SET charged=charged+? WHERE id=?').run(count,id);
    return this.#mint(change,{type:'grant',id:t.granted_by},{grant:{id,max_records:t.max_records,expires:t.expires}});
  }
  // I4: a registered policy may use registered sources beyond the change object. Each
  // input is recorded in the receipt by reference and by the hash of its value, so
  // changing an input changes the recorded hash and a new model version changes the
  // recorded reference. Signed receipts Section 4: `inputs` is "an array of objects, each
  // with `ref` and `hash`". Off: policy-inputs-keyed-object emits the wrong shape.
  registerPolicy(admin, id, version, evaluate, inputs = {}) {
    if (admin !== this.core.adminCredential) throw Error('permission_denied');
    const store = () => { this.db.prepare('INSERT OR REPLACE INTO policies VALUES(?,?)').run(id,jcs({id,version_hash:hash(version)})); this.policyFunctions.set(id,{evaluate,inputs}); };
    // S81: refused, and recorded, while no setting can be read, as every administrator's action is.
    if (mutated('policy-registered-on-unread-settings')) store(); else this.core.administratorAction('admin:policy',{policy:id},store);
  }
  underPolicy(id, change, proof = {}) {
    this.display(change,proof);
    const p=this.db.prepare('SELECT json FROM policies WHERE id=?').get(id); const entry=this.policyFunctions.get(id);
    if (!p || !entry) throw Error('unknown policy');
    const values=Object.fromEntries(Object.entries(entry.inputs).map(([n,s])=>[n,s.value()]));
    if (!entry.evaluate(structuredClone(change),values)) { const rid=crypto.randomUUID(); this.record(rid,{decision:'denied',policy:id,change,displayed_at:this.core.now(),decided_at:this.core.now()}); throw Error('policy denied'); }
    const inputs=Object.entries(entry.inputs).map(([n,s])=>({ref:s.ref,hash:hash(values[n])}));
    const recordedInputs=inputs.length ? (mutated('policy-inputs-keyed-object')
      ? {inputs:Object.fromEntries(Object.entries(entry.inputs).map(([n,s])=>[n,{ref:s.ref,hash:hash(values[n])}]))}
      : {inputs}) : {};
    const policy={...JSON.parse(p.json),...recordedInputs};
    return this.#mint(change,{type:'policy',id},{policy});
  }
}
