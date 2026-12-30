import { formatTime, plural, readableTime, shapeWords, withDuration } from './presentation.mjs';
import { finite } from './server-grants.mjs';
import crypto from 'node:crypto';
import { changeObject, hash, hashTotal, jcs, jcsTotal, object } from './json.mjs';
import { parseReceipt } from './receipt.mjs';
import { approvedWindowEnd } from './connection-response.mjs';
import { OP, QUERY, COPY, HTTP_RECORDS, actionFor, currentAt, recordCount, setByEither, stateHolds, toolOf, writes } from './fields.mjs';
import { authorize, modelKnows, resolveIdentifier } from './authorize.mjs';
import { APPROVAL_FIELDS, INPUT_KINDS, UNSERIALIZABLE, shapeRequest } from './shape.mjs';
import { deploymentRecord, resolveStrict, settingsView, storedValues, assertKnown, effectHash, toStoredKeys, oneName, resolve, OTHER, REGISTRY, SettingsRefusal, retentionFloorFor, recordedValue, recordedAttempt } from './settings.mjs';
export { changeObject, hash } from './json.mjs';
export { OP, QUERY, CREATE, COPY, actionFor } from './fields.mjs';
export { authorize, resolveIdentifier } from './authorize.mjs';
export { shapeRequest } from './shape.mjs';
export { settingsView, deploymentRecord, canonicalRecord, effectRecord, effectHash, configHash } from './settings.mjs';
// Plain-word guidance in server-issued refusals (spec 6.2, S59). Nothing is carried by the
// client and no message names a protocol member. Durations are for people only:
// plain words plus the absolute moment, never a raw second count.
const CONFLICT_CAUSES = {
  exists: 'A record it creates exists already.',
  gone: 'A record it names is gone.',
  changed: 'A record it names changed after the approval.',
};
const MESSAGES = {
  approval_required: () => mutated('message-names-member')
    ? 'This change needs approval. A person approves or denies it on the approval page at approval_url. Nothing needs to be copied or pasted back. After the decision, send the same request again.'
    : "This change needs a person's approval. Open the approval page, review the change, and approve or deny it there. Nothing needs to be copied or pasted back. Then continue here.",
  approval_denied: (d,now) => `A person denied this change on the approval page. It will not run. It cannot be asked for again for ${withDuration(d.retry_after ?? 0,now)}, and no approval prompt will appear before then. Do not ask again unless the person asks.`,
  // S92: the client, not a person, reported a decline or a dismissal. Off:
  // decline-shown-as-denial attributes a decline to a person as a denial.
  approval_cancelled: (d,now) => {
    const lead=d.client_action==='decline'&&mutated('decline-shown-as-denial')?'A person denied this change on the approval page':d.client_action==='cancel'?'The client reported that the request was dismissed':'The client reported a decline';
    if (d.client_action==='cancel') return `${lead}${mutated('veto-message-names-person')?' test-person':''}. This request did not run.${d.__approved?' The approval still stands. The same request sent again is checked against that approval.':''}`;
    return `${lead}${mutated('veto-message-names-person')?' test-person':''}, so the change did not run and its approval was cancelled. ${d.retry_after ? `No approval prompt will appear for this change for ${withDuration(d.retry_after,now)}.` : 'It can be asked for again.'}`;
  },
  approval_limit_reached: (d,now) => `No approval can be requested now: ${d.open} of ${plural(d.limit,'approval request')} are open or were recently declined or denied, and those count until they expire. Nothing is pending for this change. Try again in ${withDuration(d.retry_after,now)}.`,
  approval_expired: () => 'This approval is outside its allowed time window. The change did not run.',
  // S64/S65: after consumption the approval stays used. Neither message names a
  // record-state reason, so it is safe for a principal that may not read (S77).
  // For a covered operation refusal() says which cause it was to a reader only (Section 7).
  conflict: d => 'The approved change was not made because it no longer fits the records now. ' + (d?.causes ?? []).map(cause => CONFLICT_CAUSES[cause]+' ').join('') + 'The approval has been used and will not run again. If the change is still wanted, ask for it again as a new change, which needs a new approval.',
  execution_failed: () => 'The approved change could not be carried out. The approval has been used and will not run again. If the change is still wanted, ask for it again as a new change, which needs a new approval.',
};
// S80: every replayed answer identifies itself as the recorded outcome of an earlier
// attempt, with the time recorded for it, and says that nothing was sent now.
export const recordedSentence = at => `This is the recorded outcome of an earlier attempt, made at ${readableTime(at)}. Nothing was sent now.`;
// S77: an identifier the system of record returns is checked against this documented
// format before it is returned or placed in a message; a non-conforming identifier is
// withheld and the result says so. The format is the one the system of record's own
// identifiers satisfy (its identifier rules: 64 characters or fewer from the URL-safe set).
export const ID_FORMAT = /^[A-Za-z0-9_-]{1,64}$/;
export const acceptsChangeTag = operation => toolOf(operation) !== undefined && !(toolOf(operation) === 'http' && operation !== HTTP_RECORDS && mutated('default-unknown-http-tag-hint-missing'));
export const ISSUER = 'https://approvals.org.example';
// The values the registry defaults to where the sandbox needs a starting store. The
// registry (src/settings.mjs) is the source of truth for the settings it lists; these are
// the rest of the sandbox's configuration and are not in its first release.
export const DEFAULT = { audience: 'https://mcp.crm.example/mcp', maxLifetime: 300, skew: 0, selectionLimit: 100, preconditions: false, approverTypes: ['person','grant','policy'], pendingLifetime: 3600, pendingCap: 10, keyCacheSeconds: 3600, removalSeconds: 3600, grantConfig: {}, pageAdministrators: {}, approvers: {}, approverModel: 'permission', approverNotification: false, retentionFloor: null, readToolDeniedAnswer: 'absent', principal_model: 'dedicated' };
export const mutated = name => process.env.VA_MUTATE === name;
// S61: the configured state key is 256 bits, written as at least 64 hexadecimal digits.
// The key is used as Buffer.from(key,'hex'), so a string that is not hexadecimal decodes
// to an empty key however many bytes it holds; it is refused here, at start and at the
// administrative surface, rather than accepted by counting its bytes.
export function stateKeyProblem(key) {
  if (typeof key !== 'string' || !/^[0-9a-fA-F]+$/.test(key))
    return 'the configured state key must be hexadecimal digits; S61 requires at least 256 bits from a cryptographic random source';
  const bits = key.length * 4;
  if (bits < 256) return `the configured state key has ${bits} bits; S61 requires at least 256 bits from a cryptographic random source`;
  return undefined;
}
// S81: "Where no setting can be read at all, it MUST instead refuse every guarded request".
// Core.settings() is the only way to the settings, and it refuses then. These are all the steps
// that do not end there, each with the sentence that allows it; a step names itself in its call,
// `settings('mode')`. One with `defaults` gets the defaults. Every other one gets `undefined`,
// never a default, and does without settings or gives another refusal. A call that names none of
// them is refused. (That the person who made a grant can still revoke it, S37, is no exception:
// it reads no setting.) `off` is the mutation switch that gives the step the defaults.
export const WHILE_UNREAD = Object.freeze({
  // Whether the mode is off for an operation: it is, because the defaults offer it for none.
  mode: { defaults:true, by:'S28(4): "When the mode stops being enabled, also where that setting, or every setting, cannot be read (S81), every pending and approved record of the operation in the accounts concerned is closed as superseded"' },
  // The request key of a repeat of an operation that needs the mode.
  repeat: { defaults:true, by:'S28: "A repeat of a consumed request key that carries no receipt is still answered as S69 states."' },
  // Which tools a connection lists: the copy operation where `preconditions` was on at start.
  tools: { defaults:true, by:'S81: "it MUST instead refuse every guarded request", which a client can only send for a tool it is shown' },
  // The server starts, so that it refuses each request.
  start: { by:'S81: "The same holds where no setting can be read when the server starts."' },
  // Which of the two refusals a request gets.
  request: { by:'S81: "a request for an operation that needs the checked, not atomic mode as S28(4) states, and every other one with `approval_unavailable`"' },
  // The refusal itself, which then states no setting.
  refusal: { off:'refusal-states-defaults', by:'S15 with S81: the request is refused, and the refusal is recorded (S17)' },
  // The closing of S66 is not made: whether the account allows a type cannot be told.
  types: { by:'S81: "Apart from the closing of S28(4), nothing is then created, consumed or charged"' },
  // What a page says: an expired link what an unknown one does, a closed record why.
  page: { by:'S58: "an expired link gets the same wording"; S28(4): "and its page says that a setting changed"' },
  // The list of standing grants: a person then gets the ones they made. No setting says who made one.
  grants: { by:'S37: "The person who made a grant, and an account administrator, MUST be able to list and revoke grants on the server\'s own pages"' },
  // The administrative surface gives its own refusal (requireSettingsForAdmin).
  administration: { off:'admin-acts-on-unread-settings', by:'S81: "and MUST record the refusal"' },
});
// The members of a JSON Web Key that hold a private or a symmetric key (RFC 7518, RFC 8037).
const PRIVATE_KEY_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];
// Those of them that a list of keys carries, by name, at any depth of a key: the value of a public
// member can hold one too. Off: nested-private-key-member-accepted.
function privateMembersOf(keys) {
  const found = new Set(), todo = [keys], seen = new Set();
  for (const value of todo) {
    if (value === null || typeof value !== 'object' || seen.has(value)) continue;
    seen.add(value);
    if (!Array.isArray(value)) for (const member of PRIVATE_KEY_MEMBERS) if (Object.hasOwn(value, member)) found.add(member);
    if (value === keys || !mutated('nested-private-key-member-accepted')) for (const inner of Object.values(value)) todo.push(inner);
  }
  return [...found];
}
class Refusal extends Error { constructor(code) { super(code); this.code = code; } }
const refuse = code => { throw new Refusal(code); };
const invalidInput = details => Object.assign(new Refusal('invalid_input'), { details });
// S64, S77: the request's outcome from its entries'. `not_sent` is an outcome of an entry,
// never of the request, so a request that wrote nothing is at least `execution_failed`.
// `failure` is the outcome of what went wrong, if anything did: a request with no entries (a
// query that selected nothing) has no other sign of it.
function requestOutcome(entries, failure) {
  if (!entries.length) return failure ?? 'success';
  const any = outcome => entries.some(e => e.outcome === outcome);
  if (entries.every(e => e.outcome === 'success')) return 'success';
  if (any('success') || (any('misdirected') && !entries.every(e => e.outcome === 'misdirected') && mutated('misdirected-with-failure-is-partial'))) return 'partial';
  return ['misdirected', 'unknown', 'conflict'].find(any) ?? 'execution_failed';
}
// The outcome of one entry. A create that names no identifier has an entry without one.
const entryOutcome = (entry, outcome) => ({ ...(entry.id === undefined ? {} : { id:entry.id }), outcome });
// S13 sandbox bound: one full repeat after a failed consumption re-check.
const CONSUMPTION_REPEATS = 1;
export const RECHECK_CONSUMPTION = Symbol('recheck consumption');
// Milestone 1, WP3. Every guarded request goes through Core.handle in this order, and
// no other order exists in the sandbox:
//   shape      shapeRequest: one parse, no state, no hash (S3, S4, S65)
//   authorize  step 1 of Section 6 from the permission model alone (operation,
//              membership, field write, a query under a record scope)
//   identity   the request's arguments before any record state: the request key (S67),
//              which for an operation that is not covered is the change hash itself;
//              `covered` comes from S67's definition
//   replay     the recorded outcome of a consumed approval (S69, S80), before any read
//              of record state, the record-scope check and any grant match
//   scope      the one step 1 check S60(c) lets read record state
//   prepare    the reads of record state, preconditions, the query, the copied value
//   approval   the approved record or a matching grant (grants before the pending cap),
//              or the receipt
//   consume    one transaction, which also writes the outcome as unknown
//   execute    the write, at most once
//   outcome    recordOutcome: compare-and-set from unknown, with its audit record
export class Core {
  // S64: the documented bound of the check before a write, in seconds from its first read.
  static CHECK_BOUND_SECONDS = 5;
  // S28(2): how long a check waits for another write to one of its records, and the time
  // allowed for the answers to all writes of a request. A record is reserved for one request
  // for at most the bound above plus the latter, also where its instance stopped. The latter
  // ends the reservation only. The call to the sandbox's system of record is synchronous, so
  // this server cannot stop waiting for an answer that does not come (README.md, "The check
  // before the write"): a server whose calls can hang needs a deadline on the call itself.
  static CHECK_WAIT_SECONDS = 2;
  static ANSWER_WAIT_SECONDS = 10;
  constructor(sor, { adminCredential, now = () => Math.floor(Date.now()/1000), settings = {} } = {}) {
    if (!adminCredential) throw Error('admin credential required');
    // S23/the registry: an out-of-range or unknown setting is refused at start, so the
    // process does not serve with a configuration it could not validate. A missing value
    // means the registry's default.
    assertKnown(settings);
    settings = oneName(settings);
    resolveStrict({ ...DEFAULT, ...settings });
    if (!mutated('mode-accepted-at-start-where-conditional')) this.#onlyWhereNotConditional(sor, settings);
    this.sor = sor; this.db = sor.db; this.adminCredential = adminCredential; this.now = now; this.unavailable = {}; this.preconditionCache = new Map();
    // The sandbox's fake sign-in is not an identity provider, so it takes a secret. The
    // server generates one at random unless the operator sets VA_SIGNIN_SECRET; the
    // runtime prints it once on the operator's console and no answer ever carries it.
    this.signinSecret = process.env.VA_SIGNIN_SECRET ?? crypto.randomBytes(16).toString('hex');
    // S80/S69(5): the executions this instance knows to be running. The marker is set
    // inside the consumption transaction, before it commits, so no identical request can
    // see a consumed approval of this instance without it. It is lost with the process;
    // after a restart the durable unknown outcome answers (S69(3)).
    this.inFlight = new Set();
    // S81: only a new store gets its settings, from the values given at this start, in one step
    // with their table. A store that once had them, or that holds anything this server records,
    // is no new one: where its row is gone no setting can be read, and the row stays gone.
    // Off: lost-settings-row-replaced, store-with-policy-is-new.
    const TABLE = 'CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY, json TEXT)';
    const table = name => this.db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name);
    const isNew = () => !table('settings') && !['audit','deployments','issuers','pending','outcomes',...(mutated('store-with-policy-is-new')?[]:['policies'])].some(name => table(name) && this.db.prepare(`SELECT 1 FROM ${name} LIMIT 1`).get());
    // S61: "All instances of a server share it": the key is generated in the transaction that
    // stores it, here with the settings of a new store, so that of two servers that start at once
    // the second reads the first one's key. Off: state-key-written-outside-transaction.
    // Only where none was given (`null` is none): any other value is a configured key, which is
    // checked below, not replaced. Off: falsy-state-key-replaced.
    const noKey = key => mutated('falsy-state-key-replaced') ? !key : key === undefined || key === null;
    const withKey = row => row.preconditions && noKey(row.stateKey) ? { ...row, stateKey:crypto.randomBytes(32).toString('hex') } : row;
    const keyOutside = mutated('state-key-written-outside-transaction');
    const fill = () => { const row = { ...DEFAULT, ...settings }; return this.db.prepare('INSERT OR IGNORE INTO settings VALUES(1,?)').run(JSON.stringify(keyOutside ? row : withKey(row))).changes > 0; };
    let created = false;
    if (isNew()) {
      this.db.exec('BEGIN IMMEDIATE');
      try { if (isNew()) { this.db.exec(TABLE); created = fill(); } this.db.exec('COMMIT'); } catch (e) { this.db.exec('ROLLBACK'); throw e; }
    }
    this.db.exec(TABLE);
    if (mutated('lost-settings-row-replaced')) created = fill() || created;
    this.db.exec(`CREATE TABLE IF NOT EXISTS issuers(account TEXT, issuer TEXT, json TEXT, refreshed INTEGER DEFAULT -10000000000, refreshes INTEGER DEFAULT 0, PRIMARY KEY(account,issuer));
      CREATE TABLE IF NOT EXISTS used(issuer TEXT, jti TEXT, expires INTEGER, PRIMARY KEY(issuer,jti));
      CREATE TABLE IF NOT EXISTS grants(account TEXT, issuer TEXT, id TEXT, max_records INTEGER, expires INTEGER, charged INTEGER, PRIMARY KEY(account,issuer,id));
      CREATE TABLE IF NOT EXISTS outcomes(issuer TEXT, jti TEXT, change_hash TEXT, outcome TEXT, at INTEGER, json TEXT, PRIMARY KEY(issuer,jti));
      CREATE INDEX IF NOT EXISTS outcomes_hash ON outcomes(change_hash);
      CREATE TABLE IF NOT EXISTS write_exclusions(account TEXT, record TEXT, holder TEXT, until INTEGER, PRIMARY KEY(account,record));
      CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, json TEXT, hash TEXT);
      CREATE TABLE IF NOT EXISTS deployments(account TEXT PRIMARY KEY, config_hash TEXT);`);
    // Of two servers that start at once the second finds the column that the first one added: it
    // looks again in the transaction that adds it. Off: outcomes-migrated-outside-transaction.
    const addKeyColumn = () => { if (!this.#holds('outcomes','request_key')) this.db.prepare('ALTER TABLE outcomes ADD COLUMN request_key TEXT').run(); };
    if (mutated('outcomes-migrated-outside-transaction')) addKeyColumn();
    else if (!this.#holds('outcomes','request_key')) {
      this.db.exec('BEGIN IMMEDIATE');
      try { addKeyColumn(); this.db.exec('COMMIT'); } catch (e) { this.db.exec('ROLLBACK'); throw e; }
    }
    this.db.exec('CREATE INDEX IF NOT EXISTS outcomes_rk ON outcomes(request_key)');
    // Item 10 (E14): a setting given at start on an existing database must agree with the
    // value the database stores. A differing start value is refused with a clear message,
    // never silently ignored (a start cannot quietly adopt a different configuration). A
    // fresh database creates the row from these values, so there is nothing to disagree
    // with. `preconditions` is checked by the runtime with its own message; the constructor
    // leaves it to the runtime.
    const read = this.#readSettings();
    if (!created && read && !mutated('start-settings-ignored')) this.#refuseStartMismatch(settings);
    // S61: the HMAC key for state_hash and manifest_hash is held only by the server,
    // is never derived from account data, and is shared by every instance through the
    // database. A deployment without one gets a fresh 256-bit random key. A key the
    // deployment configures MUST have at least 256 bits, written as hexadecimal digits
    // (the form Buffer.from(key,'hex') decodes; anything else decodes to an empty key);
    // a shorter or non-hexadecimal key is refused at start, so the server never runs with
    // a weak or empty key (item 1).
    // A server that starts while no setting can be read starts, so that it refuses each request
    // with a recorded refusal (S81), and leaves the row as it is.
    if (!read) this.#preconditions = settings.preconditions;
    if (!read) return;
    const s0 = this.settings();
    this.#preconditions = !!s0.preconditions;
    if (s0.stateKey !== undefined && s0.stateKey !== null && !mutated('short-state-key-accepted')) {
      const problem = stateKeyProblem(s0.stateKey);
      if (problem) throw Error(problem);
    }
    if (s0.preconditions && noKey(s0.stateKey)) {
      // An existing store without a key. Another start can have stored one since the read above.
      const store = row => this.db.prepare('UPDATE settings SET json=? WHERE id=1').run(JSON.stringify(withKey(row)));
      if (keyOutside) store(s0);
      else {
        this.db.exec('BEGIN IMMEDIATE');
        try { if (this.#readSettings()) { const now = this.settings(); if (noKey(now.stateKey)) store(now); } this.db.exec('COMMIT'); } catch (e) { this.db.exec('ROLLBACK'); throw e; }
      }
    }
  }
  // Item 10 (E14): a setting given at start on an existing database must equal the value it
  // stores. The comparison is on resolved values, so the documented name and the storage
  // key are alike. A registry setting that was never stored resolves to its default; a
  // start value equal to that default matches. A differing value stops the server.
  // The documented settings without a registry row are compared as they are stored, whatever
  // the order of their members; `preconditions` is the runtime's check. A state key is a
  // secret, so the message does not show it. Off: start-compares-registry-only.
  #refuseStartMismatch(settings) {
    const stored = this.#storedSettings();
    const before = resolve(stored).values;
    const start = resolve({ ...stored, ...settings }).values;
    for (const e of REGISTRY)
      if (JSON.stringify(before[e.name]) !== JSON.stringify(start[e.name]))
        throw Error(`the database stores ${e.name} = ${JSON.stringify(before[e.name])}, but this start requests ${JSON.stringify(start[e.name])}. Use a new database file, or start with the value the database stores.`);
    if (mutated('start-compares-registry-only')) return;
    for (const name of OTHER.filter(name => name !== 'preconditions' && settings[name] !== undefined && !REGISTRY.some(e => e.key === name))) {
      const was = stored[name] ?? DEFAULT[name];
      if (jcsTotal(was) !== jcsTotal(settings[name]))
        throw Error(name === 'stateKey' ? 'the database stores another stateKey than this start requests. Use a new database file, or start with the key the database stores.'
          : `the database stores ${name} = ${JSON.stringify(was)}, but this start requests ${JSON.stringify(settings[name])}. Use a new database file, or start with the value the database stores.`);
    }
  }
  // S84: raising the skew never revives an approval that expired under the old value. An
  // approval the server issued records the skew in force when it was made (`skew_at`); it
  // is judged against that value where it was smaller, and against the value now in force
  // where it was larger (a tightening applies at once). A receipt from an organization's
  // issuer carries no such value and is judged against the value in force.
  expirySkew(c) {
    const now=this.settings().skew;
    if (mutated('skew-raise-revives')) return now;
    return Number.isSafeInteger(c?.skew_at) ? Math.min(c.skew_at, now) : now;
  }
  approvalTimeValid(c, settings=this.settings()) {
    const now=this.now(), skew=this.expirySkew(c);
    return c.iat<=now+skew && now<c.exp+skew && c.exp-c.iat<=settings.maxLifetime;
  }
  // S61: state_hash and manifest_hash are HMAC-SHA-256 under the server key, over the
  // RFC 8785 form of the objects the text gives, encoded base64url without padding.
  // S65: the state holds values read from the system of record, which need not have an
  // RFC 8785 form; jcsTotal hashes those in its total tagged form rather than letting a
  // record value become invalid_input before approval.
  stateHash(s, change, record, state) {
    const input = { purpose:'enforced-approval/state_hash/2', audience:change.audience, account:change.account, operation:change.operation, record, state };
    if (mutated('state-hash-binds-no-record')) delete input.record;
    if (mutated('record-value-refused')) {
      if (mutated('state-hash-unkeyed')) return hash(input);
      return crypto.createHmac('sha256', Buffer.from(s.stateKey, 'hex')).update(jcs(input)).digest('base64url');
    }
    if (mutated('state-hash-unkeyed')) return hashTotal(input);
    return crypto.createHmac('sha256', Buffer.from(s.stateKey, 'hex')).update(jcsTotal(input)).digest('base64url');
  }
  manifestHash(s, change, records) {
    const input = { purpose:'enforced-approval/manifest_hash/2', audience:change.audience, account:change.account, operation:change.operation, arguments:change.arguments, records:[...records].sort() };
    if (mutated('manifest-hash-binds-no-arguments')) delete input.arguments;
    if (mutated('state-hash-unkeyed')) return hash(input);
    return crypto.createHmac('sha256', Buffer.from(s.stateKey, 'hex')).update(jcs(input)).digest('base64url');
  }
  // The configuration in force. The registry's values are resolved on every read: a
  // missing value is the default and a stored value outside its range is never used, so a
  // change to the store cannot loosen a setting past its ceiling (S23; settings.mjs).
  // Where no setting can be read this refuses, S81, except to a step of WHILE_UNREAD.
  // Off: unreadable-settings-run-as-defaults.
  settings(step) {
    const read = this.#readSettings(), exception = Object.hasOwn(WHILE_UNREAD, step ?? '') ? WHILE_UNREAD[step] : undefined;
    if (!read && !mutated('unreadable-settings-run-as-defaults') && !exception?.defaults && !(exception?.off && mutated(exception.off))) {
      if (!exception) refuse('approval_unavailable');
      return undefined;
    }
    return settingsView(this.#storedSettings(read));
  }
  // For a step that would record, decide or say something before it reads a setting, or without
  // reading one. `off` names the mutation switch of the caller.
  requireSettings(off) { if (!(off && mutated(off))) this.settings(); }
  // The settings a step of a request for this operation acts on. Where they stopped being
  // readable while the request was in flight, it ends as S81 states.
  #settingsOfRequest(operation) {
    const settings = this.settings('request');
    if (!settings && this.closeWhereModeOff(operation)) throw this.modeOffRefusal();
    return settings ?? this.settings();
  }
  // S81, read fail closed: the administrative surface does not write, state or record settings
  // that nobody chose. A change stored over a row that cannot be read would replace every other
  // setting with its default, the approvers' lists and the state key included. The row is put
  // back outside this surface. Off: admin-acts-on-unread-settings.
  requireSettingsForAdmin() {
    const settings = this.settings('administration');
    if (!settings) throw new SettingsRefusal('no setting can be read from the database, so this was refused and nothing was changed; put the stored settings back, for example from a backup');
    return settings;
  }
  // S81: "MUST record the refusal". The audit chain needs no setting.
  #recordingRefusal(operation, attempted, act) {
    try { return act(); } catch (e) {
      // Whatever it is refused with. Off: other-refusal-leaves-records.
      if (e instanceof SettingsRefusal || !mutated('other-refusal-leaves-records')) this.#closeAtRefusal();
      if (e instanceof SettingsRefusal && !mutated('setting-refusal-not-recorded')) { try { this.audit('settings', { principal: 'administrator', operation }, { attempted, error: e.message }, 'refused'); } catch {} }
      throw e;
    }
  }
  // S28(4), S81: the refusal of an administrator's action is a step that finds the mode off as well,
  // where its setting, or every setting, cannot be read. It closes the records of each operation
  // that needs the mode, so that no approval given before is used once the setting can be read
  // again. Called after the refused action was undone. Like the record of the refusal it does not
  // replace the refusal where it fails; the next step then closes them. Off:
  // refused-administration-leaves-records.
  #closeAtRefusal() {
    if (mutated('refused-administration-leaves-records') || mutated('mode-off-keeps-records')) return;
    try { this.#closeStopped(row => row.context !== null && this.modeOff(row.operation)); } catch {}
  }
  // An administrator's action that is not made through admin().
  administratorAction(operation, attempted, act) {
    return this.#recordingRefusal(operation, attempted, () => { this.requireSettingsForAdmin(); return act(); });
  }
  // S28, S81: the audience that a request key holds while no setting can be read: that of the
  // account's last deployment record, under which its requests were verified (S87). Off:
  // unread-audience-is-the-default.
  #lastAudience(account) {
    if (mutated('unread-audience-is-the-default')) return undefined;
    return this.db.prepare(`SELECT json_extract(json,'$.action_detail.deployment_record.audience') AS audience FROM audit
      WHERE json_extract(json,'$.record_phase')='deployment' AND json_extract(json,'$.action_detail.account')=? ORDER BY seq DESC LIMIT 1`).get(account)?.audience;
  }
  // The stored settings, or undefined where the row is missing or holds no JSON object.
  #readSettings() {
    try { const row = JSON.parse(this.db.prepare('SELECT json FROM settings WHERE id=1').get().json); return object(row) ? oneName(row) : undefined; } catch { return undefined; }
  }
  // `preconditions` is no registry setting and is fixed when the database is created. Where the
  // store cannot be read, the value read at start stays in force, so a covered operation does
  // not turn into one that is not covered (S28); a server that never knew it takes every
  // operation as covered. Off: preconditions-lost-with-the-settings.
  #preconditions;
  #storedSettings(read = this.#readSettings()) {
    const stored = read ?? { ...DEFAULT, preconditions:undefined };
    if (typeof stored.preconditions !== 'boolean') stored.preconditions = mutated('preconditions-lost-with-the-settings') ? DEFAULT.preconditions : this.#preconditions ?? (read ? DEFAULT.preconditions : true);
    return stored;
  }
  // The deployment record's hash and the effect-changing part of the configuration
  // (Section 11.4, S85, S87). Every consumption audit record carries the former;
  // each approval record stores the latter.
  configHash(account) { return this.deploymentRecord(account).config_hash; }
  effectHash() { return effectHash(this.settings()); }
  // S87: the deployment record of one account. Issuer registration is a setting (S23), so an
  // account's record states its issuers; their keys can be refreshed without an
  // administrator (S26) and are left out. Without an account: the whole deployment's view.
  deploymentRecord(account, settings=this.settings()) {
    if (account===undefined) return deploymentRecord(settings);
    const issuers=this.db.prepare('SELECT json FROM issuers WHERE account=? ORDER BY issuer').all(account).map(r => JSON.parse(r.json))
      .map(({issuer,operations,types}) => ({issuer,operations:operations??[],types:types??[]}));
    return deploymentRecord(mutated('deployment-record-omits-issuers')?settings:{...settings,issuers},account);
  }
  // S87: puts an account's deployment record in the audit chain where it differs from the
  // last one recorded for that account, or none was recorded. `deployments` holds the hash
  // of that last one and changes only in the same transaction as the chain. `changed` is an
  // administrator's change to record with it, also where the hash stays the same (S86).
  // Returns the settings and the hash of the record they are recorded under. Where no setting can
  // be read, none is in force for any request (S81): nothing is recorded or returned.
  settingsInForce(account, { principal='server', operation='server:deployment', changed }={}) {
    const recorded=config_hash => this.db.prepare('SELECT config_hash FROM deployments WHERE account=?').get(account)?.config_hash===config_hash;
    if (!changed) {
      const settings=this.settings('request'); if (!settings) return undefined;
      const {config_hash}=this.deploymentRecord(account,settings);
      if (recorded(config_hash)) return { settings, config_hash };
    }
    const own=!this.db.isTransaction;
    if (own) this.db.exec('BEGIN IMMEDIATE');
    try {
      // An administrator's change is rolled back with its refusal.
      const settings=changed ? this.requireSettingsForAdmin() : this.settings('request'), record=settings && this.deploymentRecord(account,settings);
      if (settings && (changed || !recorded(record.config_hash))) {
        this.audit('deployment',{principal,operation},{account,deployment_record:record,...(changed?{changed}:{})},'recorded');
        this.db.prepare('INSERT INTO deployments VALUES(?,?) ON CONFLICT(account) DO UPDATE SET config_hash=excluded.config_hash').run(account,record.config_hash);
      }
      if (own) this.db.exec('COMMIT');
      return settings && { settings, config_hash:record.config_hash };
    } catch(e) { if (own) this.db.exec('ROLLBACK'); throw e; }
  }
  // The accounts a change of the settings can give a new deployment record: each account
  // that has one, has an issuer registered, or is named in a setting kept per account.
  #configuredAccounts() {
    const s=this.settings();
    return [...new Set([...this.db.prepare('SELECT account FROM deployments UNION SELECT account FROM issuers').all().map(r => r.account),
      ...[s.approvers,s.pageAdministrators,s.grantConfig].flatMap(map => Object.keys(map??{}))])].sort();
  }
  // S76: whether a person may approve a change. S22 is unchanged in every model — "the
  // approving person MUST hold, in the account, the permission to make the change
  // themselves" — so every branch ends in that same check, asked of the documented
  // permission model (S76). S76 makes "who may approve" and "what a person may change"
  // separate answers, and S22 is the second of them. `approver_model` chooses the source:
  //   permission (default) the documented permission model (S76) alone, which is the system
  //                    of record's answer. It names every approver when it can answer.
  //   named            the account's named approvers, and only them; where the account
  //                    names none the model decides, as before. The list narrows S22: a
  //                    person must be on the list AND pass S22.
  //   administrators  the account's administrators only, where it configures any.
  // No model lets a person who fails S22 approve, and no model can turn the check off
  // (configure who, never whether).
  mayApprove(person, request) {
    if (!person?.authenticated) return false;
    const s = this.settings(), account = request?.account ?? request?.change?.account;
    const operationName = request?.operation ?? request?.change?.operation;
    if (this.coveredBy(s, operationName).any && !this.#hasServerIssuedApproverType(s, operationName)) return false;
    const admins = Array.isArray(s.pageAdministrators?.[account]) ? s.pageAdministrators[account] : [];
    const named = Array.isArray(s.approvers?.[account]) ? s.approvers[account] : [];
    // S22, from the permission model (S76). It is not a setting, and every branch uses it.
    const s22 = () => authorize(this.sor, person, { account, operation:operationName, change:request?.change, records:request?.records }, 'approve').allowed;
    if (s.approverModel === 'administrators') return (admins.length ? admins.includes(person.id) : true) && s22();
    // S22 with the named list (S76): where the account names approvers, a person must be on
    // the list (whichever model names every approver when the list is empty). Off:
    // named-model-ignores-list.
    if (s.approverModel === 'named' && named.length && !mutated('named-model-ignores-list')) return named.includes(person.id) && s22();
    return s22();
  }
  // S67: the request key of a covered operation, independent of record state: the
  // change object's identity members with arguments as Section 5 defines them before
  // any value derived from record state is copied in.
  requestKey(change) { return hash({ v:change.v, audience:change.audience, account:change.account, principal:change.principal, operation:change.operation, arguments:change.arguments }); }
  // S67: "An operation is covered if it uses `preconditions` or `resolved`, or copies a
  // value derived from record state into `arguments` under S4". Which operations do is
  // configuration: with the preconditions setting every operation that names its records
  // uses `preconditions`; a query uses `resolved` and the copy operation copies its
  // source's owner whatever the setting.
  coveredBy(s, operation) {
    const resolved = operation === QUERY, copied = operation === COPY && (!!s.preconditions || !mutated('default-copy-not-covered')), preconditions = !!s.preconditions && !resolved;
    return { preconditions, resolved, copied, any: preconditions || resolved || copied };
  }
  // S28, S29: whether this operation is one whose write the system of record would have to
  // make conditional and cannot. It is then offered only in the checked, not atomic mode.
  #needsMode(operation, s) {
    const cov = this.coveredBy(s, operation);
    return !this.sor.conditional && (cov.preconditions || cov.resolved);
  }
  modeOff(operation, s = this.settings('mode')) {
    return this.#needsMode(operation, s) && !s.checkedNotAtomicOperations.includes(operation) && !mutated('unconditional-write-allowed-by-default');
  }
  checkedNotAtomic(operation, s = this.settings()) { return this.#needsMode(operation, s) && s.checkedNotAtomicOperations.includes(operation); }
  modeOffRefusal() { return Object.assign(new Refusal('permission_denied'), { modeOff:true }); }
  // S28(4), S66: closes the open approval records that `stopped` picks as superseded, because
  // of a setting; they are never matched again (S84). It works on the store alone, so an
  // instance without the approval pages closes them too. Open are the pending and approved
  // records, and an approval that lapsed unused in an open context, which a `decline` could
  // still cancel (S30). A record whose request had expired is not: its link is an expired one
  // (S58). Denied and cancelled records keep their locks.
  // Off: setting-closes-expired-records, setting-leaves-lapsed-approvals.
  #closeStopped(stopped) {
    // No table, or one from before contexts existed: it holds no record of a covered operation.
    if (!this.#holds('pending','context')) return;
    const due=() => this.db.prepare(`SELECT id,context,json_extract(json,'$.change.operation') AS operation FROM pending WHERE expires>?
        AND (status IN ('pending','approved') OR (? AND status='expired' AND claims IS NOT NULL AND context IN (SELECT token FROM contexts WHERE status='open')))`)
      .all(mutated('setting-closes-expired-records')?-1:this.now(), +!mutated('setting-leaves-lapsed-approvals')).filter(stopped);
    if (!due().length) return;
    const own=!this.db.isTransaction;
    if (own) this.db.exec('BEGIN IMMEDIATE');
    try {
      const close=this.db.prepare("UPDATE pending SET status='superseded', hash=CASE WHEN instr(hash,'#')=0 THEN hash||'#'||id ELSE hash END, json=json_set(json,'$.superseded_reason','settings_changed') WHERE id=?");
      for (const row of due()) close.run(row.id);
      if (own) this.db.exec('COMMIT');
    } catch (e) { if (own) this.db.exec('ROLLBACK'); throw e; }
  }
  // Whether the store has this column: the approval pages create their own tables.
  #holds(table, column) { return !!this.db.prepare('SELECT 1 FROM pragma_table_info(?) WHERE name=?').get(table, column); }
  // S84 with S67: lowering the pending lifetime takes effect for existing records and for
  // existing contexts, not just for new ones. A covered context expires no later than its
  // creation plus the lifetime now in force, so a person cannot approve into a context the
  // new limit has already closed. For an uncovered record the new pending limit is measured
  // from now. S30 preserves the person's approval window, including after a decline. It works
  // on the store alone, as #closeStopped does, so an administrator's process without the
  // approval pages shortens what another instance serves.
  #tightenLifetime(seconds) {
    if (mutated('tightening-waits-for-new-records')) return;
    // No tables, or those of an earlier draft: no approval pages of this version ran on it.
    if (!this.#holds('pending','locked_until') || !this.#holds('contexts','locked_until')) return;
    const now=this.now();
    // A context expires no later than its creation plus the lifetime now in force.
    if (!mutated('covered-context-outlives-tightening'))
      this.db.prepare("UPDATE contexts SET expires=created+?, locked_until=MIN(locked_until,created+?) WHERE status IN ('open','denied','cancelled') AND expires>created+?").run(seconds,seconds,seconds);
    // A record that is not in a context expires at the new limit measured from now; a
    // record in a context never outlives that context (S67: "No pending or approved record
    // outlives its context").
    const uncoveredStatuses=mutated('decline-keeps-original-pending-lifetime')
      ? "('pending','denied','cancelled')" : "('pending','approved','expired','denied','cancelled')";
    const pendingEnd=now+seconds;
    const uncovered=this.db.prepare(`SELECT id,status,expires,claims FROM pending WHERE context IS NULL AND status IN ${uncoveredStatuses} AND expires>?`).all(pendingEnd);
    const shorten=this.db.prepare('UPDATE pending SET expires=? WHERE id=?');
    for (const row of uncovered) {
      // Off: clip the window of a declined or an unused approval, respectively.
      const keepWindow=row.status==='cancelled'
        ? !mutated('tightening-clips-approved-decline') : !mutated('tightening-clips-live-approval');
      const windowEnd=keepWindow?approvedWindowEnd(row,undefined,pendingEnd):0;
      shorten.run(Math.min(row.expires,windowEnd||pendingEnd),row.id);
    }
    // That holds for an approval that lapsed unused too: a setting must not find it open later.
    // Off: tightening-leaves-lapsed-approval.
    const inContext=mutated('tightening-leaves-lapsed-approval')?"('pending','approved','denied','cancelled')":"('pending','approved','expired','denied','cancelled')";
    this.db.prepare(`UPDATE pending SET expires=(SELECT MIN(contexts.expires,pending.expires) FROM contexts WHERE contexts.token=pending.context) WHERE context IS NOT NULL AND status IN ${inContext} AND EXISTS (SELECT 1 FROM contexts WHERE contexts.token=pending.context)`).run();
    this.db.prepare("UPDATE pending SET locked_until=MIN(locked_until,expires) WHERE locked_until IS NOT NULL AND locked_until>expires").run();
  }
  // S84: a lowered skew is written down on each approval that was given under a larger one, so
  // raising it again revives none that it ended meanwhile. Off: skew-tightening-not-stored.
  #tightenSkew(seconds) {
    if (mutated('skew-tightening-not-stored') || !this.#holds('pending','claims')) return;
    this.db.prepare("UPDATE pending SET claims=json_set(claims,'$.skew_at',MIN(COALESCE(json_extract(claims,'$.skew_at'),?),?)) WHERE status='approved' AND claims IS NOT NULL").run(seconds,seconds);
  }
  // S84: "Loosening a setting MUST NOT ... widen an existing approval or grant." Tightening
  // a ceiling takes effect at once, so the tightened limit is written down on the grant
  // itself: its effective record limit and expiry are lowered and stored. A later loosening
  // of the ceiling therefore finds the tightened grant and restores no earlier authority.
  // `made_at` and every other term are unchanged, and a grant already expired or revoked is
  // left as it is. Off: grant-tightening-not-stored.
  #tightenGrants(oldSettings,newSettings) {
    if (mutated('grant-tightening-not-stored') || !this.#holds('server_grants','json')) return;
    const recordCeiling=Number.isSafeInteger(newSettings.grantChargeLimit)?newSettings.grantChargeLimit:Infinity;
    const secondCeiling=Number.isSafeInteger(newSettings.grantSecondsLimit)?newSettings.grantSecondsLimit:Infinity;
    const oldRecords=Number.isSafeInteger(oldSettings?.grantChargeLimit)?oldSettings.grantChargeLimit:Infinity;
    const oldSeconds=Number.isSafeInteger(oldSettings?.grantSecondsLimit)?oldSettings.grantSecondsLimit:Infinity;
    // Only a tightening of a ceiling lowers anything; a loosening leaves every grant alone.
    if (recordCeiling>=oldRecords && secondCeiling>=oldSeconds) return;
    for (const row of this.db.prepare('SELECT id,json FROM server_grants').all()) {
      const g=JSON.parse(row.json); let changed=false;
      if (recordCeiling<oldRecords && g.max_records>recordCeiling) { g.max_records=recordCeiling; changed=true; }
      const storedExpiry=g.expires, tightenedExpiry=secondCeiling<oldSeconds ? Math.min(storedExpiry,(g.made_at??0)+secondCeiling) : storedExpiry;
      if (tightenedExpiry<storedExpiry) { g.expires=tightenedExpiry; changed=true; }
      if (changed) this.db.prepare('UPDATE server_grants SET json=? WHERE id=?').run(JSON.stringify(g),row.id);
    }
  }
  // S28(4): where the mode is not enabled for the operation, its open approval records are
  // closed, in the caller's atomic step. Returns whether the mode is off.
  closeWhereModeOff(operation) {
    if (!this.modeOff(operation)) return false;
    if (!mutated('mode-off-keeps-records')) this.#closeStopped(row => row.context !== null && row.operation === operation);
    return true;
  }
  // S66: while the account allows a covered operation no approver type the server-issued
  // profile can give, its open approval records are closed. Called in each atomic step that can
  // be the first to find the condition: the settings change, a start on an existing store, a
  // page, a decision, every step of a request that then refuses it, and the consumption.
  // Off: no-type-approvals-left-open.
  closeWithoutServerIssuedType() {
    if (mutated('no-type-approvals-left-open')) return;
    const settings=this.settings('types');
    if (settings) this.#closeStopped(row => this.lacksServerIssuedType(row.operation, settings));
  }
  // The same as one step of its own.
  #closeStep(operation) {
    this.db.exec('BEGIN IMMEDIATE');
    try { this.closeWhereModeOff(operation); this.db.exec('COMMIT'); } catch (e) { this.db.exec('ROLLBACK'); throw e; }
  }
  // Section 11.1, S81: the hard limit of the mode's setting. Only operations of a system of
  // record that cannot make the write conditional may be listed.
  #onlyWhereNotConditional(sor, data) {
    const listed = data.checked_not_atomic_operations ?? data.checkedNotAtomicOperations;
    if (sor.conditional && listed?.length && !mutated('mode-accepted-where-conditional'))
      throw new SettingsRefusal('checked_not_atomic_operations: this system of record makes the write conditional, so no operation is offered in the checked, not atomic mode');
  }
  // S60(a): whether the principal is established, from the permission model (S76), to
  // read every field and record the answer depends on. Established for each answer, by
  // the same authorize() call that step 1 uses (S60(a)).
  coveredReader(req, p) {
    return authorize(this.sor, { id:req.principal }, { account:req.account, operation:req.operation, change:p.change, records:p.records, copies:mutated('cancel-returns-change') && req.inputResponses?.approve?.action==='cancel' ? [] : p.copies }, 'read').allowed;
  }
  admin(credential, action, data, { agent = false, initial = false } = {}) {
    // S23: every setting is changeable only through an administrative surface with
    // administrator authentication, never through a guarded tool or the credential an
    // agent uses. The agent's credential is refused explicitly, with a clear message.
    if (agent) throw Error('permission_denied: settings are changed only with an administrator credential, never an agent credential');
    if (credential !== this.adminCredential) throw Error('permission_denied');
    if (action === 'settings') {
      // A request must see the new settings and their tightened expiries together.
      const ownTransaction=!this.db.isTransaction;
      if (ownTransaction) this.db.exec('BEGIN IMMEDIATE');
      try {
        this.requireSettingsForAdmin();
        // An unknown or out-of-range setting, an empty value or an unlimited value is
        // refused at the admin call with a clear message, and the refusal is recorded
        // (S81). A missing value means the default; a tightening applies at once and a
        // loosening never revives a denied, cancelled or expired request or widens a
        // grant (S84).
        assertKnown(data);
        // Item 10 (E9): `preconditions` decides at database creation whether a change object
        // is built and a state key exists. Changing it on a live database would build cover-
        // ed changes with no key, or stop building them under stored approvals, so it is
        // refused here and changed only with a new database (S23, S61).
        if (!mutated('admin-flips-preconditions') && 'preconditions' in data && !!data.preconditions !== this.#storedSettings().preconditions)
          throw new SettingsRefusal('preconditions: this setting is fixed when the database is created and cannot be changed on a live database; use a new database file');
        // S61: a replacement state key must be 256 bits written as hexadecimal digits, the
        // same rule the constructor applies at start (item 1).
        if ('stateKey' in data && !mutated('short-state-key-accepted')) {
          const problem = stateKeyProblem(data.stateKey);
          if (problem) throw new SettingsRefusal(`stateKey: ${problem}`);
        }
        for (const e of REGISTRY) {
          const value = data[e.name] !== undefined ? data[e.name] : data[e.key];
          if (value === '' || value === null) throw new SettingsRefusal(`${e.name}: an empty value is refused`);
        }
        // The registry's documented names (pending_cap) and the sandbox's storage keys
        // (pendingCap) are both accepted; a value given by its documented name replaces the
        // stored copy of the same setting (toStoredKeys).
        const byKey = toStoredKeys(data);
        const before = this.#storedSettings();
        // S84: a tightening is one of the value that was in force. A stored value outside the
        // limits never was (S81). Off: tightening-judged-by-stored-value.
        const held = resolve({ ...DEFAULT, ...before }).values, was = settingsView(before);
        const [oldLifetime, oldSkew] = mutated('tightening-judged-by-stored-value') ? [held.pending_lifetime_seconds, held.skew_seconds] : [was.pendingLifetime, was.skew];
        const s = { ...before, ...byKey };
        // Loosening the retention floor below the verified floor is refused; raising it is
        // allowed. Raising the maximum lifetime or the skew raises the computed S13 floor:
        // a stored floor below the new computed floor is a lowering and is refused here,
        // never silently raised (S13, S35, S84).
        if (Number.isSafeInteger(s.retentionFloor) && s.retentionFloor < retentionFloorFor(s))
          throw new SettingsRefusal(`retention_floor_seconds: must be at least the S13 floor: ${retentionFloorFor(s)} seconds`);
        if (s.skew < 0 || s.skew > 60 || s.maxLifetime <= 0 || s.keyCacheSeconds > 86400 || s.removalSeconds > 3600) throw new SettingsRefusal('invalid settings');
        this.#onlyWhereNotConditional(this.sor, byKey);
        for(const ops of Object.values(s.grantConfig??{}))for(const cfg of Object.values(ops))if(!finite(cfg))throw new SettingsRefusal('invalid grant settings');
        const resolved = resolveStrict(s); // the registry's range, type and dependency checks
        const storedJson = { ...s, ...storedValues({ ...DEFAULT, ...s }) };
        // Loosening the retention floor below the verified floor is refused; raising it is
        // always allowed. (The registry check above already enforces the floor.)
        this.db.prepare('UPDATE settings SET json=? WHERE id=1').run(JSON.stringify(storedJson));
        // S84: a tightened pending lifetime takes effect at once. An existing pending record
        // expires at the new limit; a raised one revives nothing and widens no grant.
        const newLifetime = resolved.pending_lifetime_seconds;
        // Off: tightening-needs-approval-pages, on an instance without them.
        const reaches = !!this.pending || !mutated('tightening-needs-approval-pages');
        if (newLifetime < oldLifetime && reaches) this.#tightenLifetime(newLifetime);
        if (resolved.skew_seconds < oldSkew && reaches) this.#tightenSkew(resolved.skew_seconds);
        // S84: a tightened grant-record or grant-second ceiling is written down on every
        // existing grant in the same step as the setting change, so loosening the ceiling
        // later restores no authority the tightening took away (item 2).
        if (reaches) this.#tightenGrants(settingsView(before), this.settings());
        // S28(4): the change of the setting is itself the first step that finds the mode off,
        // for every operation it took off the list. The system of record of one that was on it
        // cannot make the write conditional, whatever this process, which may serve no request,
        // takes its own to be. Off: mode-change-leaves-records, mode-change-trusts-own-process.
        const kept = resolved.checked_not_atomic_operations, removed = mutated('mode-change-trusts-own-process') ? [] : (settingsView(before).checkedNotAtomicOperations).filter(o => !kept.includes(o));
        if (!mutated('mode-off-keeps-records') && !mutated('mode-change-leaves-records')) this.#closeStopped(row => row.context !== null && (removed.includes(row.operation) || this.modeOff(row.operation)));
        // S66: this is the first atomic step that finds an operation without a server-issued
        // approver type, so its open approvals are closed here. Off: no-type-change-leaves-records.
        if (!mutated('no-type-change-leaves-records')) this.closeWithoutServerIssuedType();
        // S86: every change an administrator makes goes in the chain with who, when and the
        // old and new values, that of the state key without them (S61). S87: the new
        // deployment record is recorded in the chain too.
        // A deployment's own initial configuration is set at start by the runtime before any
        // request; it is disclosed by the deployment record, not recorded as a change.
        const changed = Object.keys(byKey).filter(k => JSON.stringify(before[k]) !== JSON.stringify(s[k]));
        const CHANGED_NAMES = {pendingLifetime:'pending_lifetime_seconds',approverNotification:'approver_notification',pendingCap:'pending_cap',selectionLimit:'selection_limit',retentionFloor:'retention_floor_seconds',readToolDeniedAnswer:'read_tool_denied_answer',approverModel:'approver_model',checkedNotAtomicOperations:'checked_not_atomic_operations'};
        if (changed.length && !initial) {
          if (!mutated('audit-omits-setting-change')) this.audit('settings', { principal: 'administrator', operation: 'admin:settings' },
            { changed: Object.fromEntries(changed.map(k => [CHANGED_NAMES[k] ?? k, { old: recordedValue(k, before[k]), new: recordedValue(k, s[k]) }])) }, 'changed');
          if (!mutated('deployment-record-not-audited')) for (const account of this.#configuredAccounts())
            this.settingsInForce(account, { principal: 'administrator', operation: 'admin:settings' });
        }
        if (ownTransaction) this.db.exec('COMMIT');
        return resolved;
      } catch (e) {
        if (ownTransaction) this.db.exec('ROLLBACK');
        if (!initial) this.#closeAtRefusal();
        // S81: the administrative surface records its refusal as well as returning it.
        if (!initial && !mutated('setting-refusal-not-recorded')) { try { this.audit('settings', { principal: 'administrator', operation: 'admin:settings' }, { attempted: recordedAttempt(data), error: String(e.message) }, 'refused'); } catch {} }
        throw e;
      }
    }
    // The admin function that prints the deployment record (S87), the
    // same object `node src/deployment-record.mjs` writes to stdout.
    if (action === 'deploymentRecord') return this.#recordingRefusal('admin:deployment-record', { account: data?.account ?? null }, () => this.deploymentRecord(data?.account, this.requireSettingsForAdmin()));
    if (action === 'removeIssuer') {
      this.#changeIssuer(data, () => this.db.prepare('DELETE FROM issuers WHERE account=? AND issuer=?').run(data.account, data.issuer));
      return;
    }
    if (action !== 'issuer') throw Error('unknown admin action');
    this.#changeIssuer(data, () => {
      for (const row of this.db.prepare('SELECT issuer,json FROM issuers WHERE account=? AND issuer<>?').all(data.account,data.issuer)) {
        const existing = JSON.parse(row.json).keys;
        if (data.keys.some(k => existing.some(e => hash({kty:e.kty, ...(e.kty === 'OKP' ? {crv:e.crv,x:e.x} : {crv:e.crv,x:e.x,y:e.y})}) === hash({kty:k.kty, ...(k.kty === 'OKP' ? {crv:k.crv,x:k.x} : {crv:k.crv,x:k.x,y:k.y})})))) throw Error('key already registered');
      }
      this.db.prepare('INSERT INTO issuers(account,issuer,json) VALUES(?,?,?) ON CONFLICT(account,issuer) DO UPDATE SET json=excluded.json').run(data.account,data.issuer,JSON.stringify(data));
    }, data);
  }
  // S23, S86: the registration of an issuer is a setting, so its change is in the audit
  // chain with who made it, when, and the old and new values, in the step that makes it and
  // on the deployment record it leads to. A key is recorded with the values of its public members,
  // those the IANA registry "JSON Web Key Parameters" classes as public; of any other member, as
  // the private `d`, only that there is one. Off: issuer-record-omits-key-metadata.
  // A registration that changes nothing, as at a start with the same key, writes and records
  // nothing, so there is nothing that S81 could refuse. Every other action is refused while no
  // setting can be read, also one that would have no effect on the registration as it is
  // recorded. Off: unchanged-registration-rewrites-row, issuer-change-judged-by-projection.
  #changeIssuer({ account, issuer }, act, given) {
    return this.#recordingRefusal('admin:issuer', { account, issuer }, () => { this.#onlyPublicKeys(given); this.#registerChange({ account, issuer }, act, given); });
  }
  // S23, S26: an issuer is registered with its public keys. A key given with a member that is part
  // of a private or a symmetric key is refused before anything is stored, and the refusal names
  // the member, never its value. A key registered before this rule stays as it is and still
  // verifies; it can be replaced or removed. Off: private-issuer-key-registered.
  // Keys that are not a list of objects are refused the same way. Off: issuer-keys-of-any-shape.
  #onlyPublicKeys(given) {
    if (given && !(Array.isArray(given.keys) && given.keys.every(object)) && !mutated('issuer-keys-of-any-shape'))
      throw new SettingsRefusal('keys: an issuer is registered with a list of public keys, each a JSON object, so this was refused and nothing was changed');
    if (!given || mutated('private-issuer-key-registered')) return;
    const members = privateMembersOf(given.keys);
    if (members.length) throw new SettingsRefusal(`keys: an issuer is registered with public keys only, and a key given here carries private members (${members.join(', ')}), so this was refused and nothing was changed`);
  }
  // Whether the store holds this registration, member for member. The time of the last look at
  // the keys (S26) is the server's own: one that is not given is no difference, since a key
  // without it would never expire.
  #isRegistered(given) {
    const row=this.db.prepare('SELECT json FROM issuers WHERE account=? AND issuer=?').get(given.account,given.issuer);
    if (!row || mutated('unchanged-registration-rewrites-row')) return false;
    const {cachedAt,...held}=JSON.parse(row.json), {cachedAt:at=cachedAt,...rest}=JSON.parse(JSON.stringify(given));
    return at===cachedAt && jcsTotal(held)===jcsTotal(rest);
  }
  #registerChange({ account, issuer }, act, given) {
    const read=() => this.db.prepare('SELECT json FROM issuers WHERE account=? AND issuer=?').get(account,issuer);
    // What is compared: every member but the server's own time of its last look at the keys (S26).
    const held=() => { const row=read(); if (!row) return null; const {cachedAt,...rest}=JSON.parse(row.json); return jcsTotal(rest); };
    const members=['kty','crv','x','y','n','e','kid','alg',...(mutated('issuer-record-omits-key-metadata')?[]:['use','key_ops','x5u','x5c','x5t','x5t#S256','ext','iat','nbf','exp','revoked','pub'])];
    // A key held from before the check of its members can hide a private one in a public one. Off:
    // issuer-record-shows-nested-private-member.
    const shows=(m,value) => members.includes(m) && (mutated('issuer-record-shows-nested-private-member') || !privateMembersOf(value).length);
    const registration=() => {
      const row=read();
      if (!row) return null;
      const {operations=[],types=[],keys=[]}=JSON.parse(row.json);
      return { issuer, operations, types, keys:keys.map(key => mutated('issuer-change-records-whole-key') ? key : Object.fromEntries(Object.entries(key).map(([m,value]) => [m,shows(m,value)?value:'not shown']))) };
    };
    const own=!this.db.isTransaction;
    if (own) this.db.exec('BEGIN IMMEDIATE');
    try {
      if (!given || !this.#isRegistered(given)) {
        if (!mutated('issuer-change-judged-by-projection')) this.requireSettingsForAdmin();
        const old=registration(), before=held(); act(); const now=registration();
        // Off: issuer-change-judged-by-shown-values.
        const changed=mutated('issuer-change-judged-by-shown-values') ? JSON.stringify(old)!==JSON.stringify(now) : before!==held();
        if (changed && !mutated('issuer-change-not-audited'))
          this.settingsInForce(account,{principal:'administrator',operation:'admin:issuer',changed:{issuer:{old,new:now}}});
      }
      if (own) this.db.exec('COMMIT');
    } catch(e) { if (own) this.db.exec('ROLLBACK'); throw e; }
  }
  audit(phase, req, detail, outcome) {
    const ownTransaction=!this.db.isTransaction;
    if(ownTransaction)this.db.exec('BEGIN IMMEDIATE');
    try {
      const prev = this.db.prepare('SELECT hash FROM audit ORDER BY seq DESC LIMIT 1').get()?.hash ?? null;
      const record = { record_id: crypto.randomUUID(), timestamp: this.now(), agent_id: req.principal ?? 'unknown', principal: req.principal ?? 'unknown', action_type: req.operation ?? 'unknown', action_detail: detail, outcome, prev_hash: prev, record_phase: phase };
      this.db.prepare('INSERT INTO audit(json,hash) VALUES(?,?)').run(jcs(record), hash(record));
      if(ownTransaction)this.db.exec('COMMIT');return record.record_id;
    }catch(e){if(ownTransaction)this.db.exec('ROLLBACK');throw e;}
  }

  // S24: walks the chain and reports the first broken link, a first record that names an
  // earlier one included; where there is none, the head and the number of records. Given an
  // earlier head, it fails where the chain does not contain it.
  chainCheck({ head } = {}) {
    let prev = null, records = 0, contained = head === undefined || head === null;
    for (const row of this.db.prepare('SELECT * FROM audit ORDER BY seq').all()) {
      try {
        const r = JSON.parse(row.json);
        // Off: accept a first record that names an earlier one.
        const linked = r.prev_hash === prev || (records === 0 && mutated('chain-check-ignores-first-record'));
        if (!linked || hash(r) !== row.hash) return { ok:false, seq:row.seq };
        prev = row.hash; records++; contained ||= row.hash === head;
      } catch { return {ok:false,seq:row.seq}; }
    }
    if (!contained && !mutated('chain-check-ignores-earlier-head')) return { ok:false, head:prev, records, reason:'the chain does not contain the given head' };
    return { ok:true, head:prev, records };
  }
  records() { return this.db.prepare('SELECT json FROM audit ORDER BY seq').all().map(r => JSON.parse(r.json)); }
  // Builds the change object. With `state:false` it reads no record state: that form
  // exists only for an operation that is not covered, whose change object holds nothing
  // derived from record state, so its change hash is known before any read (identity).
  // prepare never decides a permission; where an answer depends on one it asks authorize().
  prepare(req, { state = true, inputChecked = false } = {}) {
    const shaped = shapeRequest(req);
    if (!shaped.ok) throw Object.assign(Error('invalid_input'), { inputMessage:shaped.message });
    const s = this.#settingsOfRequest(req.operation);
    const subject = { id:req.principal };
    // S67: "The server MUST NOT replace or close a record on the strength
    // of a read of record state that began before the latest of: the creation of that
    // record, its last rendering for a decision (S68(3)), and the recording of its
    // decision; it reads again." The moment this read began is kept with what it read.
    const readEpoch = state && this.pending ? this.pending.epoch() : 0;
    const change = changeObject({ account:req.account, principal:req.principal, operation:req.operation, args:shaped.args, audience:s.audience, approvalFields:APPROVAL_FIELDS });
    if (!s.preconditions && mutated('default-tag-not-hashed')) delete change.arguments.change_tag;
    if (mutated('principal-not-in-hash')) change.principal = 'agent-EXAMPLE-sync';
    const a = change.arguments; let entries; let copies = []; let referenceResolved = false;
    const action = mutated('write-action-from-arguments') ? (toolOf(req.operation) === 'create' ? 'create' : a.action ?? 'update') : actionFor(req.operation, a);
    const cov = this.coveredBy(s, req.operation);
    if (cov.any && !state) return undefined;
    if (!inputChecked) this.#validateRequestProperties(req, a);
    // The covered approval page also prepares the change before rendering it.
    if (cov.any && !this.#hasServerIssuedApproverType(s, req.operation)) {
      if (!mutated('no-type-at-prepare-leaves-open')) this.closeWithoutServerIssuedType();
      refuse('approver_not_authorized');
    }
    if (cov.copied) {
      // S67/S4: this operation copies one literal source field, not an arbitrary
      // computed value. Handle has already computed the request key before this read.
      const source = resolveIdentifier(this.sor, req.account, a.source);
      // S78 (cold read, finding 1): "MUST compare, on every read of record state ...
      // the identifier returned with the identifier named". A source whose identifier
      // resolves to another record gives no value of that other record: the change is
      // built as for a source that names no record, so the answer before consumption
      // is the answer for a missing source, and the write is not sent (see handle).
      referenceResolved = source.redirected && !mutated('copy-follows-merged-source');
      const copied_owner = referenceResolved ? null : source.record?.properties.owner ?? null;
      copies = [{ record:a.source, fields:['/owner'] }];
      if (!mutated('copied-record-value-omitted')) a.copied_owner = copied_owner;
      entries = [{ id:a.target, properties:{ owner:copied_owner } }];
    }
    // S69(4): a create that names no identifier where the system of record assigns one. Its
    // entry has no `id` member, and no record state belongs to it.
    const assigned = action === 'create' && writes(change)[0]?.id === undefined && this.sor.assignIds;
    if (!cov.copied) entries = writes(change,[]); // a query's are its selection, below
    // S48/S65: whether a property is defined is schema for a principal established to see
    // every definition of the object type, and record state for any other principal, whose
    // validation runs after consumption and is answered execution_failed naming nothing.
    if (cov.copied) {
      const reads = authorize(this.sor, subject, { account:req.account, operation:req.operation, change, records:[a.target], copies }, 'read');
      // S65: "A validation of the request's input whose outcome depends on
      // record state runs before approval only where S60(a) holds; otherwise it runs
      // after consumption." The value a copy takes from its source is record state, so
      // it is validated here only for a principal that may read the source; for any
      // other principal the system of record validates it at the write.
      if ((reads.definitions || mutated('restricted-definitions-validated-early')) && (reads.allowed || mutated('copy-validates-unread-source')))
        this.sor.validateProperties(a.objectType, entries[0].properties);
    }
    let records = cov.copied ? [a.target] : undefined;
    let bound = []; // what the approval is bound to, per record (S28(1), S29; see stateHolds)
    if (req.operation === QUERY) {
      records = this.sor.query(req.account,a.objectType,a.filter);
      if (records.length > s.selectionLimit) refuse('selection_limit');
      // S61: in the covered mode the manifest hash is keyed; the default mode keeps the
      // Draft 0.1 form it had before covered operations were implemented.
      change.resolved = { count:records.length, manifest_hash:s.preconditions ? this.manifestHash(s,change,records) : hash(records) };
      entries = writes(change,records);
      if (!mutated('query-selection-not-checked')) bound = records.map(record => ({ record, type:a.objectType, filter:a.filter ?? {} }));
    }
    // Keyed by record identifier, which can be a name every object has, such as `constructor`.
    // Off: inherited-record-name.
    const table = () => mutated('inherited-record-name') ? {} : Object.create(null), versions = table(), current = table();
    // S71: the page has one view of a record's old values, so it holds the value at every path that
    // any entry for that record sets. Off: old-values-of-one-entry.
    const sets = table();
    for (const e of entries) sets[e.id] = setByEither(sets[e.id] ?? {}, e.properties ?? {});
    const shownAt = (old, e) => currentAt(old, mutated('old-values-of-one-entry') ? e.properties : sets[e.id]);
    if (cov.preconditions) {
      // S28/S61/S62/S64: one entry per record the change touches, exactly the members
      // record and state_hash, filled from the record's actual state each time the
      // change object is built. A create whose record exists and an update whose
      // record is gone are not refused here: the absent or actual state is hashed in
      // (S64), and the write itself is made conditional on the version the state was
      // read at, so a change after approval gives a different hash or a failed write.
      change.preconditions = (assigned ? [] : entries).map(e => {
        const found = resolveIdentifier(this.sor, req.account, e.id), old = found.record;
        // S78: an identifier that resolves to another record uses the absent kind, so an
        // approval given before the resolution is stale.
        const gone = !found.present;
        if (!gone) versions[e.id] = old.version;
        let state;
        if (gone) state = {kind:'absent'};
        // S62: "the server MAY use the `version` kind only where the system of record
        // changes the token on every write to that record; otherwise, and where the
        // server cannot establish this, it MUST use the `fields` kind. A token qualifies
        // only if every write to the record changes it to a value it has not had before
        // for that record, by any path". The sandbox's version counter starts again at 1
        // when a record is replaced or created again, so it does not qualify. A delete
        // sets no field, so its `fields` state holds the fields the server documents for
        // it (S61): every field of the record, each with its current value. S60(a) then
        // holds only for a principal that may read the whole record (authorize, `whole`).
        else if (action === 'delete') state = mutated('delete-uses-version-token') ? {kind:'version', value:String(old.version)} : {kind:'fields', value:old.properties};
        // S61/S60(a) (cold read, finding 2): the fields kind holds "the fields the
        // request sets on that record", at leaf level, the level at which the reader
        // decision is made. A sibling leaf under the same top-level property is not
        // hashed, so the hash cannot tell a principal that such a leaf changed.
        else state = {kind:'fields', value:mutated('state-hash-covers-siblings')
          ? Object.fromEntries(Object.keys(e.properties ?? {}).map(k => [k, old.properties[k] ?? null]))
          : currentAt(old.properties, e.properties)};
        bound.push({ record:e.id, state, properties:e.properties, whole:action === 'delete' });
        current[e.id] = state.kind === 'fields' && action !== 'delete' ? shownAt(old.properties, e) : {};
        const entry = {record:e.id, state_hash:this.stateHash(s,change,e.id,state)};
        if (mutated('precondition-version-member') && !gone) entry.version = old.version;
        return entry;
      });
      if (mutated('skip-precondition-refill')) {
        const key = hash({account:req.account,args:a});
        if (this.preconditionCache.has(key)) change.preconditions = this.preconditionCache.get(key);
        else this.preconditionCache.set(key, change.preconditions);
      }
    }
    // The values the approval page shows beside the change (S71): the record's current
    // value at each leaf the request sets and at nothing else, so a sibling leaf the
    // viewer may not read is never stored or shown (S53); none of another
    // record where the identifier resolves to one (S78).
    if (state && !assigned) for(const e of entries)if(!current[e.id]){const found=resolveIdentifier(this.sor,req.account,e.id);current[e.id]=shownAt(found.present?found.record.properties:undefined,e);}
    // S65: a covered copy copies a value read from the system of record into the change,
    // and that value need not have an RFC 8785 form; the hash is still total (hashTotal).
    return {change, change_hash:mutated('record-value-refused') ? hash(change) : hashTotal(change), entries, action, versions, bound, current, records, copies, referenceResolved, readEpoch};
  }
  #validateRequestProperties(req, args=req.args) {
    // S48/S65: this checks visible definitions using request values alone.
    if (!this.sor.established(req.account,req.principal,args.objectType) && !mutated('restricted-definitions-validated-early')) return;
    for (const entry of args.records ?? []) this.sor.validateProperties(args.objectType,entry.properties??{});
    if (args.set!==undefined) this.sor.validateProperties(args.objectType,args.set);
    if (args.properties!==undefined) this.sor.validateProperties(args.objectType,args.properties);
  }
  refusal(req, error, prepared, claims, details) {
    // S81: the members below that state a setting are left out where none can be read, and no
    // approval is asked for then. Off: refusal-states-defaults.
    const s = prepared && this.settings('refusal');
    if (prepared && !s && error==='approval_required') error='approval_unavailable';
    // CAN-C and DEN-C use the same response and audit path even after preparation.
    const lockAnswer = ['approval_cancelled','approval_denied'].includes(error);
    const coveredLockAnswer = lockAnswer && (prepared?.covered || details?.request_key!==undefined);
    const auditPrepared = coveredLockAnswer ? undefined : prepared;
    const provisional = prepared;
    if (coveredLockAnswer) {
      const {__hash=prepared?.change_hash,request_key=prepared?.request_key,retry_after,client_action,__approved}=details??{};
      details={__hash,request_key,retry_after,__approved,...(client_action===undefined?{}:{client_action})};
      // Off: include preparation members in the covered lock answer.
      if (!mutated('covered-lock-answer-includes-preparation')) prepared=undefined;
    }
    const approval = {error}; let reader = false;
    if (prepared) approval.change_hash=prepared.change_hash;
    if (prepared && s) Object.assign(approval, {audience:s.audience, operation:req.operation, approver_types:mutated('refusal-lists-account-approver-types') ? s.approverTypes : this.#approverTypes(s,req.operation), max_lifetime:s.maxLifetime});
    // S63: only an approval_required refusal carries the change object; for an operation
    // that is not covered it is always included.
    if (prepared && (error==='approval_required' || mutated('change-on-every-refusal'))) approval.change = prepared.change;
    if (prepared?.covered) {
      // S67: a covered refusal carries request_key wherever the server computed one.
      approval.request_key = prepared.request_key;
      // S63/S68(1): a principal for which S60(a) does not hold gets no change and no
      // change_hash, before or after consumption; the hash is still recorded below.
      reader=this.coveredReader(req,prepared);
      // S30(d): an open-context cancel gives the non-reader shape even to a reader.
      const cancel = error==='approval_required' && prepared.contextToken && req.inputResponses?.approve?.action==='cancel' && !mutated('covered-cancel-shows-change-to-reader');
      if (cancel || mutated('covered-reader-omits-change') || (!mutated('covered-refusal-carries-change') && !reader)) { delete approval.change; delete approval.change_hash; }
    }
    if (this.pending && prepared && error==='approval_required') {
      // S68(2): the approval link is taken from the context, not from the record.
      const saved=prepared.approvalInfo&&!mutated('link-outside-transaction')?prepared.approvalInfo:undefined;
      const url = prepared.contextToken && !mutated('context-link-from-record') ? `${this.pending.baseURL}/approve/${prepared.contextToken}` : saved ? `${this.pending.baseURL}/approve/${saved.id}` : this.pending.url(prepared.change_hash);
      if (url) approval.approval_url=url;
      // S90: every approval_required refusal carries the pending record's expiry and the
      // interval at which a client sends the identical request again. For a covered
      // operation both come from the context, and the expiry is the context's.
      if (!mutated('approval-required-omits-poll-expiry')) {
        const expiry = prepared.contextToken ? this.pending.contextExpiry(prepared.contextToken) : saved?.expires ?? this.pending.pendingExpiry(prepared.change_hash);
        if (expiry !== undefined) {
          approval.pending_expires = expiry;
          approval.poll_interval = Math.min(30, Math.max(1, s.maxLifetime - 1));
        }
      }
    }
    // S77: text the system of record returned never reaches the answer; sorText stays
    // out of the members, and reaches the message only under its mutation.
    const { sorText, __hash, __approved, __causes, ...rest } = details ?? {};
    if (details) Object.assign(approval, rest);
    // S92: only a dismissed request with a surviving approval reports true.
    // Off: omit the member, force true, or put it on another refusal.
    if (this.pending && error==='approval_cancelled' && !mutated('approval-stands-missing'))
      approval.approval_stands = mutated('approval-stands-always-true') || __approved===true;
    if (this.pending && error!=='approval_cancelled' && mutated('approval-stands-on-other-refusal'))
      approval.approval_stands = false;
    // S59: approval_url belongs to approval_required and to no other refusal.
    // Off: link-on-cancelled puts the stored cancellation link on approval_cancelled.
    if (this.pending && error==='approval_cancelled' && mutated('link-on-cancelled')) {
      const cancelled=prepared?.covered||rest.request_key!==undefined
        ? this.db.prepare("SELECT token AS id FROM contexts WHERE request_key=? AND status='cancelled'").get(rest.request_key??prepared?.request_key)
        : this.db.prepare("SELECT id FROM pending WHERE hash=? AND status='cancelled'").get(prepared?.change_hash);
      if(cancelled)approval.approval_url=this.pending.baseURL+'/approve/'+cancelled.id;
    }
    if (this.pending && MESSAGES[error] && !Object.hasOwn(approval,'message')) approval.message = MESSAGES[error]({...approval,__approved,causes:this.#shownCauses(reader,__causes)}, this.now());
    // Off: cancelled-message-link leaks only the URL in the human message.
    if (this.pending && error==='approval_cancelled' && mutated('cancelled-message-link')) {
      const row=this.db.prepare("SELECT id FROM pending WHERE principal=? AND status='cancelled' ORDER BY rowid DESC LIMIT 1").get(req.principal);
      if(row)approval.message+=' '+this.pending.baseURL+'/approve/'+row.id;
    }
    if (mutated('leak-sor-error-text') && sorText) approval.message = (approval.message ?? '') + ' ' + sorText;
    const action=req.inputResponses?.approve?.action;
    // S27/S56: a request at the cap says it as well. Off: limit-omits-grant-status. Where no
    // setting can be read, nothing is said of a grant. Off: limit-explains-grant-without-settings.
    if(this.pending&&prepared&&(s||mutated('limit-explains-grant-without-settings'))&&(error==='approval_required'||(error==='approval_limit_reached'&&!mutated('limit-omits-grant-status')))&&!mutated('no-grant-reason')&&action!=='decline'&&(action!=='cancel'||mutated('cancel-carries-grant-status'))) {
      // S48/S56 (S65): the `grant_status` given to a principal not established to
      // see the definitions of the object type does not depend on which definitions exist.
      const definitions=authorize(this.sor,{id:req.principal},{account:req.account,operation:req.operation,change:prepared.change},'read').definitions;
      const reason=this.pending.grants.explain(prepared.change,prepared.records,{definitions});
      if(reason){approval.grant_status=reason.status;approval.message+=' '+reason.message;}
    }
    if (error === 'approval_required' && !this.pending) approval.issuers = this.db.prepare('SELECT issuer FROM issuers WHERE account=?').all(req.account).map(r => r.issuer);
    // The current and records refusal members are withdrawn (S66); the default mode
    // keeps them as it was before covered operations were implemented.
    if (prepared && !prepared.covered && (prepared.change.preconditions?.some(p => p.state_hash) || prepared.records) && this.coveredReader(req,prepared)) {
      if (prepared.change.preconditions?.some(p => p.state_hash)) approval.current = prepared.current;
      if (prepared.records) approval.records = prepared.records;
    }
    // S67: "The audit record carries it." Every audit entry of a covered request records
    // the request key (S67).
    const key = auditPrepared?.covered ? auditPrepared.request_key : rest.request_key;
    // A grant charge stopped by a lock has no committed claims to audit.
    const auditClaims = coveredLockAnswer ? mutated('covered-lock-audit-includes-claims')
      : !lockAnswer || !claims?.grant || mutated('uncovered-lock-audit-includes-grant-claims');
    const claimDetails=claims&&provisional&&auditClaims?this.details(provisional,claims):{};
    this.audit('refusal',req,{error,...(this.pending && error==='approval_cancelled' && approval.client_action!==undefined ? {...this.pending.clientAction(approval.client_action),...(mutated('veto-recorded-as-person')?{approver_id:'test-person',approver_type:'person'}:{source:'connection'})} : {}),...(auditPrepared ? {change_hash:auditPrepared.change_hash} : __hash ? {change_hash:__hash} : {}),...(key !== undefined && !mutated('audit-omits-request-key') ? {request_key:key} : {}),...claimDetails},'refused');
    return {ok:false,approval};
  }
  // Section 7: which cause of a conflict it was, only where S60(a) holds. Off:
  // conflict-cause-omitted, conflict-cause-told-to-any.
  #shownCauses(reader, causes) { return (reader || mutated('conflict-cause-told-to-any')) && !mutated('conflict-cause-omitted') ? causes : undefined; }
  #registeredIssuer(account, issuer) {
    if (this.unavailable.registry) refuse('approval_unavailable');
    const row = this.db.prepare('SELECT json FROM issuers WHERE account=? AND issuer=?').get(account,issuer);
    if (!row) refuse('approval_invalid');
    return JSON.parse(row.json);
  }
  #issuerKeyExpired(issuer, settings) {
    const ttl=Math.min(settings.keyCacheSeconds,settings.removalSeconds || settings.keyCacheSeconds);
    return issuer.cachedAt !== undefined && this.now()-issuer.cachedAt>=ttl;
  }
  #verifyReceiptBinding(req, parsed, issuer, key, settings, onVerified=()=>{}) {
    const {claims:c,header:h} = parsed;
    if (!key) refuse('approval_invalid');
    if (!(mutated('accept-alg-none') && h.alg === 'none')) {
      if (key.alg !== h.alg) refuse('approval_invalid');
      if (!mutated('skip-signature')) {
        try { if (!crypto.verify(h.alg === 'ES256' ? 'sha256' : null, Buffer.from(parsed.input), {key:crypto.createPublicKey({key,format:'jwk'}),dsaEncoding:'ieee-p1363'},parsed.signature)) refuse('approval_invalid'); } catch { refuse('approval_invalid'); }
      }
    }
    onVerified(c,parsed);
    if (!mutated('skip-issuer-scope') && (!issuer.operations.includes(req.operation) || !issuer.types.includes(c.approver.type))) refuse('approver_not_authorized');
    if (!mutated('skip-audience') && c.aud !== settings.audience) refuse('approval_invalid');
  }
  #approverTypes(settings, operation) {
    return settings.operationTypes?.[operation] ?? settings.approverTypes;
  }
  approverTypeAllowed(settings, operation, type) {
    return this.#approverTypes(settings, operation).includes(type);
  }
  // S66: a covered operation for which the account allows no approver type the
  // server-issued profile can give, and the refusal of every request for it, which carries
  // no change_hash.
  lacksServerIssuedType(operation, settings=this.settings()) {
    return this.coveredBy(settings, operation).any && !this.#hasServerIssuedApproverType(settings, operation);
  }
  serverIssuedTypeRefusal() { return Object.assign(new Refusal('approver_not_authorized'), { stepOne:true }); }
  #hasServerIssuedApproverType(settings, operation) {
    // Off: count any configured type as one the server-issued profile can issue.
    if (mutated('covered-counts-signed-approver-types')) return this.#approverTypes(settings, operation).length > 0;
    return this.approverTypeAllowed(settings, operation, 'person') || this.approverTypeAllowed(settings, operation, 'grant');
  }
  verify(token, req, p, onVerified=()=>{}) {
    let parsed; try { parsed = parseReceipt(token,mutated('accept-alg-none')); } catch { refuse('approval_invalid'); }
    const {claims:c,header:h} = parsed;
    const issuer=this.#registeredIssuer(req.account,c.iss);
    let key = issuer.keys.find(k => k.kid === h.kid);
    const expired=this.#issuerKeyExpired(issuer,this.settings());
    if (!key || expired) {
      if (this.unavailable.keys) refuse('approval_unavailable');
      const updated = this.db.prepare('UPDATE issuers SET refreshed=?,refreshes=refreshes+1 WHERE account=? AND issuer=? AND refreshed<=?').run(this.now(),req.account,c.iss,this.now()-60);
      if (updated.changes && this.keyRefresh) {
        issuer.keys = this.keyRefresh(req.account,c.iss); if (!Array.isArray(issuer.keys)) refuse('approval_unavailable');
        // S26: a source that gives a key with private members gave no usable list, so nothing of it
        // is stored and the keys held stay with their time. Off: private-fetched-key-stored.
        if (privateMembersOf(issuer.keys).length && !mutated('private-fetched-key-stored')) refuse('approval_unavailable');
        issuer.cachedAt = this.now();
        this.db.prepare('UPDATE issuers SET json=? WHERE account=? AND issuer=?').run(JSON.stringify(issuer),req.account,c.iss);
      }
      else if (expired) refuse('approval_unavailable');
      key = issuer.keys.find(k => k.kid === h.kid);
    }
    this.#verifyReceiptBinding(req,parsed,issuer,key,this.settings(),onVerified);
    return c;
  }
  // What an outcome row keeps beside the outcome, its entries' outcomes included. For a
  // covered operation the stored approved change and its record set are kept, so a repeat
  // can be answered (and a reader shown the stored change's hash) without rebuilding
  // state (S69).
  #outcomeExtra(p, extra) {
    return p.covered ? { ...extra, change:p.change, records:p.records ?? null, copies:p.copies ?? [] } : extra;
  }
  // S80/S77/S25: the outcome of a consumed approval, held for as long as the consumed
  // record is held (the sandbox keeps it indefinitely) and replayed to a repeat.
  // S13/S25/S69(3): the row is written as `unknown` inside the consumption
  // transaction (see consume), so it exists from the moment the approval is consumed.
  // This is the compare-and-set that follows: it moves the outcome from unknown to what
  // is now known and never replaces a terminal outcome. It returns whether it applied.
  storeOutcome(p, c, outcome, extra = {}) {
    const json = JSON.stringify(this.#outcomeExtra(p, extra));
    if (mutated('outcome-overwrites-terminal')) { this.db.prepare('INSERT OR REPLACE INTO outcomes VALUES(?,?,?,?,?,?,?)').run(c.iss, c.jti, p.change_hash, outcome, this.now(), json, p.request_key ?? null); return true; }
    const set = this.db.prepare("UPDATE outcomes SET change_hash=?, outcome=?, at=?, json=?, request_key=? WHERE issuer=? AND jti=? AND outcome='unknown'").run(p.change_hash, outcome, this.now(), json, p.request_key ?? null, c.iss, c.jti).changes;
    if (set) return true;
    // No row at all (a store written before the placeholder existed): record it once.
    return !!this.db.prepare('INSERT OR IGNORE INTO outcomes VALUES(?,?,?,?,?,?,?)').run(c.iss, c.jti, p.change_hash, outcome, this.now(), json, p.request_key ?? null).changes;
  }
  // The terminal outcome and its audit record in one transaction. If the audit record
  // cannot be written, the transaction rolls back and the outcome stays as it was
  // (unknown); a failure to record never turns a write that ran into one that did not.
  recordOutcome(req, p, c, outcome, extra, auditDetail, auditOutcome) {
    const own = !this.db.isTransaction;
    if (own) this.db.exec('BEGIN IMMEDIATE');
    try {
      const applied = this.storeOutcome(p, c, outcome, extra);
      // Off: forget a default operation's unknown approval at the S13 period,
      // ignoring the longer documented retention floor that consumption applied.
      if (applied && outcome==='unknown' && !p.covered && c.iss==='server' && (mutated('default-unknown-not-retained') || (mutated('unknown-dropped-without-tag') && !acceptsChangeTag(req.operation))))
        this.db.prepare('UPDATE pending SET expires=? WHERE id=?').run(this.now()+this.settings().maxLifetime+this.settings().skew,c.jti);
      if (applied) this.audit('outcome', req, auditDetail, auditOutcome);
      if (own) this.db.exec('COMMIT');
      return applied;
    } catch (e) { if (own) this.db.exec('ROLLBACK'); throw e; }
  }
  // S25: the write is about to be sent. Recorded before the send, so that after a crash
  // the unknown outcome says that the write may have been sent.
  #markSent(p, c) {
    const row = this.db.prepare("SELECT json FROM outcomes WHERE issuer=? AND jti=? AND outcome='unknown'").get(c.iss, c.jti);
    if (!row) return;
    let held = {}; try { held = JSON.parse(row.json ?? '{}'); } catch {}
    this.db.prepare("UPDATE outcomes SET json=? WHERE issuer=? AND jti=? AND outcome='unknown'").run(JSON.stringify({ ...held, sent:true, placeholder:true }), c.iss, c.jti);
  }
  #outcomeRow(where, ...args) {
    const r = this.db.prepare(`SELECT * FROM outcomes WHERE ${where}`).get(...args); if (!r) return undefined;
    const row = { outcome:r.outcome, at:r.at, iss:r.issuer, jti:r.jti, change_hash:r.change_hash, ...(r.request_key === null ? {} : { request_key:r.request_key }) };
    try { return { ...row, ...JSON.parse(r.json ?? '{}') }; } catch { return row; }
  }
  // Whether this instance is still carrying out the execution an outcome row belongs to.
  isRunning(row) { return this.inFlight.has(row.iss+':'+row.jti) || (row.request_key !== undefined && this.inFlight.has('rk:'+row.request_key)); }
  outcomeByJti(iss, jti) { return this.#outcomeRow('issuer=? AND jti=?', iss, jti); }
  outcomeByHash(change_hash) { return this.#outcomeRow('change_hash=?', change_hash); }
  outcomeByRequestKey(request_key) { return this.#outcomeRow('request_key=?', request_key); }
  // Test hook: the system of record reports the outcome of an execution whose response
  // was lost (Setup, "a lost outcome"). A compare-and-set from unknown, like every other
  // change of an outcome (S69(3): "An unknown-outcome answer becomes the recorded outcome
  // when the server learns the outcome of that execution").
  // The same settles an entry whose outcome was unknown in a request that has another
  // outcome, such as `partial`. A recorded outcome with nothing unknown is never changed.
  learnOutcome(change_hash, patch) {
    const row = this.db.prepare('SELECT issuer,jti,outcome,json FROM outcomes WHERE change_hash=?').all(change_hash)
      .find(r => this.outcomeUnsettled({ ...JSON.parse(r.json ?? '{}'), outcome:r.outcome }));
    if (row) { const held = JSON.parse(row.json ?? '{}'); delete held.placeholder; delete held.entries; this.db.prepare('UPDATE outcomes SET outcome=?, json=? WHERE issuer=? AND jti=? AND outcome=? AND json IS ?').run(patch.outcome, JSON.stringify({ ...held, ...patch }), row.issuer, row.jti, row.outcome, row.json); }
  }
  // S69(3), S80: whether the outcome of a consumed approval, or that of an entry, is unknown.
  outcomeUnsettled(row) {
    return row?.outcome === 'unknown' || (!mutated('unknown-entry-counts-as-settled') && !!row?.entries?.some?.(e => e.outcome === 'unknown'));
  }
  // S77 with S78: the applied-to identifier of a misdirected write is returned only where
  // all three of S77's conditions hold. (1) S77 permits "the identifier of a record, where
  // the server can establish that this write created it": a create the store applied to a
  // new identifier created that record, while a write that took effect on a record that
  // already existed (a merge-into target, or a create replacing one) did not. (2) The
  // identifier MUST conform to the documented format (`ID_FORMAT`), a pattern the system of
  // record's own identifiers satisfy; one that does not is withheld. (3) It is data read
  // from the system of record, so S60 establishes the principal's read permission for that
  // record before it is returned. Otherwise the identifier is withheld and the entry says
  // so. Off: leak-applied-identifier, return-unchecked-identifier.
  entryIdentifier(req, id, applied) {
    if (mutated('leak-applied-identifier')) return { applied_identifier:id };
    if (!applied?.created || !ID_FORMAT.test(id) || mutated('return-unchecked-identifier')) return { identifier_withheld:true };
    const may = authorize(this.sor, { id:req.principal }, { account:req.account, operation:req.operation, scope:{ names:[], records:[id] } }, 'read').allowed;
    return may ? { applied_identifier:id } : { identifier_withheld:true };
  }
  // The outcome that what went wrong gives the entry it is about.
  #failureOutcome(error, sent) {
    return !sent ? 'execution_failed' : error.message === 'conflict' ? 'conflict' : error.lost && !mutated('unknown-as-execution-failed') ? 'unknown' : 'execution_failed';
  }
  // S77: each entry the client sent has its own outcome, and S19 permits the same record to
  // appear more than once, so outcomes are indexed by entry position: the store writes
  // entries in order and `applied` holds the leading ones that wrote. The entry a failure is
  // about has the outcome of that failure, and every entry after it was never sent. Where
  // the failure names no entry it is about them all. Off: partial-indexed-by-id collapses
  // two entries for one record.
  #entryOutcomes(p, applied, error, failure, sent) {
    // Off: report the entry whose answer was lost after others were written as failed.
    if (applied.length && error?.lost && mutated('partial-lost-entry-as-execution-failed')) failure = 'execution_failed';
    const byId = mutated('partial-indexed-by-id') && error ? new Map(applied.map(a => [a.id, a])) : undefined;
    return p.entries.map((x, index) => {
      const done = byId ? byId.get(x.id) : applied[index];
      if (done) return entryOutcome(x, done.to === done.id ? 'success' : 'misdirected');
      if (!error) return entryOutcome(x, 'success');
      return entryOutcome(x, !sent || (error.entryIndex !== undefined && index >= error.entryIndex + (error.unsent ? 0 : 1)) ? 'not_sent' : failure);
    });
  }
  // The entries as an answer carries them. The identifier a misdirected write was applied to
  // is decided again for each answer (S60, S77).
  #shownEntries(req, entries, applied) {
    if (!entries) return (applied ?? []).map(a => a.to === a.id ? { id:a.id, outcome:'success' } : { id:a.id, outcome:'misdirected', ...this.entryIdentifier(req, a.to, a) });
    return entries.map((e, index) => e.outcome !== 'misdirected' ? e : { ...e, ...(applied?.[index] ? this.entryIdentifier(req, applied[index].to, applied[index]) : { identifier_withheld:true }) });
  }
  // S28(2): reserves the records for this request's check and write, across every instance
  // on the store, and returns the reservation, or undefined where another guarded write
  // held one of them for longer than CHECK_WAIT_SECONDS. All of them are taken in one step,
  // so two requests cannot each hold what the other waits for. Real time, not the sandbox's
  // settable clock: it orders instances. A stopped instance's reservation ends by itself.
  #excludeOtherWrites(account, records) {
    const holder = crypto.randomUUID(), started = performance.now(), waited = () => performance.now()-started > Core.CHECK_WAIT_SECONDS*1000;
    for (;;) {
      this.db.exec('BEGIN IMMEDIATE');
      try {
        this.db.prepare('DELETE FROM write_exclusions WHERE until<=?').run(Date.now());
        const taken = r => this.db.prepare('SELECT 1 FROM write_exclusions WHERE account=? AND record=?').get(account, r);
        const free = !waited() && !records.some(taken);
        const at = Date.now(), until = at+(Core.CHECK_BOUND_SECONDS+Core.ANSWER_WAIT_SECONDS)*1000;
        // Off: reserved-record-by-record takes the free records of a request that must wait.
        if (free || mutated('reserved-record-by-record')) for (const r of records.filter(r => !taken(r))) this.db.prepare('INSERT INTO write_exclusions VALUES(?,?,?,?)').run(account, r, holder, until);
        this.db.exec('COMMIT');
        if (free) return { holder, at };
      } catch (e) { this.db.exec('ROLLBACK'); throw e; }
      if (waited()) return undefined;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
    }
  }
  // A reservation that cannot be removed ends at its time; the write's outcome stands.
  #endExclusion(exclusion) {
    if (exclusion?.holder && !mutated('reservation-outlives-write')) try { this.db.prepare('DELETE FROM write_exclusions WHERE holder=?').run(exclusion.holder); } catch {}
  }
  // S28(1), S64, S78: the check before the write, one read for each record the request
  // names. `found` says for each whether it is clear, a conflict, or was not answered; a
  // read that fails is not a finding (S64). `late` says whether more than the bound has
  // passed since the first read was sent, on the server's clock or in real time. Real time
  // is counted from the reservation, just before that read, so that a server held in
  // between cannot send after its reservation ended.
  #checkRecords(req, p, names, reserved = Date.now()) {
    const at = this.now(), started = performance.now(), found = new Map(), causes = new Set();
    for (const id of names) {
      let read;
      try { read = resolveIdentifier(this.sor, req.account, id); }
      catch { found.set(id, mutated('failed-check-as-conflict') ? 'conflict' : 'incomplete'); continue; }
      const gone = read.redirected || (p.action === 'create' ? read.exists : !read.exists);
      const changed = !mutated('check-finds-existence-only') && p.bound.some(b => b.record === id && !stateHolds(b, read.present ? read.record : undefined));
      found.set(id, gone || changed ? 'conflict' : 'clear');
      if (gone || changed) causes.add(read.redirected || !gone ? 'changed' : p.action === 'create' ? 'exists' : 'gone');
    }
    this.sor.hit('after-check', { req, p });
    const all = [...found.values()];
    return { found, causes:[...causes], clear:all.every(x => x === 'clear'), reason:all.includes('conflict') ? 'pre_write_check' : 'check_incomplete',
      // Off: check-bound-ignores-real-time counts the server's clock alone.
      late:() => !mutated('check-bound-ignored') && (this.now()-at > Core.CHECK_BOUND_SECONDS || !mutated('check-bound-ignores-real-time') && Math.max(performance.now()-started, Date.now()-reserved) > Core.CHECK_BOUND_SECONDS*1000) };
  }
  // S69/S80: the answer to an identical request whose approval was consumed, from the
  // durable outcome row alone. It runs before any read of record state, before the
  // record-scope check of step 1 (S30) and before any grant is matched or any
  // approval record opened (S69(1)). `identity` is what the request is before any state.
  replayIfConsumed(req, identity) {
    const prior=this.consumedOutcome(identity);
    if(!prior)return undefined;
    return identity.covered?this.coveredReplay(req,identity.request_key,prior):this.replayAnswer(req,identity.p,undefined,prior);
  }
  // S69(5)/S80: an in-progress answer keeps the time recorded at consumption.
  inProgressOutcome(prior) {
    return {...prior,outcome:'in_progress',at:mutated('consumption-cancel-replay-clock')?this.now():prior?.at??this.now()};
  }
  // The decision transaction rechecks this same durable state: another request may
  // have consumed the approval while this one completed record-scoped step 1.
  consumedOutcome(identity) {
    if (mutated('replay-after-state-read')) return undefined;
    if (identity.covered) {
      // S69(1): a repeat of a consumed request key never executes, matches a grant or
      // opens an approval record; the answer comes before any rebuild of state.
      const prior = this.outcomeByRequestKey(identity.request_key);
      const running = this.inFlight.has('rk:'+identity.request_key) && !mutated('ignore-in-progress');
      if (!prior && !running) return undefined;
      if (mutated('covered-replay-executes')) return undefined; // the repeat falls through and runs again
      if (!running && prior.placeholder && mutated('unknown-outcome-as-approval-used')) refuse('approval_used');
      return running ? this.inProgressOutcome(prior) : prior;
    }
    // An operation that is not covered, in the server-issued profile: the approval is
    // found by the change hash (step 3), which is the request's identity. A receipt of
    // the signed-receipts profile is its own identity and is answered at step 10, after
    // it has been verified (Section 6; see AMBIGUITIES.md).
    const p = identity.p;
    if (!this.pending || !p) return undefined;
    if (mutated('replay-bare-approval-used') || mutated('grant-double-execution')) return undefined;
    // S30: even a veto on a consumed request returns its retained outcome.
    const prior = this.outcomeByHash(p.change_hash);
    if (!prior) return undefined;
    const running = this.inFlight.has(prior.iss + ':' + prior.jti) && !mutated('ignore-in-progress');
    if (!running && prior.placeholder && mutated('unknown-outcome-as-approval-used')) refuse('approval_used');
    return running ? this.inProgressOutcome(prior) : prior;
  }
  // Off: unknown-outcome-sent-again sends a write whose outcome is unknown again, which S25
  // forbids. No other code sends a write for a repeat.
  #sentAgainWhenMutated(req, entries, args) {
    if (mutated('unknown-outcome-sent-again')) this.sor.write(req.account, entries, actionFor(req.operation, args), args.objectType);
  }
  // S80: the answer to a request forbidden because its approval was consumed.
  replayAnswer(req, p, c, row) {
    // Off: S80 forbids deciding an execution's unknown outcome from later record state.
    if (!p?.covered && row.outcome==='unknown' && mutated('unknown-decided-by-state')) {
      const matches=p.entries.every(e=>jcsTotal(currentAt(this.sor.get(req.account,e.id)?.properties,e.properties??{}))===jcsTotal(e.properties??{}));
      const patch={outcome:matches?'success':'execution_failed',...(matches?{changed:p.entries.length}:{})};
      this.learnOutcome(p.change_hash,patch);row={...row,...patch};
    }
    const grantId = c?.grant?.id ?? row.grantId;
    const grantMember = this.pending && grantId ? { grant:this.pending.grants.get(grantId) } : {};
    const tail = acceptsChangeTag(req.operation) ? ' A new write needs a new value of the change_tag argument.' : '';
    const mark = (message, extra = {}) => ({ outcome:row.outcome, at:row.at, sent_now:false, message, ...extra });
    if (row.outcome === 'in_progress') return { ok:true, result:{ recorded_outcome:mark('The earlier request is still being carried out. Nothing was sent now. Ask again in a moment to learn the outcome.') }, ...grantMember };
    if (row.outcome === 'unknown') {
      this.#sentAgainWhenMutated(req, p.entries, p.change.arguments);
      return { ok:true, result:{ recorded_outcome:mark('The outcome of the earlier approved write is not known. Nothing was sent now. If the write is still wanted, ask for it again as a new change, which needs a new approval.'+tail) }, ...grantMember };
    }
    if (row.outcome === 'success' || row.outcome === 'misdirected') {
      const entries = row.outcome === 'misdirected' ? { entries:this.#shownEntries(req, row.entries, row.applied) } : {};
      return { ok:true, result:{ changed:row.changed, ...entries, recorded_outcome:mark(recordedSentence(row.at)+tail) }, ...grantMember };
    }
    // S17: a recorded `partial` is a result, so the replay of it is a result too
    // (S17), and it carries the same outcome and per-entry outcomes it was recorded with.
    if (row.outcome === 'partial') return { ok:true, result:{ outcome:'partial', changed:row.changed, entries:this.#shownEntries(req, row.entries, row.applied), recorded_outcome:mark(recordedSentence(row.at)+tail) }, ...grantMember };
    // A recorded conflict or execution_failed remains a refusal (S65, S80). Section 7: its
    // `recorded_outcome` object carries the same `message` the refusal does.
    const base = this.pending && MESSAGES[row.outcome] ? MESSAGES[row.outcome]({}) + ' ' : '';
    const message = base + recordedSentence(row.at)+tail;
    const readOutcome = mutated('recorded-outcome-omits-message') ? { outcome:row.outcome, at:row.at, sent_now:false } : { outcome:row.outcome, at:row.at, sent_now:false, message };
    const answer = this.refusal(req, row.outcome, p, c, { recorded_outcome:readOutcome, message });
    return { ...answer, ...grantMember };
  }
  // S69/S80 for a covered operation: the answer to an identical request after
  // consumption, given before the server rebuilds record state or applies the
  // selection limit (S67). It carries request_key (S67); a non-reader gets no change
  // and no change_hash (S68(1)); a reader gets the stored change's hash. The message
  // says that nothing was sent now and that a new write needs a new value of the
  // distinguishing argument (S69(2)).
  coveredReplay(req, request_key, row) {
    const grantMember = this.pending && row.grantId ? { grant:this.pending.grants.get(row.grantId) } : {};
    const reader = row.change ? this.coveredReader(req, { change:row.change, records:row.records, copies:row.copies ?? [] }) : false;
    const base = { request_key, ...(reader ? { change_hash:row.change_hash } : {}) };
    const tail = ' A new write needs a new value of the change_tag argument.';
    const mark = message => ({ outcome:row.outcome, at:row.at, sent_now:false, message });
    if (row.outcome === 'in_progress') return { ok:true, result:{ ...base, recorded_outcome:mark('The earlier request is still being carried out. Nothing was sent now. Ask again in a moment to learn the outcome.') }, ...grantMember };
    if (row.outcome === 'unknown') {
      this.#sentAgainWhenMutated(req, row.change?.arguments.records ?? row.records?.map(id => ({ id, properties:row.change.arguments.set })), row.change?.arguments);
      return { ok:true, result:{ ...base, recorded_outcome:mark('The outcome of the earlier approved write is not known. Nothing was sent now. If the write is still wanted, ask for it again as a new change with a new value of the change_tag argument, which needs a new approval.') }, ...grantMember };
    }
    if (row.outcome === 'success' || row.outcome === 'misdirected') {
      const entries = row.outcome === 'misdirected' ? { entries:this.#shownEntries(req, row.entries, row.applied) } : {};
      return { ok:true, result:{ ...base, changed:row.changed, ...entries, recorded_outcome:mark(recordedSentence(row.at) + tail) }, ...grantMember };
    }
    // S17: a recorded `partial` is a result, so the covered replay is a
    // result too, with the per-entry outcomes it was recorded with.
    if (row.outcome === 'partial') return { ok:true, result:{ ...base, ...(mutated('covered-partial-replay-omits-outcome') ? {} : { outcome:'partial' }), changed:row.changed, entries:this.#shownEntries(req, row.entries, row.applied), recorded_outcome:mark(recordedSentence(row.at) + tail) }, ...grantMember };
    // A recorded conflict or execution_failed remains a refusal (S65, S80). Section 7: its
    // `recorded_outcome` object carries the same `message` the refusal does.
    const message = (this.pending && MESSAGES[row.outcome] ? MESSAGES[row.outcome]({causes:this.#shownCauses(reader,row.causes)}) + ' ' : '') + recordedSentence(row.at) + tail;
    const readOutcome = mutated('recorded-outcome-omits-message') ? { outcome:row.outcome, at:row.at, sent_now:false } : { outcome:row.outcome, at:row.at, sent_now:false, message };
    const approval = { error:row.outcome, ...base, recorded_outcome:readOutcome, message };
    this.audit('refusal', req, { error:row.outcome, change_hash:row.change_hash, request_key }, 'refused');
    return { ok:false, approval, ...grantMember };
  }
  // The key under which this instance marks the execution of a consumed approval.
  #writeKey(p, c) { return p.covered ? 'rk:' + p.request_key : c.iss + ':' + c.jti; }
  // S13: "Consumption MUST be one atomic, durable transaction ... covering the receipt
  // identifier, the grant counter and the consumption record, and MUST complete before
  // execution starts." The same transaction writes the outcome as unknown, so a crash at
  // any later point leaves a recorded (unknown) outcome for the identical request (S25,
  // S69(3), S80), and marks the execution as running on this instance.
  consume(req, p, c, receipt) {
    if (this.unavailable.store) refuse('approval_unavailable');
    this.sor.hit('before-consume',{req,p,c});
    const writeKey = this.#writeKey(p, c); let marked = false;
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.sor.hit('before-grant-charge',{req,p,c});
      // An outcome recorded since lookup. No switch: the record-status re-check below and the
      // grant unit's own checks catch the same races, so this check cannot be isolated.
      if (this.consumedOutcome({covered:p.covered,request_key:p.request_key,p}))
        throw RECHECK_CONSUMPTION;
      // S28(4): a request in flight does not complete once the mode is no longer enabled.
      // This step closes the operation's records and commits that; it consumes nothing.
      if (p.covered && !mutated('mode-off-ignored-at-consumption') && this.closeWhereModeOff(req.operation)) {
        this.db.exec('COMMIT');
        throw this.modeOffRefusal();
      }
      // S66, S13: the same where the account no longer allows the operation an approver type
      // the server-issued profile can give. This server applies approver types in flight, so a
      // request already matched to a grant gets the refusal too, as from step 1, and charges
      // nothing. Off: leave it to the re-checks below, which can end at the repeat bound.
      if (p.covered && this.pending && !mutated('no-type-ignored-at-consumption') && this.lacksServerIssuedType(req.operation)) {
        this.closeWithoutServerIssuedType();
        this.db.exec('COMMIT');
        throw this.serverIssuedTypeRefusal();
      }
      // S81: from here on nothing outside this transaction can change them.
      const settings=this.settings();
      if (c.iss==='server' && this.pending && !c.grant) {
        const record=this.db.prepare('SELECT status,hash,context,claims FROM pending WHERE id=?').get(c.jti);
        const ctx=p.covered ? this.pending.contextOf(p.contextToken) : undefined;
        // Off: ignore the approval status, the S85 binding or the context expiry, respectively.
        if (!record || (!mutated('consumption-ignores-record-status') && record.status!=='approved') ||
            record.hash!==p.change_hash ||
            JSON.stringify(JSON.parse(record.claims))!==JSON.stringify(c) ||
            (!mutated('consumption-ignores-binding') && !this.pending.approvalBinds(c)) ||
            (p.covered && (record.context!==p.contextToken || ctx?.status!=='open' || ctx.request_key!==p.request_key ||
              (!mutated('consumption-ignores-context-expiry') && ctx.expires<=this.now()))))
          throw RECHECK_CONSUMPTION;
      }
      // Server grants issue fresh claims when the grant unit charges. Other receipts
      // must still pass step 7 with the settings in force inside this transaction.
      // Off: skip step 7 only inside the consumption transaction.
      if (!(c.iss==='server' && c.grant) && !mutated('skip-expiry') &&
          !mutated('consumption-ignores-time-checks') && !this.approvalTimeValid(c))
        throw RECHECK_CONSUMPTION;
      // S13: use only the registered, current key inside the transaction. If the
      // cache needs a refresh, the ordinary verification on the next pass handles it.
      if (receipt && !mutated('consumption-ignores-signed-authority')) {
        try {
          const issuer=this.#registeredIssuer(req.account,c.iss);
          if (this.#issuerKeyExpired(issuer,settings)) throw RECHECK_CONSUMPTION;
          const key=issuer.keys.find(k=>k.kid===receipt.header.kid);
          this.#verifyReceiptBinding(req,receipt,issuer,key,settings);
        } catch(e) {
          if (e instanceof Refusal) throw RECHECK_CONSUMPTION;
          throw e;
        }
      }
      // Off: skip the account's step 9 re-check inside consumption for every approval type.
      if (!mutated('consumption-ignores-account-approver-type') &&
          ((p.covered && !this.#hasServerIssuedApproverType(settings, req.operation)) ||
            (!mutated('skip-approver-type') && !this.approverTypeAllowed(settings,req.operation,c.approver.type))))
        throw RECHECK_CONSUMPTION;
      if (!mutated('skip-single-use') && this.db.prepare('SELECT 1 FROM used WHERE issuer=? AND jti=?').get(c.iss,c.jti)) {
        // S80: while the outcome is held the repeat gets the recorded outcome; a bare
        // approval_used is given only where the server no longer holds it.
        if (mutated('replay-bare-approval-used')) refuse('approval_used');
        const key = this.#writeKey(p,c);
        const row = this.outcomeByJti(c.iss, c.jti);
        if (!mutated('ignore-in-progress') && this.inFlight.has(key)) throw Object.assign(Error('recorded'),{ recorded:this.inProgressOutcome(row) });
        if ((!row || row.placeholder) && mutated('unknown-outcome-as-approval-used')) refuse('approval_used');
        throw Object.assign(Error('recorded'),{ recorded:row ?? { outcome:'unknown', at:this.now() } });
      }
      if (c.iss==='server'&&c.grant) this.pending.grants.charge(req,p,c);
      else if (c.grant) {
        const g = c.grant; const count = recordCount(p.change);
        if (count === undefined) refuse('grant_exceeded');
        // S46: "Each write under a grant MUST also be one that the person who made the
        // grant is permitted to make at that moment, on those records (S22 applied at
        // use)." Step 10 of Section 6: "If a grant check fails, refuse with
        // `grant_exceeded` ... and record nothing as used." In the signed-receipts
        // profile the grantor is the receipt's approver; the server's own model answers
        // for a person it knows (see authorize.mjs, modelKnows, and AMBIGUITIES.md).
        if (!mutated('signed-grant-skips-authority') && modelKnows(this.sor, req.account, c.approver.id)
          && !authorize(this.sor, { id:c.approver.id, authenticated:true }, { account:req.account, operation:req.operation, change:p.change, records:p.records }, 'grant').allowed) refuse('grant_exceeded');
        const old = this.db.prepare('SELECT * FROM grants WHERE account=? AND issuer=? AND id=?').get(req.account,c.iss,g.id);
        if (this.now() >= g.expires || (old && (old.max_records !== g.max_records || old.expires !== g.expires))) refuse('grant_exceeded');
        if (!mutated('skip-grant-limit') && (old?.charged ?? 0) + count > g.max_records) refuse('grant_exceeded');
        this.db.prepare('INSERT INTO grants VALUES(?,?,?,?,?,?) ON CONFLICT(account,issuer,id) DO UPDATE SET charged=charged+excluded.charged').run(req.account,c.iss,g.id,g.max_records,g.expires,count);
      }
      this.db.prepare('INSERT OR IGNORE INTO used VALUES(?,?,?)').run(c.iss,c.jti,c.exp+this.settings().skew);
      if(c.iss==='server') {
        // S13, S35: a consumed record a grant could approve again is kept
        // for at least the longer of the S13/S35 period and the pending lifetime, so the
        // identical retry is still answered from it (S69, S80) and never matches the grant
        // again while the grant could still apply. The record's stored expiry is raised to
        // that floor; cleanup then discards it no earlier. Off: consumed-record-not-retained.
        const floor = this.pending && !mutated('consumed-record-not-retained') ? this.pending.retentionSeconds() : 0;
        this.db.prepare("UPDATE pending SET status='consumed', expires=max(expires,?) WHERE id=?").run(this.now()+floor,c.jti);
      }
      // S35/S50/S68(6): when an approval is consumed, every other pending or approved
      // record for the same change hash — for a covered operation, for the same request
      // key, including the context's open record — is closed as superseded in the same
      // atomic step, and its page says that the change already ran under another
      // approval. The context stops counting toward the limit (S70).
      if (p.contextToken) {
        this.db.prepare("UPDATE pending SET status='superseded', hash=hash||'#'||id WHERE context=? AND id<>? AND status IN ('pending','approved')").run(p.contextToken,c.jti);
        this.db.prepare("UPDATE contexts SET status='consumed' WHERE token=?").run(p.contextToken);
      }
      else if(c.iss==='server') this.db.prepare("UPDATE pending SET status='superseded', hash=hash||'#'||id WHERE hash=? AND id<>? AND status IN ('pending','approved')").run(p.change_hash,c.jti);
      // The outcome of this consumption, unknown until recordOutcome says otherwise.
      if (!mutated('consume-without-placeholder'))
        this.db.prepare('INSERT OR REPLACE INTO outcomes VALUES(?,?,?,?,?,?,?)').run(c.iss, c.jti, p.change_hash, 'unknown', this.now(), JSON.stringify(this.#outcomeExtra(p, { sent:false, placeholder:true, grantId:c.grant?.id })), p.request_key ?? null);
      const id = this.audit('consumption',req,this.details(p,c),'consumed');
      this.inFlight.add(writeKey); marked = true;
      this.db.exec('COMMIT'); return id;
    } catch (e) { if (marked) this.inFlight.delete(writeKey); if (this.db.isTransaction) this.db.exec('ROLLBACK'); throw e; }
  }
  // S67: "The audit record carries it": the request key of a covered operation is part
  // of the consumption and outcome records. Every consumption and outcome record also
  // carries the `config_hash` of the deployment record the request was verified under (S87,
  // S13), also where a setting changed before the record is written.
  details(p,c) { return { change_hash:p.change_hash, ...(p.covered && !mutated('audit-omits-request-key') ? {request_key:p.request_key} : {}), receipt_id:c.jti, issuer:c.iss, approver_type:c.approver.type, approver_id:c.approver.id, ...(c.grant ? {grant_id:c.grant.id,...(c.grant.shape?{grant_shape:c.grant.shape}:{})} : {}), ...(c.policy ? {policy:c.policy} : {}), ...(mutated('consumption-omits-config-hash') ? {} : {config_hash:(!mutated('consumption-hash-at-write') && p.config_hash) || this.configHash(p.change.account)}) }; }
  handle(req) { return this.#handle(req,0); }
  #handle(req, consumptionRepeats) {
    let p,c,request_key,receipt;
    try {
      // S87, S13: the settings this request is verified under. Their deployment record is in
      // the audit chain before anything else is done for the request. None where no setting can be read.
      const inForce = mutated('deployment-record-missing-at-start') ? { settings:this.settings(), config_hash:this.configHash(req.account) } : this.settingsInForce(req.account);
      // ---- shape. One parse of what the transport received; no state, no hash.
      const shaped = shapeRequest(req);
      const subject = { id:req.principal };
      // ---- authorize, step 1 of Section 6: "Authenticate the credential and apply its
      // ordinary permission checks. A request the credential may not make is refused as
      // usual and consumes nothing." Step 2 checks the input, so a principal that may not
      // use the operation at all is refused here whatever its input is (S65).
      if (!authorize(this.sor, subject, { account:req.account, operation:req.operation }, 'write').allowed) refuse('permission_denied');
      // S66: "Where the server does not offer the server-issued profile for a covered
      // operation, or the account allows no approver type for it in that profile, the
      // server MUST refuse every request for it with `approver_not_authorized`, without
      // reading record state and with no `change_hash`." A query is a covered operation
      // (S67), and the default mode (preconditions off) offers no server-issued profile
      // for it, so it is refused here before preparing a change: no SOR read, no count,
      // no manifest hash, no approval link, and the same answer on every call. S60(c)'s
      // ordinary step 1 permission_denied above still comes first for a principal that
      // may not write at all.
      const modeOff = this.modeOff(req.operation, inForce?.settings);
      // S81: an operation that needs the mode is handled below, every other one refused here.
      // A repeat takes from the defaults what its request key needs and nothing else: `preconditions`
      // (the value read at start, or on) and the audience, where no deployment record states one.
      const ofRepeat = ({ audience, preconditions }) => ({ audience, preconditions });
      const s = inForce ? inForce.settings : modeOff ? ofRepeat(this.settings('repeat')) : this.settings(), config_hash = inForce?.config_hash;
      if (!s || (!inForce && !modeOff)) refuse('approval_unavailable');
      const cov = this.coveredBy(s, req.operation);
      let audience = s.audience; // the one the request key holds
      // S28, S29: an operation whose write the system of record cannot make conditional is
      // refused here, before any record state is read, unless it is offered in the checked,
      // not atomic mode. A repeat of a consumed request key that carries no receipt goes on
      // to its recorded outcome, also where no setting can be read (S28(4), S81).
      if (modeOff) {
        this.#closeStep(req.operation);
        if (!inForce) audience = this.#lastAudience(req.account) ?? audience;
        const key=shaped.ok && s.preconditions ? this.requestKey(changeObject({ account:shaped.account, principal:shaped.principal, operation:shaped.operation, args:shaped.args, audience, approvalFields:APPROVAL_FIELDS })) : undefined;
        if (mutated('mode-refusal-carries-request-key')) request_key=key;
        if (key===undefined || ((shaped.receiptFault || shaped.token!==undefined) && !mutated('mode-off-answers-repeat-with-receipt')) || !this.consumedOutcome({ covered:true, request_key:key }) || mutated('mode-off-refuses-consumed-repeat')) throw this.modeOffRefusal();
      }
      const covered = cov.any && !!s.preconditions;
      // S66, S72: whether the account allows such a type is a setting. Where none can be read, only
      // a repeat of a consumed request key gets here, and S69 answers it in either case, so neither
      // S66 nor the check of S72, which S66 precedes, is decided. Off: unread-repeat-judged-by-defaults.
      const typesOf = inForce ? s : mutated('unread-repeat-judged-by-defaults') ? this.settings('repeat') : undefined;
      const noServerIssuedType = covered && !!typesOf && !this.#hasServerIssuedApproverType(typesOf, req.operation);
      // S66: this step finds that the account allows no type the server-issued profile can
      // give, also where the setting was changed by an instance without the approval records.
      // It closes the operation's records whatever the request is then answered, a refusal of
      // its input included. Off: no-type-closed-after-shape-check, no-type-closed-after-input-check.
      const closeNoType=()=>{ if (noServerIssuedType && !mutated('covered-lists-issuers')) this.closeWithoutServerIssuedType(); };
      if (!mutated('no-type-closed-after-shape-check') && !mutated('no-type-closed-after-input-check')) closeNoType();
      // Step 2, S3/S4/S65: what shapeRequest refused. S63: `invalid_input` "arises before
      // a hash is computed and carries none"; Section 7: "Its `message` names what was
      // invalid."
      if (!shaped.ok) {
        if (mutated('invalid-input-no-reason')) refuse('invalid_input');
        throw invalidInput({ message:shaped.message });
      }
      req = shaped;
      if (!s.preconditions && Object.hasOwn(req.args,'change_tag') && mutated('default-tag-refused'))
        throw invalidInput({message:'The distinguishing argument is not accepted.'});
      // Step 1 with the request's arguments, still from the permission model alone: the
      // principal's field-level write (S60(c)) and, for a query, its record scope.
      // S60(c)/S72 (cold read, finding 10), covered mode only: the scope also governs
      // the two covered operations that do not name their record in `records` or `id`.
      const writeRequest = { account:req.account, operation:req.operation, arguments:req.args, coveredScope:!!s.preconditions && !mutated('record-scope-skips-query-and-copy') };
      const mayWrite = authorize(this.sor, subject, writeRequest, 'write');
      if (!mayWrite.allowed && !mayWrite.needsState) refuse('permission_denied');
      // ---- identity. The request before any record state.
      // Covered operations (S67): the request key is computed first, and every answer that
      // must not rebuild record state — S66's approver_not_authorized, S69's recorded
      // outcome and the context answers of S30 and S68(5) — is given from it before
      // prepare reads any state.
      const profileOff = cov.any && ((!s.preconditions && !mutated('query-allowed-in-default')) ||
        (covered && !mutated('covered-lists-issuers') && !this.pending));
      if (mutated('no-type-closed-after-shape-check')) closeNoType();
      const keyChange = covered ? changeObject({ account:req.account, principal:req.principal, operation:req.operation, args:req.args, audience, approvalFields:APPROVAL_FIELDS }) : undefined;
      // S72 precedes the remaining checks when a query can use the profile.
      if (covered && typesOf && (!(profileOff || noServerIssuedType) || mutated('query-domain-before-s66')) && req.operation === QUERY &&
          !mutated('query-runs-before-domain-check') &&
          !authorize(this.sor,subject,{account:req.account,operation:req.operation,change:keyChange},'read').allowed)
        refuse('permission_denied');
      if (covered && !profileOff) request_key = this.requestKey(keyChange);
      const responseAction=req.inputResponses?.approve?.action;
      const responding=['cancel','decline'].includes(responseAction);
      const checkInput=()=>{
        // S69(4): only a system of record that assigns identifiers takes a create without one.
        // Off: unidentified-create-accepted.
        if (!this.sor.assignIds && actionFor(req.operation,req.args)==='create' && !mutated('unidentified-create-accepted') &&
            writes({ operation:req.operation, arguments:req.args }).some(e => e.id===undefined))
          throw invalidInput({ message:'The record to create has no identifier, so the change was refused.' });
        try { this.#validateRequestProperties(req); }
        catch(e) { throw e.code?e:this.#inputRefusal(e); }
      };
      // Off: let a covered cancel or decline answer before validating request properties.
      const lateResponseInput=mutated('covered-response-before-input-check') && covered && !profileOff && responding &&
        !req.receiptFault && req.token===undefined && !noServerIssuedType;
      if (!lateResponseInput) checkInput();
      // Off: answer several receipts with S5 before S66.
      if (covered && req.receiptFault && mutated('covered-multiple-receipts-check-s5-first')) refuse('approval_invalid');
      if (mutated('no-type-closed-after-input-check')) closeNoType();
      // S66: "a repeat of a consumed request key that carries no receipt is answered as S69
      // states", also where every other request for the operation is refused. Nothing is
      // sent again. Off: refuse the repeat as if nothing had run.
      if (covered && (profileOff || noServerIssuedType) && !req.receiptFault && req.token===undefined && !mutated('no-type-repeat-refused')) {
        const repeated = this.replayIfConsumed(req, { covered, request_key:request_key ?? this.requestKey(keyChange) });
        if (repeated) return repeated;
      }
      if (profileOff)
        refuse(!s.preconditions && mutated('query-default-refusal-permission-denied')?'permission_denied':'approver_not_authorized');
      if (covered) {
        // S66 applies to presented receipts of any cardinality before S5.
        if (!mutated('covered-lists-issuers')) {
          if (noServerIssuedType) refuse('approver_not_authorized');
          if (req.receiptFault || req.token !== undefined) refuse('approver_not_authorized');
        }
      } else {
        // An operation that is not covered holds nothing derived from record state, so
        // its change object and change hash are complete here (step 2), before any read.
        p = this.#prepared(req, { state:false,inputChecked:true });
        // S5: more than one receipt is refused before any record state is read.
        if (req.receiptFault) refuse('approval_invalid');
      }
      const checkScope=()=>{
        if (mayWrite.needsState && !authorize(this.sor, subject, writeRequest, 'write', { resolve:id => resolveIdentifier(this.sor, req.account, id) }).allowed)
          throw Object.assign(new Refusal('permission_denied'), { stepOne:true });
      };
      // ---- replay (S69, S80), before any read of record state.
      const replayed = this.replayIfConsumed(req, { covered, request_key, p });
      if (replayed) return replayed;
      // S60(c)/S78: record-scoped step 1 precedes every context answer.
      // S30 gives every response the ordinary ordering, including consumed replay.
      const lateScope=(covered && mutated('covered-prelude-before-scope')) || (responseAction==='cancel' && mutated('cancel-before-step1'));
      if(!lateScope)checkScope();
      if (covered && !mutated('context-answers-after-state-read')) this.pending.coveredPrelude(req, request_key);
      if (lateResponseInput) checkInput();
      // S30: a default operation's hash is already complete without record state.
      if (!covered && this.pending && responding) this.pending.lookup(req,p);
      if(lateScope)checkScope();
      // ---- prepare and approval. A read that began before the record it would replace
      // was created, rendered or decided is made again (S67).
      for (let attempt = 0; ; attempt++) {
        p = this.#prepared(req, { state:true,inputChecked:true }, () => { p = undefined; });
        // Before a setting is asked again: a refusal then has the request key, and no change hash
        // for a principal that may not read (S67, S68(1)). Off: covered-known-after-settings.
        if (mutated('covered-known-after-settings')) this.#settingsOfRequest(req.operation);
        p.covered = covered; if (covered) p.request_key = request_key;
        p.config_hash = config_hash;
        // Settings may have changed during the record-state read. Stop before lookup
        // can answer from the context or change it.
        if (covered && !this.#hasServerIssuedApproverType(this.#settingsOfRequest(req.operation), req.operation)) {
          p = undefined;
          if (!mutated('no-type-after-read-leaves-open')) this.closeWithoutServerIssuedType();
          refuse('approver_not_authorized');
        }
        // Off: defer S30/S68(5)'s stored answer until after the record-state read.
        if (covered && mutated('context-answers-after-state-read')) this.pending.coveredPrelude(req, request_key);
        if (req.effects && Object.keys(req.effects).length) throw invalidInput({ message:'The request carries inputs outside the change object, which cannot be approved, so the change was refused.' });
        if (req.receiptFault) refuse('approval_invalid');
        try {
          if (this.pending) c = covered ? this.pending.coveredLookup(req,p) : this.pending.lookup(req,p);
          else if (req.token === undefined) {
            if (mutated('approval-field-authorizes') && req.args?.confirmation) c = {iss:ISSUER,jti:crypto.randomUUID(),iat:this.now(),exp:this.now()+300,change_hash:p.change_hash,approver:{type:'person',id:'agent'}};
            else refuse('approval_required');
          } else c = this.verify(req.token,req,p,(claims,parsed)=>{c=claims;receipt=parsed;});
          break;
        } catch (e) {
          if (!e.reread) throw e;
          if (attempt >= 2) refuse('approval_unavailable');
        }
      }
      // The lookup of the server-issued profile handles an approval that fails a time check
      // as no approved record (S27, S67; Section 7: `approval_expired` is for signed receipts
      // only). A change after that lookup is handled by the consumption re-check, through the
      // same lookup.
      if ((!this.pending || (covered ? mutated('covered-expired-approval-refused') : mutated('lapsed-approval-not-replaced'))) &&
          !mutated('skip-expiry') && !this.approvalTimeValid(c)) refuse('approval_expired');
      if (!mutated('skip-hash-compare') && c.change_hash !== p.change_hash) refuse('approval_mismatch');
      if (!mutated('skip-approver-type') && !this.approverTypeAllowed(s,req.operation,c.approver.type)) refuse('approver_not_authorized');
      // ---- consume.
      let authorization;
      try {authorization=this.consume(req,p,c,receipt);}catch(e){
        if(e===RECHECK_CONSUMPTION) {
          if(consumptionRepeats<CONSUMPTION_REPEATS) return this.#handle(req,consumptionRepeats+1);
          if (!mutated('consumption-bound-ignores-outcome')) {
            const replayed=this.replayIfConsumed(req,{covered,request_key,p});
            if (replayed) return replayed;
            if (receipt) {
              const prior=this.outcomeByJti(c.iss,c.jti);
              if (prior?.change_hash===p.change_hash) {
                const running=this.inFlight.has(this.#writeKey(p,c)) && !mutated('ignore-in-progress');
                return this.replayAnswer(req,p,c,running?this.inProgressOutcome(prior):prior);
              }
            }
          }
          c=undefined;
          // Off: answer from the stale lookup at the bound without retrying or consuming.
          if (mutated('consumption-repeat-uses-stale-lookup')) refuse('approval_required');
          refuse('approval_unavailable');
        }
        if(e.recorded) return p.covered?this.coveredReplay(req,p.request_key,e.recorded):this.replayAnswer(req,p,c,e.recorded);
        // Each failed grant is excluded on every later pass, so only the finite
        // set of matching grant candidates can take this fallback.
        if(e.code==='server_grant_unavailable')
          return this.#handle({...req,excludeGrants:[...(req.excludeGrants??[]),c.grant.id]},consumptionRepeats);
        throw e;
      }
      const grantMember=c.iss==='server'&&c.grant?{grant:this.pending.grants.get(c.grant.id)}:{};
      // S69(5): for a covered operation an identical request is tracked by request key.
      const writeKey=this.#writeKey(p,c);
      const audited=detail=>({...this.details(p,c),authorization_record_id:authorization,...detail});
      try {
        // ---- execute.
        let written, applied=[], error, sent=false, exclusion, stopped, late;
        try {
          this.sor.hit('after-consume',{req,p,c});
          // S78 (cold read, finding 1): "Where a read the server makes shows that the
          // identifier of a record the request only refers to resolves to another record,
          // the server MUST NOT send the write; after consumption it answers
          // `execution_failed` as S65 provides". The read is the one prepare made at
          // step 8 for this request. The approval stays consumed and the reason is
          // recorded; the answer names no record-state reason.
          if (p.referenceResolved && !mutated('copy-writes-through-merged-source')) {
            stopped={reason:'reference_resolved',entries:p.entries.map(e=>entryOutcome(e,'execution_failed'))};
          }
          if (mutated('requery-at-execution') && p.records) {
            this.sor.hit('before-write',{account:req.account,entries:p.entries});
            p.entries = this.sor.query(req.account,p.change.arguments.objectType,p.change.arguments.filter).map(id => ({id,properties:p.change.arguments.set}));
          }
          // S28(1), S64, S78: where the system of record makes no write conditional, the
          // server reads each named record immediately before the write and sends nothing
          // where that check finds a conflict, does not complete or is too old. The check
          // is not atomic with the write. S28(2): from before its first read until the
          // write is answered, no other guarded write to these records is checked or sent.
          if (!stopped && !this.sor.conditional && !mutated('skip-prewrite-check')) {
            const names=[...new Set(p.entries.map(e=>e.id).filter(id=>typeof id==='string'))];
            exclusion=mutated('no-exclusion-between-writes')?{}:this.#excludeOtherWrites(req.account,names);
            const check=exclusion?this.#checkRecords(req,p,names,exclusion.at):{reason:'record_busy'};
            if (check.clear) this.#markSent(p,c); // before the bound is compared: it can wait for the store
            late=check.late;
            if (late?.()) Object.assign(check,{clear:false,found:undefined,reason:'check_too_old'});
            // S77: the entry whose own check failed is conflict; every other entry's
            // write was not sent, because of that entry or because a check did not
            // complete in time, so it is not_sent (S64).
            if (!check.clear) stopped={reason:check.reason,causes:check.causes,
              entries:p.entries.map(e=>entryOutcome(e,(mutated('notsent-as-conflict')||check.found?.get(e.id)==='conflict')?'conflict':'not_sent'))};
          } else if (!stopped) this.#markSent(p,c);
          if (!stopped) {
            sent=true;
            written = this.sor.write(req.account,p.entries,p.action,p.change.arguments.objectType,p.versions,{
              // S64: the bound holds for the start of each entry's write, so an entry that
              // comes up after it is not sent, nor is any later one.
              ...(late && !mutated('check-bound-once-per-request') ? {tooLate:late} : {}),
              // S28, S29: where the system of record can, it refuses the write itself unless
              // the state that was hashed still holds.
              ...(p.covered && this.sor.conditional && !mutated('write-not-conditional-on-bound-state') ? {conditions:p.bound} : {}),
              ...(!p.covered && mutated('default-tag-sent-to-sor') && Object.hasOwn(p.change.arguments,'change_tag') ? {change_tag:p.change.arguments.change_tag} : {}),
            });
            applied=written.applied??[];
          }
        } catch (e) { error=e; applied=e.partial?.applied??[]; }
        finally { this.#endExclusion(exclusion); }
        // ---- outcome (S64, S65, S77): each entry's, then the request's. The approval stays
        // consumed whatever it is.
        const failure=stopped?'execution_failed':error&&this.#failureOutcome(error,sent);
        const entries=stopped?.entries??this.#entryOutcomes(p,applied,error,failure,sent);
        let outcome=requestOutcome(entries,failure);
        if (outcome==='partial' && error && mutated('partial-as-execution-failed')) outcome='execution_failed';
        const misdirected=applied.filter(a=>a.to!==a.id);
        if (['success','partial','misdirected'].includes(outcome)) {
          // The write took effect, on every entry or on some; what follows only records it.
          // S77: the result carries only what the requirement permits, never the record
          // content or text the system of record returned. A partial result is a result
          // (S17: a refusal carries no part of the write's result).
          const changed=written?.changed??applied.length, listed=outcome==='success'?{}:{entries};
          const result = mutated('leak-sor-result') && written ? written
            : { ...(outcome==='partial'?{outcome}:{}), changed, ...(outcome==='success'?{}:{entries:this.#shownEntries(req,entries,applied)}) };
          try {
            this.recordOutcome(req,p,c,outcome,{sent:true,changed,applied,...listed,grantId:c.grant?.id},audited({...(outcome==='partial'?{partial:true}:{}),...(error?.unsent?{reason:'check_too_old'}:{}),...listed,...(misdirected.length?{misdirected}:{})}),outcome);
          } catch (e) {
            // The outcome could not be recorded. The write ran, so it is not turned into a
            // failure: the durable outcome stays unknown and this request is told the truth.
            if (mutated('outcome-overwrites-terminal')) {
              this.storeOutcome(p,c,'execution_failed',{sent:true,grantId:c.grant?.id});
              return {...this.refusal(req,'execution_failed',p,c),...grantMember};
            }
          }
          return {ok:true,result,...grantMember};
        }
        const causes=outcome!=='conflict'?undefined:stopped?.causes??(error?.cause?[error.cause]:undefined);
        const reason=stopped?{reason:stopped.reason}:!sent?{reason:'failed_before_sending'}:error?.unsent?{reason:'check_too_old'}:error?.sorText?{reason:outcome==='conflict'?'conflict':'rejected_by_system_of_record'}:{};
        this.recordOutcome(req,p,c,outcome,{sent,grantId:c.grant?.id,entries,...(causes?.length?{causes}:{})},audited({...reason,entries}),outcome==='execution_failed'?'failed_or_unknown':outcome);
        if (outcome==='unknown') {
          // S25, S77: the write was sent and its response was lost. The outcome is recorded
          // and answered as unknown, a result, never as `execution_failed`, which says that
          // no write was made. The write is not sent again, on any system of record; the
          // answer says so and that a write still wanted needs a new approval.
          const message='The approved change was sent, but the system of record did not report whether it was made. It is not sent again; if the change is still wanted, ask for it again as a new change, which needs a new approval.'+(acceptsChangeTag(req.operation)?' A new write needs a new value of the change_tag argument.':'');
          return {ok:true,result:{outcome:'unknown',message},...grantMember};
        }
        const answer=this.refusal(req,outcome,p,c,{...(error?.sorText?{sorText:error.sorText}:{}),__causes:causes});
        return {...answer,...grantMember};
      } finally { this.inFlight.delete(writeKey); }
    } catch (e) {
      if (e.recorded) return request_key!==undefined ? this.coveredReplay(req,request_key,e.recorded) : this.replayAnswer(req,p,undefined,e.recorded);
      // S28: this refusal carries no `request_key`, also where one was computed before.
      if (e.modeOff) return this.refusal(req,e.code,undefined,undefined,
        request_key!==undefined&&mutated('mode-refusal-carries-request-key')?{request_key}:undefined);
      if (e.prepared) p=e.prepared;
      if (e.stepOne) return this.refusal(req,e.code,undefined,undefined,
        request_key!==undefined&&!mutated('covered-early-refusal-omits-request-key')?{request_key}:undefined);
      const code = e instanceof Refusal || (this.pending && ['approval_required','approval_denied','approval_cancelled','approval_limit_reached','approval_used','approval_expired'].includes(e.code)) ? e.code : 'approval_unavailable';
      // S63: `invalid_input` "arises before a hash is computed and carries none".
      if (code === 'invalid_input' && !mutated('effects-refused-after-hash')) p = undefined;
      // S67 (cold read, finding 12): "For a covered operation a refusal carries
      // `request_key` wherever the server computed one". A refusal raised after the key
      // was computed and before the change object was built (S66's
      // approver_not_authorized, and the refusals raised while the change is prepared)
      // has no prepared change to take it from, so it is added here. It does not depend
      // on record state.
      const details = request_key !== undefined && !p?.covered && !mutated('covered-early-refusal-omits-request-key') ? { ...e.details, request_key } : e.details;
      if(consumptionRepeats && code==='approval_cancelled' && mutated('consumption-cancel-omits-action'))delete details?.client_action;
      return this.refusal(req,code,p,c,details);
    }
  }
  // prepare, with what it throws mapped to refusals. `onFailure` runs before a failure
  // is rethrown, so a refusal raised while state is read carries no earlier change.
  #prepared(req, options, onFailure = () => {}) {
    try { return this.prepare(req, options); } catch (e) {
      onFailure();
      // S60(i): a read of record state that did not complete is approval_unavailable,
      // never invalid_input, and nothing is consumed.
      if (e.code && !(mutated('read-failure-plain-error') && e.code==='approval_unavailable')) throw e;
      throw this.#inputRefusal(e);
    }
  }
  #inputRefusal(e) {
    if (mutated('invalid-input-no-reason')) return new Refusal('invalid_input');
    if (e.invalid?.length) return invalidInput({invalid:e.invalid,message:`The system of record does not define ${e.invalid.length===1?'this property':'these properties'}: ${e.invalid.join(', ')}. The change was refused.`});
    return invalidInput({message:e.inputMessage ?? INPUT_KINDS[e.message] ?? UNSERIALIZABLE});
  }
}
export function mcpResult(result) {
  const grantText=result.grant?[{type:'text',text:`Ran under grant ${result.grant.id}; a standing permission, not an approval of this one change. Shape: ${shapeWords(result.grant.shape)} (${result.grant.shape}); records remaining: ${plural(result.grant.max_records-result.grant.charged)}; expires: ${formatTime(result.grant.expires)}.`}]:[];
  if (result.ok) return {content:[{type:'text',text:JSON.stringify(result.result)},...grantText]};
  return {isError:true,content:[{type:'text',text:JSON.stringify(result.approval)},...grantText],_meta:{'org.enforcedapproval/refusal':result.approval}};
}
