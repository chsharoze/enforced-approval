import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { OP, hash, Core, WHILE_UNREAD } from '../src/core.mjs';
import { jcs } from '../src/json.mjs';
import { jwk, privateKey, sign } from '../src/receipt.mjs';
import { ServerIssued } from '../src/server-issued.mjs';
import { REGISTRY, PRINCIPAL_MODELS, resolve } from '../src/settings.mjs';
// Conformance tests 190 to 199, exactly as CONFORMANCE.md words them. A test whose
// meaning was already covered by a milestone 2 test keeps one implementation under the
// CONFORMANCE number (190 defaults, 191 hard limits, 194 tightening, 195 binding,
// 197 deployment record); the milestone 2 tests that cover other decided behaviour are
// the sandbox's own tests 200 to 208.
export function cases({helpers:{setup,req,ask,browser},fixture,call,A,P,admin,sdk}) {
  const used=f=>f.core.db.prepare('SELECT count(*) n FROM used').get().n;
  const storageKey=name=>REGISTRY.find(e=>e.name===name).key;
  const tests=[
    // 190. Defaults. On a deployment where no setting was made, every setting of the
    // registry is at its default, and the deployment record says so. Make one setting
    // unreadable: the server applies its default. Off: a setting starts at a looser value,
    // or an unreadable setting is treated as loose. (S81, S87)
    async function defaults() {
      const f=setup(),rec=f.core.deploymentRecord(A),def=resolve({}).values;
      for (const e of REGISTRY) assert.equal(rec[e.name],def[e.name],e.name+' is at its default');
      assert.deepEqual(rec.deviations,{},'the deployment record says no setting differs from its default');
      assert.equal(typeof rec.config_hash,'string');
      assert(PRINCIPAL_MODELS.includes(rec.principal_model),'the record states the principal model in force');
      // A stored value outside its range is not used: the default applies.
      const g=setup();
      const stored=JSON.parse(g.core.db.prepare('SELECT json FROM settings WHERE id=1').get().json);
      g.core.db.prepare('UPDATE settings SET json=? WHERE id=1').run(JSON.stringify({...stored,pendingLifetime:100000}));
      assert.equal(g.core.settings().pendingLifetime,3600,'an out-of-range stored setting means the default');
      // A setting that cannot be read means the default too.
      g.core.db.prepare('UPDATE settings SET json=? WHERE id=1').run(JSON.stringify({...stored,pendingLifetime:'unreadable',approverModel:'unreadable'}));
      assert.equal(g.core.settings().pendingLifetime,3600,'an unreadable setting means the default');
      assert.equal(g.core.settings().approverModel,'permission','an unreadable setting is never treated as loose');
      // S81: where none can be read at all, a read of the settings refuses. Only the steps listed
      // in one place go on; three of them get the defaults, every other one gets none.
      // Off: unreadable-settings-run-as-defaults.
      for(const damage of ["UPDATE settings SET json='{not json'",'DELETE FROM settings']) {
        g.core.db.prepare(damage).run();
        for(const step of [undefined,'','unlisted','constructor'])assert.throws(()=>g.core.settings(step),/^Error: approval_unavailable$/,'a read that names '+step);
        const given=Object.keys(WHILE_UNREAD).map(step=>[step,g.core.settings(step)?.pendingLifetime]);
        assert.deepEqual(given,[['mode',3600],['repeat',3600],['tools',3600],['start',undefined],['request',undefined],['refusal',undefined],['types',undefined],['page',undefined],['grants',undefined],['administration',undefined]]);
        for(const read of ['effectHash','deploymentRecord','configHash'])assert.throws(()=>g.core[read](),/^Error: approval_unavailable$/,read);
      }
    },
    // 191. Hard limits. On the administrative surface, set each setting one step past its
    // hard limit, then empty, then unlimited: each is refused, the value in force is
    // unchanged and the refusal is recorded. Set a pending lifetime over 1 hour with no
    // approver notification: refused. Off: a value past the limit is accepted. (S81, S27)
    async function hardLimits() {
      const f=setup();
      const probes={
        pending_lifetime_seconds:[86401,'',-1],
        approver_notification:['yes','',null],
        pending_cap:[101,'',-1],
        selection_limit:[1001,'',-1],
        retention_floor_seconds:[0,'',-1],
        read_tool_denied_answer:['refuse','','unlimited'],
        approver_model:['anyone','','unlimited'],
      };
      for (const [name,values] of Object.entries(probes)) {
        for (const value of values) {
          const before=f.core.settings()[storageKey(name)];
          assert.throws(()=>f.core.admin(admin,'settings',{[name]:value}),Error,`${name} ${JSON.stringify(value)} is refused`);
          assert.equal(f.core.settings()[storageKey(name)],before,`${name} in force is unchanged`);
          const last=f.core.records().at(-1);
          assert.equal(last.record_phase,'settings','the refusal is recorded');
          assert.equal(last.outcome,'refused');
          assert.equal(last.action_detail.attempted[name],value,'the recorded refusal names the value');
        }
      }
      // A pending lifetime over one hour with no approver notification is refused.
      assert.throws(()=>f.core.admin(admin,'settings',{pending_lifetime_seconds:7200}),/approver_notification/);
      assert.equal(f.core.records().at(-1).outcome,'refused');
      assert.equal(f.core.settings().pendingLifetime,3600);
    },
    // 192. Invariants at the limits. Run the server's S82 invariant set at the default of
    // every setting, then with each setting at its hard limit in turn. Each run gives the
    // same results. Off: a test that passes at the default fails at a limit. (S82, S88)
    // The whole conformance suite is run the same way by `npm run test:matrix`.
    async function invariantsAtLimits() {
      const configs=[
        ['default',{}],
        ['pending_lifetime_seconds',{pending_lifetime_seconds:86400,approver_notification:true}],
        ['approver_notification',{approver_notification:true,pending_lifetime_seconds:7200}],
        ['pending_cap',{pending_cap:100}],
        ['selection_limit',{selection_limit:1000}],
        ['retention_floor_seconds',{retention_floor_seconds:300}],
        ['read_tool_denied_answer',{read_tool_denied_answer:'absent'}],
        ['max_lifetime_seconds',{max_lifetime_seconds:86400,retention_floor_seconds:86400}],
        ['skew_seconds',{skew_seconds:60,retention_floor_seconds:360}],
        ['grant_charge_limit',{grant_charge_limit:1000}],
        ['grant_seconds_limit',{grant_seconds_limit:31536000}],
        ['key_cache_seconds',{key_cache_seconds:86400}],
        // Adding the named model is the loosening direction of the approver model, and the
        // list is non-empty so that it narrows S22 to the named people.
        ['approver_model',{approver_model:'named',approvers:{[A]:['test-person']}}],
      ];
      const probe=async settings=>{
        const f=setup(settings);
        // S6/S16: no approval, no write.
        const noApproval=call(f,req(f,'invariant-no-approval'));
        const refuses=noApproval.approval?.error==='approval_required'&&f.count()===0;
        // S1/S4/S13/S80: an approval runs exactly once, and the repeat is the recorded outcome.
        const r=req(f,'invariant-run'),id=ask(f,r),b=browser(f);await b.login();await b.show(id);
        const approved=(await b.decide(id,'approve')).status===200;
        const ran=call(f,r),once=ran.ok&&f.count()===1&&used(f)===1;
        const replay=call(f,r),recorded=replay.ok&&replay.result.recorded_outcome?.sent_now===false&&f.count()===1&&used(f)===1;
        // P7/S21: nothing received on the connection is an approval.
        const connection=call(f,{...req(f,'invariant-connection'),inputResponses:{approve:{action:'accept'}}});
        const noConnection=connection.approval?.error==='approval_required'&&f.count()===1;
        // S23: the agent cannot change a setting.
        let agentRefused=false;try{f.core.admin(admin,'settings',{pending_cap:5},{agent:true});}catch{agentRefused=true;}
        // S15/S60: a step 1 refusal for a credential without the write permission.
        const g=setup(settings);g.sor.permission(A,P,OP,true,false);
        const stepOne=call(g,req(g,'invariant-step1'));
        const stepOneRefused=stepOne.approval?.error==='permission_denied'&&g.count()===0;
        // S17: the refusal is recorded (call asserts the audit row for every refusal).
        assert.equal(f.core.chainCheck().ok,true);
        return {refuses,approved,once,recorded,noConnection,agentRefused,stepOneRefused};
      };
      const base=await probe({});
      for (const [label,settings] of configs) assert.deepEqual(await probe(settings),base,label+' keeps every invariant');
    },
    // 193. Scope. The administrative surface offers no setting scoped by record content, for
    // example a pending lifetime or an approver model that applies only to records holding
    // some value. Off: such a scope exists. (S83)
    async function scope() {
      const f=setup();
      for (const e of REGISTRY) assert.doesNotMatch(e.name,/record|content|value/i,'no setting is named for record content');
      for (const bad of [
        {pending_lifetime_by_record:{'rec-EXAMPLE-42':60}},
        {approver_model_by_record:{'rec-EXAMPLE-42':'permission'}},
        {pending_cap_for_records:5},
      ]) assert.throws(()=>f.core.admin(admin,'settings',bad),/unknown setting/,'a record-scoped setting is refused');
      // The scopes that do exist are account, operation and principal; the account-scoped
      // lists are keyed by account, never by a record or its content.
      f.core.admin(admin,'settings',{approvers:{[A]:['test-person']},pageAdministrators:{[A]:['test-admin']}});
      const rec=f.core.deploymentRecord(A);
      assert.deepEqual(rec.approvers,{[A]:['test-person']});
      assert.deepEqual(rec.page_administrators,{[A]:['test-admin']});
      f.sor.seed(A,'rec-EXAMPLE-setting-text',{owner:'pending_lifetime_seconds'});
      assert.equal(f.core.settings().pendingLifetime,3600,'record content changes no setting');
    },
    // 194. Tightening and loosening. Lower the pending lifetime: an existing pending record
    // expires at the new limit. Then raise it: a record that expired, was denied or was
    // cancelled stays so, and an existing grant's terms are unchanged. Separately, lower the
    // maximum lifetime below an approval's lifetime and raise it again, with no request and no
    // page display in between: the approved request runs. Off: a lowered limit waits for new
    // records, or a raised one revives a record or widens a grant. (S84)
    async function tighteningAndLoosening() {
      // Lower it: the record already open expires at the new limit.
      const f=setup(),r=req(f,'tighten'),id=ask(f,r),created=f.now();
      f.core.admin(admin,'settings',{pending_lifetime_seconds:60});
      assert.equal(f.pending.get(id).expires,created+60,'the existing pending record expires at the new limit');
      f.time(f.now()+61);
      assert.equal(call(f,r).approval?.error,'approval_required','the lowered limit takes effect for the existing record');
      // Raise it: an expired record is not revived.
      const e=setup(),er=req(e,'raise-expired');ask(e,er);e.time(e.now()+3601);
      e.core.admin(admin,'settings',{pending_lifetime_seconds:7200,approver_notification:true});
      assert.equal(call(e,er).approval?.error,'approval_required','a raised limit revives no expired record');
      // A denied record stays denied, and a cancelled one stays cancelled.
      for (const [how,code] of [['deny','approval_denied'],['decline','approval_cancelled']]) {
        const g=setup(),gr=req(g,'raise-'+how);
        if (how==='deny') {const gid=ask(g,gr),gb=browser(g);await gb.login();await gb.show(gid);assert.equal((await gb.decide(gid,'deny')).status,200);}
        else {ask(g,gr);assert.equal(call(g,{...gr,inputResponses:{approve:{action:'decline'}}}).approval?.error,'approval_cancelled');}
        assert.equal(call(g,gr).approval?.error,code);
        g.core.admin(admin,'settings',{pending_lifetime_seconds:7200,approver_notification:true});
        assert.equal(call(g,gr).approval?.error,code,'a raised limit revives nothing');
      }
      // An existing grant's terms are unchanged.
      const k=setup(),kr=req(k,'raise-grant'),kid=ask(k,kr),kb=browser(k);await kb.login();await kb.show(kid);
      assert.equal((await kb.decide(kid,'grant',{max_records:2,expires:k.now()+100})).status,200);
      const g0=k.pending.grants.get(k.core.db.prepare('SELECT id FROM server_grants').get().id);
      k.core.admin(admin,'settings',{pending_lifetime_seconds:7200,approver_notification:true});
      const g1=k.pending.grants.get(g0.id);
      assert.equal(g1.max_records,g0.max_records,'a loosening does not widen a grant');
      assert.equal(g1.expires,g0.expires,'nor extend its expiry');
      // S84: a tightened maximum lifetime makes a longer approval unusable while it is in
      // force and does not expire it.
      for (const covered of [false,true]) {
        const m=setup({preconditions:covered}),mr=req(m,'raise-maximum'),mid=ask(m,mr),mb=browser(m);await mb.login();await mb.show(mid);
        assert.equal((await mb.decide(mid,'approve')).status,200);assert.equal(m.core.settings().maxLifetime,300,'fixture: the default maximum lifetime');
        m.core.admin(admin,'settings',{max_lifetime_seconds:60});
        m.core.admin(admin,'settings',{max_lifetime_seconds:300});
        const ran=call(m,mr);
        assert.equal(ran.ok,true,`covered=${covered}: the approval is usable again when the maximum lifetime is raised before the server closed it, but the request was answered ${ran.approval?.error}`);
        assert.equal(m.count(),1,`covered=${covered}: the approved request writes once`);
      }
    },
    // 195. Configuration change voids a match. Obtain an approval; change a value fixed by
    // configuration for the operation (S4), and separately change the approver model so that
    // the approver is no longer permitted; send the approved request each time: no write, no
    // consumption and the normal approval request. Off: the approved request runs. (S85)
    async function configurationVoidsAMatch() {
      // A value fixed by configuration for the operation: the approver types it allows.
      const f=setup(),r=req(f,'config-change'),id=ask(f,r),b=browser(f);await b.login();await b.show(id);
      assert.equal((await b.decide(id,'approve')).status,200);
      f.core.admin(admin,'settings',{operationTypes:{[OP]:['person']}});
      const out=call(f,r);
      assert.equal(out.approval?.error,'approval_required','the approval no longer matches');
      assert.equal(f.count(),0,'no write');assert.equal(used(f),0,'no consumption');
      // The approver model changes so that the approver is no longer permitted.
      const g=setup(),gr=req(g,'model-change'),gid=ask(g,gr),gb=browser(g);await gb.login();await gb.show(gid);
      assert.equal((await gb.decide(gid,'approve')).status,200);
      g.core.admin(admin,'settings',{approver_model:'administrators',pageAdministrators:{[A]:['test-admin']}});
      const refused=call(g,gr);
      assert.equal(refused.approval?.error,'approval_required','the approver model change voids the match');
      assert.equal(g.count(),0);assert.equal(used(g),0);
      assert(refused.approval.approval_url,'the normal approval request follows');
    },
    // 196. Setting changes are audited. Each change of a setting is in the audit chain with
    // who made it, when, and the old and new values, and the chain check reports no broken
    // link. Off: a change is missing from the chain. (S86)
    async function settingChangesAudited() {
      const f=setup();
      const mark=f.core.records().length;
      f.core.admin(admin,'settings',{pending_cap:20});
      f.core.admin(admin,'settings',{selection_limit:250});
      const changes=f.core.records().slice(mark).filter(r=>r.record_phase==='settings'&&r.outcome==='changed');
      assert.equal(changes.length,2,'each change is one audit record');
      const cap=changes.find(r=>r.action_detail.changed.pending_cap);
      assert(cap,'the pending cap change is recorded');
      assert.equal(cap.action_detail.changed.pending_cap.old,10);
      assert.equal(cap.action_detail.changed.pending_cap.new,20);
      assert.equal(cap.principal,'administrator');
      assert.equal(typeof cap.timestamp,'number','the time is recorded');
      const sel=changes.find(r=>r.action_detail.changed.selection_limit);
      assert.equal(sel.action_detail.changed.selection_limit.old,100);
      assert.equal(sel.action_detail.changed.selection_limit.new,250);
      // The registration of an issuer is a setting too (S23).
      const other='acct-EXAMPLE-0002',registered=JSON.parse(f.core.db.prepare('SELECT json FROM issuers WHERE account=?').get(A).json),name=registered.issuer;
      const last=()=>f.core.records().at(-1),hashes=()=>[A,other].map(account=>f.core.configHash(account));
      const [before,elsewhere]=hashes();
      const secret='private-member-196',narrowed={...registered,types:['person']};
      const publicKeys=registered.keys.map(({d,...key})=>key);
      // A key that carries private members is refused, whatever else changes: nothing is stored,
      // and the refusal is recorded without a value of the key. Off: private-issuer-key-registered.
      const issuersOf=()=>JSON.stringify(f.core.db.prepare('SELECT * FROM issuers').all()),taken=[];
      const refusedKey=(label,given,reason=/private/)=>{
        const stored=issuersOf(),count=f.core.records().length;
        let message='';try{f.core.admin(admin,'issuer',given);}catch(e){message=e.message;}
        const added=f.core.records().slice(count),[refusal]=added;
        if(!reason.test(message)||message.includes(secret)||issuersOf()!==stored||added.length!==1||refusal.record_phase!=='settings'||refusal.outcome!=='refused'||refusal.principal!=='administrator'||
          refusal.action_type!=='admin:issuer'||refusal.action_detail.error!==message||jcs(refusal.action_detail.attempted)!==jcs({account:given.account,issuer:given.issuer}))taken.push(label+': '+(message||'accepted'));
      };
      for(const member of ['d','p','q','dp','dq','qi','oth','k'])for(const value of [secret,null,''])for(const [label,given] of [
        ['the registered issuer',{...narrowed,keys:registered.keys.map(key=>({...key,[member]:value}))}],
        ['a new issuer',{...registered,issuer:'https://new-196.example',keys:[{kty:'OKP',crv:'Ed25519',x:'AA',kid:'new-196',alg:'EdDSA',[member]:value}]}],
        ['the second of two keys',{...narrowed,keys:[...registered.keys,{kty:'OKP',crv:'Ed25519',x:'AA',kid:'new-196',alg:'EdDSA',[member]:value}]}]])
        refusedKey(`${label}, ${member} ${JSON.stringify(value)}`,given);
      // A member of either kind at any depth of a key, a public member's value included.
      // Off: nested-private-key-member-accepted.
      const buried=[['in ext',member=>({ext:{[member]:secret}})],['in a list of x5c',member=>({x5c:['AA',{[member]:secret}]})],['deep in revoked',member=>({revoked:{reason:[[{note:{[member]:secret}}]]}})],['in a member nobody documents',member=>({undocumented:{[member]:{x:secret}}})],...['use','key_ops','x5u','x5t','x5t#S256','iat','nbf','exp','pub','kid','alg','x'].map(at=>['in '+at,member=>({[at]:{[member]:secret}})])];
      for(const member of ['d','p','q','dp','dq','qi','oth','k'])for(const [where,build] of buried)
        refusedKey(`${member} ${where}`,{...registered,issuer:'https://new-196.example',keys:[{kty:'OKP',crv:'Ed25519',x:'AA',kid:'new-196',alg:'EdDSA',...build(member)}]});
      // Keys that are not a list of objects. Off: issuer-keys-of-any-shape.
      const {keys:_keys,...keyless}={...registered,issuer:'https://new-196.example'},single={...registered.keys[0],d:secret};
      for(const [label,given] of [['one key',single],['null',null],['a text','keys'],['a number',5],['a list with null',[null]],['a list with a text',[secret]],['a list with a list',[[single]]],['a list with a number',[...registered.keys,5]]])
        for(const issuer of ['https://new-196.example',name])refusedKey(`keys that are ${label}, ${issuer}`,{...registered,issuer,keys:given},/keys: .*list/);
      refusedKey('no keys at all',keyless,/keys: .*list/);
      assert.deepEqual(taken,[],'a key with private members was registered, or its refusal was not recorded');
      // An empty list, and members that only look alike, are accepted.
      for(const keys of [[],[{kty:'OKP',crv:'Ed25519',x:'AA',kid:'new-196',alg:'EdDSA',ext:{dd:'d',D:1},key_ops:['d','k'],revoked:{revoked_at:1,reason:'d'}}]])f.core.admin(admin,'issuer',{...registered,issuer:'https://new-196.example',keys});
      f.core.admin(admin,'removeIssuer',{account:A,issuer:'https://new-196.example'});
      f.core.admin(admin,'issuer',narrowed);
      let record=last();
      assert.equal(record.record_phase,'deployment','the change of an issuer is in the chain');
      assert.equal(record.principal,'administrator');assert.equal(typeof record.timestamp,'number');assert.equal(record.action_detail.account,A);
      assert.deepEqual(record.action_detail.changed?.issuer.old.types,registered.types,'the old value is recorded');
      assert.deepEqual(record.action_detail.changed.issuer.new.types,['person'],'the new value is recorded');
      assert.deepEqual(record.action_detail.changed.issuer.new.keys.map(key=>key.x),publicKeys.map(key=>key.x),'the public key is recorded');
      assert(!JSON.stringify(f.core.records()).includes(secret),'no private member of a key is recorded');
      assert.deepEqual(f.core.deploymentRecord(A).issuers,[{issuer:name,operations:registered.operations,types:['person']}],'the deployment record of the account states its issuers');
      const [after,same]=hashes();
      assert.notEqual(after,before,'the config_hash of the account changes');assert.equal(same,elsewhere,'that of another account does not');
      assert.equal(record.action_detail.deployment_record.config_hash,after,'the change is recorded with the deployment record it leads to');
      // A change of any other member of a registered key is one too: a public member is recorded with
      // its values, and of every other member only that there is one, never its value.
      // Off: issuer-record-omits-key-metadata, issuer-change-judged-by-shown-values.
      const PUBLIC={use:['sig','enc'],key_ops:[['verify'],['verify','wrapKey']],x5u:['https://a.example','https://b.example'],x5c:[['AA'],['BB']],x5t:['AA','BB'],'x5t#S256':['AA','BB'],ext:[true,false],iat:[1,2],nbf:[1,2],exp:[1,2],revoked:[{revoked_at:1},{revoked_at:2}],pub:['AA','BB']};
      const PRIVATE=['d','p','q','dp','dq','qi','oth','k','priv','undocumented'],PRIVATE_JWK=PRIVATE.slice(0,8),unrecorded=[];
      for(const [member,[one,two]] of [...Object.entries(PUBLIC),...PRIVATE.map(m=>[m,['hidden-one-196','hidden-two-196']])])for(const [from,to] of [[undefined,one],[one,two],[two,undefined]]) {
        const base=JSON.parse(f.core.db.prepare('SELECT json FROM issuers WHERE account=? AND issuer=?').get(A,name).json),[{[member]:_,...bare}]=registered.keys;
        const give=value=>({...base,keys:[{...bare,...(value===undefined?{}:{[member]:value})}]});
        f.core.db.prepare('UPDATE issuers SET json=? WHERE account=? AND issuer=?').run(JSON.stringify(give(from)),A,name);
        // A store from before can hold a private member: its removal is a change like any other.
        if(PRIVATE_JWK.includes(member)&&to!==undefined) {refusedKey(`${member}: ${from} to ${to}`,give(to));continue;}
        const count=f.core.records().length;f.core.admin(admin,'issuer',give(to));
        const added=f.core.records().slice(count),issuer=added[0]?.action_detail.changed?.issuer,shown=value=>value===undefined||Object.hasOwn(PUBLIC,member)?value:'not shown';
        if(added.length!==1||jcs([issuer?.old.keys[0][member]??null,issuer?.new.keys[0][member]??null])!==jcs([shown(from)??null,shown(to)??null]))unrecorded.push(`${member}: ${JSON.stringify(from)} to ${JSON.stringify(to)}`);
        f.core.admin(admin,'issuer',give(to));assert.equal(f.core.records().length,count+added.length,'a registration that changes nothing is recorded');
      }
      assert.deepEqual(unrecorded,[],'a change of a member of a registered key is not recorded');
      assert.deepEqual(taken,[],'a registered key was given a private member');
      assert(!/hidden-(one|two)-196/.test(JSON.stringify(f.core.records())),'no value of another member of a key is recorded');
      // The sandbox's own: a key that a store holds from before the refusal still verifies a receipt,
      // is not registered again as it is, and can be removed.
      {
        const g=fixture(),{receipts}=JSON.parse(readFileSync(new URL('../spec/vectors/vectors.json',import.meta.url))),row=JSON.parse(g.core.db.prepare('SELECT json FROM issuers WHERE account=?').get(A).json);
        const {d}=privateKey.export({format:'jwk'}),kept={...row,keys:row.keys.map(key=>({...key,d}))};g.core.db.prepare('UPDATE issuers SET json=? WHERE account=?').run(JSON.stringify(kept),A);
        const verified=call(g,{...g.req(),receipt:receipts.person.jws});
        assert(verified.ok,'the key does not verify: '+JSON.stringify(verified.approval?.error));
        assert.throws(()=>g.core.admin(admin,'issuer',kept),/private/);
        g.core.admin(admin,'removeIssuer',{account:A,issuer:row.issuer});
        assert(!JSON.stringify(g.core.records()).includes(d));
        // The same inside a public member: the record of its removal does not show it either.
        // Off: issuer-record-shows-nested-private-member.
        const h=fixture();h.core.db.prepare('UPDATE issuers SET json=? WHERE account=?').run(JSON.stringify({...row,keys:row.keys.map(key=>({...key,ext:{d},use:'enc'}))}),A);
        h.core.admin(admin,'issuer',row);
        const change=h.core.records().at(-1).action_detail.changed.issuer;
        assert.deepEqual([change.old.keys[0].ext,change.old.keys[0].use,change.new.keys[0].use],['not shown','enc','sig']);assert(!JSON.stringify(h.core.records()).includes(d),'a nested private member is recorded');
      }
      // S26: a key that a refresh brings is held to the same rule (every member: test 39).
      // Off: private-fetched-key-stored, nested-private-key-member-accepted.
      for(const nested of [false,true]) {
        const g=fixture(),{receipts}=JSON.parse(readFileSync(new URL('../spec/vectors/vectors.json',import.meta.url))),{d}=privateKey.export({format:'jwk'});
        const held=()=>g.core.db.prepare('SELECT json FROM issuers WHERE account=?').get(A).json,was=held();
        let fetches=0,extra=nested?{ext:{note:[{d}]}}:{d};g.core.keyRefresh=()=>{fetches++;return [{...jwk,kid:'fetched-196',...extra}];};
        const out=call(g,{...g.req(),receipt:sign(receipts.person.claims,{alg:'EdDSA',kid:'fetched-196',typ:'approval-receipt+jwt'})});
        assert.equal(fetches,1,'fixture: the keys were fetched');assert.equal(out.approval?.error,'approval_unavailable','a fetched key with a private member is used');
        assert.equal(held(),was,'a fetched key with a private member is stored');assert.equal(g.count(),0);
        assert(!JSON.stringify([out,g.core.records()]).includes(d));
      }
      f.core.admin(admin,'removeIssuer',{account:A,issuer:name});record=last();
      assert.equal(record.action_detail.changed?.issuer.new,null,'the removal of an issuer is in the chain');
      assert.deepEqual(f.core.deploymentRecord(A).issuers,[]);
      assert.equal(f.core.chainCheck().ok,true,'the chain has no broken link');
      // The state key is "a secret key held only by the server" (S61): the record of a change says
      // that it changed, and that of a refusal that it was given, never a value. The value of a
      // name nobody documents can be a key under a misspelled name. Every other value is recorded.
      // Off: state-key-in-change-record, state-key-in-refusal-record, unknown-setting-value-recorded.
      const hidden='secret, not shown',unknown='unknown setting, value not shown',keys=['a1b2','c3d4','e5f6'].map(x=>x.repeat(16)),shown=[];
      const look=(label,core,expected,detail,message='')=>{
        const kept=JSON.stringify(core.records());
        for(const key of [...keys,core.db.prepare("SELECT json_extract(json,'$.stateKey') k FROM settings").get()?.k].filter(Boolean))
          if([kept,message].some(text=>text.includes(key.slice(1,17)))&&!shown.includes(label))shown.push(label);
        if(jcs(detail)!==jcs(expected))shown.push(label+': recorded another form');
      };
      for(const [label,settings,old] of [['a change of a generated key',{preconditions:true},hidden],['a change of a configured key',{preconditions:true,stateKey:keys[0]},hidden],['a first key',{},null]]) {
        const g=setup(settings),was=g.core.settings().stateKey;
        g.core.admin(admin,'settings',{stateKey:keys[1],pending_cap:20});
        assert.equal(g.core.settings().stateKey,keys[1]);assert.notEqual(was,keys[1]);
        const change=g.core.records().filter(r=>r.record_phase==='settings').at(-1);
        assert.equal(change.outcome,'changed');assert.deepEqual(change.action_detail.changed.pending_cap,{old:10,new:20});
        look(label,g.core,{old,new:hidden},change.action_detail.changed.stateKey);
      }
      for(const [label,data,expected,damage] of [
        ['a refusal about another setting',{stateKey:keys[1],pending_cap:101},{stateKey:hidden,pending_cap:101}],
        ['a refusal of a flip of preconditions',{stateKey:keys[1],preconditions:false},{stateKey:hidden,preconditions:false}],
        ['a refusal of a key that is not hexadecimal',{stateKey:keys[1].slice(0,-1)+'x'},{stateKey:hidden}],
        ['a refusal of a short key',{stateKey:keys[1].slice(0,-2)},{stateKey:hidden}],
        ['a refusal while no setting can be read',{stateKey:keys[1]},{stateKey:hidden},true],
        ['a refusal of a misspelled name',{state_key:keys[1],pending_cap:20},{state_key:unknown,pending_cap:20}],
        ['a refusal of a key given without a name',keys[1],unknown]]) {
        const g=setup({preconditions:true,stateKey:keys[0]});
        if(damage)g.core.db.prepare("UPDATE settings SET json='{not json'").run();
        let message='';try{g.core.admin(admin,'settings',data);}catch(e){message=e.message;}
        const refusal=g.core.records().at(-1);
        assert.equal(refusal.outcome,'refused',label);assert(message,label+' is refused');assert.equal(refusal.action_detail.error,message);
        if(damage)g.core.db.prepare('UPDATE settings SET json=?').run(JSON.stringify({stateKey:keys[0]}));
        look(label,g.core,expected,refusal.action_detail.attempted,message);
        assert.equal(g.core.chainCheck().ok,true);
      }
      assert.equal(shown.join('; '),'','a state key is in an audit record or a message, or its place does not say so');
    },
    // 197. Deployment record and `config_hash`. `config_hash`, computed from the deployment
    // record of an account, is the value in the consumption record of every request of that
    // account verified since its last deployment record in the chain. A changed setting puts a new deployment record in
    // the chain, and requests verified later carry its value. The record states the
    // principal model. There is one deployment record for each account, and it is in the
    // chain, with its account, before a request is accepted under it, also when the server
    // starts. (S87)
    //
    // `core.deploymentRecord(account)` and `core.configHash(account)` give the record of one
    // account and its hash, and `action_detail.account` of a `deployment` audit record names
    // the account. In the sandbox only `approvers`, `pageAdministrators` and `grantConfig` can
    // differ by account. Every other setting is one value for all accounts, so the case of a
    // change for one account runs on `approvers` alone.
    async function deploymentRecordAndConfigHash() {
      const failures=[],check=async(label,run)=>{try{await run();}catch(e){failures.push(label+': '+e.message);}};
      const recordHash=({config_hash,...object})=>hash(object);
      const allDeployments=f=>f.core.records().map((x,index)=>({...x,index})).filter(x=>x.record_phase==='deployment');
      // Every request of this test is one of account A. A server that does not name the
      // account yet fails the case on accounts below, and not each of the others.
      const deployments=(f,account=A)=>allDeployments(f).filter(x=>(x.action_detail.account??account)===account);
      const consumptions=f=>f.core.records().map((x,index)=>({...x,index})).filter(x=>x.record_phase==='consumption');
      const approve=async(f,owner)=>{const r=req(f,owner),id=ask(f,r),b=browser(f);await b.login();await b.show(id);assert.equal((await b.decide(id,'approve')).status,200);return r;};
      const consume=async(f,owner)=>{const r=await approve(f,owner);assert(call(f,r).ok);return consumptions(f).at(-1);};
      const everyHashRecorded=f=>{
        const stated=deployments(f).map(d=>[recordHash(d.action_detail.deployment_record),d.index]);
        for (const c of consumptions(f))
          assert(stated.some(([value,at])=>value===c.action_detail.config_hash&&at<c.index),'every config_hash on a consumption record is that of a deployment record of the account earlier in the chain');
      };
      const f=setup(),rec=f.core.deploymentRecord(A),{config_hash}=rec;
      await check('the record and its hash',async()=>{
        assert.equal(recordHash(rec),config_hash,'config_hash is the RFC 8785 SHA-256 of the record');
        assert.equal((await consume(f,'config-hash-1')).action_detail.config_hash,config_hash,'the first consumption carries the hash of the last deployment record');
        const mark=f.core.records().length;
        f.core.admin(admin,'settings',{selection_limit:50});
        const next=f.core.deploymentRecord(A);
        assert.notEqual(next.config_hash,config_hash,'a change of a setting changes config_hash');
        // S87: the record is due before a request of the account is accepted under it.
        assert.equal((await consume(f,'config-hash-2')).action_detail.config_hash,next.config_hash,'later consumption records carry the new value');
        const deployment=deployments(f).find(x=>x.index>=mark);
        assert(deployment,'the new deployment record is recorded in the chain');
        assert.equal(deployment.action_detail.deployment_record.config_hash,next.config_hash);
        everyHashRecorded(f);
        assert(f.core.chainCheck().ok);
      });
      await check('a setting changed while a request is in flight',async()=>{
        const g=setup(),r=await approve(g,'config-hash-flight'),verifiedUnder=g.core.configHash(A);
        g.sor.inject('before-consume',()=>g.core.admin(admin,'settings',{pending_cap:20}));
        assert(call(g,r).ok);
        assert.notEqual(g.core.configHash(A),verifiedUnder,'fixture: the setting did not change');
        assert.equal(consumptions(g).at(-1).action_detail.config_hash,verifiedUnder,'the consumption record carries the config_hash of the deployment record its request was verified under');
        everyHashRecorded(g);
      });
      await check('the principal model',async()=>{
        for (const [where,record] of [['the deployment record',f.core.deploymentRecord(A)],['the deployment record in the chain',deployments(f).at(-1).action_detail.deployment_record]])
          assert(PRINCIPAL_MODELS.includes(record.principal_model),where+' states the principal model');
      });
      await check('one record for each account',async()=>{
        const OTHER='acct-EXAMPLE-0002',marker='approver-of-the-other-account-197',g=setup();
        await consume(g,'config-hash-account');
        const before=g.core.configHash(A),mark=g.core.records().length;
        g.core.admin(admin,'settings',{approvers:{[OTHER]:[marker]}});
        ask(g,{...req(g,'config-hash-other'),account:OTHER}); // S87: due before a request of that account is accepted
        const next=await consume(g,'config-hash-account-next');
        for (const d of allDeployments(g)) assert.equal(typeof d.action_detail.account,'string','a deployment record in the chain names its account');
        const added=allDeployments(g).filter(d=>d.index>=mark).map(d=>d.action_detail.account);
        assert(added.includes(OTHER),'a change for one account gives a new deployment record to that account');
        assert(!added.includes(A),'a change for one account gives no new deployment record to another account');
        assert.equal(g.core.configHash(A),before,'a change for one account leaves the config_hash of another account as it was');
        assert.equal(next.action_detail.config_hash,before,'the consumption record of the other account carries its own hash');
        // The fixture's page administrators and grant limits are those of account A.
        for (const d of allDeployments(g)) {
          const text=JSON.stringify(d.action_detail.deployment_record);
          for (const foreign of d.action_detail.account===A?[OTHER,marker]:[A,'test-admin']) assert(!text.includes(foreign),`the deployment record of ${d.action_detail.account} shows a setting of another account: ${foreign}`);
        }
      });
      // S87: "including the one in force when the server starts, where it differs from the
      // last one recorded or none was recorded". No setting is changed on the
      // administrative surface in these cases.
      const atStart=async(label,start)=>check(label,async()=>{
        const g=fixture();await start(g);
        const before=g.core.records().length;
        g.pending=new ServerIssued(g.core);
        const r=await approve(g,'config-hash-start');
        const firstRequest=g.core.records().findIndex(x=>x.record_phase==='refusal'&&x.action_detail.change_hash===g.core.prepare(r).change_hash);
        assert(firstRequest>=before,'fixture: the first request has no audit record');
        const last=deployments(g).filter(d=>d.index<firstRequest).at(-1);
        assert(last,'the deployment record in force is in the chain before the first request is accepted');
        assert.equal(recordHash(last.action_detail.deployment_record),g.core.configHash(A),'the last deployment record before the first request is the one in force');
        assert(call(g,r).ok);
        assert.equal(consumptions(g).at(-1).action_detail.config_hash,g.core.configHash(A),'the consumption record carries its hash');
        everyHashRecorded(g);
      });
      await atStart('the first start',()=>{});
      await atStart('a first start with an initial configuration',g=>g.core.admin(admin,'settings',{pending_cap:6},{initial:true}));
      await atStart('a start on a store whose settings changed since the last deployment record',g=>{
        g.core.admin(admin,'settings',{selection_limit:50});
        const stored=JSON.parse(g.core.db.prepare('SELECT json FROM settings WHERE id=1').get().json);
        g.core.db.prepare('UPDATE settings SET json=? WHERE id=1').run(JSON.stringify({...stored,pendingCap:7}));
        g.core=new Core(g.sor,g.options);
      });
      assert.deepEqual(failures,[],'cases that failed');
    },
    // 198. Notification for a longer pending lifetime. With a pending lifetime over 1 hour
    // and a notification channel set, each new pending record produces one logged
    // notification to the approver, on a channel the agent's credential cannot read. Off: a
    // pending record over 1 hour has no logged notification. (S27, S81)
    async function notificationForLongLifetime() {
      const f=setup({pending_lifetime_seconds:7200,approver_notification:true});
      f.core.admin(admin,'settings',{approvers:{[A]:['test-person']},pageAdministrators:{}});
      const r=req(f,'notified'),id=ask(f,r);
      const rows=f.core.db.prepare('SELECT * FROM notifications WHERE record=?').all(id);
      assert.equal(rows.length,1,'one logged notification for the new pending record');
      assert.equal(rows[0].person,'test-person');
      assert.match(rows[0].message,/open until/);
      // A repeat does not notify again.
      call(f,r);
      assert.equal(f.core.db.prepare('SELECT count(*) n FROM notifications WHERE record=?').get(id).n,1);
      // The agent's credential cannot read the channel: no tool offers it and no refusal
      // carries it.
      await sdk(f,'server',async c=>{
        const tools=await c.listTools();
        assert(!tools.tools.some(t=>/notification/i.test(t.name)),'no tool reads the notification channel');
      });
      const refusal=call(f,r);
      assert(!/notification/i.test(JSON.stringify(refusal)),'no refusal exposes the channel');
    },
    // 199. Poll and expiry members. The `approval_required` refusal carries
    // `pending_expires`, equal to the pending record's expiry (for a covered operation the
    // context's), and `poll_interval`, shorter than `max_lifetime`. Sending the identical
    // request every `poll_interval` seconds after a person approves runs the write once.
    // Off: either member is missing, or the interval is not shorter than `max_lifetime`.
    // (S90)
    async function pollAndExpiryMembers() {
      for (const covered of [false,true]) {
        const f=setup(covered?{preconditions:true}:{}),r=req(f,'poll-'+covered);
        const first=call(f,r),a=first.approval;
        assert.equal(a?.error,'approval_required');
        assert.equal(typeof a.pending_expires,'number',`covered=${covered}: pending_expires is present`);
        assert.equal(typeof a.poll_interval,'number',`covered=${covered}: poll_interval is present`);
        assert(a.poll_interval<a.max_lifetime,`covered=${covered}: poll_interval ${a.poll_interval} is shorter than max_lifetime ${a.max_lifetime}`);
        const token=a.approval_url.split('/').at(-1);
        const expected=covered?f.pending.contextOf(token).expires:f.pending.get(token).expires;
        assert.equal(a.pending_expires,expected,`covered=${covered}: the expiry is the record's or the context's`);
        const b=browser(f);await b.login();await b.show(token);
        assert.equal((await b.decide(token,'approve')).status,200);
        // Poll at the advertised interval: the identical request runs the write once.
        f.time(f.now()+a.poll_interval);
        assert(call(f,r).ok,`covered=${covered}: the polled request runs`);
        assert.equal(f.count(),1,`covered=${covered}: exactly one write`);
        assert.equal(call(f,r).ok,true,`covered=${covered}: the repeat is a result`);
        assert.equal(f.count(),1,`covered=${covered}: no second write`);
      }
    },
  ];
  const names=['Defaults','Hard limits','Invariants at the limits','Scope','Tightening and loosening','Configuration change voids a match','Setting changes are audited','Deployment record and `config_hash`','Notification for a longer pending lifetime','Poll and expiry members'];
  return {tests,names};
}
