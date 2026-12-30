import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Core, OP, QUERY, COPY, ISSUER, changeObject, hash } from '../src/core.mjs';
import { jwk } from '../src/receipt.mjs';
import { Sor } from '../src/sor.mjs';
import { merge, recordCount } from '../src/fields.mjs';
import { Issuer } from '../src/issuer.mjs';
import { ServerIssued } from '../src/server-issued.mjs';
import { approvalPage } from '../src/pages.mjs';
import { operationName } from '../src/presentation.mjs';
const vectors=JSON.parse(readFileSync(new URL('../spec/vectors/vectors.json',import.meta.url)));
// Milestone 1 (root-cause refactor): one test per corrected reading of a requirement, and
// one per new single function's key protection. Each names
// the requirement it checks and the Off hook (VA_MUTATE) it kills. Tests 171 to 189.
// Test 172: digests of what approvals were bound to at commit e190d1f. They must not change, or no
// stored approval of such a request would match any more.
const BOUND_172=[["mXWabH7BPhbFTyAp","wg-wPVb4bPO9tfg8","4zUJKx_JFSFCJOYf","bsaYWkSv262I98c7","tZICdnSn90KaHqfC","2tunEI2s9jTZTyCd","dGTyAf9VZRNyk0op","WZ145PKyDo4M74Sz","Cyhj5hqY_ef78z8O","HxPKYxNHZ-_O6fzV","NCGfMySIEQU8BW3n"],["1OIwuLdyYz9fAIXl","jURw2BLoMUpX12Uh","DImuoicSYWz3984c","vKzHDa_ld_5TvyDt","QsaKgMa25Hd4iQIO","zcd5PahhQUpJHDae","WzDlZYJE-c7SBy_E","dAefPUj0QRGOEyDf","AxuUYroLa2mfh4b7","ZU2AkIkfkJ3yyG1k","lP8F_Bg0KMhNf3xi","8_JzMnXpa-snw1er","zNPOM8Ip1_yo0qPX"]];
export function cases({helpers:{setup,req,ask,browser},fixture,call,A,P,admin,httpCall,sdk}) {
  const KEY=vectors.state_manifest_hmac_key, DEL='mcp:tools/call:delete_records', HTTPOP='http:PATCH:/records';
  const cov=(settings={})=>setup({preconditions:true,stateKey:KEY,...settings});
  const modes=[['default',()=>setup()],['covered',()=>cov()]];
  // A principal that may write but not read: a non-reader (S60).
  const nonReader=(f,operation=OP)=>f.sor.permission(A,P,operation,false,true);
  const who=(id='test-person')=>({id,authenticated:true});
  const tokenOf=r=>r.approval.approval_url.split('/').at(-1);
  const isCovered=f=>!!f.core.settings().preconditions;
  const update=(f,id,owner,tag)=>f.req({objectType:'contact',action:'update',records:[{id,properties:{owner}}],...(tag&&isCovered(f)?{change_tag:tag}:{})});
  const denied={ok:false,approval:{error:'permission_denied'}};
  // S67 requires an already computed request key even on record-scoped step 1's
  // refusal. S60(c) permits values taken from the request to differ.
  const scopedDenied=(f,r)=>({ok:false,approval:{error:'permission_denied',...(isCovered(f)?{request_key:f.core.requestKey({v:2,audience:f.core.settings().audience,account:r.account,principal:r.principal,operation:r.operation,arguments:r.args})}:{})}});
  // A decision or a grant made on the page's own interface, for the record it displayed.
  const decide=(f,token,yes=true,person=who(),session='session-i')=>{
    const d=f.pending.page(token,person,session);
    return d.recordId?f.pending.decideNamed(token,d.recordId,person,id=>f.pending.decide(id,person,yes,session)):f.pending.decide(token,person,yes,session);
  };
  const makeGrant=(f,token,{max=5,shape='any_record',person=who(),session='session-i'}={})=>{
    const d=f.pending.page(token,person,session),make=id=>f.pending.createGrant(id,person,max,f.now()+500,session,shape);
    return d.recordId?f.pending.decideNamed(token,d.recordId,person,make):make(token);
  };
  const count=(f,sql,...values)=>f.core.db.prepare(sql).get(...values).n;
  // S4, S22, S60(c): requests whose write sets /notes of rec-EXAMPLE-42 or of a new record,
  // with one more argument that names another field or record and that the operation does not
  // use. Every check asks about what is written, never about that argument.
  const CREATE='mcp:tools/call:create_record',NEW='rec-EXAMPLE-172-new',another=[{id:'rec-EXAMPLE-172-other',properties:{owner:'not-written-172'}}];
  const select={objectType:'contact',filter:{lifecycle_stage:'lead'}},made={objectType:'contact',id:NEW,properties:{notes:'written-172'}};
  const misleading=[
    ['a query with records',cov,QUERY,{...select,set:{notes:'written-172'},records:another}],
    ['a query with an empty list of records',cov,QUERY,{...select,set:{notes:'written-172'},records:[]}],
    ...modes.flatMap(([mode,make])=>[
      ['a create with set, '+mode,make,CREATE,{...made,set:{owner:'not-written-172'}}],
      ['a create with records, '+mode,make,CREATE,{...made,records:another}],
      ['a create by the body of a PATCH with set, '+mode,make,HTTPOP,{...made,action:'create',set:{owner:'not-written-172'}}],
    ]),
  ];
  const history=f=>f.core.db.prepare('SELECT record,action,properties FROM history ORDER BY seq').all().map(x=>({...x,properties:JSON.parse(x.properties)}));
  // Runs every case and reports each one that failed, so one defect does not hide another.
  const every=items=>{const failures=[];for(const [label,run] of items)try{run();}catch(e){failures.push(label+': '+e.message);}assert.deepEqual(failures,[],'cases that failed');};
  const tests=[
    // 171. S22, S46: a record write scope binds approvers and grant makers.
    // Off: approver-scope-off.
    function approverRecordWriteScope() {
      for (const [mode,make] of modes) {
        const f=make();
        f.sor.recordWriteScope(A,'test-person');f.sor.recordPermission(A,'test-person','rec-EXAMPLE-171-x',true,true);
        const r=update(f,'rec-EXAMPLE-42','scope-171','t171'),token=ask(f,r);
        assert.equal(f.pending.page(token,who(),'session-i').grantOffer,undefined,mode+': no grant is offered to a person who may not make the change');
        assert.throws(()=>decide(f,token),/permission_denied/,mode+': affirmed on another record only');
        assert.equal(call(f,r).approval?.error,'approval_required',mode);assert.equal(f.count(),0,mode);
        // Affirmed on the record the change names, the same person may approve it.
        f.sor.recordPermission(A,'test-person','rec-EXAMPLE-42',true,true);
        decide(f,token);assert(call(f,r).ok,mode);assert.equal(f.count(),1,mode);
        // S46: a grant whose maker is later scoped to another record writes nothing more.
        const g=make();makeGrant(g,ask(g,update(g,'rec-EXAMPLE-42','grant-171','g171')));
        g.sor.recordWriteScope(A,'test-person');g.sor.recordPermission(A,'test-person','rec-EXAMPLE-171-x',true,true);
        g.sor.seed(A,'rec-EXAMPLE-171-z',{owner:'z'});
        const out=call(g,update(g,'rec-EXAMPLE-171-z','under-grant-171','z171'));
        assert.equal(out.approval?.error,'approval_required',mode+': no grant matches and the normal approval request follows');
        assert.equal(g.count(),0,mode);assert.equal(count(g,'SELECT sum(charged) n FROM server_grants'),0,mode+': nothing is charged');
      }
      // S22, S53: the person needs the permission on the field that is written, whatever another
      // argument names. Off: checks-follow-another-argument.
      every(misleading.flatMap(([label,make,operation,args])=>['write','read'].map(kind=>[label+', no '+kind+' permission on the field',()=>{
        const f=make();f.sor.fieldPermission(A,'test-person',operation,'/notes',false,kind);
        const token=ask(f,f.req(args,{operation}));
        assert.throws(()=>decide(f,token),/permission_denied|expired/,'the person approved a write of a field they may not '+kind);
        assert.equal(call(f,f.req(args,{operation})).approval?.error,'approval_required');assert.equal(f.count(),0);
      }])));
    },
    // 172. Section 6 step 1, S60(c): the principal's own field-level write
    // denial is the ordinary step 1 refusal. Off: principal-field-write-unchecked.
    async function principalFieldWriteAtStepOne() {
      for (const [mode,make] of modes) {
        const f=make();f.sor.fieldPermission(A,P,OP,'/owner',false,'write');
        const before=f.sor.reads();
        const present=call(f,update(f,'rec-EXAMPLE-42','x-172','t172')),absent=call(f,update(f,'rec-EXAMPLE-172-absent','x-172','t172'));
        assert.deepEqual(present,denied,mode);assert.deepEqual(absent,present,mode+': the same for a record that does not exist');
        assert.equal(f.sor.reads(),before,mode+': no record was read');
        assert.equal(count(f,'SELECT count(*) n FROM pending'),0,mode+': no approval record, so nothing can be approved');
        assert.equal(f.count(),0,mode);
        // A field the principal may write is still asked for approval.
        assert.equal(call(f,f.req({objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-42',properties:{lifecycle_stage:'customer'}}]})).approval.error,'approval_required',mode);
      }
      // The field that is written decides, whatever another argument names.
      // Off: checks-follow-another-argument.
      every(misleading.flatMap(([label,make,operation,args])=>[
        [label+', the field written is denied',()=>{
          const f=make();f.sor.fieldPermission(A,P,operation,'/notes',false,'write');
          const out=call(f,f.req(args,{operation}));
          assert.equal(out.approval?.error,'permission_denied','a write of a field the principal may not write');
          assert.equal(count(f,'SELECT count(*) n FROM pending'),0);
        }],
        [label+', nothing is denied',()=>{
          const f=make(),r=f.req(args,{operation});decide(f,ask(f,r));assert(call(f,r).ok);
          const record=operation===QUERY?'rec-EXAMPLE-42':NEW;
          assert.deepEqual(history(f),[{record,action:operation===QUERY?'update':'create',properties:{notes:'written-172'}}],'the write is the one the operation defines');
        }],
      ]));
      // S47: a tool that states its kind of write in its name makes no other kind of write.
      // Off: kind-of-write-from-another-argument.
      const target='rec-EXAMPLE-42',source='rec-EXAMPLE-172-src',extra={id:NEW,properties:{notes:'not-written-172'}};
      every([
        ...['delete','create'].flatMap(action=>[
          ['a query with action '+action,cov,QUERY,{...select,set:{notes:'written-172'},action,...extra},{record:target,action:'update',properties:{notes:'written-172'}}],
          ['a copy with action '+action,cov,COPY,{objectType:'contact',source,target,action,...extra},{record:target,action:'update',properties:{owner:'source-172'}}],
        ]),
        ['a delete with action create',()=>setup(),DEL,{objectType:'contact',action:'create',records:[{id:target}]},{record:target,action:'delete',properties:{}}],
      ].map(([label,make,operation,args,written])=>[label,()=>{
        const f=make();f.sor.seed(A,source,{owner:'source-172'});
        const r=f.req(args,{operation});decide(f,ask(f,r));const out=call(f,r);
        assert(out.ok,JSON.stringify(out));assert.deepEqual(history(f),[written]);
      }]));
      // S3, S72: a filter that is not an object names no field, so nothing could be checked.
      // Off: non-object-member-accepted.
      every([['x'],'lead',5,null].map(filter=>['filter '+JSON.stringify(filter),()=>{
        const f=cov();f.sor.seed(A,'rec-EXAMPLE-172-0',{0:'x'});f.sor.fieldPermission(A,P,QUERY,'/0',false,'read');
        const reads=f.sor.reads(),out=call(f,f.req({...select,filter,set:{notes:'n'}},{operation:QUERY}));
        assert.equal(out.approval?.error,'invalid_input');assert.equal(f.sor.reads(),reads,'no record was read');
      }]));
      // S4, S69(4): the copied value is the server's to fill in. A request that gives one would
      // have another request key than the approver could see a reason for.
      // Off: copied-value-from-request.
      const c=cov();c.sor.seed(A,source,{owner:'source-172'});
      const given=call(c,c.req({objectType:'contact',source,target,copied_owner:'given-172'},{operation:COPY}));
      assert.equal(given.approval?.error,'invalid_input','the request gives the value the server copies');
      assert.equal(count(c,'SELECT count(*) n FROM contexts'),0);
      // S48: the names a check could miss, one case for each.
      every([['constructor',{constructor:'n'}],['__proto__',JSON.parse('{"__proto__":"n"}')],['a/b',{'a/b':'n'}],['a~b',{'a~b':'n'}],['a~1b',{'a~1b':'n'}],['',{'':'n'}]].map(([name,properties])=>['a field named '+JSON.stringify(name),()=>{
        const f=cov(),path='/'+name.replaceAll('~','~0').replaceAll('/','~1');f.sor.defineProperty('contact',name);
        const r=f.req({objectType:'contact',action:'update',records:[{id:target,properties}]});
        decide(f,ask(f,r));assert(call(f,r).ok);assert.equal(Object.entries(f.sor.get(A,target).properties).find(([k])=>k===name)?.[1],'n','the field is written under its own name');
        f.sor.fieldPermission(A,P,OP,path,false,'write');
        assert.deepEqual(call(f,f.req({...r.args,change_tag:'denied-172'})),denied);
      }]));
      // A record whose identifier is a name every JavaScript object has is a record like any
      // other: its old value is read, and its version is compared. Off: inherited-record-name.
      every(modes.flatMap(([mode,make])=>['constructor','__proto__'].map(id=>['a record named '+id+', '+mode,()=>{
        const f=make();f.sor.seed(A,id,{owner:'before-172'});
        const r=update(f,id,'after-172','t172'),token=ask(f,r);
        const current=Object.entries(f.pending.page(token,who(),'session-i').current).find(([k])=>k===id)?.[1];
        assert.deepEqual(current,{owner:'before-172'},'the page has the old value');
        decide(f,token);const out=call(f,r);assert(out.ok,JSON.stringify(out.approval?.message));assert.equal(f.sor.get(A,id).properties.owner,'after-172');
      }])));
      // S47: a grant for one object type writes no record of another type.
      // Off: object-type-not-compared.
      every(modes.map(([mode,make])=>['a grant for another object type, '+mode,()=>{
        const f=make();f.sor.seed(A,'rec-EXAMPLE-172-deal',{name:'before'},'deal');
        const deal=(id,name)=>f.req({objectType:'deal',action:'update',records:[{id,properties:{name}}]});
        makeGrant(f,ask(f,deal('rec-EXAMPLE-172-deal','seed-172')));
        assert(call(f,deal('rec-EXAMPLE-172-deal','granted-172')).ok,'fixture: the grant covers the deal');
        const before=f.sor.get(A,'rec-EXAMPLE-42'),out=call(f,deal('rec-EXAMPLE-42','not-a-deal-172'));
        assert.deepEqual(f.sor.get(A,'rec-EXAMPLE-42'),before,'a contact was changed under a grant for deals');
        assert.equal(out.approval?.error,'conflict');
      }]));
      // A value set above a denied field would replace it, in every form it can take.
      every([['null',null],['a list',[{secret:'n'}]],['an empty group',{}],['a text','n'],['the field',{secret:'n'}],['the field and a sibling',{name:'n',secret:'n'}]].map(([label,profile])=>[label+' above a denied field',()=>{
        const f=cov();f.sor.fieldPermission(A,P,OP,'/profile/secret',false,'write');
        assert.deepEqual(call(f,f.req({objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-42',properties:{owner:'x'}},{id:'rec-EXAMPLE-42',properties:{profile}}]})),denied);
      }]));
      // S4: an empty group is written as the page shows it: the group that the record holds is
      // erased, on every path that writes properties. A write that names no field still changes
      // nothing. Off: empty-group-keeps-old-group.
      const group={name:'n-172',email:'e-172',secret:'s-172'},grouped=make=>{const f=make();f.sor.defineProperty('contact','/profile/deep');f.sor.seed(A,target,{lifecycle_stage:'lead',owner:'o',profile:{...group,deep:{a:1}}});f.sor.seed(A,source,{owner:{x:1}});return f;};
      const change=(records,action='update')=>({objectType:'contact',action,records}),kept={lifecycle_stage:'lead',owner:'o'};
      const erasing=modes.flatMap(([mode,make])=>[true,false].filter(conditional=>conditional||mode==='default').flatMap(conditional=>[
        ['an update',OP,change([{id:target,properties:{profile:{}}}]),{...kept,profile:{}}],
        ['a PATCH',HTTPOP,change([{id:target,properties:{profile:{}}}]),{...kept,profile:{}}],
        ['a group inside a group',OP,change([{id:target,properties:{profile:{deep:{}}}}]),{...kept,profile:{...group,deep:{}}}],
        ['a batch that sets the group and then empties it',OP,change([{id:target,properties:{profile:{name:'x'}}},{id:target,properties:{profile:{}}}]),{...kept,profile:{}}],
        ['a batch that sets another field and then empties the group',OP,change([{id:target,properties:{owner:'p'}},{id:target,properties:{profile:{}}}]),{...kept,owner:'p',profile:{}}],
        ['a batch that empties the group and then sets another field',OP,change([{id:target,properties:{profile:{}}},{id:target,properties:{owner:'p'}}]),{...kept,owner:'p',profile:{}}],
        ['a batch that empties the group and then sets a field of it',OP,change([{id:target,properties:{profile:{}}},{id:target,properties:{profile:{name:'x'}}}]),{...kept,profile:{name:'x'}}],
        ['no field at all',OP,change([{id:target,properties:{}}]),{...kept,profile:{...group,deep:{a:1}}}],
        ['a create',CREATE,{objectType:'contact',id:NEW,properties:{profile:{}}},{profile:{}},NEW],
        ...(mode==='covered'?[['a query',QUERY,{...select,set:{profile:{}}},{...kept,profile:{}}]]:[]),
      ].map(([label,...rest])=>[label+', '+mode+(conditional?'':', no conditional write'),()=>{const f=grouped(make);f.sor.conditional=conditional;return f;},...rest])));
      const batches=[[{profile:{name:'x'}},{profile:{email:'y'}}],[{profile:{name:'x'}},{profile:{}}],[{profile:{}},{profile:{name:'x'}}],[{owner:'p'},{profile:{}}],[{profile:{}},{owner:'p'}],[{profile:{deep:{}}},{profile:{name:'x'}},{notes:'z'}],[{},{owner:'p'}],[{profile:'text'},{profile:{name:'x'}}]];
      // What an approval is bound to does not depend on what the page shows beside it: these are the
      // change hashes and the bound states of the server before the page showed every entry.
      const boundOf=(f,args,operation=OP)=>{const p=f.core.prepare(f.req(args,{operation}));return hash({change_hash:p.change_hash,preconditions:p.change.preconditions??null,bound:JSON.stringify(p.bound)}).slice(0,16);};
      const bounds=modes.map(([,make])=>{const f=grouped(make);return [...batches.map(sets=>boundOf(f,change(sets.map(properties=>({id:target,properties}))))),
        boundOf(f,change([{id:target,properties:{owner:'p'}},{id:NEW,properties:{owner:'p'}}])),boundOf(f,change([{id:target},{id:source}]),DEL),boundOf(f,{objectType:'contact',id:NEW,properties:{owner:'p'}},CREATE),
        ...(make===modes[1][1]?[boundOf(f,{objectType:'contact',source:target,target:NEW},COPY),boundOf(f,{...select,set:{profile:{}}},QUERY)]:[])];});
      assert.deepEqual(bounds,BOUND_172,'what an approval is bound to changed');
      every(erasing.map(([label,make,operation,args,after,id=target])=>['an empty group, '+label,()=>{
        const f=make(),r=f.req(args,{operation}),token=ask(f,r),d=f.pending.page(token,who(),'session-i');
        if(JSON.stringify(args).includes('{"profile":{}}')) {
          assert.match(approvalPage({...d,now:f.now()},'csrf-172'),/New value<\/dt><dd><code class="note">empty group/,'the page shows the write');
          if(id===target)assert.deepEqual(d.current[target].profile,{...group,deep:{a:1}},'the page has the whole group as the old value');
        }
        decide(f,token);assert(call(f,r).ok);assert.deepEqual(f.sor.get(A,id).properties,after);
      }]));
      // S71, S53: the old values of a record that a batch names more than once are those at every
      // path that any of its entries sets, and at no other. Off: old-values-of-one-entry.
      const views=[{profile:{name:group.name,email:group.email}},{profile:{...group,deep:{a:1}}},{profile:{...group,deep:{a:1}}},{owner:'o',profile:{...group,deep:{a:1}}},{owner:'o',profile:{...group,deep:{a:1}}},{profile:{deep:{a:1},name:group.name},notes:null},{owner:'o'},{profile:{...group,deep:{a:1}}}];
      every(modes.flatMap(([mode,make])=>batches.map((sets,i)=>['the old values of a batch, '+JSON.stringify(sets)+', '+mode,()=>{
        const f=grouped(make),r=f.req(change(sets.map(properties=>({id:target,properties})))),d=f.pending.page(ask(f,r),who(),'session-i');
        assert.deepEqual(d.current[target],views[i]);
        const page=approvalPage({...d,now:f.now()},'csrf-172');
        for(const value of Object.values(group))assert.equal(page.includes(value),JSON.stringify(views[i]).includes(value),'the page and '+value);
      }])));
      // A pending record stored before that holds the old values of one entry; its page still opens.
      every(modes.map(([mode,make])=>['a pending record with the old values of one entry, '+mode,()=>{
        const f=grouped(make),r=f.req(change([{id:target,properties:{profile:{}}},{id:target,properties:{owner:'p'}}])),token=ask(f,r);
        f.core.db.prepare("UPDATE pending SET json=json_set(json,'$.current',json(?))").run(JSON.stringify({[target]:{owner:'o'}}));
        const page=approvalPage({...f.pending.page(token,who(),'session-i'),now:f.now()},'csrf-172');
        assert.match(page,/Approve this change once/);decide(f,token);assert(call(f,r).ok);
      }]));
      every([['an owner that is an empty group is copied',()=>{
        const f=grouped(cov),r=f.req({objectType:'contact',source,target:NEW},{operation:COPY});f.sor.seed(A,NEW,{owner:{y:1}});f.sor.seed(A,source,{owner:{}});
        decide(f,ask(f,r));assert(call(f,r).ok);assert.deepEqual(f.sor.get(A,NEW).properties,{owner:{}});
      }],
      // S28, S60, S61: what is read, checked and bound is every field of the erased group.
      ['a field of the erased group changes after the approval',()=>{
        const f=grouped(cov),r=f.req(change([{id:target,properties:{profile:{}}}]));decide(f,ask(f,r));
        f.sor.seed(A,target,{...kept,profile:{...group,secret:'other-172'}});
        assert.equal(call(f,r).approval?.error,'approval_required');assert.equal(f.count(),0);
      }],
      ['a field of the erased group that the principal may not read',()=>{
        const f=grouped(cov);f.sor.fieldPermission(A,P,OP,'/profile/secret',false,'read');
        const {approval}=call(f,f.req(change([{id:target,properties:{profile:{}}}])));
        assert.equal(approval.error,'approval_required');assert(!('change_hash' in approval)&&!('change' in approval),'the answer is that of a non-reader');
      }],
      ['a field of the erased group that the approver may not read or write',()=>{
        for(const kind of ['read','write']) {
          const f=grouped(cov),token=ask(f,f.req(change([{id:target,properties:{profile:{}}}])));f.sor.fieldPermission(A,'test-person',OP,'/profile/secret',false,kind);
          assert.throws(()=>decide(f,token),/expired|permission_denied/,kind);
        }
      }],
      ['a grant for fields of the group',()=>{
        const f=grouped(()=>setup());makeGrant(f,ask(f,f.req(change([{id:target,properties:{profile:{name:'a',email:'b',secret:'c'}}}]))));
        assert.equal(call(f,f.req(change([{id:target,properties:{profile:{}}}]))).approval?.grant_status,'outside');
      }]]);
      {
        const f=grouped(()=>setup()),body=change([{id:target,properties:{profile:{}}}]),r=f.req(body,{operation:HTTPOP});
        decide(f,ask(f,r));const sent=await httpCall(f,{body});
        assert.equal(sent.status,200,sent.body);assert.deepEqual(f.sor.get(A,target).properties,{...kept,profile:{}},'by the HTTP mapping');
        const g=grouped(()=>setup());
        await sdk(g,'server',async c=>{
          const give=()=>c.callTool({name:'manage_records',arguments:{objectType:'contact',records:[{id:target,properties:{profile:{}}}]}});
          const token=JSON.parse((await give()).content[0].text).approval_url.split('/').at(-1);decide(g,token);
          const ran=await give();assert(!ran.isError,JSON.stringify(ran));
        });
        assert.deepEqual(g.sor.get(A,target).properties,{...kept,profile:{}},'by the MCP tool');
      }
      // S4, S65: a write that states no fields, no records or no object type gives the checks
      // and the page nothing to ask about or show, so it is refused at step 2.
      // Off: member-of-write-not-required, unidentified-create-accepted,
      // create-properties-not-required, query-filter-not-required.
      const one=[{id:target}],full=[{id:target,properties:{notes:'n'}}];
      every([
        ...modes.flatMap(([mode,make])=>[
          ...[OP,HTTPOP].flatMap(operation=>[
            ['an update entry without properties',{objectType:'contact',action:'update',records:one}],
            ['an update entry without properties beside a complete one',{objectType:'contact',action:'update',records:[...full,...one]}],
            ['a create entry without properties',{objectType:'contact',action:'create',records:[{id:NEW}]}],
            ['an update without records',{objectType:'contact',id:target,properties:{notes:'n'}}],
            ['a delete without records',{objectType:'contact',action:'delete',id:target}],
            ['an update without an object type',{records:full}],
          ].map(([label,args])=>[label+', '+operation+', '+mode,make,operation,args])),
          ['a delete without records, '+mode,make,DEL,{objectType:'contact',id:target}],
          ['a create without an identifier, '+mode,make,CREATE,{objectType:'contact',properties:{notes:'n'}}],
          ...[[CREATE,{}],[OP,{action:'create'}],[HTTPOP,{action:'create'}],[CREATE,{records:full}]].map(([operation,extra])=>['a create without properties, '+operation+' '+JSON.stringify(extra)+', '+mode,make,operation,{objectType:'contact',id:NEW,...extra}]),
          ['a create by PATCH without an identifier, '+mode,make,HTTPOP,{objectType:'contact',action:'create',properties:{notes:'n'}}],
        ]),
        // S4: a create by the mapping gives its record at the top level or in `records`, never both,
        // because one of the two would not be written. Off: create-in-two-forms-accepted.
        ...modes.flatMap(([mode,make])=>[['an identifier',{id:NEW}],['properties',{properties:{notes:'n'}}],['a record',{id:NEW,properties:{notes:'n'}}]].flatMap(([label,top])=>
          [['no records',[]],['another record',[{id:'rec-EXAMPLE-172-other',properties:{notes:'n'}}]],['the same record',full]].map(([beside,records])=>
            [`a create by PATCH with ${label} at the top level and ${beside} in records, ${mode}`,make,HTTPOP,{objectType:'contact',action:'create',...top,records}]))),
        ['a query without set',cov,QUERY,select],
        ['a query without filter',cov,QUERY,{objectType:'contact',set:{notes:'n'}}],
        // S69(4): an entry of `records` names its record also where the system of record assigns
        // identifiers, so no batch mixes assigned and named ones. Off: nonstring-identifier-accepted.
        ...[[{properties:{notes:'n'}},{id:target,properties:{notes:'n'}}],[{id:target,properties:{notes:'n'}},{properties:{notes:'n'}}]].map((records,i)=>['a batch that creates an assigned and a named record, order '+i,()=>{const f=cov();f.sor.assignIds=true;return f;},OP,{objectType:'contact',action:'create',records}]),
      ].map(([label,make,operation,args])=>[label,()=>{
        const f=make(),reads=f.sor.reads(),out=call(f,f.req(args,{operation}));
        assert.equal(out.approval?.error,'invalid_input');assert(out.approval.message);
        assert.equal(f.sor.reads(),reads,'no record was read');assert.equal(count(f,'SELECT count(*) n FROM pending'),0,'an approval was asked for');
      }]));
      // The other operations use one of the two forms and no other: the create tool its top level, and
      // manage_records its `records`. The other form is an argument they do not use: it is hashed and
      // shown, and writes nothing.
      every(modes.flatMap(([mode,make])=>[[CREATE,{},{record:NEW,action:'create',properties:{notes:'top-172'}}],[OP,{action:'create'},{record:'rec-EXAMPLE-172-other',action:'create',properties:{notes:'n'}}]].map(([operation,extra,written])=>['a create in two forms, '+operation+', '+mode,()=>{
        const f=make(),r=f.req({objectType:'contact',id:NEW,properties:{notes:'top-172'},records:[{id:'rec-EXAMPLE-172-other',properties:{notes:'n'}}],...extra},{operation});
        decide(f,ask(f,r));assert(call(f,r).ok);assert.deepEqual(history(f),[written]);
      }])));
      // An explicit empty group of fields is allowed.
      every(modes.flatMap(([mode,make])=>[[CREATE,{}],[HTTPOP,{action:'create'}]].map(([operation,extra])=>['a create with an empty group of fields, '+operation+', '+mode,()=>{
        const f=make(),r=f.req({objectType:'contact',id:NEW,properties:{},...extra},{operation});
        decide(f,ask(f,r));assert(call(f,r).ok);assert.deepEqual(f.sor.get(A,NEW).properties,{});
      }])));
      // S19: a covered copy changes one record, whatever other argument it carries.
      // Off: copy-count-unknown.
      for(const extra of [{},{records:[]}])assert.equal(recordCount({operation:COPY,arguments:{objectType:'contact',source,target,...extra}}),1,'the count of a copy');
      // The merge itself: a change as a whole that names no field changes nothing, at any caller.
      // Off: empty-change-empties-record.
      assert.deepEqual(merge({a:1,b:{c:2}},{}),{a:1,b:{c:2}});assert.deepEqual(merge({a:1,b:{c:2}},{b:{}}),{a:1,b:{}});
      // The stand-in system of record is safe by itself: a write that names no field changes no
      // record, and one that states no object type is one of the default type, as its fields are.
      // Off: empty-write-changes-record, missing-object-type-not-compared.
      const s=new Sor(':memory:');s.seed(A,target,{owner:'before'});
      const row=id=>({...s.db.prepare('SELECT type,properties,version FROM records WHERE id=? AND account=?').get(id,A)}),before=row(target);
      every([[{id:target}],[{id:target,properties:{}}]].map(entries=>['an update of '+JSON.stringify(entries),()=>{
        s.write(A,entries,'update','contact');assert.deepEqual(row(target),before,'the record changed');
      }]));
      s.write(A,[{id:NEW}],'create','contact');assert.deepEqual(row(NEW),{type:'contact',properties:'{}',version:1},'a new record without fields');
      s.seed(A,'rec-EXAMPLE-172-deal',{name:'before'},'deal');
      assert.throws(()=>s.write(A,[{id:'rec-EXAMPLE-172-deal',properties:{owner:'x'}}],'update',undefined),/conflict/,'a deal was given a field of a contact');
      assert.throws(()=>s.write(A,[{properties:{owner:'x'}}],'create','contact'),/without an identifier/);
      // Off: write-versions-inherit-names.
      every(['toString','constructor'].map(id=>['a write to a record named '+id+' without a version',()=>{
        s.seed(A,id,{owner:'before'});s.write(A,[{id,properties:{owner:'after'}}],'update','contact');assert.equal(s.get(A,id).properties.owner,'after');
      }]));
      s.close();
      // S47, S67: a tool is known by its whole name. A request target that only ends like one is
      // the generic mapping, for the checks, the page and the write alike.
      // Off: tool-known-by-its-ending.
      every(modes.flatMap(([mode,make])=>['update_by_query','copy_record_owner','create_record','delete_records'].map(end=>['a request target that ends in '+end+', '+mode,()=>{
        const f=make(),operation='http:PATCH:/records/:'+end;
        for(const who of [P,'test-person'])f.sor.permission(A,who,operation);
        const r=f.req({objectType:'contact',records:full,source:target,target:NEW,filter:{lifecycle_stage:'lead'},set:{owner:'not-written-172'}},{operation});
        const token=ask(f,r),page=approvalPage({...f.pending.page(token,who(),'session-i'),now:f.now()},'csrf');
        decide(f,token);const out=call(f,r);
        assert(out.ok,JSON.stringify(out.approval));assert.deepEqual(history(f),[{record:target,action:'update',properties:{notes:'n'}}]);
        // S57: the page heads it with its method and its whole target. Off: http-heading-from-its-ending.
        assert(page.includes(`<dt>Operation</dt><dd>PATCH:/records/:${end} <small>(${operation})</small></dd>`),/<dt>Operation.*?<\/dd>/.exec(page)?.[0]);
        assert.equal(call(f,f.req({objectType:'contact',filter:{lifecycle_stage:'lead'},set:{notes:'n'}},{operation})).approval?.error,'invalid_input','it writes nothing, and would use an approval');
      }])));
      assert.deepEqual([HTTPOP,HTTPOP+'?x=:delete_records',OP,QUERY,CREATE,DEL,COPY].map(operationName),
        ['PATCH:/records','PATCH:/records?x=:delete_records','Update records','Update records matching a filter','Create record','Delete records','Copy Record Owner'],'the heading of each operation');
    },
    // 173. S65, S60(a): a value copied from record state is validated
    // before approval only for a principal that may read it. Off: copy-validates-unread-source.
    function copyValidationNeedsAReader() {
      const values={plain:'plain',object:{private_key_name:1},array:['x'],float:1.5,unsafe:2**60};
      const copy=f=>f.req({objectType:'contact',source:'rec-EXAMPLE-173-src',target:'rec-EXAMPLE-42'},{operation:COPY});
      for (const [label,deny] of [['operation',f=>f.sor.permission(A,P,COPY,false,true)],['record',f=>f.sor.recordPermission(A,P,'rec-EXAMPLE-173-src',false,true)],['field',f=>f.sor.fieldPermission(A,P,COPY,'/owner',false,'read')]]) {
        const f=cov(),seen={};deny(f);
        for (const [name,owner] of Object.entries(values)) {f.sor.seed(A,'rec-EXAMPLE-173-src',{owner});seen[name]=JSON.stringify(call(f,copy(f)));}
        for (const name of Object.keys(values)) assert.equal(seen[name],seen.plain,`${label}/${name}: byte-identical to the answer for a plain value`);
        assert(seen.plain.includes('approval_required'),label);assert(!seen.object.includes('private_key_name'),label);
      }
      // After consumption the system of record's rejection is execution_failed, naming nothing.
      const g=cov();nonReader(g,COPY);g.sor.seed(A,'rec-EXAMPLE-173-src',{owner:{private_key_name:1}});
      const r=copy(g);decide(g,ask(g,r));
      const out=call(g,r);
      assert.equal(out.approval?.error,'execution_failed',JSON.stringify(out));assert(!JSON.stringify(out).includes('private_key_name'));assert.equal(g.count(),0);
      // A principal for which S60(a) holds is told before approval.
      const h=cov();h.sor.seed(A,'rec-EXAMPLE-173-src',{owner:{private_key_name:1}});
      const told=call(h,copy(h));
      assert.equal(told.approval.error,'invalid_input');assert.deepEqual(told.approval.invalid,['/owner/private_key_name']);
    },
    // 174. S53, S58, S70: a signed-in person not permitted to see a request
    // gets exactly the unknown-link page, GET and POST, in every token state.
    // Off: page-outcome-without-permission.
    async function pagesForAPersonNotPermitted() {
      for (const [mode,make] of modes) {
        const f=make();f.sor.recordPermission(A,'test-person-3','rec-EXAMPLE-42',false,false);
        const states={};
        states.pending=ask(f,update(f,'rec-EXAMPLE-42','p-174','p'));
        states.approved=ask(f,update(f,'rec-EXAMPLE-42','a-174','a'));decide(f,states.approved);
        const used=update(f,'rec-EXAMPLE-42','u-174','u');states.used=ask(f,used);decide(f,states.used);assert(call(f,used).ok);
        states.denied=ask(f,update(f,'rec-EXAMPLE-42','d-174','d'));decide(f,states.denied,false);
        const cancelled=update(f,'rec-EXAMPLE-42','c-174','c');states.cancelled=ask(f,cancelled);call(f,{...cancelled,inputResponses:{approve:{action:'decline'}}});
        const unknown='ab'.repeat(24);
        // A non-member, and a member denied read on the record.
        for (const person of ['test-person-4','test-person-3']) {
          const b=browser(f);await b.login(person);
          const unk=await b.send('GET','/approve/'+unknown);assert.equal(unk.status,403);
          for (const [state,token] of Object.entries(states)) {
            const got=await b.send('GET','/approve/'+token);
            assert.equal(got.status,unk.status,`${mode}/${person}/${state}`);assert.equal(got.body,unk.body,`${mode}/${person}/${state}: GET is the unknown-link page`);
          }
          if (person!=='test-person-3') continue;
          // The session's form token, from a request this person may see.
          f.sor.seed(A,'rec-EXAMPLE-174-readable',{owner:'r'});
          await b.show(ask(f,update(f,'rec-EXAMPLE-174-readable','r-174','r')));assert(b.token());
          for (const [state,token] of Object.entries(states)) for (const decision of ['approve','deny','grant']) {
            const form=()=>new URLSearchParams({csrf:b.token(),decision,...(decision==='grant'?{max_records:'5',minutes:'10',shape:'any_record'}:{})});
            const a=await b.send('POST','/approve/'+token,form()),u=await b.send('POST','/approve/'+unknown,form());
            assert.equal(a.status,u.status,`${mode}/${state}/${decision}`);assert.equal(a.body,u.body,`${mode}/${state}/${decision}: POST is the unknown-link page`);
          }
        }
        // Nothing was decided by those posts, and a permitted person still sees the outcome.
        assert.equal(call(f,update(f,'rec-EXAMPLE-42','d-174','d')).approval.error,'approval_denied',mode);
        const ok=browser(f);await ok.login();
        assert((await ok.send('GET','/approve/'+states.denied)).body.includes('Change denied'),mode);
      }
    },
    // 175. S4, S63, Section 6 steps 1 and 2, Section 7:
    // invalid_input comes before any hash and any record read, always with a message.
    // Off: effects-refused-after-hash.
    async function invalidInputBeforeAnyHash() {
      for (const [mode,make] of modes) {
        const f=make(),before=f.sor.reads();
        const r=call(f,{...update(f,'rec-EXAMPLE-42','x-175'),effects:{'x-write-mode':'force'}});
        assert.equal(r.approval.error,'invalid_input',mode);
        assert.deepEqual(Object.keys(r.approval).sort(),['error','message'],mode+': no change_hash, no change, no link');
        assert.equal(f.sor.reads(),before,mode+': refused before any record read');
        const viaHeader=JSON.parse((await httpCall(f,{headers:{'x-write-mode':'force'}})).body).approval;
        assert.equal(viaHeader.error,'invalid_input',mode);assert(!Object.hasOwn(viaHeader,'change_hash')&&!Object.hasOwn(viaHeader,'change'),mode);assert(viaHeader.message.length>0,mode);
        for (const raw of ['{"a":1,"a":2}','{"a":9007199254740993}','{"x":"\\ud800"}','[]','not json']) {
          const bad=JSON.parse((await httpCall(f,{body:raw})).body).approval;
          assert.equal(bad.error,'invalid_input',mode+': '+raw);
          assert(typeof bad.message==='string'&&bad.message.length>0,mode+': '+raw+' carries a message');
          assert(!Object.hasOwn(bad,'change_hash'),mode+': '+raw);
        }
        assert.equal(f.sor.reads(),before,mode+': none of these read a record');
        // Section 6: step 1 (the ordinary permission check) comes before step 2 (the input).
        f.sor.permission(A,P,HTTPOP,true,false);
        assert.deepEqual(JSON.parse((await httpCall(f,{body:'{"a":1,"a":2}'})).body).approval,{error:'permission_denied'},mode+': a principal that may not write is refused at step 1 whatever its input');
        assert.equal(f.count(),0,mode);
      }
    },
    // 176. S60(a), S60(c), S62: one reader decision
    // for step 1 and for the refusal; an empty set of written leaves never makes a reader.
    // Off: empty-leaves-make-a-reader.
    function oneReaderDecision() {
      for (const [mode,make] of modes) {
        // A delete under a record write scope, with a field-level read denial.
        const f=make(),del=id=>f.req({objectType:'contact',records:[{id}]},{operation:DEL});
        f.sor.recordWriteScope(A,P);f.sor.fieldPermission(A,P,DEL,'/notes',false,'read');
        f.sor.recordPermission(A,P,'rec-EXAMPLE-42',true,false); // outside the write scope
        const outside=call(f,del('rec-EXAMPLE-42')),absent=call(f,del('rec-EXAMPLE-176-absent'));
        assert.deepEqual(outside,scopedDenied(f,del('rec-EXAMPLE-42')),mode);assert.deepEqual(absent,scopedDenied(f,del('rec-EXAMPLE-176-absent')),mode+': a missing record gets the same step 1 refusal apart from request-derived values (S60(c), S67)');
      }
      // `properties: {}` with every field read denied: not a reader, so no change and no hash.
      const g=cov();
      for (const row of g.core.db.prepare("SELECT path FROM property_definitions WHERE object_type='contact'").all()) g.sor.fieldPermission(A,P,OP,row.path,false,'read');
      const empty=call(g,g.req({objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-42',properties:{}}]}));
      assert.equal(empty.approval.error,'approval_required');
      for (const member of ['change','change_hash']) assert(!Object.hasOwn(empty.approval,member),'properties: {} does not make a principal a reader: no '+member);
      assert(!JSON.stringify(empty).includes('state_hash'));
      // A copy under a record write scope whose source the principal may not read.
      const h=cov();h.sor.recordWriteScope(A,P);
      h.sor.seed(A,'rec-EXAMPLE-176-src',{owner:'secret-176'});h.sor.recordPermission(A,P,'rec-EXAMPLE-176-src',false,true);
      h.sor.recordPermission(A,P,'rec-EXAMPLE-42',true,false);
      const copy=target=>h.req({objectType:'contact',source:'rec-EXAMPLE-176-src',target},{operation:COPY});
      const present=call(h,copy('rec-EXAMPLE-42')),missing=call(h,copy('rec-EXAMPLE-176-absent'));
      assert.deepEqual(present,scopedDenied(h,copy('rec-EXAMPLE-42')));assert.deepEqual(missing,scopedDenied(h,copy('rec-EXAMPLE-176-absent')),'an unreadable source does not make the principal a reader of a missing target');
      // The record scope and the page ask about the target of the copy, whatever record another
      // argument names. Off: checks-follow-another-argument.
      every([['id',{id:'rec-EXAMPLE-176-mine'}],['records',{records:[{id:'rec-EXAMPLE-176-mine',properties:{owner:'x'}}]}]].flatMap(([label,extra])=>{
        const build=()=>{const f=cov();for(const id of ['rec-EXAMPLE-176-src','rec-EXAMPLE-176-mine','rec-EXAMPLE-176-into'])f.sor.seed(A,id,{owner:'seed-176'});return {f,r:f.req({objectType:'contact',source:'rec-EXAMPLE-176-src',target:'rec-EXAMPLE-42',...extra},{operation:COPY})};};
        return [
          ['a copy with '+label+' to a record outside the scope',()=>{
            const {f,r}=build();f.sor.recordWriteScope(A,P);f.sor.recordPermission(A,P,'rec-EXAMPLE-176-mine',true,true);f.sor.recordPermission(A,P,'rec-EXAMPLE-42',true,false);
            assert.deepEqual(call(f,r),scopedDenied(f,r));
          }],
          ['a copy with '+label+' whose target was merged into another record',()=>{
            const {f,r}=build(),token=ask(f,r);f.sor.merge(A,'rec-EXAMPLE-42','rec-EXAMPLE-176-into');
            assert(f.pending.page(token,who(),'session-i').resolution,'the page offers a decision on a record that now resolves to another one (S78)');
          }],
        ];
      }));
    },
    // 177. S67 ("The audit record carries it."): every audit entry of a
    // covered request carries the request key. Off: audit-omits-request-key.
    function auditCarriesTheRequestKey() {
      const f=cov();nonReader(f);
      const r=update(f,'rec-EXAMPLE-42','rk-177','a'),first=call(f,r),keys=[first.approval.request_key];assert(keys[0]);
      decide(f,tokenOf(first));assert(call(f,r).ok);
      const r2=update(f,'rec-EXAMPLE-42','rk-177-denied','b'),second=call(f,r2);keys.push(second.approval.request_key);
      decide(f,tokenOf(second),false);assert.equal(call(f,r2).approval.error,'approval_denied');
      const r3=update(f,'rec-EXAMPLE-42','rk-177-cancelled','c'),third=call(f,r3);keys.push(third.approval.request_key);
      assert.equal(call(f,{...r3,inputResponses:{approve:{action:'cancel'}}}).approval.error,'approval_required');
      assert.equal(call(f,{...r3,inputResponses:{approve:{action:'decline'}}}).approval.error,'approval_cancelled');
      const r4=update(f,'rec-EXAMPLE-42','rk-177-granted','d'),fourth=call(f,r4);keys.push(fourth.approval.request_key);
      makeGrant(f,tokenOf(fourth));
      assert.equal(new Set(keys).size,4);
      const rows=f.core.records();
      for (const phase of ['refusal','decision','consumption','outcome']) {
        const of=rows.filter(x=>x.record_phase===phase);assert(of.length>0,phase);
        for (const x of of) assert(keys.includes(x.action_detail.request_key),`${phase} (${x.outcome}): ${JSON.stringify(x.action_detail).slice(0,200)}`);
      }
      assert.deepEqual([...new Set(rows.filter(x=>x.record_phase==='decision').map(x=>x.outcome))].sort(),['approved','cancelled','denied','granted']);
    },
    // 178. S69(4), S65, S67: the sibling notice and
    // the page of a copy use the request's own arguments, never the copied value.
    // Off: sibling-compares-copied-value, page-rebuilds-from-copied-value.
    async function copySiblingNoticeAndUnencodableSource() {
      const f=cov();nonReader(f,COPY);
      f.sor.seed(A,'rec-EXAMPLE-178-src',{owner:'owner-v1'});
      const copy=tag=>f.req({objectType:'contact',source:'rec-EXAMPLE-178-src',target:'rec-EXAMPLE-42',change_tag:tag},{operation:COPY});
      decide(f,ask(f,copy('first')),false);
      f.sor.seed(A,'rec-EXAMPLE-178-src',{owner:'owner-v2'});
      const second=f.pending.page(ask(f,copy('second')),who(),'session-178');
      assert(second.siblings.some(s=>s.status==='denied'),'the earlier denial is told after the source changed: '+JSON.stringify(second.siblings));
      // A source value with no RFC 8785 form: the page still renders, with the notice.
      f.sor.seed(A,'rec-EXAMPLE-178-src',{owner:2**60});
      const token=ask(f,copy('third'));
      const third=f.pending.page(token,who(),'session-178');
      assert(third.recordId,'the page renders');assert(third.siblings.some(s=>s.status==='denied'));
      const b=browser(f);await b.login();const page=await b.show(token);
      assert.equal(page.status,200,page.body.slice(0,300));assert(page.body.includes('was denied'),'the notice is on the page');
    },
    // 179. S70: a value the page shows that the open record is not
    // bound to is marked as such. Off: query-page-claims-values-bound.
    async function queryPageMarksUnboundValues() {
      const f=cov();
      f.sor.seed(A,'rec-EXAMPLE-179',{group:'selected-179',owner:'before-179'});
      const r=f.req({objectType:'contact',filter:{group:'selected-179'},set:{owner:'new-179'}},{operation:QUERY});
      const token=ask(f,r),b=browser(f);await b.login();const page=await b.show(token);
      assert.equal(page.status,200,page.body.slice(0,300));
      assert(page.body.includes('before-179'),'the page shows the current value');
      assert(!page.body.includes('They are part of what this approval is bound to.'),'the old values of a query are not presented as bound');
      assert(page.body.includes('not part of what this approval is bound to'),'they are marked as not bound');
      assert(page.body.includes('bound to the selection shown'),'the page says what the approval is bound to');
      // The value changes after the approval and the write still runs: the selection is bound.
      assert.equal((await b.decide(token,'approve')).status,200);
      f.sor.seed(A,'rec-EXAMPLE-179',{group:'selected-179',owner:'after-179'});
      const out=call(f,r);assert(out.ok,JSON.stringify(out));assert.equal(f.sor.get(A,'rec-EXAMPLE-179').properties.owner,'new-179');
      // An update by identifier is bound to the values shown, and its page still says so.
      assert((await b.show(ask(f,update(f,'rec-EXAMPLE-42','bound-179','t179')))).body.includes('They are part of what this approval is bound to.'));
    },
    // 180. S67 (last sentence), S68(3): a read of record state that began
    // before a record was rendered does not replace it. Off: late-read-replaces-record.
    function lateReadDoesNotReplaceANewerRecord() {
      const f=cov(),r=update(f,'rec-EXAMPLE-42','late-180','t180'),token=ask(f,r);
      const sor2=new Sor(f.db),core2=new Core(sor2,{adminCredential:admin,now:f.now}),pending2=new ServerIssued(core2);
      const get=f.sor.get.bind(f.sor);
      try {
        let fired=false,newer;
        // While this instance's read is in flight, the record changes and another instance
        // renders the context's page for a person, which creates and displays a newer record.
        f.sor.get=(account,id)=>{const old=get(account,id);if(!fired&&id==='rec-EXAMPLE-42'){fired=true;sor2.seed(A,'rec-EXAMPLE-42',{lifecycle_stage:'lead',owner:'newer-180'});newer=pending2.page(token,who(),'other-instance').recordId;}return old;};
        const out=call(f,r);
        f.sor.get=get;
        assert.equal(out.approval.error,'approval_required');assert(newer,'the other instance rendered a newer record');
        assert.equal(f.pending.get(newer).status,'pending','the record a person is viewing is not replaced on the strength of an older read');
        const open=f.core.db.prepare("SELECT id,json FROM pending WHERE context=? AND status='pending'").all(token);
        assert.equal(open.length,1);assert.equal(open[0].id,newer);
        assert.equal(JSON.parse(open[0].json).current['rec-EXAMPLE-42'].owner,'newer-180','the open record holds the newer state');
      } finally { f.sor.get=get;sor2.close(); }
      // The same where a grant covers the request: the older read closes neither the record a
      // person was shown nor the approval they gave for it (S67), so the request reads again.
      // Off: grant-charge-uses-late-read.
      every([
        ['a person is shown the page',false,undefined],['a person approves the change on the page',true,true],['a person denies the change on the page',true,false],
      ].map(([label,decides,yes])=>['a grant matched on an older read, while '+label,()=>{
        const g=cov();makeGrant(g,ask(g,update(g,'rec-EXAMPLE-42','seed-180','s180')));
        // The page of this request exists before the grant can cover it.
        const id=g.core.db.prepare('SELECT id FROM server_grants').get().id;
        g.core.db.prepare('UPDATE server_grants SET revoked=1 WHERE id=?').run(id);
        const q=update(g,'rec-EXAMPLE-42','granted-180','g180'),page=ask(g,q);
        g.core.db.prepare('UPDATE server_grants SET revoked=NULL WHERE id=?').run(id);
        const sor3=new Sor(g.db),core3=new Core(sor3,{adminCredential:admin,now:g.now}),pending3=new ServerIssued(core3),read=g.sor.get.bind(g.sor);
        try {
          let fired=false,shown;
          g.sor.get=(account,record)=>{const old=read(account,record);if(!fired&&record==='rec-EXAMPLE-42'){fired=true;sor3.seed(A,record,{lifecycle_stage:'lead',owner:'newer-180'});
            shown=pending3.page(page,who(),'other-instance').recordId;
            if(decides)pending3.decideNamed(page,shown,who(),x=>pending3.decide(x,who(),yes,'other-instance'));}return old;};
          const out=call(g,q);g.sor.get=read;
          assert(shown,'fixture: the page was not shown while the read was in flight');
          if(yes===false) {assert.equal(out.approval?.error,'approval_denied');assert.equal(g.count(),0);return;}
          assert(out.ok,'the change does not run, although the grant covers it: '+JSON.stringify(out.approval));
          assert.equal(g.count(),1,'one write');assert.equal(g.sor.get(A,'rec-EXAMPLE-42').properties.owner,'granted-180');
          const used=g.core.records().filter(x=>x.record_phase==='consumption');
          assert.equal(used.length,1);assert.equal(used[0].action_detail.approver_type,decides?'person':'grant',decides?"the person's approval is the one consumed":'the grant is charged');
          assert.equal(count(g,'SELECT sum(charged) n FROM server_grants'),decides?0:1);
          // A decision posted afterwards on the page that was shown records nothing, and writes nothing.
          if(!decides) {
            assert.throws(()=>pending3.decideNamed(page,shown,who(),x=>pending3.decide(x,who(),true,'other-instance')),/expired or/);
            assert.equal(pending3.outcome(shown).kind,'superseded','the page says that the change was handled under another approval');
          }
          assert(call(g,q).result?.recorded_outcome,'the request sent again gets the recorded outcome');assert.equal(g.count(),1);
        } finally {g.sor.get=read;sor3.close();}
      }]));
      // Between the match and the charge, with no change of the record: a decision made in time
      // is the one that counts, and one posted after the charge records nothing (S35, S50, S68(6)).
      every(modes.flatMap(([mode,make])=>[undefined,true,false].map(yes=>['the page of a change that a grant covers, '+(yes===undefined?'shown':yes?'approved':'denied')+' before the charge, '+mode,()=>{
        const g=make(),q=update(g,'rec-EXAMPLE-42','charged-180','c180'),page=ask(g,q);
        makeGrant(g,ask(g,update(g,'rec-EXAMPLE-42','seed-180','s180')));
        let shown;
        g.sor.inject('before-consume',()=>{shown=g.pending.page(page,who(),'session-180');if(yes!==undefined)decide(g,page,yes);});
        const out=call(g,q);
        assert(shown,'fixture: the page was not shown before the charge');
        if(yes===false) {assert.equal(out.approval?.error,'approval_denied');assert.equal(g.count(),0);return;}
        assert(out.ok,JSON.stringify(out.approval));
        const used=g.core.records().filter(x=>x.record_phase==='consumption');
        assert.deepEqual(used.map(x=>x.action_detail.approver_type),[yes?'person':'grant']);
        if(!yes) {
          const act=id=>g.pending.decide(id,who(),true,'session-180');
          assert.throws(()=>shown.recordId?g.pending.decideNamed(page,shown.recordId,who(),act):act(page),/expired or/,'a decision after the charge is refused, never accepted and left unused');
          assert.equal(g.pending.outcome(shown.recordId??page).kind,'superseded');
        }
        assert(call(g,q).result?.recorded_outcome);assert.equal(g.count(),1,'one write');
      }])));
    },
    // 181. S1, S4, S34 (CONFORMANCE test 58): over MCP an undocumented member
    // is never stripped, at any level, so nothing runs under a grant without it.
    // Off: mcp-strips-entry-members. (The connector uses the same guard; test/matrix.mjs
    // drives it over HTTP as well.)
    async function mcpNeverStripsAMember() {
      for (const [mode,make,env] of [['default',()=>setup(),{VA_PRECONDITIONS:''}],['covered',()=>cov(),{VA_PRECONDITIONS:'1'}]]) {
        const f=make();makeGrant(f,ask(f,update(f,'rec-EXAMPLE-42','grant-seed-181','g181')));
        const tag=mode==='covered'?{change_tag:'u181'}:{};
        const nested={objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-42',properties:{owner:'unapproved-181'},undocumented:'x'}],...tag};
        const top={objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-42',properties:{owner:'unapproved-181-top'}}],undocumented:'x',...tag};
        const core={nested:call(f,f.req(structuredClone(nested))),top:call(f,f.req(structuredClone(top)))};
        for (const k of ['nested','top']) assert.equal(core[k].approval?.error,'approval_required',`${mode}/${k}: the core gives the normal approval request (S34)`);
        await sdk(f,'server',async c=>{
          for (const [k,a] of [['nested',nested],['top',top]]) {
            const r=await c.callTool({name:'manage_records',arguments:a});
            assert.equal(r.isError,true,`${mode}/${k}: ${JSON.stringify(r).slice(0,300)}`);
            const body=JSON.parse(r.content[0].text);
            assert.equal(body.error,core[k].approval.error,`${mode}/${k}: the same answer as the core`);
            if (core[k].approval.change_hash) assert.equal(body.change_hash,core[k].approval.change_hash,`${mode}/${k}: the member was hashed, not removed`);
          }
        },{},env);
        // The schema of a tool lets such a member through, so what is checked must be what is
        // written also for a request that arrives over MCP. Off: checks-follow-another-argument.
        const [name,operation,a]=mode==='covered'
          ?['update_by_query',QUERY,{objectType:'contact',filter:{lifecycle_stage:'lead'},set:{notes:'x'},records:[{id:'rec-EXAMPLE-42',properties:{owner:'x'}}]}]
          :['create_record','mcp:tools/call:create_record',{objectType:'contact',id:'rec-EXAMPLE-181-new',set:{owner:'x'},properties:{notes:'x'}}];
        f.sor.fieldPermission(A,P,operation,'/notes',false,'write');
        await sdk(f,'server',async c=>{
          const r=await c.callTool({name,arguments:a});
          assert.equal(JSON.parse(r.content[0].text).error,'permission_denied',`${mode}: ${name} sets a field the principal may not write`);
          // S65: a write that states no fields is refused on every transport.
          for (const [tool,given] of [['manage_records',{objectType:'contact',records:[{id:'rec-EXAMPLE-42'}]}],['update_by_query',{objectType:'contact',filter:{lifecycle_stage:'lead'}}],['update_by_query',{objectType:'contact',set:{notes:'x'}}],['create_record',{objectType:'contact',id:'rec-EXAMPLE-181-bare'}]])
            assert.equal(JSON.parse((await c.callTool({name:tool,arguments:given})).content[0].text).error,'invalid_input',`${mode}: ${tool} without fields`);
        },{},env);
        for (const body of [{objectType:'contact',records:[{id:'rec-EXAMPLE-42'}]},{objectType:'contact',filter:{lifecycle_stage:'lead'}},{records:[{id:'rec-EXAMPLE-42',properties:{owner:'x'}}]},{objectType:'contact',action:'create',id:'rec-EXAMPLE-181-bare'}])
          assert.equal(JSON.parse((await httpCall(f,{body})).body).approval.error,'invalid_input',mode+': PATCH with '+JSON.stringify(body));
        assert.equal(f.count(),0,mode+': nothing ran under the grant');
        assert.equal(f.sor.get(A,'rec-EXAMPLE-42').properties.owner,'user-EXAMPLE-3',mode);
      }
    },
    // 182. Section 3, S48, S65: grant_status does not tell an unestablished
    // principal which definitions exist. Off: grant-status-reveals-definitions.
    function grantStatusDoesNotRevealDefinitions() {
      for (const [mode,make] of modes) {
        const f=make();nonReader(f);
        f.sor.defineProperty('contact','/restricted_prop_182',{restricted:true});
        makeGrant(f,ask(f,update(f,'rec-EXAMPLE-42','seed-182','s182')),{max:1});
        const probe=(prop,tag)=>call(f,f.req({objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-182-a',properties:{[prop]:'x'}},{id:'rec-EXAMPLE-182-b',properties:{[prop]:'x'}}],...(mode==='covered'?{change_tag:tag}:{})})).approval;
        const restricted=probe('restricted_prop_182','r'),unknown=probe('undefined_prop_182','u');
        assert.equal(restricted.error,'approval_required',mode);assert.equal(unknown.error,'approval_required',mode);
        assert(restricted.grant_status,mode+': a grant that did not apply is still reported');
        assert.equal(restricted.grant_status,unknown.grant_status,mode+': the same grant_status for a restricted and an undefined property');
        assert(!/restricted_prop_182|undefined_prop_182/.test(String(restricted.message)+String(unknown.message)),mode);
      }
    },
    // 183. S66 ("without reading record state"): with no server-issued
    // profile for a covered operation the refusal comes before the record-scope read.
    function s66BeforeAnyRecordRead() {
      for (const operation of [OP,DEL]) {
        const answers=[];
        for (const present of [true,false]) {
          const f=fixture({preconditions:true,stateKey:KEY}); // no server-issued profile
          f.sor.permission(A,P,operation,false,true);f.sor.recordWriteScope(A,P);f.sor.recordPermission(A,P,'rec-EXAMPLE-183',false,true);
          if (present) f.sor.seed(A,'rec-EXAMPLE-183',{owner:'secret-183'});
          const before=f.sor.reads();
          const r=call(f,f.req(operation===OP?{objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-183',properties:{owner:'x'}}]}:{objectType:'contact',records:[{id:'rec-EXAMPLE-183'}]},{operation}));
          assert.equal(f.sor.reads(),before,'no record state is read');
          assert.deepEqual(r,{ok:false,approval:{error:'approver_not_authorized'}});
          answers.push(JSON.stringify(r));
        }
        assert.equal(answers[0],answers[1]);
      }
    },
    // 184. S69, S80, S68(2), S68(5): the recorded outcome of an identical
    // request comes before the record-scope check. Off: replay-after-state-read.
    function recordedOutcomeBeforeTheRecordScope() {
      for (const [mode,make] of modes) {
        const f=make();nonReader(f,DEL);f.sor.recordWriteScope(A,P);
        f.sor.seed(A,'rec-EXAMPLE-184',{owner:'o'});f.sor.recordPermission(A,P,'rec-EXAMPLE-184',false,true);
        const del=f.req({objectType:'contact',records:[{id:'rec-EXAMPLE-184'}]},{operation:DEL});
        decide(f,ask(f,del));
        const ran=call(f,del);assert(ran.ok,mode+': '+JSON.stringify(ran));assert.equal(f.sor.get(A,'rec-EXAMPLE-184'),undefined,mode);
        const writes=f.count(),again=call(f,del);
        assert.equal(again.result?.recorded_outcome?.outcome,'success',mode+': the repeat of a consumed delete is its recorded outcome, not a step 1 refusal: '+JSON.stringify(again));
        assert.equal(again.result.recorded_outcome.sent_now,false,mode);assert.equal(f.count(),writes,mode);
        // An update whose record was merged away after it ran.
        const g=make();nonReader(g);g.sor.recordWriteScope(A,P);
        g.sor.seed(A,'rec-EXAMPLE-184u',{owner:'o'});g.sor.recordPermission(A,P,'rec-EXAMPLE-184u',false,true);
        const up=update(g,'rec-EXAMPLE-184u','after-184','t184');decide(g,ask(g,up));assert(call(g,up).ok,mode);
        g.sor.seed(A,'rec-EXAMPLE-184-other',{owner:'y'});g.sor.merge(A,'rec-EXAMPLE-184u','rec-EXAMPLE-184-other');
        assert.equal(call(g,up).result?.recorded_outcome?.outcome,'success',mode+': after the merge');
        // A request that was never consumed still gets the step 1 refusal.
        const unconsumed=update(g,'rec-EXAMPLE-184u','never-approved-184','n184');
        assert.deepEqual(call(g,unconsumed),scopedDenied(g,unconsumed),mode);
      }
      // S60(c) and the explicit exception in S68(2): an unconsumed request
      // still completes record-scoped step 1 before any denied-context answer.
      const h=cov();nonReader(h);h.sor.recordWriteScope(A,P);
      h.sor.seed(A,'rec-EXAMPLE-184d',{owner:'o'});h.sor.recordPermission(A,P,'rec-EXAMPLE-184d',false,true);
      const dr=update(h,'rec-EXAMPLE-184d','denied-184','d184');decide(h,ask(h,dr),false);
      const before=call(h,dr);assert.equal(before.approval.error,'approval_denied');
      h.sor.db.prepare('DELETE FROM records WHERE account=? AND id=?').run(A,'rec-EXAMPLE-184d');
      const after=call(h,dr);
      assert.equal(after.approval.error,'permission_denied','a missing record fails record-scoped step 1 before the denied context');
      assert.deepEqual(after,scopedDenied(h,dr),'step 1 keeps the request-derived key (S67) and carries no context-derived members');
    },
    // 185. S27, S34, S35, S70: grant matching comes before the pending cap.
    // Off: cap-before-grant-match.
    function grantMatchesAtThePendingCap() {
      for (const [mode,make] of modes) {
        const f=make();f.core.admin(admin,'settings',{pendingCap:1});nonReader(f);
        makeGrant(f,ask(f,update(f,'rec-EXAMPLE-42','cap-1','c1')));
        const second=call(f,update(f,'rec-EXAMPLE-42','cap-2','c2'));
        assert(second.ok,mode+': a request a grant covers runs at the cap: '+JSON.stringify(second.approval));assert(second.grant,mode);
        assert.equal(f.count(),1,mode);
        // A request no grant covers is still refused at the cap, and opens nothing. Panel
        // item 2 (S50): in the default mode the grant closed its pending record when it
        // was recorded, so it no longer counts toward the cap; the request is then an
        // ordinary one and gets the normal approval request rather than the cap refusal.
        // A covered context counts from its creation until it is consumed (S70), so the
        // cap refusal still stands there.
        const records=count(f,'SELECT count(*) n FROM pending');
        const third=call(f,f.req({objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-42',properties:{lifecycle_stage:'customer'}}],...(mode==='covered'?{change_tag:'c3'}:{})}));
        if(mode==='covered') {
          assert.equal(third.approval?.error,'approval_limit_reached',mode);
          assert.equal(count(f,'SELECT count(*) n FROM pending'),records,mode+': no record was created at the cap');
        } else {
          assert.equal(third.approval?.error,'approval_required',mode+': the grant closed its record, releasing the cap slot (S50)');
        }
      }
    },
    // 186. S13, S14, S25, S69(1)-(3), S80: the outcome is recorded as unknown
    // in the consumption transaction and is only ever moved on by a compare-and-set.
    // Off: consume-without-placeholder, outcome-overwrites-terminal.
    function unknownOutcomeIsRecordedAtConsumption() {
      for (const [mode,make] of modes) for (const withGrant of [false,true]) {
        const f=make(),t0=f.now(),label=`${mode}${withGrant?' under a grant':''}`;nonReader(f);
        const r=update(f,'rec-EXAMPLE-42','crash-186','t186');
        if (withGrant) makeGrant(f,ask(f,update(f,'rec-EXAMPLE-42','seed-186','s186'))); else decide(f,ask(f,r));
        // The process stops between consumption and the outcome: nothing after the
        // consumption transaction is recorded.
        const store=f.core.storeOutcome;f.core.storeOutcome=()=>{throw Error('the process stopped');};
        f.sor.inject('after-consume',()=>{throw Error('the process stopped');});
        try { f.core.handle(r); } catch {}
        f.core.storeOutcome=store;f.core.inFlight.clear();
        assert.equal(f.count(),0,label);assert.equal(count(f,'SELECT count(*) n FROM used'),1,label+': the approval is consumed');
        for (const later of [20,311,601,5000]) {
          f.time(t0+later);
          const rep=call(f,r);
          assert.equal(rep.result?.recorded_outcome?.outcome,'unknown',`${label} +${later}s: ${JSON.stringify(rep).slice(0,300)}`);
          assert.equal(rep.result.recorded_outcome.sent_now,false,label);assert.equal(f.count(),0,label+': nothing is sent again');
        }
        assert.equal(count(f,'SELECT count(*) n FROM used'),1,label+': and nothing else was consumed');
        if (withGrant) assert.equal(count(f,'SELECT sum(charged) n FROM server_grants'),1,label+': the grant is charged once');
      }
      // An outcome record that cannot be written never turns a write that ran into a failure.
      const h=setup(),hr=req(h,'audit-186');decide(h,ask(h,hr));
      const audit=h.core.audit.bind(h.core);let failed=false;
      h.core.audit=(phase,...rest)=>{if(phase==='outcome'&&!failed){failed=true;throw Error('the audit store is unavailable');}return audit(phase,...rest);};
      const out=h.core.handle(hr);h.core.audit=audit;
      assert(failed);assert.equal(h.count(),1,'the write ran');
      assert(out.ok,'the request is told what happened: '+JSON.stringify(out));
      const rep=call(h,hr);
      assert.notEqual(rep.approval?.error,'execution_failed','a write that ran is never recorded as failed');
      assert.equal(rep.result?.recorded_outcome?.outcome,'unknown','the outcome that could not be recorded stays unknown');
      assert.equal(h.count(),1,'and nothing is sent again');
    },
    // 187. S53, S78: page access depends on permissions only; a merge
    // resolution is shown only to a person who may read the surviving record.
    // Off: page-resolution-shown-to-all.
    async function pageAccessFromPermissionsOnly() {
      const views=[];
      for (const secret of [undefined,'hidden-187']) {
        const f=setup();f.sor.fieldPermission(A,'test-person-3',OP,'/profile/secret',false,'read');
        f.sor.seed(A,'rec-EXAMPLE-187',{profile:{name:'public-187',...(secret?{secret}:{})}});
        const token=ask(f,f.req({objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-187',properties:{profile:{name:'new-187'}}}]}));
        const b=browser(f);await b.login('test-person-3');const page=await b.show(token);
        assert.equal(page.status,200,'access does not depend on whether a sibling leaf the viewer may not read holds a value');
        assert(page.body.includes('public-187'),'the value at the leaf the request sets is shown');
        assert(!page.body.includes('hidden-187'),'the sibling value is not shown');
        assert(!f.core.db.prepare('SELECT json FROM pending').all().some(x=>x.json.includes('hidden-187')),'nor stored with the request');
        views.push(page.body.replace(/[a-f0-9]{48}/g,'T'));
      }
      assert.equal(views[0],views[1],'the page is the same whatever the sibling leaf holds');
      for (const [mode,make] of modes) {
        const f=make();
        f.sor.seed(A,'rec-EXAMPLE-187-from',{owner:'a'});f.sor.seed(A,'rec-EXAMPLE-187-to',{owner:'secret-to-187'});
        f.sor.recordPermission(A,'test-person-3','rec-EXAMPLE-187-to',false,false);
        const token=ask(f,update(f,'rec-EXAMPLE-187-from','b-187','m187'));
        f.sor.merge(A,'rec-EXAMPLE-187-from','rec-EXAMPLE-187-to');
        const other=browser(f);await other.login('test-person-3');const page=await other.show(token);
        assert.equal(page.status,200,mode);assert(!page.body.includes('name="decision"'),mode+': no approval or grant is offered');
        assert(page.body.includes('can no longer be decided'),mode);
        assert(!page.body.includes('refers to'),mode+': the resolution is not told to a person who may not read the surviving record');
        assert(!page.body.includes('rec-EXAMPLE-187-to')&&!page.body.includes('secret-to-187'),mode);
        const reader=browser(f);await reader.login();
        assert((await reader.show(token)).body.includes('rec-EXAMPLE-187-from now refers to rec-EXAMPLE-187-to'),mode+': a person who may read it is told');
      }
    },
    // 188. WP3 (S50, S67, S70): a grant closes its record in the step that records it, and
    // no pending or approved record outlives its context.
    // Off: grant-decision-leaves-record-open, context-expiry-lazy.
    function recordsCloseWithTheirDecisionAndTheirContext() {
      const f=cov(),token=ask(f,update(f,'rec-EXAMPLE-42','close-188','t188'));
      const d=f.pending.page(token,who(),'session-188');
      f.pending.decideNamed(token,d.recordId,who(),id=>f.pending.createGrant(id,who(),5,f.now()+500,'session-188','these_records'));
      // No later request has been made.
      assert.equal(f.core.db.prepare('SELECT status FROM pending WHERE id=?').get(d.recordId).status,'granted','the record is closed in the step that records the grant');
      assert.equal(count(f,"SELECT count(*) n FROM pending WHERE context=? AND status='pending'",token),0);
      const g=cov(),gtoken=ask(g,update(g,'rec-EXAMPLE-42','expire-188','e188'));
      const shown=g.pending.page(gtoken,who(),'session-188');
      g.pending.decideNamed(gtoken,shown.recordId,who(),id=>g.pending.decide(id,who(),true,'session-188'));
      assert.equal(g.pending.get(shown.recordId).status,'approved');
      g.time(g.now()+g.core.settings().pendingLifetime+1);
      // No request, page or decision has been made since the context expired.
      assert.equal(g.pending.get(shown.recordId).status,'expired','no approved record outlives its context');
      assert.equal(g.pending.contextOf(gtoken).status,'expired');
    },
    // 189. Root-cause map 1.2 (S22, S46, S53): the organization issuer and the signed-receipt
    // grant branch decide through the same authorize().
    // Off: signed-grant-skips-authority, issuer-operation-permission-only.
    function organizationApproversAreAuthorized() {
      const f=fixture(),issuer=new Issuer(f.core),change=f.core.prepare(f.req()).change;
      const terms={id:'grant-EXAMPLE-189',principal:P,audience:change.audience,account:A,operations:[OP],fields:['lifecycle_stage','owner'],max_records:5,not_before:f.now()-1,expires:f.now()+600};
      issuer.createGrant(issuer.displayGrant(terms),who(),true);
      const receipt=issuer.underGrant('grant-EXAMPLE-189',change);
      // The maker's write permission is then scoped to another record.
      f.sor.recordWriteScope(A,'test-person');f.sor.recordPermission(A,'test-person','rec-EXAMPLE-189-x',true,true);
      const out=call(f,{...f.req(),receipt});
      assert.equal(out.approval?.error,'grant_exceeded',JSON.stringify(out));assert.equal(f.count(),0);
      assert.equal(count(f,'SELECT count(*) n FROM used'),0,'nothing is recorded as used');
      assert.throws(()=>issuer.underGrant('grant-EXAMPLE-189',change),/grant terms/,'the issuer issues nothing more under that grant either');
      // Affirmed on the record again, the same receipt runs.
      f.sor.recordPermission(A,'test-person','rec-EXAMPLE-42',true,true);
      assert(call(f,{...f.req(),receipt}).ok);assert.equal(f.count(),1);
      for (const [label,deny] of [['not a member',s=>s.member(A,'outsider-189',false)],['record write denied',s=>s.recordPermission(A,'outsider-189','rec-EXAMPLE-42',true,false)],['field write denied',s=>s.fieldPermission(A,'outsider-189',OP,'/owner',false,'write')],['record read denied',s=>s.recordPermission(A,'outsider-189','rec-EXAMPLE-42',false,true)],['write scope without the record',s=>{s.recordWriteScope(A,'outsider-189');s.recordPermission(A,'outsider-189','rec-EXAMPLE-189-x',true,true);}]]) {
        const g=fixture();g.sor.permission(A,'outsider-189',OP,true,true);deny(g.sor);
        const i=new Issuer(g.core),p=g.core.prepare(g.req());
        assert.throws(()=>i.decide(i.display(p.change,{current:p.current}),who('outsider-189'),true),/permission_denied/,label);
        assert.equal(count(g,'SELECT count(*) n FROM decisions'),0,label+': no decision is recorded');
      }
      const ok=fixture(),io=new Issuer(ok.core);
      assert.equal(typeof io.decide(io.display(ok.core.prepare(ok.req()).change),who(),true),'string','a person who holds every permission is approved');
      // The issuer compares the fields that are written with the terms of the grant.
      // Off: issuer-grant-fields-from-another-argument.
      const k=fixture(),ik=new Issuer(k.core),args=k.req().args;
      ik.createGrant(ik.displayGrant({...terms,id:'grant-EXAMPLE-189-set',fields:['notes'],expires:k.now()+600}),who(),true);
      assert.throws(()=>ik.underGrant('grant-EXAMPLE-189-set',k.core.prepare(k.req({...args,set:{notes:'x'}})).change),/grant terms/,'a field outside the terms is written');
      // S33: the maker may write each field of the terms by each operation of them.
      // Off: maker-checked-for-other-arguments.
      every([OP,QUERY,CREATE,HTTPOP].map(operation=>['a grant of a field that its maker may not write by '+operation,()=>{
        const g=fixture(),i=new Issuer(g.core);g.sor.fieldPermission(A,'test-person',operation,'/notes',false,'write');
        const display=i.displayGrant({...terms,operations:[operation],fields:['notes'],expires:g.now()+600});
        assert.throws(()=>i.createGrant(display,who(),true),/permission_denied/);
        g.sor.fieldPermission(A,'test-person',operation,'/notes',true,'write');i.createGrant(display,who(),true);
      }]));
      // S19: a create is one record, for the issuer as for the server, however it is sent.
      // Off: create-count-unknown.
      every([[CREATE,{}],[HTTPOP,{action:'create'}]].map(([operation,extra])=>['a create under a grant, '+operation,()=>{
        const g=fixture(),i=new Issuer(g.core);
        g.core.admin(admin,'issuer',{account:A,issuer:ISSUER,keys:[jwk],operations:[operation],types:['grant'],cachedAt:g.now()});
        const r=g.req({...made,...extra},{operation}),asked=g.core.prepare(r).change;
        i.createGrant(i.displayGrant({...terms,operations:[operation],fields:['notes'],expires:g.now()+600},asked),who(),true);
        const out=call(g,{...r,receipt:i.underGrant(terms.id,asked)});
        assert(out.ok,JSON.stringify(out.approval));
        assert.equal(count(g,'SELECT charged n FROM grants'),1);assert.equal(count(g,'SELECT charged n FROM issuer_grants'),1);
      }]));
      // I3, S47: a grant covers the kind of write and the object type of the change it was made
      // from, and no other. Each grant names every operation, so nothing but the kind of write or
      // the object type tells the requests apart. A grant that records no kind covers updates only,
      // of any object type, since it names none.
      // Off: issuer-grant-ignores-kind-of-write, issuer-grant-ignores-object-type,
      // issuer-grant-without-kind-covers-any, issuer-grant-kind-from-terms.
      const R='rec-EXAMPLE-42',stage={lifecycle_stage:'customer'},c={objectType:'contact'},mixed={...stage,owner:'outside-189'};
      const upd={...c,action:'update',records:[{id:R,properties:stage}]},del={...c,action:'delete',records:[{id:R}]},top={...c,action:'create',id:NEW,properties:stage},listed={...c,action:'create',records:[{id:NEW,properties:stage}]};
      const requests={
        update:[[OP,upd],[HTTPOP,upd]],
        delete:[[OP,del],[HTTPOP,del],[DEL,{...c,records:[{id:R}]}],...[OP,HTTPOP,DEL].flatMap(o=>[stage,mixed].map(properties=>[o,{...c,action:'delete',records:[{id:R,properties}]}]))],
        create:[[HTTPOP,top],[OP,listed],[HTTPOP,listed],[CREATE,{...c,id:NEW,properties:stage}]],
      };
      const wrote={update:{record:R,action:'update',properties:stage},delete:{record:R,action:'delete',properties:{}},create:{record:NEW,action:'create',properties:stage}};
      const never=[
        ...[OP,HTTPOP].flatMap(o=>[[o,{...upd,records:[{id:R,properties:{owner:'outside-189'}}]}],[o,{...upd,records:[{id:R,properties:mixed}]}],[o,{...upd,objectType:'company'}]]),
        [CREATE,{...c,id:NEW,properties:mixed}],[HTTPOP,{...top,properties:mixed}],[DEL,{objectType:'company',records:[{id:R}]}],[QUERY,{...select,set:stage}],
      ];
      const grants=[
        ...Object.entries(requests).flatMap(([kind,list])=>list.map(([o,a])=>[`a grant made from ${o} ${JSON.stringify(a)}`,kind,{},[o,a]])),
        ['a grant made from a query','update',{},[QUERY,{...select,set:stage}]],
        ['a grant that records no kind of write','update',{}],
        ['a grant whose terms name a kind of write and that is made from no change','update',{selectors:{objectType:'contact',action:'delete'}}],
        ['a grant whose terms name another kind of write than the change it is made from','update',{selectors:{objectType:'contact',action:'delete'}},[OP,upd]],
      ];
      every(grants.flatMap(([name,kind,typed,from])=>[...Object.entries(requests).flatMap(([k,list])=>list.map(x=>[...x,k===kind?wrote[k]:undefined])),...never.filter(([o,a])=>from||o===DEL||a.objectType!=='company').map(x=>[...x,undefined])].map(([operation,args,written])=>[`${name}, used for ${operation} ${JSON.stringify(args)}`,()=>{
        const g=fixture(),i=new Issuer(g.core),operations=[OP,HTTPOP,DEL,CREATE,QUERY],made=(o,a)=>changeObject({audience:change.audience,account:A,principal:P,operation:o,args:a});
        g.core.admin(admin,'issuer',{account:A,issuer:ISSUER,keys:[jwk],operations,types:['grant'],cachedAt:g.now()});
        const shown=i.displayGrant({...terms,...typed,operations,fields:['lifecycle_stage'],expires:g.now()+600},from&&made(...from));
        i.createGrant(shown,who(),true);
        if(!written) {
          assert.throws(()=>i.underGrant(terms.id,made(operation,args)),/^Error: grant terms$/);
          assert.equal(count(g,'SELECT charged n FROM issuer_grants'),0);
          assert.equal(g.core.db.prepare('SELECT json FROM decisions').all().filter(x=>JSON.parse(x.json).decision==='denied').length,1,'the refusal is recorded');
        }else {
          const r=g.req(args,{operation}),out=call(g,{...r,receipt:i.underGrant(terms.id,g.core.prepare(r).change)});
          assert(out.ok,JSON.stringify(out.approval));assert.deepEqual(history(g),[written]);
        }
        assert.deepEqual(shown.terms.selectors,from?{objectType:'contact',action:kind}:undefined,'the terms the person is shown');
      }])));
      // I3, S47: the change a grant is made from is one its terms describe, and the kind of write in
      // the terms is the one displayGrant() took from it, in the terms it displayed. A copy, an edit
      // or a display that it did not make is refused, and no grant or decision is recorded.
      // Off: issuer-grant-from-another-change, issuer-grant-trusts-stated-selectors.
      const from=(o,a)=>changeObject({audience:change.audience,account:A,principal:P,operation:o,args:a}),kindTerms={...terms,operations:[OP],fields:['lifecycle_stage']};
      const stated={selectors:{objectType:'contact',action:'delete'}},edited=(display,edit)=>{edit(display.terms);return display;};
      every([
        ...['account','principal','audience'].flatMap(k=>[
          ['terms with another '+k+' than the change',i=>i.displayGrant({...kindTerms,[k]:k==='account'?'acct-EXAMPLE-0002':'other-189'},from(OP,del))],
          ['a change with another '+k+' than the terms',i=>i.displayGrant(kindTerms,{...from(OP,del),[k]:k==='account'?'acct-EXAMPLE-0002':'other-189'})]]),
        ['a change by an operation that the terms do not name',i=>i.displayGrant(kindTerms,from(HTTPOP,del))],
        ['a display made by hand',i=>({terms:{...kindTerms,...stated},displayed_at:1})],
        ['a copy of a display',i=>({...i.displayGrant(kindTerms,from(OP,del))})],
        ['a clone of a display',i=>structuredClone(i.displayGrant(kindTerms,from(OP,del)))],
        ['a kind added to a display that has none',i=>edited(i.displayGrant(kindTerms),t=>Object.assign(t,stated))],
        ['a kind changed after the display',i=>edited(i.displayGrant(kindTerms,from(OP,upd)),t=>{t.selectors.action='delete';})],
        ['a kind taken out after the display',i=>edited(i.displayGrant(kindTerms,from(OP,del)),t=>{delete t.selectors;})],
        ['an account changed after the display',i=>edited(i.displayGrant(kindTerms,from(OP,del)),t=>{t.account='acct-EXAMPLE-0002';})],
      ].map(([label,show])=>[label,()=>{
        const g=fixture(),i=new Issuer(g.core);
        assert.throws(()=>i.createGrant(show(i),who(),true),/^Error: grant terms$/);
        assert.equal(count(g,'SELECT count(*) n FROM issuer_grants')+count(g,'SELECT count(*) n FROM decisions'),0,'something was recorded');
        assert.throws(()=>i.underGrant(terms.id,from(OP,del)),/unknown grant/);
      }]));
      // Terms that are no object, and a change without arguments, are refused as terms are.
      // Off: issuer-grant-malformed-terms-accepted, issuer-grant-change-without-arguments.
      const {arguments:left,...bareChange}=from(OP,upd);
      every([
        ...[null,undefined,'terms',[]].map(t=>['terms that are '+JSON.stringify(t),i=>i.displayGrant(t)]),
        ...[bareChange,{...bareChange,arguments:null},{...bareChange,arguments:[]},null,'change'].map(x=>['a grant made from '+JSON.stringify(x),i=>i.displayGrant(kindTerms,x)]),
      ].map(([label,show])=>[label,()=>{const g=fixture();assert.throws(()=>show(new Issuer(g.core)),/^Error: grant terms$/);}]));
      every([bareChange,{...bareChange,arguments:null},{...bareChange,arguments:[]}].map(x=>['a receipt under a grant for '+JSON.stringify(x),()=>{
        const g=fixture(),i=new Issuer(g.core);i.createGrant(i.displayGrant(kindTerms,from(OP,upd)),who(),true);
        assert.throws(()=>i.underGrant(terms.id,x),/^Error: grant terms$/);
        assert.equal(count(g,'SELECT charged n FROM issuer_grants'),0);
        assert.equal(g.core.db.prepare('SELECT json FROM decisions').all().filter(r=>JSON.parse(r.json).decision==='denied').length,1,'the refusal is recorded');
      }]));
      // S81: the issuer that runs on this server's settings makes no decision, no grant and no
      // receipt, and charges nothing, while none of them can be read. Off: issuer-runs-on-defaults.
      const u=fixture(),iu=new Issuer(u.core),uc=u.core.prepare(u.req()).change,ut={...terms,expires:u.now()+600};
      iu.createGrant(iu.displayGrant(ut),who(),true);iu.registerPolicy(admin,'policy-189','1',()=>false);
      const seen=iu.display(uc),kept=(all=true)=>JSON.stringify(['decisions','issuer_grants','policies',...(all?['audit']:[])].map(t=>u.core.db.prepare('SELECT * FROM '+t).all())),was=kept();
      u.core.db.prepare("UPDATE settings SET json='{not json' WHERE id=1").run();
      every([['an approval',()=>iu.decide(seen,who(),true)],['a denial',()=>iu.decide(seen,who(),false)],['a receipt under a grant',()=>iu.underGrant(terms.id,uc)],
        ['a policy decision',()=>iu.underPolicy('policy-189',uc)],['a grant',()=>iu.createGrant(iu.displayGrant({...ut,id:'grant-EXAMPLE-189-unread'}),who(),true)]]
        .map(([label,run])=>[label+' while no setting can be read',()=>{assert.throws(run,/approval_unavailable/);assert.equal(kept(),was,'something was recorded or charged');}]));
      // The registration of a policy is an administrator's action: refused, and that is recorded.
      // Off: policy-registered-on-unread-settings.
      const stored=kept(false),records=u.core.records().length;
      for(const [id,version] of [['policy-189','1'],['policy-189','2'],['policy-189-new','1']])assert.throws(()=>iu.registerPolicy(admin,id,version,()=>true),/no setting can be read/i);
      assert.equal(kept(false),stored,'a policy was stored');
      assert.deepEqual(u.core.records().slice(records).map(x=>[x.principal,x.action_type,x.outcome,x.action_detail.attempted.policy]),['policy-189','policy-189','policy-189-new'].map(id=>['administrator','admin:policy','refused',id]));
      // S4, S46: a receipt under a grant for a change that states no fields writes nothing.
      const e=fixture(),ie=new Issuer(e.core),none=e.req({objectType:'contact',action:'update',records:[{id:'rec-EXAMPLE-42'}]});
      ie.createGrant(ie.displayGrant({...terms,fields:['notes'],expires:e.now()+600}),who(),true);
      const bare=ie.underGrant(terms.id,changeObject({audience:change.audience,account:A,principal:P,operation:OP,args:none.args}));
      assert.equal(call(e,{...none,receipt:bare}).approval?.error,'invalid_input');
      assert.equal(count(e,'SELECT count(*) n FROM used')+count(e,'SELECT count(*) n FROM grants'),0,'nothing is consumed or charged');
    },
  ];
  const names=['Record write scope for approvers and grant makers','Field write denial of the principal at step 1','Copy validation needs a reader','Unknown-link page for a person not permitted','Invalid input before any hash','One reader decision','Request key in every audit record','Sibling notice and page of a copy','Query page marks unbound values','Late read does not replace a newer record','MCP never strips a member','Grant status does not reveal definitions','S66 before any record read','Recorded outcome before the record scope','Grant matching before the pending cap','Unknown outcome recorded at consumption','Page access from permissions only','Records close with their decision and context','Organization approvers are authorized'];
  return {tests,names};
}
