import { jcsTotal, object } from './json.mjs';
const part=s=>s.replaceAll('~','~0').replaceAll('/','~1');
export function leaves(value,path='') {
  if(object(value)&&Object.keys(value).length)return Object.entries(value).flatMap(([key,v])=>leaves(v,path+'/'+part(key))).sort();
  return path?[path]:[];
}
export function hasArray(value) {return Array.isArray(value)||(object(value)&&Object.values(value).some(hasArray));}
const mutated=name=>process.env.VA_MUTATE===name;
// The operations this server has code of its own for, each known by its whole identifier.
// Every rule that depends on which one a request names asks toolOf(), so the checks, the page
// and the write cannot tell them apart differently. Every request target under /records is the
// one generic HTTP mapping, whatever it ends in. Off: tool-known-by-its-ending.
export const OP='mcp:tools/call:manage_records', QUERY='mcp:tools/call:update_by_query', CREATE='mcp:tools/call:create_record',
  COPY='mcp:tools/call:copy_record_owner', DELETE='mcp:tools/call:delete_records', HTTP_RECORDS='http:PATCH:/records';
const TOOLS=new Map([[OP,'manage'],[QUERY,'query'],[CREATE,'create'],[COPY,'copy'],[DELETE,'delete']]);
const ENDINGS={update_by_query:'query',create_record:'create',copy_record_owner:'copy',delete_records:'delete'};
export function toolOf(operation) {
  const op=operation??'',end=mutated('tool-known-by-its-ending')&&ENDINGS[op.split(':').at(-1)];
  return end||TOOLS.get(op)||(/^http:PATCH:\/records(\/|\?|$)/.test(op)?'http':undefined);
}
// S60(c)/S65: the kind of write is derived from the operation in one place, used by
// step 1, prepare, presentation and execution. The tools that name a kind of write
// declare it in their operation, and no argument changes it; manage_records and the generic
// HTTP mapping, which name none, take the action the arguments declare; anything else is an
// update. Off: kind-of-write-from-another-argument.
export function actionFor(operation,args={}) {
  const tool=toolOf(operation),free=mutated('kind-of-write-from-another-argument');
  if(tool==='create')return 'create';
  if(!free&&tool==='delete')return 'delete';
  if(!free&&(tool==='query'||tool==='copy'))return 'update';
  if(args.action==='create')return 'create';
  if(tool==='delete'||args.action==='delete')return 'delete';
  return 'update';
}
// S4: what a change writes, one entry for each write, from the arguments its operation uses
// and from no other. The write itself, every permission check, the approval page and the
// reads of record state all take their records and fields from here, so none of them can look
// at a record or a field that another argument names (`records` on a query, `set` on a
// create). `resolved` holds the records a query selected; without it the query's one entry
// has no `id`, and neither has a create whose identifier the system of record assigns. A delete
// sets no field, so an entry's `properties` are not part of it. Off: delete-shows-its-properties.
export function writes(change,resolved) {
  const a=change.arguments,tool=toolOf(change.operation),action=actionFor(change.operation,a);
  if(tool==='query')return (resolved??[undefined]).map(id=>({...(id===undefined?{}:{id}),properties:a.set}));
  if(copySource(change))return [{id:a.target,properties:{owner:a.copied_owner??null}}];
  if(action==='create'&&(a.records===undefined||tool==='create'))return [{...(a.id===undefined?{}:{id:a.id}),properties:a.properties??{}}];
  if(action==='delete'&&!mutated('delete-shows-its-properties'))return (a.records??[]).map(e=>({id:e?.id}));
  return a.records??[];
}
// S19: how many records a change writes, or undefined where that is not known before it runs.
// Every count for a grant is this one. Off: create-count-unknown leaves out a create that
// lists no records, copy-count-unknown a covered copy, which writes its one target.
export function recordCount(change) {
  const a=change.arguments,listed=a.records!==undefined||(actionFor(change.operation,a)==='create'&&!mutated('create-count-unknown'))||(!!copySource(change)&&!mutated('copy-count-unknown'));
  return change.resolved?.count??(toolOf(change.operation)!=='query'&&listed?writes(change).length:undefined);
}
// The entries the checks and the page's notices ask about: those of the write.
// Off: checks-follow-another-argument takes them from whichever argument is present.
export function checked(change) {
  if(!mutated('checks-follow-another-argument'))return writes(change);
  const a=change.arguments;return a.records??(a.id||!copySource(change)?[{id:a.id,properties:a.set??a.properties??{}}]:writes(change));
}
export function fields(change) {return [...new Set(checked(change).flatMap(r=>leaves(r.properties??{})))].sort();}
export function identifiers(change,resolved) {return [...new Set(resolved??checked(change).map(r=>r.id))].filter(id=>typeof id==='string').sort();}
// S61/S60(a): the record's current value at each leaf the request sets (null if
// unset), and at nothing else. The walk mirrors leaves(): an object with members is
// descended into, anything else is a leaf, so a sibling leaf the request does not set
// (and the principal may not read) never enters the state hash or the stored values.
export function currentAt(old,set) {
  return Object.fromEntries(Object.entries(set??{}).map(([key,v])=>{
    const cur=object(old)&&Object.hasOwn(old,key)?old[key]:undefined;
    return [key,object(v)&&Object.keys(v).length?currentAt(cur,v):cur??null];
  }));
}
// The paths that either of two groups of fields sets, for currentAt(): a path that one of them sets
// as a whole (to a value, a list or an empty group) is one path, whatever the other sets inside it.
export function setByEither(a,b) {
  const group=v=>object(v)&&Object.keys(v).length>0;
  return Object.fromEntries([...new Set([...Object.keys(a),...Object.keys(b)])].map(k=>[k,
    !Object.hasOwn(b,k)?a[k]:!Object.hasOwn(a,k)?b[k]:group(a[k])&&group(b[k])?setByEither(a[k],b[k]):null]));
}
// S28(1), S29: whether the state an approval is bound to still holds for a record. `bound`
// is one entry of what Core.prepare read: the state it hashed for `preconditions` (S61) or,
// for a query, the filter that selected the record. `record` is what a read of the named
// identifier returned, or undefined where it names no record. The server's check before
// the write and the system of record's own conditional write use this one comparison.
export function stateHolds(bound,record) {
  if(bound.filter)return !!record&&record.type===bound.type&&selects(bound.filter,record);
  if(bound.state.kind==='absent')return !record;
  if(!record)return false;
  if(bound.state.kind==='version')return String(record.version)===bound.state.value;
  return jcsTotal(bound.whole?record.properties:currentAt(record.properties,bound.properties))===jcsTotal(bound.state.value);
}
export function selects(filter,record) {return Object.entries(filter).every(([k,v])=>record?.properties[k]===v);}
// S67/S53/S22: a covered copy names its target and only refers to its source, whose
// owner it reads. One place says which record and field that is, for the reader
// decision, the approver's permission checks and the page.
export function copySource(change) {
  const a=change?.arguments;
  return toolOf(change?.operation)==='copy'&&object(a)&&typeof a.source==='string'?{record:a.source,target:a.target,fields:['/owner']}:null;
}
// S67: "`arguments` as Section 5 of the core defines it before any value derived from
// record state is copied in." One place names the members a covered operation copies in
// from record state, so the request key, the S69(4) sibling comparison and the page all
// take the request's own arguments, never a copied value.
export function derivedMembers(operation) {return toolOf(operation)==='copy'?['copied_owner']:[];}
export function requestArguments(change) {
  const a=structuredClone(change?.arguments??{});
  for(const name of derivedMembers(change?.operation))delete a[name];
  return a;
}
// S4: a group that the change sets to an empty one is a value like any other: it replaces the
// group the record holds, as the page shows it. The change as a whole that names no field
// writes none. Off: empty-group-keeps-old-group, empty-change-empties-record.
export function merge(old,value,whole=true) {
  if(!object(value)||!object(old))return value;
  if((!whole||mutated('empty-change-empties-record'))&&!Object.keys(value).length&&!mutated('empty-group-keeps-old-group'))return value;
  return Object.fromEntries([...new Set([...Object.keys(old),...Object.keys(value)])].map(k=>[k,Object.hasOwn(value,k)?merge(old[k],value[k],false):old[k]]));
}
