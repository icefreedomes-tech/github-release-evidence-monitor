const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

// Execute the actual shipped frontend with deterministic synthetic responses.
test('current cards are cleared after a local report retrieval failure', async () => {
  const nodes = new Map();
  function element() { return {children: [],textContent:'',value:'',append(...x){this.children.push(...x)},replaceChildren(...x){this.children=x}}; }
  let response = {ok:true,json:async()=>[{repo:'example/project',state:'PASS',criteria:[],assets:[]}]};
  const context = vm.createContext({document:{getElementById(id){if(!nodes.has(id))nodes.set(id,element());return nodes.get(id)},createElement:element},URL,fetch:async()=>response,setInterval(){}});
  const app = fs.readFileSync(path.join(__dirname,'../web/app.js'),'utf8');
  vm.runInContext(app,context);
  await vm.runInContext('load()',context);
  assert.equal(nodes.get('projects').children.length,1);
  assert.equal(nodes.get('metrics').children[1].children[0].textContent,1);
  response={ok:false};
  await vm.runInContext('load()',context);
  assert.equal(nodes.get('projects').children.length,0);
  assert.equal(nodes.get('metrics').children[1].children[0].textContent,0);
  assert.match(nodes.get('notice').textContent,/no current status/i);
  response={ok:true,json:async()=>[{repo:'example/project',state:'UNKNOWN',criteria:[],assets:[]}]};
  await vm.runInContext('load()',context);
  assert.equal(nodes.get('projects').children.length,1);
  assert.equal(nodes.get('metrics').children[2].children[0].textContent,1);
});
function fixture(fetch){
  const nodes=new Map();
  function element(){return {children:[],textContent:'',value:'',append(...x){this.children.push(...x)},replaceChildren(...x){this.children=x}};}
  const ctx=vm.createContext({document:{getElementById(id){if(!nodes.has(id))nodes.set(id,element());return nodes.get(id)},createElement:element},URL,fetch,setInterval(){}});
  return {nodes,ctx,run:()=>vm.runInContext(fs.readFileSync(path.join(__dirname,'../web/app.js'),'utf8'),ctx)};
}
const result=(state)=>({ok:true,json:async()=>[{repo:'example/project',state,criteria:[],assets:[]}]});
test('missing release metadata uses plain text placeholders',async()=>{
 const f=fixture(async()=>result('UNKNOWN'));
 f.run();await vm.runInContext('load()',f.ctx);
 const flatten=x=>[x.textContent,...x.children.flatMap(flatten)];
 const text=flatten(f.nodes.get('projects')).join(' ');
 assert.doesNotMatch(text,/[\u2013\u2014]/);
});
test('a moved tag identifies both commits and release IDs',async()=>{
 const change={kind:'release_changed',from:'v2',to:'v2',from_sha:'aaaaaaaa',to_sha:'bbbbbbbb',from_id:41,to_id:42};
 const f=fixture(async()=>({ok:true,json:async()=>[{repo:'example/project',state:'UNKNOWN',changes:[change]}]}));
 f.run();await vm.runInContext('load()',f.ctx);
 const flatten=x=>[x.textContent,...x.children.flatMap(flatten)];
 const text=flatten(f.nodes.get('projects')).join(' ');
 for(const field of ['aaaaaaaa','bbbbbbbb','41','42'])assert.ok(text.includes(field),text);
});
test('late older poll must not overwrite newer report',async()=>{
  let finishOld;
  const old=new Promise(resolve=>{finishOld=resolve});let calls=0;
  const f=fixture(()=>++calls===1?old:Promise.resolve(result('UNKNOWN')));
  f.run();await vm.runInContext('load()',f.ctx);
  assert.equal(f.nodes.get('metrics').children[2].children[0].textContent,1);
  finishOld(result('PASS'));await new Promise(resolve=>setImmediate(resolve));
  assert.equal(f.nodes.get('metrics').children[1].children[0].textContent,0);
  assert.equal(f.nodes.get('metrics').children[2].children[0].textContent,1);
});
test('history labels identify asset and repository changes without fabricated download deltas',async()=>{
 const events=[{kind:'asset_added',asset:'new.zip'},{kind:'asset_removed',asset:'old.zip'},{kind:'asset_changed',asset:'changed.zip'},{kind:'repository_changed'}].map(e=>({...e,observed_at:'2027-01-01T10:00:00Z'}));
 const f=fixture(async()=>({ok:true,json:async()=>[{repo:'example/project',state:'UNKNOWN',criteria:[],assets:[],changes:events}]}));f.run();await vm.runInContext('load()',f.ctx);
 const flatten=x=>[x.textContent,...x.children.flatMap(flatten)];const labels=flatten(f.nodes.get('projects')).join(' ');
 for(const label of ['Asset added: new.zip','Asset removed: old.zip','Asset identity changed: changed.zip','Repository identity changed'])assert.match(labels,new RegExp(label.replace('.', '\\.')));
 assert.doesNotMatch(labels,/undefined downloads/);
});
