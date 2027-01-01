'use strict';
let data=[];
let requestGeneration=0;
const $=id=>document.getElementById(id);
function el(tag,txt,cls){const x=document.createElement(tag);if(txt!==undefined)x.textContent=txt;if(cls)x.className=cls;return x;}
function badge(state){return el('span',state,'badge '+state);}
function link(text,url){const a=el('a',text);try{const u=new URL(url);if(u.origin==='https://github.com'){a.href=u.href;a.target='_blank';a.rel='noopener noreferrer';}}catch{}return a;}
function releaseLabel(change, side){
 const tag=change[side];
 if(!tag)return 'none';
 const id=change[side+'_id'],sha=change[side+'_sha'];
 return [tag,id?'#'+id:null,sha].filter(Boolean).join(' ');
}
function render(){
 $('metrics').replaceChildren(...[[data.length,'Watched repositories'],[data.filter(x=>x.state==='PASS').length,'Evidence ready'],[data.filter(x=>x.state!=='PASS').length,'Needs evidence']].map(([n,l])=>{let m=el('div',undefined,'metric');m.append(el('strong',n),el('small',l));return m;}));
 $('projects').replaceChildren(...data.filter(p=>!$('filter').value||p.state===$('filter').value).map(p=>{
 const a=el('article'),h=el('div',undefined,'head'),title=el('h2');title.append(link(p.repo,'https://github.com/'+p.repo));h.append(title,badge(p.state));a.append(h);
 const meta=el('div',undefined,'meta');for(const [k,v] of [['Stable release',p.release?.tag||'Not confirmed'],['Observed (UTC)',p.observed_at||'Not refreshed'],['Release commit',p.release?.sha||'Unknown'],['Branch HEAD (separate)',p.branch_head||'Unknown']]){let d=el('div');d.append(el('small',k),el('b',v));meta.append(d);}a.append(meta);if(p.release?.url)a.append(link('Open GitHub release',p.release.url));
 if(p.last_release_observation){const previous=p.last_release_observation;a.append(el('p','Last known release (historical, not current verification): '+previous.release.tag+' / '+previous.observed_at,'change'));}
 for(const c of p.criteria||[]){const row=el('div',undefined,'check'),reason=el('p',c.reason);if(c.diagnostic){const d=c.diagnostic;reason.append(document.createElement('br'),el('small',[d.endpoint,d.kind,d.retry_at?'Retry after '+new Date(d.retry_at*1000).toISOString():null].filter(Boolean).join(' | ')));}if(c.verified_at){reason.append(document.createElement('br'),el('small','Verified '+c.verified_at+' · '+c.verifier));}if(c.url){reason.append(document.createElement('br'),link('Run '+c.run_id+' / attempt '+c.attempt,c.url));}row.append(el('strong',c.name),badge(c.state),reason);if(c.jobs){const d=el('details');d.append(el('summary','Required attempt jobs'));const u=el('ul');for(const j of c.jobs){const item=el('li',j.name+' · '+j.status+' / '+j.conclusion);if(j.required_steps?.length){const steps=el('ul');for(const st of j.required_steps)steps.append(el('li',st.name+' · '+(st.status||'unknown')+' / '+(st.conclusion??'pending')));item.append(steps);}u.append(item);}d.append(u);row.append(d);}a.append(row);}
 const assets=el('details');assets.append(el('summary','Published assets & downloads ('+(p.assets||[]).length+')'));for(const x of p.assets||[]){assets.append(el('p',x.name+' · '+(x.download_count??'unknown')+' downloads · '+(x.size??'unknown')+' bytes'),el('code',x.digest||'Digest unavailable'));}a.append(assets);
 const delta=el('details');delta.append(el('summary','Observed changes ('+(p.changes||[]).length+')'));for(const x of p.changes||[]){const labels={release_changed:'Release '+releaseLabel(x,'from')+' → '+releaseLabel(x,'to'),repository_changed:'Repository identity changed',asset_added:'Asset added: '+x.asset,asset_removed:'Asset removed: '+x.asset,asset_changed:'Asset identity changed: '+x.asset};const detail=labels[x.kind]||(x.asset+' · '+(x.delta>0?'+':'')+x.delta+' downloads');delta.append(el('p',x.observed_at+' · '+detail,'change'));}a.append(delta);
 const hist=el('details');hist.append(el('summary','Last '+(p.history||[]).length+' observations'));for(const x of p.history||[])hist.append(el('p',x.observed_at+' · '+(x.collection_complete===false?'Collection incomplete':x.release||'No stable release')));a.append(hist);return a;}));
}
async function load(message='Local evidence loaded. Refresh checks GitHub.'){
 const generation=++requestGeneration;
 try{
  const r=await fetch('/api/report');if(!r.ok)throw Error();const result=await r.json();
  if(generation!==requestGeneration)return;
  data=result;render();$('notice').textContent=message;
 }catch{
  if(generation!==requestGeneration)return;
  data=[];render();$('notice').textContent='Could not load local evidence. No current status available.';
 }
}
$('refresh').onclick=async()=>{
 const generation=++requestGeneration;
 $('refresh').disabled=true;$('notice').textContent='Refreshing public GitHub evidence...';
 try{
  const r=await fetch('/api/refresh',{method:'POST',headers:{'X-Release-Monitor':'refresh'}});
  if(!r.ok){
   let reason='Refresh unavailable.';
   try{const err=await r.json();if(err?.error)reason=String(err.error)+'.';}catch{}
   if(generation===requestGeneration)await load(reason+' Showing last stored evidence.');
   return;
  }
  const v=await r.json();
  if(generation!==requestGeneration)return;
  data=v.report;render();$('notice').textContent='Refreshed using '+v.requests+' GitHub requests.';
 }catch{
  if(generation===requestGeneration)await load('Refresh unavailable. Showing last stored evidence.');
 }finally{$('refresh').disabled=false;}
};
$('filter').onchange=render;
load();setInterval(()=>{if(!$('refresh').disabled)load();},60000);
