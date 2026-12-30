"use strict";
const byId=id=>document.getElementById(id);
document.querySelectorAll('button.copy').forEach(button=>{
  button.hidden=false;
  button.addEventListener('click',async()=>{
    const value=button.parentElement.querySelector('code').textContent;
    try{await navigator.clipboard.writeText(value);button.textContent='Copied';}
    catch{button.textContent='Select the text to copy';}
    setTimeout(()=>{button.textContent='Copy'},2200);
  });
});
async function refresh(){
  let metadata;
  try{const response=await fetch('./metadata.json',{cache:'no-cache'});if(!response.ok)throw Error('snapshot');metadata=await response.json();}
  catch{byId('freshness').textContent='Published snapshot • metadata unavailable';return;}
  const endpoint='https://api.github.com/repos/'+encodeURIComponent(metadata.owner)+'/'+encodeURIComponent(metadata.repo);
  const repoUrl='https://github.com/'+metadata.owner+'/'+metadata.repo;
  const request=async path=>{const response=await fetch(endpoint+path,{headers:{Accept:'application/vnd.github+json'},credentials:'omit',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(7000)});if(!response.ok)throw Error(response.status);return response.json();};
  const results=await Promise.allSettled([request(''),request('/releases/latest'),request('/commits/'+encodeURIComponent(metadata.branch))]);
  let count=0;
  const [repo,release,commit]=results;
  if(repo.status==='fulfilled'&&Number.isSafeInteger(repo.value.stargazers_count)&&Number.isSafeInteger(repo.value.forks_count)){
    byId('activity').textContent=repo.value.stargazers_count+' stars / '+repo.value.forks_count+' forks';count++;
  }
  if(release.status==='fulfilled'&&typeof release.value.tag_name==='string'&&release.value.tag_name.length<=128){
    byId('release').textContent=release.value.tag_name;byId('release').href=repoUrl+'/releases/tag/'+encodeURIComponent(release.value.tag_name);count++;
  }
  if(commit.status==='fulfilled'&&/^[a-f0-9]{40}$/.test(commit.value.sha)&&/^\d{4}-\d{2}-\d{2}T/.test(commit.value.commit?.committer?.date)){
    const sha=commit.value.sha,date=commit.value.commit.committer.date;
    byId('commit').textContent=sha.slice(0,8);byId('commit').href=repoUrl+'/commit/'+sha;byId('source-date').textContent=date.slice(0,10);byId('source-date').dateTime=date;count++;
  }
  byId('freshness').textContent=count===3?'Live GitHub metadata • examples and documentation are pinned to '+metadata.sha.slice(0,8):count===0?'Published snapshot • live metadata unavailable':'Partially refreshed • unavailable fields retain published snapshot';
}
refresh();
const traceControls=document.querySelector('.trace-controls');traceControls.hidden=false;
const motion=matchMedia('(prefers-reduced-motion: reduce)');
let traceTimeline;
const traceDetails={same:'Same live means the same nominated lifetime was observed. It may be intentionally reused, not an orphan.',ended:'Not live observed means no live instance of the original nominated identity was observed. It is not proof of reaping or cause of exit.',reused:'A stable newly observed lifetime under the same PID has a different kernel unique ID. This is not the original process.'};
traceControls.querySelectorAll('button').forEach(b=>b.addEventListener('click',()=>{
 const state=b.dataset.trace;if(!traceDetails[state])return;
 traceControls.querySelectorAll('button').forEach(x=>x.setAttribute('aria-pressed',String(x===b)));
 document.getElementById('trace-detail').textContent=traceDetails[state];
 if(traceTimeline){traceTimeline.progress(1);traceTimeline.kill();}
 if(window.gsap&&!motion.matches){
  const parts=state==='reused'?['.reused1','.reused2']:['.'+state];
  traceTimeline=gsap.timeline({defaults:{duration:.42,ease:'power2.out'}});
  traceTimeline.fromTo(parts,{opacity:.3,scaleX:.15},{opacity:1,scaleX:1,stagger:.12,clearProps:'opacity,transform'});
 }
}));
motion.addEventListener('change',()=>{if(traceTimeline){traceTimeline.progress(1);traceTimeline.kill();}});
