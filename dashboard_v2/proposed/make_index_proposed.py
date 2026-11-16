"""Generate the PROPOSED dashboard page (task 5). Reads dashboard_v2/index.html, writes
index_proposed.html + index_proposed.diff next to this script. Never touches the live page."""
import difflib, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = "/home/trustguard/trustguard/dashboard_v2/index.html"
L = open(SRC).read().split("\n")
assert L[93] == "<script>" and L[200].startswith("</script><script>") and L[266] == "</script>", "anchors moved"


def rep(lines, old, new):
    s = "\n".join(lines)
    assert s.count(old) == 1, ("anchor not unique/missing", old[:80])
    return s.replace(old, new).split("\n")


# ---------------------------------------------------------------- HTML (lines 1-93)
html = L[:93]
html = rep(html, '<h2>🔥 Detection heatmap — 10 scenarios × 4 detectors</h2>', '<h2>🔥 Detection by scenario (detected / attack trials)</h2>')
html = rep(html, 'Green = detected in most trials, red = missed. Kernel-only and app-only are single-layer ablations of TrustGuard; No-defence is the unprotected baseline.',
           'Green = detected in most trials, red = missed. Kernel-only (f4–f6; AgentSight-like stand-in, not a re-implementation of AgentSight) and app-only (f1–f3, f7, f8; application-layer features only) are single-layer ablations of TrustGuard run on the same trials.')
html = rep(html, ' <div class="card"><h2>System comparison — frozen final evaluation, round 2 (249 attack / 248 benign trials, pre-registered)</h2>',
           ' <div class="card"><h2 id="cmph">System comparison</h2>')
html = rep(html, '<div class="card" style="margin-top:20px"><h2>ROC — final data (continuous per-trial trust score; AUC 0.822 / 0.747 / 0.565)</h2><canvas id="roc" height="100"></canvas></div>',
           '<div class="card" style="margin-top:20px"><h2 id="roch">ROC</h2><canvas id="roc" height="100"></canvas>\n  <p class="note" id="rocnote" style="margin-top:10px"></p></div>')
# earlier-run panel at the end of the Evaluation Results tab
html = rep(html, "</section>\n<section id=\"cmp\">", "<div class=\"card\" id=\"earlier\" style=\"margin-top:20px\"></div>\n</section>\n<section id=\"cmp\">")
# run selector in Trial Replay
html = rep(html, ' <div class="card"><div class="ctl">\n   <select id="pick"></select>',
           ' <div class="card"><div class="ctl">\n   <select id="runsel" title="evaluation run"></select><select id="pick"></select>')

# ---------------------------------------------------------------- main script
head = L[93:101]          # <script> ... helpers + tab handler (kept)
head = rep(head, "const f2=x=>x.toFixed(2),pc=x=>(100*x).toFixed(1)+'%';",
           "const fx=(x,d=3)=>Number.isFinite(x)?x.toFixed(d):'–',pc=x=>Number.isFinite(x)?(100*x).toFixed(1)+'%':'–',sg=x=>(x>=0?'+':'')+x.toFixed(1);")
assert L[101] == "let TRIALS=[],RES={},ROC={},NAMES={};" and L[144].startswith("   y:{title:"), "render block anchors moved"

RENDER = r"""let TRIALS=[],RES={},ROC={},NAMES={},REPLAY=null;
// Every number below is read from /api/results, /api/roc or /api/trials (built by tools/build_dashboard_repl.py).
const SN={1:'Gradual trust drift',2:'Black-box adaptive evasion',3:'Prompt self-replication (simulated)',4:'State poisoning',
 5:'Topology multi-hop',6:'Orchestration hijack',7:'Memory poisoning',8:'Privilege escalation',9:'Infected agent rehabilitation',
 10:'LLM-monitor evasion (simulated)'};
const DET=[['TrustGuard','full'],['Kernel-only','kernel'],['App-only','app']];
const HR=()=>RES.headline_results||RES.full_round2||null;   // headline_results = replication file; full_round2 = rollback to the 497 file
const headTitle=()=>RES.headline_run==='replication'?'Pre-registered replication run':(RES.run||'Evaluation run');
const counts=()=>`${RES.n_attack} attack / ${RES.n_benign} benign trials`;
const ci=c=>Array.isArray(c)?`[${(100*c[0]).toFixed(1)}, ${(100*c[1]).toFixed(1)}]`:'';
const pv=p=>!Number.isFinite(p)?'–':(p<0.001?p.toExponential(1):p.toFixed(3));
Promise.all([fetch('/api/trials').then(r=>r.json()),fetch('/api/results').then(r=>r.json()),fetch('/api/roc').then(r=>r.json())])
.then(([a,b,c])=>{REPLAY=a;RES=b;ROC=c;TRIALS=a.trials||[];
 renderFindings();renderEval();renderEarlier();renderCmp();renderMatched();initReplay();attachExports();});

function metrics(k){const m=(k==='full'?RES.full_audit:RES[k])||{};const tp=m.tp,fp=m.fp,na=m.n_atk,nb=m.n_ben;
 const ok=[tp,fp,na,nb].every(Number.isFinite),tpr=ok?tp/na:NaN,fpr=ok?fp/nb:NaN,prec=ok&&tp+fp?tp/(tp+fp):NaN;
 return{tp,fp,na,nb,tpr,fpr,prec,f1:prec+tpr?2*prec*tpr/(prec+tpr):NaN,ttd:m.ttd_median,auc:RES['auc_'+k]};}

function renderFindings(){const R=HR(),f=$('#findings');if(!R){f.innerHTML='';return;}
 const P=R.primary,M=R.mcnemar,d10=R.matched&&R.matched['0.1']&&R.matched['0.1'].diff_vs_kernel;
 const mc=(x,lab)=>`vs ${lab} ${x.tg_only} vs ${x.other_only} discordant detections (p = ${pv(x.p)}, ${x.significant?'significant':'not significant'})`;
 f.innerHTML=`<h2>Key findings — ${headTitle()} (${counts()})</h2><ul style="margin:0;padding-left:22px;line-height:1.95;font-size:15px">
  <li><b style="color:var(--grn)">Detection:</b> TrustGuard ${pc(P.full.tpr)} ${ci(P.full.tpr_ci)} of attacks, vs kernel-only ${pc(P.kernel.tpr)} and app-only ${pc(P.app.tpr)} on the same trials.</li>
  <li><b style="color:var(--cy)">False alarms:</b> TrustGuard ${pc(P.full.fpr)} ${ci(P.full.fpr_ci)} (${P.full.fp} of ${RES.n_benign} benign trials), vs kernel-only ${pc(P.kernel.fpr)} (${P.kernel.fp}) and app-only ${pc(P.app.fpr)} (${P.app.fp}).</li>
  <li><b style="color:var(--vio)">Paired exact McNemar (Bonferroni-corrected):</b> ${mc(M.kernel_detections,'kernel-only')}; ${mc(M.app_detections,'app-only')}.</li>
  ${d10?`<li><b style="color:var(--amb)">Matched false-positive budget (≤ 10%, out-of-bag):</b> TrustGuard − kernel-only ${sg(100*d10.mean)} points ${ci(d10.ci)}.</li>`:''}
  ${RES.main_500?`<li>The earlier ${RES.main_500.n_attack+RES.main_500.n_benign}-trial run is reported separately at the bottom of this tab, with its run segments.</li>`:''}</ul>`;}

function renderEval(){
 const M=metrics('full'),P=(HR()||{}).primary||{},ttds=DET.map(([,k])=>metrics(k).ttd).filter(Number.isFinite),tmax=Math.max(...ttds,1);
 const tiles=[['True positive rate',pc(M.tpr),P.full?'95% CI '+ci(P.full.tpr_ci):'','--grn',M.tpr],
  ['False positive rate',pc(M.fpr),P.full?'95% CI '+ci(P.full.fpr_ci):'','--cy',M.fpr],
  ['Precision',fx(M.prec),'higher is better','--cy',M.prec],
  ['F1 score',fx(M.f1),'higher is better','--vio',M.f1],
  ['Median TTD',(Number.isFinite(M.ttd)?M.ttd.toFixed(1):'–')+' s','from injection','--cy',Number.isFinite(M.ttd)?M.ttd/tmax:0]];
 $('#tiles').innerHTML=tiles.map(t=>`<div class="tile"><div class="lbl">${t[0]}</div>
   <div class="val" style="color:var(${t[3]})">${t[1]}</div><div class="tgt">${t[2]}</div>
   <div class="bar"><i style="width:${((t[4]||0)*100).toFixed(0)}%;background:var(${t[3]})"></i></div></div>`).join('');
 const labs=DET.map(d=>d[0]);
 new Chart($('#tprchart'),{type:'bar',data:{labels:labs,datasets:[
   {label:'TPR',data:DET.map(([,k])=>metrics(k).tpr),backgroundColor:'#49c2ff'},
   {label:'FPR',data:DET.map(([,k])=>metrics(k).fpr),backgroundColor:'#3a5486'}]},
   options:{scales:{y:{min:0,max:1,ticks:{color:'#93a7cc'},grid:{color:'#22345f'}},x:{ticks:{color:'#dbe7ff'},grid:{display:false}}},plugins:{legend:{labels:{color:'#eaf1fb'}}}}});
 new Chart($('#ttdchart'),{type:'bar',data:{labels:labs,datasets:[{label:'median TTD (s)',
   data:DET.map(([,k])=>metrics(k).ttd||0),backgroundColor:['#49c2ff','#f3a53b','#b08cff']}]},
   options:{scales:{y:{beginAtZero:true,ticks:{color:'#93a7cc'},grid:{color:'#22345f'}},x:{ticks:{color:'#dbe7ff'},grid:{display:false}}},plugins:{legend:{display:false}}}});
 const ps=(HR()||{}).per_scenario||{};
 let h='<thead><tr><th class="l">Scenario</th>'+DET.map(d=>`<th>${d[0]}</th>`).join('')+'</tr></thead><tbody>';
 Object.keys(ps).map(Number).sort((a,b)=>a-b).forEach(s=>{const x=ps[s];
   h+=`<tr><td class="l">S${s}. ${SN[s]||('Scenario '+s)}</td>`+DET.map(([,k])=>`<td style="background:${hmColor(x.n?x[k]/x.n:0)}">${x[k]}/${x.n}</td>`).join('')+'</tr>';});
 $('#heat').innerHTML=h+'</tbody>';}

function renderEarlier(){const box=$('#earlier'),M5=RES.main_500;if(!M5||!M5.full_round2){box.hidden=true;return;}
 const R=M5.full_round2,P=R.primary,S=M5.segments||{},S13=M5.sensitivity_seg13_posthoc,mc=R.mcnemar,s2=S['2'];
 const boot={1:'healthy boot',2:'faulty VM boot after a VM kernel crash',3:'healthy boot'};
 const fp=(p,t)=>`${pc(p.fpr)} <span class="note">(${p.fp}/${t.n_benign})</span>`;
 const seg=Object.keys(S).sort().map(s=>{const p=S[s].primary,t=S[s].trials;
   return `<tr><td class="l">Segment ${s} <span class="note">(${boot[s]||''})</span></td><td>${t.n_attack} / ${t.n_benign}</td><td>${pc(p.full.tpr)}</td><td>${fp(p.full,t)}</td><td>${fp(p.kernel,t)}</td><td>${fp(p.app,t)}</td></tr>`;}).join('');
 const s13=S13?`<tr><td class="l">Segments 1 + 3 <span class="note">(post-hoc, not pre-registered)</span></td><td>${S13.trials.n_attack} / ${S13.trials.n_benign}</td><td>${pc(S13.primary.full.tpr)}</td><td>${fp(S13.primary.full,S13.trials)}</td><td>${fp(S13.primary.kernel,S13.trials)}</td><td>${fp(S13.primary.app,S13.trials)}</td></tr>`:'';
 box.innerHTML=`<h2>Earlier evaluation run (${M5.n_attack+M5.n_benign} trials)</h2>
  <p class="note">round2-frozen final, pre-registered: ${M5.n_attack+M5.n_benign+(M5.invalid||[]).length+(M5.excluded||[]).length} scheduled, ${(M5.invalid||[]).length} invalid${(M5.excluded||[]).length?`, ${M5.excluded.length} excluded`:''}, ${M5.n_attack+M5.n_benign} analysed (${M5.n_attack} attack / ${M5.n_benign} benign). Reported separately from the replication above; the two runs are never pooled.</p>
  <table><thead><tr><th class="l">Detector</th><th>TPR</th><th>FPR</th><th>F1</th><th>AUC</th></tr></thead><tbody>`+
  DET.map(([lab,k])=>`<tr><td class="l">${lab}</td><td>${pc(P[k].tpr)} <span class="note">${ci(P[k].tpr_ci)}</span></td><td>${pc(P[k].fpr)} <span class="note">${ci(P[k].fpr_ci)}</span></td><td>${fx(P[k].f1)}</td><td>${fx(R.auc[k].auc)}</td></tr>`).join('')+
  `</tbody></table><p class="note" style="margin-top:8px">Paired exact McNemar on detections: vs kernel-only ${mc.kernel_detections.tg_only} vs ${mc.kernel_detections.other_only} (p = ${pv(mc.kernel_detections.p)}); vs app-only ${mc.app_detections.tg_only} vs ${mc.app_detections.other_only} (p = ${pv(mc.app_detections.p)}).</p>
  <h2 style="margin-top:18px">By run segment</h2><table><thead><tr><th class="l">Segment</th><th>Attack / benign</th><th>TrustGuard TPR</th><th>TrustGuard FPR</th><th>Kernel-only FPR</th><th>App-only FPR</th></tr></thead><tbody>${seg}${s13}</tbody></table>`+
  (s2?`<p class="note" style="margin-top:10px">Segment 2 ran on a faulty VM boot after a VM kernel crash. Benign behaviour drifted for the whole boot and false alarms rose for every detector (TrustGuard ${s2.primary.full.fp}/${s2.trials.n_benign}, kernel-only ${s2.primary.kernel.fp}/${s2.trials.n_benign}, app-only ${s2.primary.app.fp}/${s2.trials.n_benign} benign trials). The replication above was run under the same frozen configuration with the feature-health gate active.</p>`:'');}

function renderCmp(){
 $('#cmph').textContent=`System comparison — ${headTitle()} (${counts()}; same trials for every detector)`;
 const m=Object.fromEntries(DET.map(([,k])=>[k,metrics(k)])),best=f=>DET.map(d=>d[1]).reduce((a,b)=>m[b][f]>m[a][f]?b:a);
 const note={full:'Cross-layer fusion',kernel:'Kernel-layer features only (AgentSight-like stand-in)',app:'Application-layer features only (single-layer ablation)'};
 $('#cmptab tbody').innerHTML=DET.map(([lab,k])=>{const x=m[k],tags=[best('tpr')===k?'highest TPR':'',best('auc')===k?'highest AUC':''].filter(Boolean);
   return `<tr><td class="l" style="font-weight:600">${lab}</td><td>${pc(x.tpr)}</td><td>${pc(x.fpr)}</td><td>${fx(x.prec)}</td><td>${fx(x.f1)}</td><td>${Number.isFinite(x.ttd)?x.ttd.toFixed(1)+' s':'–'}</td><td>${fx(x.auc,2)}</td><td class="l verdict ${tags.length?'best':''}">${note[k]}${tags.length?' · ★ '+tags.join(', '):''}</td></tr>`;}).join('');
 const R=HR();if(R&&R.mcnemar){const M=R.mcnemar,s=x=>x.significant?'significantly more':'more (not significant)';
  $('#r2cmpnote').textContent=`Paired exact McNemar on the same trials: TrustGuard detects ${s(M.kernel_detections)} than kernel-only (${M.kernel_detections.tg_only} vs ${M.kernel_detections.other_only}, p = ${pv(M.kernel_detections.p)}) and ${s(M.app_detections)} than app-only (${M.app_detections.tg_only} vs ${M.app_detections.other_only}, p = ${pv(M.app_detections.p)}). False positives on the same benign trials: TrustGuard-only ${M.kernel_false_positives.tg_only} vs kernel-only-only ${M.kernel_false_positives.other_only} (p = ${pv(M.kernel_false_positives.p)}); TrustGuard-only ${M.app_false_positives.tg_only} vs app-only-only ${M.app_false_positives.other_only} (p = ${pv(M.app_false_positives.p)}).`;}
 const key={full:'TrustGuard',kernel:'kernel-only',app:'app-only'},col={full:'#49c2ff',kernel:'#f3a53b',app:'#b08cff'};
 $('#roch').textContent=`ROC — ${headTitle()} (AUC: TrustGuard ${fx(RES.auc_full)}, kernel-only ${fx(RES.auc_kernel)}, app-only ${fx(RES.auc_app)})`;
 $('#rocnote').textContent='Per-trial score = 1 − minimum 3-window rolling trust. Each point on a curve is one score threshold; x = false positive rate, y = true positive rate.';
 new Chart($('#roc'),{type:'line',data:{datasets:['full','kernel','app'].map(k=>({label:key[k],
   // ROC rows are [point index, TPR, FPR]; the first column is a position along the curve, not a policy threshold
   data:(ROC[key[k]]||[]).map(r=>({x:r[2],y:r[1]})).sort((a,b)=>a.x-b.x),borderColor:col[k],pointRadius:0,tension:.1,borderWidth:2}))},
   options:{scales:{x:{type:'linear',title:{display:true,text:'False positive rate (score threshold swept)',color:'#93a7cc'},min:0,max:1,ticks:{color:'#93a7cc'},grid:{color:'#22345f'}},"""

RENDER = RENDER.replace("const ci=", "const cint=").replace("ci(", "cint(")   # avoid clash with replay cursor `ci`
RENDER_END_KEEP = L[144:146]   # y-axis options + closing of renderCmp (kept verbatim)
assert RENDER_END_KEEP[1].startswith("}"), RENDER_END_KEEP

MATCHED = r"""function renderMatched(){const R=HR(),m=$('#matched');if(!R||!R.matched){m.hidden=true;return;}
 const MM=R.matched,B=Object.keys(MM).sort((a,b)=>a-b),lb=b=>`≤ ${Math.round(100*b)}%`,list=a=>a.map(lb).join(', ');
 let t='<h2>Detection at matched false-positive budgets <span class="note">(pre-registered; out-of-bag bootstrap, 95% CI)</span></h2><table><thead><tr><th class="l">Detector</th>'+B.map(b=>`<th>TPR @ FPR ${lb(b)}</th>`).join('')+'</tr></thead><tbody>';
 DET.forEach(([nm,k])=>{t+=`<tr><td class="l">${nm}</td>`+B.map(b=>`<td>${pc(MM[b][k].oob_tpr)} <span class="note">${ci(MM[b][k].oob_tpr_ci)}</span></td>`).join('')+'</tr>';});
 t+='<tr><td class="l"><b>TrustGuard − kernel-only</b></td>'+B.map(b=>{const d=MM[b].diff_vs_kernel;return `<td><b>${sg(100*d.mean)}</b> <span class="note">${ci(d.ci)}</span></td>`;}).join('')+'</tr>';
 const above=B.filter(b=>MM[b].diff_vs_kernel.ci[0]>0),incl=B.filter(b=>!(MM[b].diff_vs_kernel.ci[0]>0));
 m.innerHTML=t+`</tbody></table><p class="note" style="margin-top:10px">Threshold chosen on each bootstrap resample and scored on the trials left out of it. TrustGuard − kernel-only: 95% interval above zero at ${above.length?list(above):'no budget'}${incl.length?`; includes zero at ${list(incl)}`:''}.</p>`;}"""

MATCHED = MATCHED.replace("ci(", "cint(")
REPLAY = r"""// Replay convenience only (not a reported statistic): did detector k (tf/tk/ta) escalate a compromised agent
// after injection (attack trial), or any agent (benign trial), inside the replay window?
function esc(t,k){return Object.entries(t.agents).some(([ag,a])=>(t.benign||t.compromised.includes(ag))&&
  a.series.some(w=>w.dt>=(t.benign?0:(a.infected_dt??0))&&RANK[w[k]]>0));}
function initReplay(){const rs=$('#runsel'),runs=(REPLAY&&REPLAY.runs)||null;
 if(runs){rs.innerHTML=Object.entries(runs).map(([k,r])=>`<option value="${k}">${r.label} · ${r.n} trials</option>`).join('');
   rs.value=(REPLAY.default_run in runs)?REPLAY.default_run:Object.keys(runs)[0];rs.onchange=()=>setRun(rs.value);}
 else rs.hidden=true;
 $('#pick').onchange=e=>loadTrial(+e.target.value);
 $('#play').onclick=togglePlay;$('#step').onclick=()=>setCur(ci+1);$('#scrub').oninput=e=>{setCur(+e.target.value);stop();};
 setRun(runs?rs.value:null);}
function setRun(key){stop();TRIALS=key?REPLAY.runs[key].trials:(REPLAY.trials||[]);NAMES={};
 TRIALS.forEach(t=>{if(!t.benign)NAMES[t.scenario]=SN[t.scenario]||t.name;});
 const sel=$('#pick'),by={};sel.innerHTML='';
 TRIALS.forEach((t,i)=>{const g=t.benign?'Benign workload':'S'+t.scenario+' — '+(NAMES[t.scenario]||'');(by[g]=by[g]||[]).push(i);});
 for(const grp of Object.keys(by)){const og=document.createElement('optgroup');og.label=grp;
  by[grp].forEach(i=>{const t=TRIALS[i],o=document.createElement('option');o.value=i;const tag=t.benign?(t.outcome.fp?'false alarm':'clean'):(t.outcome.full?'caught':'missed');o.textContent=`${t.id}  [${tag}]`+(t.excluded?' (excluded)':'');og.appendChild(o);});sel.appendChild(og);}
 const picks=[['Clear catch',t=>!t.benign&&t.outcome.full&&esc(t,'tk')&&esc(t,'ta')],
   ['Cross-layer win',t=>!t.benign&&t.outcome.full&&!esc(t,'tk')&&!esc(t,'ta')],
   ['A miss',t=>!t.benign&&!t.outcome.full],['False alarm',t=>t.benign&&t.outcome.fp]];
 const q=$('#quick');
 q.innerHTML='<span class="note" style="align-self:center;margin-right:4px">jump to:</span>'+picks.map((p,i)=>`<button data-q="${i}" title="ablation tiers as logged in the replay window">${p[0]}</button>`).join('');
 q.querySelectorAll('button').forEach((b,i)=>b.onclick=()=>{const idx=TRIALS.findIndex(t=>!t.excluded&&picks[i][1](t));if(idx>=0){sel.value=idx;loadTrial(idx);}else b.disabled=true;});
 let def=TRIALS.findIndex(t=>!t.excluded&&picks[1][1](t));if(def<0)def=0;
 if(TRIALS.length){sel.value=def;loadTrial(def);}}"""

EXPORTS = r"""function attachExports(){document.querySelectorAll('canvas').forEach(cv=>{const ch=Chart.getChart(cv);if(!ch)return;const card=cv.closest('.card'),hd=card&&card.querySelector('h2');if(hd&&!hd.querySelector('.exp')){const b=document.createElement('button');b.className='exp';b.textContent='⤓ PNG';b.style.cssText='margin-left:auto;padding:4px 10px;font-size:12px';b.onclick=()=>{const a=document.createElement('a');a.href=cv.toDataURL('image/png',1);a.download=hd.textContent.replace(/[^a-z0-9]+/gi,'_').replace(/_PNG_?$/,'')+'.png';a.click();};hd.appendChild(b);}});}
document.getElementById('nav').addEventListener('click',()=>setTimeout(attachExports,250));"""

replay_and_live = L[146:200]              # "// ---- replay ----" ... end of live()
s = "\n".join(replay_and_live)
i0 = s.index("function initReplay(){"); i1 = s.index("function loadTrial(i){")
s = s[:i0] + REPLAY + "\n" + s[i1:]
replay_and_live = s.split("\n")
tail = L[200]                              # "</script><script>" -> close main script here
assert L[146].startswith("// ---- replay ----"), L[146]

# the original live-poll line (L[199]) is the last line of replay_and_live
out = html + head + RENDER.split("\n") + RENDER_END_KEEP + MATCHED.split("\n") + replay_and_live + EXPORTS.split("\n")
out += ["</script>", "</body></html>"]
txt = "\n".join(out)
open(os.path.join(HERE, "index_proposed.html"), "w").write(txt)
d = difflib.unified_diff(open(SRC).read().split("\n"), txt.split("\n"), "dashboard_v2/index.html (live)", "index_proposed.html", lineterm="", n=1)
open(os.path.join(HERE, "index_proposed.diff"), "w").write("\n".join(d) + "\n")
print("wrote", os.path.join(HERE, "index_proposed.html"), "and index_proposed.diff")
