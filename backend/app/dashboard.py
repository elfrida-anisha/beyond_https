DASHBOARD_HTML = r'''<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="theme-color" content="#0b1020">
  <title>Beyond HTTPS — Link safety dashboard</title>
  <style>
    :root{color-scheme:dark;--bg:#0b1020;--panel:#111a2d;--line:#253451;--muted:#9bacbf;--ink:#edf5ff;--teal:#66e0c2;--blue:#83aaff;--red:#ff7185;--amber:#ffd27a}
    *{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 82% 0%,#18314b 0,transparent 36%),var(--bg);color:var(--ink);font:15px/1.55 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
    main{width:min(1060px,calc(100% - 32px));margin:48px auto 80px}.top{display:flex;align-items:center;justify-content:space-between;gap:18px;margin-bottom:28px}.brand{display:flex;align-items:center;gap:13px}.mark{width:44px;height:44px;border-radius:14px;background:linear-gradient(145deg,#65e0c2,#7b9fff);color:#081325;font-weight:900;display:grid;place-items:center;font-size:23px}.eyebrow{font-size:11px;letter-spacing:.18em;font-weight:800;color:var(--teal);margin:0}h1{font-size:25px;line-height:1.2;margin:3px 0 0}h2{font-size:19px;margin:0 0 5px}.top p,.muted{color:var(--muted);margin:0}.grid{display:grid;grid-template-columns:1fr 1fr;gap:18px}.card{background:linear-gradient(160deg,rgba(20,31,51,.96),rgba(15,23,40,.96));border:1px solid var(--line);border-radius:18px;padding:22px;box-shadow:0 18px 50px #02061355}.wide{grid-column:1/-1}.card-head{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;margin-bottom:17px}.tag{border:1px solid #2c4964;border-radius:99px;color:var(--teal);font-size:11px;padding:4px 9px;white-space:nowrap}.muted{font-size:13px}label{display:block;font-size:13px;font-weight:650;margin:14px 0 7px}input[type=text],input[type=url],input[type=password]{width:100%;border:1px solid #34435d;border-radius:10px;background:#0b1323;color:var(--ink);padding:12px 13px;font:inherit;outline:none}input:focus{border-color:var(--teal);box-shadow:0 0 0 3px #66e0c21c}.row{display:flex;gap:9px;align-items:center}.row>*:first-child{flex:1}.btn{border:0;border-radius:10px;padding:11px 15px;background:linear-gradient(100deg,#65dfc1,#8bb0ff);color:#071322;font:750 13px inherit;cursor:pointer;white-space:nowrap}.btn:disabled{opacity:.55;cursor:wait}.btn.ghost{background:#19253a;color:var(--ink);border:1px solid #34435d}.btn.danger{background:#381e2a;color:#ffc0c8;border:1px solid #693442}.checks{display:flex;flex-wrap:wrap;gap:9px;margin:14px 0}.check{display:flex;align-items:center;gap:7px;border:1px solid #2b3b55;background:#101a2c;padding:8px 10px;border-radius:9px;font-size:12px;color:#cfdaea}.check input{accent-color:var(--teal)}.notice{margin:13px 0 0;padding:10px 12px;border-left:2px solid var(--amber);background:#28251866;color:#c9c3a8;border-radius:0 8px 8px 0;font-size:12px}.status{font-size:13px;margin:12px 0 0;color:var(--muted);min-height:20px}.status.error{color:#ff9eaa}.status.ok{color:var(--teal)}.result{margin-top:17px;border:1px solid var(--line);border-radius:13px;padding:16px;background:#0b1323}.verdict{display:inline-block;font-weight:850;letter-spacing:.08em;font-size:12px;padding:4px 8px;border-radius:6px;background:#29344a}.verdict.low{color:var(--teal);background:#153c37}.verdict.caution{color:var(--amber);background:#45361b}.verdict.high{color:#ff9eaa;background:#48202a}.verdict.unknown{color:#bfcbdd}.score{font-size:22px;font-weight:750;margin:8px 0}.result ul{padding-left:20px;margin:8px 0}.sources{border-top:1px solid var(--line);padding-top:9px;margin-top:12px;color:var(--muted);font-size:12px}.source{margin:5px 0}.history-tools{display:flex;gap:9px;align-items:center}.history-list{list-style:none;margin:12px 0 0;padding:0;max-height:520px;overflow:auto}.visit{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:12px;padding:12px 2px;border-top:1px solid #24324a}.visit a{color:#dceaff;text-decoration:none;overflow-wrap:anywhere}.visit a:hover{color:var(--teal)}.visit small{display:block;color:var(--muted);font-size:11px;margin-top:3px}.empty{padding:21px;text-align:center;border:1px dashed #33425c;border-radius:12px;color:var(--muted);font-size:13px}.footer{margin-top:22px;text-align:center;font-size:11px;color:#71829b}
    @media(max-width:740px){main{margin-top:25px}.grid{grid-template-columns:1fr}.wide{grid-column:auto}.top{align-items:flex-start}.top>p{display:none}.card{padding:17px}.row{align-items:stretch}.row .btn{padding-inline:10px}}
  </style>
</head>
<body><main>
  <header class="top"><div class="brand"><div class="mark">B</div><div><p class="eyebrow">BEYOND HTTPS</p><h1>Link safety dashboard</h1></div></div><p>Understand the evidence behind a URL.</p></header>
  <div class="grid">
    <section class="card">
      <div class="card-head"><div><h2>Check a link</h2><p class="muted">Paste a URL for an on-demand assessment.</p></div><span class="tag">Instant check</span></div>
      <form id="analyze-form"><label for="url-input">URL to check</label><div class="row"><input id="url-input" type="url" placeholder="https://example.com/login" required maxlength="2048"><button class="btn" id="analyze-btn">Analyze</button></div>
        <div class="checks"><label class="check"><input type="checkbox" name="provider" value="include_urlscan">urlscan reports</label><label class="check"><input type="checkbox" name="provider" value="include_google_safe_browsing">Safe Browsing</label><label class="check"><input type="checkbox" name="provider" value="include_domain_age" checked>Domain age</label><label class="check"><input type="checkbox" name="provider" value="include_groq_explanation">AI explanation</label></div>
      </form>
      <p class="notice">The URL is sent to the Beyond HTTPS backend. Selected providers may receive the URL or hostname as needed for their check. Leave optional checks off if you do not want those providers contacted.</p>
      <p class="status" id="analysis-status" role="status"></p><div id="analysis-result"></div>
    </section>

    <section class="card">
      <div class="card-head"><div><h2>Private visit history</h2><p class="muted">Unlock the history synced from your browser.</p></div><span class="tag">Per-device key</span></div>
      <label for="history-key">Dashboard sync key</label><div class="row"><input id="history-key" type="password" autocomplete="off" placeholder="Paste the key from the extension"><button id="unlock-btn" class="btn">Unlock</button></div>
      <p class="notice">In the extension, enable “Sync visits to dashboard” and copy its key here. Sync is off by default. Stored links keep the path but remove query values and fragments; history expires after 90 days.</p>
      <p class="status" id="history-status" role="status"></p>
    </section>

    <section class="card wide">
      <div class="card-head"><div><h2>Recent visits</h2><p class="muted">The latest 300 visits from this browser.</p></div><div class="history-tools"><button id="refresh-btn" class="btn ghost">Refresh</button><button id="clear-btn" class="btn danger">Clear history</button></div></div>
      <div id="history-empty" class="empty">Unlock with your extension sync key to view visit history. Visits are recorded only after sync is enabled.</div><ul class="history-list" id="history-list" hidden></ul>
    </section>
  </div>
  <p class="footer" id="storage-footer">Browser history is private to the sync key. A low risk score is not proof a page is safe.</p>
</main>
<script>
(() => {
  const $ = (selector) => document.querySelector(selector);
  const API = location.origin;
  const historyKeyInput = $('#history-key');
  const historyList = $('#history-list');
  const historyEmpty = $('#history-empty');
  let visits = [];
  const savedKey = localStorage.getItem('beyond_https_history_key');
  if (savedKey) historyKeyInput.value = savedKey;
  const setStatus = (selector, text, kind='') => { const node=$(selector); node.textContent=text; node.className=`status ${kind}`; };
  const authHeaders = () => ({ Authorization: `Bearer ${historyKeyInput.value.trim()}` });
  const renderVisits = () => {
    historyList.replaceChildren();
    if (!visits.length) { historyList.hidden=true; historyEmpty.hidden=false; historyEmpty.textContent='No synced visits yet. New visits appear after sync is enabled in the extension.'; return; }
    historyEmpty.hidden=true; historyList.hidden=false;
    for (const visit of visits) {
      const li=document.createElement('li'); li.className='visit';
      const details=document.createElement('div'); const link=document.createElement('a'); link.href=visit.url; link.target='_blank'; link.rel='noopener noreferrer'; link.textContent=visit.url;
      const host=document.createElement('small'); host.textContent=visit.host;
      const time=document.createElement('small'); time.textContent=new Date(visit.visited_at).toLocaleString();
      details.append(link,host,time); li.append(details); historyList.append(li);
    }
  };
  async function loadHistory() {
    const key=historyKeyInput.value.trim();
    if (!key) { setStatus('#history-status','Paste your dashboard sync key to unlock history.'); return; }
    setStatus('#history-status','Loading history…');
    try {
      const response=await fetch(`${API}/v1/history`,{headers:{Authorization:`Bearer ${key}`}});
      const data=await response.json();
      if (!response.ok) throw new Error(data.detail || `Request failed (${response.status})`);
      localStorage.setItem('beyond_https_history_key',key); visits=data.visits; renderVisits(); setStatus('#history-status',`Showing ${visits.length} recent visit${visits.length===1?'':'s'}.`,'ok');
    } catch(error) { visits=[];renderVisits();setStatus('#history-status',error.message || 'Could not load history. Check the key and database setup.','error'); }
  }
  $('#unlock-btn').addEventListener('click',loadHistory);
  $('#refresh-btn').addEventListener('click',loadHistory);
  $('#history-key').addEventListener('keydown',(event)=>{if(event.key==='Enter')loadHistory();});
  $('#clear-btn').addEventListener('click',async()=>{
    if (!historyKeyInput.value.trim() || !confirm('Delete all synced visit history for this key?')) return;
    setStatus('#history-status','Deleting history…');
    try { const response=await fetch(`${API}/v1/history`,{method:'DELETE',headers:authHeaders()});const data=await response.json();if(!response.ok)throw new Error(data.detail||'Delete failed');visits=[];renderVisits();setStatus('#history-status',`Deleted ${data.deleted} visits.`,'ok'); }
    catch(error){setStatus('#history-status',error.message||'Could not delete history.','error');}
  });
  $('#analyze-form').addEventListener('submit',async(event)=>{
    event.preventDefault();const input=$('#url-input').value.trim();const url=/^https?:\/\//i.test(input)?input:`https://${input}`;
    const payload={url};document.querySelectorAll('input[name="provider"]').forEach((box)=>payload[box.value]=box.checked);
    $('#analyze-btn').disabled=true;$('#analysis-result').replaceChildren();setStatus('#analysis-status','Checking URL…');
    try {
      const response=await fetch(`${API}/v1/analyze-link`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});const data=await response.json();if(!response.ok)throw new Error(data.detail?.[0]?.msg||data.detail||`Request failed (${response.status})`);
      const result=document.createElement('div');result.className='result';const verdict=document.createElement('span');verdict.className=`verdict ${data.verdict}`;verdict.textContent=data.verdict.toUpperCase();const score=document.createElement('p');score.className='score';score.textContent=`${data.risk_score}/100 · ${data.confidence} confidence`;result.append(verdict,score);
      const recommendation=document.createElement('p');recommendation.textContent=data.recommendation;result.append(recommendation);
      if(data.signals?.length){const ul=document.createElement('ul');for(const signal of data.signals){const li=document.createElement('li');li.textContent=`${signal.summary} (+${signal.points})`;ul.append(li);}result.append(ul);}
      const sources=document.createElement('div');sources.className='sources';for(const source of data.sources||[]){const p=document.createElement('p');p.className='source';p.textContent=`${source.name}: ${source.status}${source.detail?` — ${source.detail}`:''}`;sources.append(p);}result.append(sources);
      if(data.ai_explanation){const ai=document.createElement('p');ai.textContent=`AI explanation: ${data.ai_explanation}`;result.append(ai);}
      $('#analysis-result').append(result);setStatus('#analysis-status','Assessment complete.','ok');
    } catch(error){setStatus('#analysis-status',error.message||'Could not reach the analysis service.','error');}
    finally{$('#analyze-btn').disabled=false;}
  });
  fetch(`${API}/v1/config`).then((response)=>response.json()).then((config)=>{
    if(!config.history_storage_configured){$('#storage-footer').textContent='History requires a Postgres integration and the visit_history SQL migration. Link checks can still run.';setStatus('#history-status','History storage is not configured yet. Add Postgres in Vercel and apply backend/migrations/001_visit_history.sql.');}
  }).catch(()=>{});
  if(savedKey)loadHistory();
})();
</script></body></html>'''
