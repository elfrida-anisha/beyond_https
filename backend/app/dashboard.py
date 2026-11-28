DASHBOARD_HTML = r'''<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#08090d">
  <title>Beyond HTTPS // Threat Intelligence Console</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #08090d;
      --panel: #0e121a;
      --panel-hover: #131824;
      --panel-border: rgba(255, 255, 255, 0.08);
      --panel-border-bright: rgba(255, 255, 255, 0.18);
      --ink: #f8fafc;
      --ink-muted: #8b9bb4;
      --ink-dim: #4b5568;
      --accent: #00ffb2;
      --accent-glow: rgba(0, 255, 178, 0.15);
      --cyan: #38bdf8;
      --amber: #fbbf24;
      --red: #f43f5e;
      --mono: ui-monospace, "JetBrains Mono", "SF Mono", Menlo, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Inter", system-ui, sans-serif;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }

    body {
      background-color: var(--bg);
      background-image: 
        radial-gradient(circle at 50% 0%, rgba(0, 255, 178, 0.07) 0%, transparent 45%),
        radial-gradient(circle at 85% 15%, rgba(56, 189, 248, 0.05) 0%, transparent 35%),
        linear-gradient(rgba(255, 255, 255, 0.02) 1px, transparent 1px),
        linear-gradient(90deg, rgba(255, 255, 255, 0.02) 1px, transparent 1px);
      background-size: 100% 100%, 100% 100%, 32px 32px, 32px 32px;
      color: var(--ink);
      font-family: var(--sans);
      font-size: 14px;
      line-height: 1.5;
      min-height: 100vh;
      -webkit-font-smoothing: antialiased;
    }

    main {
      width: min(1080px, calc(100% - 40px));
      margin: 40px auto 80px;
    }

    /* Terminal Nav / Top Bar */
    .top-nav {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      margin-bottom: 32px;
      padding-bottom: 20px;
      border-bottom: 1px solid var(--panel-border);
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 14px;
    }

    .brand-mark {
      width: 40px;
      height: 40px;
      border-radius: 10px;
      background: linear-gradient(135deg, #00ffb2, #38bdf8);
      color: #04100d;
      font-weight: 900;
      font-family: var(--mono);
      font-size: 20px;
      display: grid;
      place-items: center;
      box-shadow: 0 0 24px rgba(0, 255, 178, 0.25);
    }

    .brand-text h1 {
      font-size: 20px;
      font-weight: 700;
      letter-spacing: -0.02em;
      background: linear-gradient(135deg, #f8fafc 40%, #94a3b8 100%);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
    }

    .brand-tag {
      font-family: var(--mono);
      font-size: 11px;
      color: var(--accent);
      letter-spacing: 0.05em;
    }

    .status-pill {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 6px 12px;
      border-radius: 99px;
      background: rgba(0, 255, 178, 0.06);
      border: 1px solid rgba(0, 255, 178, 0.2);
      font-family: var(--mono);
      font-size: 11px;
      color: var(--accent);
    }

    .pulse-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--accent);
      box-shadow: 0 0 8px var(--accent);
      animation: pulse 2s infinite;
    }

    @keyframes pulse {
      0%, 100% { opacity: 1; transform: scale(1); }
      50% { opacity: 0.4; transform: scale(0.85); }
    }

    /* Grid Layout */
    .grid {
      display: grid;
      grid-template-columns: 1.15fr 0.85fr;
      gap: 20px;
    }

    .card {
      background: var(--panel);
      border: 1px solid var(--panel-border);
      border-radius: 14px;
      padding: 24px;
      position: relative;
      overflow: hidden;
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.4);
      transition: border-color 0.2s;
    }

    .card::before {
      content: "";
      position: absolute;
      top: 0; left: 0; right: 0;
      height: 1px;
      background: linear-gradient(90deg, transparent, rgba(255, 255, 255, 0.1), transparent);
    }

    .card:hover {
      border-color: var(--panel-border-bright);
    }

    .wide {
      grid-column: 1 / -1;
    }

    .card-head {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      margin-bottom: 20px;
    }

    .card-head h2 {
      font-size: 16px;
      font-weight: 600;
      color: #f1f5f9;
      letter-spacing: -0.01em;
    }

    .card-head p {
      font-size: 12px;
      color: var(--ink-muted);
      margin-top: 3px;
    }

    .tag {
      font-family: var(--mono);
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      padding: 4px 8px;
      border-radius: 6px;
      background: rgba(56, 189, 248, 0.1);
      color: var(--cyan);
      border: 1px solid rgba(56, 189, 248, 0.2);
    }

    /* Form & Input Controls */
    label {
      display: block;
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--ink-muted);
      margin-bottom: 8px;
    }

    .cmd-row {
      display: flex;
      gap: 10px;
      align-items: stretch;
      background: #06070a;
      border: 1px solid var(--panel-border);
      border-radius: 10px;
      padding: 4px 6px;
      transition: border-color 0.2s, box-shadow 0.2s;
    }

    .cmd-row:focus-within {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px var(--accent-glow);
    }

    .cmd-prompt {
      font-family: var(--mono);
      color: var(--accent);
      padding: 8px 6px 8px 10px;
      display: flex;
      align-items: center;
      font-size: 13px;
      user-select: none;
    }

    input[type=text], input[type=url], input[type=password] {
      flex: 1;
      border: none;
      background: transparent;
      color: #f8fafc;
      font-family: var(--mono);
      font-size: 13px;
      padding: 8px 4px;
      outline: none;
    }

    input::placeholder {
      color: var(--ink-dim);
    }

    .btn {
      font-family: var(--mono);
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.04em;
      border: none;
      border-radius: 8px;
      padding: 8px 18px;
      background: var(--accent);
      color: #04100d;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      transition: all 0.2s;
      white-space: nowrap;
    }

    .btn:hover:not(:disabled) {
      filter: brightness(1.1);
      box-shadow: 0 0 16px var(--accent-glow);
    }

    .btn:disabled {
      opacity: 0.5;
      cursor: wait;
    }

    .btn.ghost {
      background: #141925;
      color: #e2e8f0;
      border: 1px solid var(--panel-border);
    }

    .btn.ghost:hover {
      background: #1a2233;
      border-color: var(--panel-border-bright);
    }

    .btn.danger {
      background: rgba(244, 63, 94, 0.12);
      color: #fda4af;
      border: 1px solid rgba(244, 63, 94, 0.3);
    }

    .btn.danger:hover {
      background: rgba(244, 63, 94, 0.22);
    }

    /* Checkbox Badges */
    .checks {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin: 14px 0;
    }

    .check {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: #06080e;
      border: 1px solid var(--panel-border);
      padding: 6px 10px;
      border-radius: 8px;
      font-family: var(--mono);
      font-size: 11px;
      color: var(--ink-muted);
      cursor: pointer;
      transition: all 0.15s;
      user-select: none;
    }

    .check:hover {
      border-color: var(--panel-border-bright);
      color: #cbd5e1;
    }

    .check input {
      accent-color: var(--accent);
      cursor: pointer;
    }

    .notice {
      margin-top: 14px;
      padding: 10px 14px;
      background: rgba(14, 18, 26, 0.7);
      border-left: 2px solid var(--cyan);
      border-radius: 0 8px 8px 0;
      font-size: 11px;
      color: var(--ink-muted);
      line-height: 1.5;
    }

    .status {
      font-family: var(--mono);
      font-size: 12px;
      margin-top: 14px;
      min-height: 18px;
      color: var(--ink-muted);
    }

    .status.ok { color: var(--accent); }
    .status.error { color: var(--red); }

    /* Assessment Terminal Display */
    .result {
      margin-top: 18px;
      background: #06080e;
      border: 1px solid var(--panel-border);
      border-radius: 12px;
      padding: 18px;
    }

    .result-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 12px;
      flex-wrap: wrap;
      gap: 8px;
    }

    .verdict {
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 800;
      letter-spacing: 0.08em;
      padding: 4px 10px;
      border-radius: 6px;
      text-transform: uppercase;
    }

    .verdict.low { background: rgba(0, 255, 178, 0.12); color: #00ffb2; border: 1px solid rgba(0, 255, 178, 0.3); }
    .verdict.caution { background: rgba(251, 191, 36, 0.12); color: #fbbf24; border: 1px solid rgba(251, 191, 36, 0.3); }
    .verdict.high { background: rgba(244, 63, 94, 0.15); color: #f43f5e; border: 1px solid rgba(244, 63, 94, 0.35); }
    .verdict.unknown { background: rgba(148, 163, 184, 0.1); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, 0.2); }

    .score-meter {
      display: flex;
      align-items: center;
      gap: 12px;
      margin: 12px 0;
    }

    .meter-bar {
      flex: 1;
      height: 6px;
      background: #141925;
      border-radius: 99px;
      overflow: hidden;
    }

    .meter-fill {
      height: 100%;
      border-radius: 99px;
      transition: width 0.4s ease;
    }

    .meter-fill.low { background: #00ffb2; }
    .meter-fill.caution { background: #fbbf24; }
    .meter-fill.high { background: #f43f5e; }
    .meter-fill.unknown { background: #64748b; }

    .score-text {
      font-family: var(--mono);
      font-size: 13px;
      font-weight: 700;
      color: #f8fafc;
    }

    .recommendation-box {
      font-size: 13px;
      color: #cbd5e1;
      background: #0b0e16;
      border: 1px solid var(--panel-border);
      padding: 10px 14px;
      border-radius: 8px;
      margin: 12px 0;
    }

    .signals-list {
      list-style: none;
      margin: 12px 0;
      display: grid;
      gap: 6px;
    }

    .signals-list li {
      font-family: var(--mono);
      font-size: 12px;
      color: #94a3b8;
      background: rgba(255, 255, 255, 0.02);
      border: 1px solid rgba(255, 255, 255, 0.05);
      padding: 8px 12px;
      border-radius: 6px;
      display: flex;
      justify-content: space-between;
      gap: 10px;
    }

    .signals-list li b {
      color: var(--amber);
    }

    .sources-row {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-top: 14px;
      padding-top: 12px;
      border-top: 1px solid var(--panel-border);
    }

    .source-chip {
      font-family: var(--mono);
      font-size: 11px;
      padding: 3px 8px;
      background: #101420;
      border: 1px solid var(--panel-border);
      border-radius: 5px;
      color: #94a3b8;
    }

    .ai-explainer {
      margin-top: 12px;
      padding: 10px 12px;
      background: rgba(56, 189, 248, 0.05);
      border: 1px solid rgba(56, 189, 248, 0.15);
      border-radius: 8px;
      font-size: 12px;
      color: #bae6fd;
      line-height: 1.5;
    }

    /* History Log Table */
    .history-tools {
      display: flex;
      gap: 8px;
    }

    .history-list {
      list-style: none;
      margin-top: 16px;
      max-height: 480px;
      overflow-y: auto;
      border: 1px solid var(--panel-border);
      border-radius: 10px;
      background: #06080e;
    }

    .visit {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      padding: 12px 16px;
      border-bottom: 1px solid rgba(255, 255, 255, 0.04);
      transition: background 0.15s;
    }

    .visit:last-child {
      border-bottom: none;
    }

    .visit:hover {
      background: rgba(255, 255, 255, 0.02);
    }

    .visit-left {
      min-width: 0;
      flex: 1;
    }

    .visit-url {
      font-family: var(--mono);
      font-size: 13px;
      color: #38bdf8;
      text-decoration: none;
      display: block;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .visit-url:hover {
      text-decoration: underline;
      color: var(--accent);
    }

    .visit-meta {
      display: flex;
      gap: 12px;
      font-family: var(--mono);
      font-size: 11px;
      color: var(--ink-dim);
      margin-top: 3px;
    }

    .empty-state {
      padding: 40px 20px;
      text-align: center;
      font-family: var(--mono);
      font-size: 12px;
      color: var(--ink-dim);
      border: 1px dashed var(--panel-border);
      border-radius: 10px;
      margin-top: 16px;
    }

    footer {
      margin-top: 32px;
      text-align: center;
      font-family: var(--mono);
      font-size: 11px;
      color: var(--ink-dim);
      letter-spacing: 0.02em;
    }

    @media (max-width: 820px) {
      .grid { grid-template-columns: 1fr; }
      .wide { grid-column: auto; }
      .top-nav { flex-direction: column; align-items: flex-start; }
    }
  </style>
</head>
<body>
  <main>
    <header class="top-nav">
      <div class="brand">
        <div class="brand-mark">&gt;_</div>
        <div class="brand-text">
          <p class="brand-tag">BEYOND_HTTPS // CORE_ENGINE</p>
          <h1>Threat Intelligence Console</h1>
        </div>
      </div>
      <div class="status-pill">
        <span class="pulse-dot"></span>
        <span>SYSTEM_ACTIVE</span>
      </div>
    </header>

    <div class="grid">
      <!-- Section: Link Inspector -->
      <section class="card">
        <div class="card-head">
          <div>
            <h2>Link Inspector</h2>
            <p>On-demand deterministic threat evaluation.</p>
          </div>
          <span class="tag">REALTIME</span>
        </div>

        <form id="analyze-form">
          <label for="url-input">Target URL</label>
          <div class="cmd-row">
            <span class="cmd-prompt">&gt;</span>
            <input id="url-input" type="url" placeholder="https://example.com/login" required maxlength="2048">
            <button class="btn" id="analyze-btn">Analyze Link</button>
          </div>

          <div class="checks">
            <label class="check"><input type="checkbox" name="provider" value="include_urlscan">urlscan.io</label>
            <label class="check"><input type="checkbox" name="provider" value="include_google_safe_browsing">Safe Browsing v5</label>
            <label class="check"><input type="checkbox" name="provider" value="include_domain_age" checked>Domain Age (RDAP)</label>
            <label class="check"><input type="checkbox" name="provider" value="include_urlvet">url.vet Scanner</label>
            <label class="check"><input type="checkbox" name="provider" value="include_groq_explanation">Groq AI Explainer</label>
          </div>
        </form>

        <p class="notice">Queries are executed against deterministic rules. Selected intelligence providers receive bounded hostnames or URLs according to individual privacy disclosures.</p>
        <p class="status" id="analysis-status" role="status"></p>
        <div id="analysis-result"></div>
      </section>

      <!-- Section: Private History Unlock -->
      <section class="card">
        <div class="card-head">
          <div>
            <h2>Private Device Vault</h2>
            <p>Access encrypted visit history synced from your browser.</p>
          </div>
          <span class="tag">KEY_AUTH</span>
        </div>

        <label for="history-key">Device Sync Key</label>
        <div class="cmd-row">
          <span class="cmd-prompt">#</span>
          <input id="history-key" type="password" autocomplete="off" placeholder="beyond_...">
          <button id="unlock-btn" class="btn">Unlock Vault</button>
        </div>

        <p class="notice">Copy the sync key from the Beyond HTTPS extension popup. Visited links strip private query parameters and tokens before retention; records expire automatically in 90 days.</p>
        <p class="status" id="history-status" role="status"></p>
      </section>

      <!-- Section: Synchronized Visits Log -->
      <section class="card wide">
        <div class="card-head">
          <div>
            <h2>Browser Telemetry &amp; Logged Visits</h2>
            <p>Up to 300 recent domain encounters synced with this key.</p>
          </div>
          <div class="history-tools">
            <button id="refresh-btn" class="btn ghost">↻ Refresh</button>
            <button id="clear-btn" class="btn danger">Purge Vault</button>
          </div>
        </div>

        <div id="history-empty" class="empty-state">
          Vault locked. Enter device sync key above to inspect synced browser history.
        </div>
        <ul class="history-list" id="history-list" hidden></ul>
      </section>
    </div>

    <footer>
      <p id="storage-footer">Beyond HTTPS // Zero-Knowledge Browser Protection &bull; Transport security is not intent verification.</p>
    </footer>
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

    const setStatus = (selector, text, kind='') => {
      const node = $(selector);
      node.textContent = text;
      node.className = `status ${kind}`;
    };

    const authHeaders = () => ({ Authorization: `Bearer ${historyKeyInput.value.trim()}` });

    const renderVisits = () => {
      historyList.replaceChildren();
      if (!visits.length) {
        historyList.hidden = true;
        historyEmpty.hidden = false;
        historyEmpty.textContent = 'No synced visits found. Telemetry records will populate once enabled in your extension.';
        return;
      }
      historyEmpty.hidden = true;
      historyList.hidden = false;
      for (const visit of visits) {
        const li = document.createElement('li');
        li.className = 'visit';
        const left = document.createElement('div');
        left.className = 'visit-left';
        const link = document.createElement('a');
        link.className = 'visit-url';
        link.href = visit.url;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.textContent = visit.url;

        const meta = document.createElement('div');
        meta.className = 'visit-meta';
        const host = document.createElement('span');
        host.textContent = `host: ${visit.host}`;
        const time = document.createElement('span');
        time.textContent = `time: ${new Date(visit.visited_at).toLocaleString()}`;
        meta.append(host, time);

        left.append(link, meta);
        li.append(left);
        historyList.append(li);
      }
    };

    async function loadHistory() {
      const key = historyKeyInput.value.trim();
      if (!key) {
        setStatus('#history-status', 'Provide device sync key to unlock vault.');
        return;
      }
      setStatus('#history-status', 'Authenticating device key…');
      try {
        const response = await fetch(`${API}/v1/history`, { headers: { Authorization: `Bearer ${key}` } });
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || `Request failed (${response.status})`);
        localStorage.setItem('beyond_https_history_key', key);
        visits = data.visits;
        renderVisits();
        setStatus('#history-status', `Vault unlocked: ${visits.length} record${visits.length === 1 ? '' : 's'} available.`, 'ok');
      } catch (error) {
        visits = [];
        renderVisits();
        setStatus('#history-status', error.message || 'Authentication failed. Check sync key.', 'error');
      }
    }

    $('#unlock-btn').addEventListener('click', loadHistory);
    $('#refresh-btn').addEventListener('click', loadHistory);
    $('#history-key').addEventListener('keydown', (event) => { if (event.key === 'Enter') loadHistory(); });

    $('#clear-btn').addEventListener('click', async () => {
      if (!historyKeyInput.value.trim() || !confirm('Permanently purge all synced history records for this key?')) return;
      setStatus('#history-status', 'Purging records…');
      try {
        const response = await fetch(`${API}/v1/history`, { method: 'DELETE', headers: authHeaders() });
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || 'Purge request failed');
        visits = [];
        renderVisits();
        setStatus('#history-status', `Purged ${data.deleted} record${data.deleted === 1 ? '' : 's'}.`, 'ok');
      } catch (error) {
        setStatus('#history-status', error.message || 'Purge failed.', 'error');
      }
    });

    $('#analyze-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const input = $('#url-input').value.trim();
      const url = /^https?:\/\//i.test(input) ? input : `https://${input}`;
      const payload = { url };
      document.querySelectorAll('input[name="provider"]').forEach((box) => payload[box.value] = box.checked);

      $('#analyze-btn').disabled = true;
      $('#analysis-result').replaceChildren();
      setStatus('#analysis-status', 'Executing deterministic rule pipeline…');

      try {
        const response = await fetch(`${API}/v1/analyze-link`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail?.[0]?.msg || data.detail || `Request failed (${response.status})`);

        const result = document.createElement('div');
        result.className = 'result';

        const head = document.createElement('div');
        head.className = 'result-header';
        const verdict = document.createElement('span');
        verdict.className = `verdict ${data.verdict}`;
        verdict.textContent = `VERDICT: ${data.verdict.toUpperCase()}`;

        const scoreText = document.createElement('span');
        scoreText.className = 'score-text';
        scoreText.textContent = `RISK SCORE: ${data.risk_score} / 100`;
        head.append(verdict, scoreText);
        result.append(head);

        // Visual Meter Bar
        const meter = document.createElement('div');
        meter.className = 'score-meter';
        const bar = document.createElement('div');
        bar.className = 'meter-bar';
        const fill = document.createElement('div');
        fill.className = `meter-fill ${data.verdict}`;
        fill.style.width = `${Math.max(5, data.risk_score)}%`;
        bar.append(fill);
        meter.append(bar);
        result.append(meter);

        const rec = document.createElement('div');
        rec.className = 'recommendation-box';
        rec.textContent = `Recommendation: ${data.recommendation}`;
        result.append(rec);

        if (data.signals?.length) {
          const ul = document.createElement('ul');
          ul.className = 'signals-list';
          for (const signal of data.signals) {
            const li = document.createElement('li');
            const summarySpan = document.createElement('span');
            summarySpan.textContent = `[${signal.code}] ${signal.summary}`;
            const pts = document.createElement('b');
            pts.textContent = signal.points > 0 ? `+${signal.points} pts` : `${signal.points} pts`;
            li.append(summarySpan, pts);
            ul.append(li);
          }
          result.append(ul);
        }

        const sources = document.createElement('div');
        sources.className = 'sources-row';
        for (const source of data.sources || []) {
          const chip = document.createElement('span');
          chip.className = 'source-chip';
          chip.textContent = `${source.name}: ${source.status.toUpperCase()}`;
          sources.append(chip);
        }
        result.append(sources);

        if (data.ai_explanation) {
          const ai = document.createElement('div');
          ai.className = 'ai-explainer';
          ai.textContent = `AI Synthesis: ${data.ai_explanation}`;
          result.append(ai);
        }

        $('#analysis-result').append(result);
        setStatus('#analysis-status', 'Evaluation complete.', 'ok');
      } catch (error) {
        setStatus('#analysis-status', error.message || 'Execution error contacting API.', 'error');
      } finally {
        $('#analyze-btn').disabled = false;
      }
    });

    fetch(`${API}/v1/config`).then((res) => res.json()).then((config) => {
      if (!config.history_storage_configured) {
        $('#storage-footer').textContent = 'History storage unconfigured. Set POSTGRES_URL to persist browser telemetry.';
        setStatus('#history-status', 'PostgreSQL database not configured. Link analysis is active.');
      }
    }).catch(() => {});

    if (savedKey) loadHistory();
  })();
  </script>
</body>
</html>'''
