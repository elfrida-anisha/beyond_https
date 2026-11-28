import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import type { BrowserSessionAnalysisResponse } from '../../src/shared/contracts';
import './style.css';

interface MonitorStatus {
  monitoring: boolean;
  hasSiteAccess: boolean;
}

interface TabSummary {
  requestCount: number;
  domains: Record<string, { request_count: number; resource_types: string[] }>;
  crossHostPostCount: number;
  redirects: Array<{ from_host: string; to_host: string }>;
}

function renderBoldSegments(text: string): React.ReactNode[] {
  return text.split(/(\*\*[^*]+\*\*)/g).map((part, idx) =>
    part.startsWith('**') && part.endsWith('**')
      ? <strong key={idx}>{part.slice(2, -2)}</strong>
      : <React.Fragment key={idx}>{part}</React.Fragment>,
  );
}

function assessmentLabel(analysis: BrowserSessionAnalysisResponse): string {
  if (analysis.verdict === 'high') return 'HIGH RISK DETECTED';
  if (analysis.risk_score >= 35) return 'ELEVATED RISK · REVIEW';
  const isCanonicalDomain = analysis.signals.some((signal) => signal.code === 'verified_canonical_domain');
  if (analysis.verdict === 'low' && isCanonicalDomain) return 'RECOGNIZED DOMAIN · LOW RISK';
  return analysis.verdict.toUpperCase();
}

function assessmentTone(analysis: BrowserSessionAnalysisResponse): string {
  return analysis.verdict === 'high' || analysis.risk_score >= 35
    ? 'high'
    : analysis.verdict;
}

function Popup() {
  const [status, setStatus] = useState<MonitorStatus>({ monitoring: false, hasSiteAccess: false });
  const [summary, setSummary] = useState<TabSummary>({ requestCount: 0, domains: {}, crossHostPostCount: 0, redirects: [] });
  const [analysis, setAnalysis] = useState<BrowserSessionAnalysisResponse | null>(null);
  const [includeUrlscan, setIncludeUrlscan] = useState(true);
  const [includeGoogleSafeBrowsing, setIncludeGoogleSafeBrowsing] = useState(true);
  const [includeDomainAge, setIncludeDomainAge] = useState(true);
  const [includeUrlvet, setIncludeUrlvet] = useState(true);
  const [includeGroqExplanation, setIncludeGroqExplanation] = useState(true);
  const [busy, setBusy] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState('');
  const [dashboardSyncEnabled, setDashboardSyncEnabled] = useState(false);
  const [historySyncKey, setHistorySyncKey] = useState('');
  const [syncBusy, setSyncBusy] = useState(false);

  async function refresh() {
    const current = await chrome.runtime.sendMessage({ type: 'GET_MONITOR_STATUS' }) as MonitorStatus;
    setStatus(current);
    const stored = await chrome.storage.local.get({
      dashboardSyncEnabled: false,
      historySyncKey: '',
      includeUrlscan: true,
      includeGoogleSafeBrowsing: true,
      includeDomainAge: true,
      includeUrlvet: true,
      includeGroqExplanation: true,
    });
    setDashboardSyncEnabled(stored.dashboardSyncEnabled === true);
    setHistorySyncKey(typeof stored.historySyncKey === 'string' ? stored.historySyncKey : '');
    setIncludeUrlscan(stored.includeUrlscan === true);
    setIncludeGoogleSafeBrowsing(stored.includeGoogleSafeBrowsing === true);
    setIncludeDomainAge(stored.includeDomainAge === true);
    setIncludeUrlvet(stored.includeUrlvet === true);
    setIncludeGroqExplanation(stored.includeGroqExplanation === true);
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id !== undefined) {
      const currentSummary = await chrome.runtime.sendMessage({ type: 'GET_TAB_SUMMARY', tabId: tab.id }) as TabSummary;
      setSummary(currentSummary);
      const cachedAnalysis = await chrome.runtime.sendMessage({ type: 'GET_TAB_ANALYSIS', tabId: tab.id }) as BrowserSessionAnalysisResponse | null;
      if (cachedAnalysis) {
        setAnalysis(cachedAnalysis);
      }
    }
  }

  useEffect(() => { void refresh(); }, []);

  function createSyncKey(): string {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    let binary = '';
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return `beyond_${btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')}`;
  }

  async function toggleDashboardSync() {
    setSyncBusy(true);
    setError('');
    try {
      if (dashboardSyncEnabled) {
        await chrome.storage.local.set({ dashboardSyncEnabled: false });
      } else {
        const granted = await chrome.permissions.request({
          permissions: ['webRequest'],
          origins: ['http://*/*', 'https://*/*'],
        });
        if (!granted) {
          setError('Site access was not granted, so visit syncing remains off.');
          return;
        }
        const key = historySyncKey || createSyncKey();
        await chrome.storage.local.set({ dashboardSyncEnabled: true, historySyncKey: key });
      }
      await refresh();
    } catch {
      setError('Could not update dashboard history sync. Check the extension permissions and retry.');
    } finally {
      setSyncBusy(false);
    }
  }

  async function copyHistoryKey() {
    if (!historySyncKey) return;
    try {
      await navigator.clipboard.writeText(historySyncKey);
      setError('Dashboard sync key copied. Paste it into the dashboard to unlock this browser history.');
    } catch {
      setError('Could not copy the sync key.');
    }
  }

  async function toggleMonitoring() {
    setBusy(true);
    setError('');
    try {
      if (!status.hasSiteAccess) {
        const granted = await chrome.permissions.request({
          permissions: ['webRequest', 'scripting'],
          origins: ['http://*/*', 'https://*/*'],
        });
        if (!granted) {
          setError('Site access was not granted, so monitoring remains off.');
          return;
        }
      }

      const next = !status.monitoring;
      await chrome.storage.local.set({ monitoringEnabled: next });
      await refresh();
    } catch {
      setError('Could not update monitoring. Check the extension permissions and try again.');
    } finally {
      setBusy(false);
    }
  }

  const domains = Object.entries(summary.domains).sort((a, b) => b[1].request_count - a[1].request_count).slice(0, 6);

  async function analyzeCurrentTab() {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id === undefined) return;
    setAnalyzing(true);
    setError('');
    setAnalysis(null);
    try {
      const result = await chrome.runtime.sendMessage({
        type: 'ANALYZE_TAB',
        tabId: tab.id,
        includeUrlscan,
        includeGoogleSafeBrowsing,
        includeDomainAge,
        includeUrlvet,
        includeGroqExplanation,
      }) as BrowserSessionAnalysisResponse | { error: string };
      if ('error' in result) setError(result.error);
      else setAnalysis(result);
    } catch {
      setError('Could not reach the configured analysis API. Check its URL and retry.');
    } finally {
      setAnalyzing(false);
    }
  }

  async function analyzeExactLink() {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id === undefined) return;
    setAnalyzing(true);
    setError('');
    setAnalysis(null);
    try {
      const result = await chrome.runtime.sendMessage({
        type: 'ANALYZE_LINK',
        tabId: tab.id,
        includeUrlscan,
        includeGoogleSafeBrowsing,
        includeDomainAge,
        includeUrlvet,
        includeGroqExplanation,
      }) as BrowserSessionAnalysisResponse | { error: string };
      if ('error' in result) setError(result.error);
      else setAnalysis(result);
    } catch {
      setError('Could not reach the configured analysis API. Check its URL and retry.');
    } finally {
      setAnalyzing(false);
    }
  }

  return (
    <main>
      <header>
        <div className="brand-mark">B</div>
        <div><p className="eyebrow">BEYOND HTTPS</p><h1>Browser protection</h1></div>
      </header>

      <section className="status-card">
        <div className={`status-dot ${status.monitoring ? 'on' : ''}`} />
        <div className="status-copy">
          <strong>{status.monitoring ? 'Monitoring is on' : 'Monitoring is off'}</strong>
          <span>{status.hasSiteAccess ? 'Watching permitted browser request metadata' : 'Site access is needed to monitor requests'}</span>
        </div>
      </section>

      <button className="primary" onClick={() => void toggleMonitoring()} disabled={busy}>
        {busy ? 'Updating...' : status.monitoring ? 'Pause monitoring' : 'Enable all-site monitoring'}
      </button>
      <p className="privacy-note">Collects request destinations only. Does not read request bodies or message content.</p>
      {error && <p className="error" role="alert">{error}</p>}

      <section className="dashboard-sync">
        <div className="section-title"><h2>Dashboard history</h2><span>{dashboardSyncEnabled ? 'Sync on' : 'Sync off'}</span></div>
        <p className="privacy-note">Sync completed page visits to your private dashboard. Query values and fragments are removed before storage.</p>
        <button className="secondary" onClick={() => void toggleDashboardSync()} disabled={syncBusy}>
          {syncBusy ? 'Updating...' : dashboardSyncEnabled ? 'Turn off visit sync' : 'Sync visits to dashboard'}
        </button>
        {historySyncKey && <div className="sync-actions">
          <button className="secondary" onClick={() => void copyHistoryKey()}>Copy dashboard sync key</button>
          <button className="secondary" onClick={() => void chrome.tabs.create({ url: 'https://beyond-https.vercel.app/' })}>Open dashboard</button>
        </div>}
      </section>

      <section className="activity">
        <div className="section-title"><h2>Current tab</h2><span>{summary.requestCount} requests</span></div>
        {domains.length === 0 ? (
          <p className="empty">Request activity will appear while monitoring is on.</p>
        ) : (
          <ul>{domains.map(([domain, info]) => <li key={domain}><span>{domain}</span><b>{info.request_count}</b></li>)}</ul>
        )}
        <button className="secondary" onClick={() => void analyzeExactLink()} disabled={analyzing}>
          {analyzing ? 'Checking link...' : 'Check this exact link'}
        </button>
        {status.monitoring && <button className="secondary" onClick={() => void analyzeCurrentTab()} disabled={analyzing || summary.requestCount === 0}>
          {analyzing ? 'Analyzing request pattern...' : 'Analyze observed requests and forms'}
        </button>}
        <label className="external-check">
          <input type="checkbox" checked={includeUrlscan} onChange={(event) => { const v = event.target.checked; setIncludeUrlscan(v); void chrome.storage.local.set({ includeUrlscan: v }); }} />
          <span>Also check recent urlscan.io reports</span>
        </label>
        <label className="external-check">
          <input type="checkbox" checked={includeGoogleSafeBrowsing} onChange={(event) => { const v = event.target.checked; setIncludeGoogleSafeBrowsing(v); void chrome.storage.local.set({ includeGoogleSafeBrowsing: v }); }} />
          <span>Check Google Safe Browsing</span>
        </label>
        <label className="external-check">
          <input type="checkbox" checked={includeDomainAge} onChange={(event) => { const v = event.target.checked; setIncludeDomainAge(v); void chrome.storage.local.set({ includeDomainAge: v }); }} />
          <span>Check domain registration age (RDAP)</span>
        </label>
        <label className="external-check">
          <input type="checkbox" checked={includeUrlvet} onChange={(event) => { const v = event.target.checked; setIncludeUrlvet(v); void chrome.storage.local.set({ includeUrlvet: v }); }} />
          <span>Analyze with my self-hosted url.vet</span>
        </label>
        <label className="external-check">
          <input type="checkbox" checked={includeGroqExplanation} onChange={(event) => { const v = event.target.checked; setIncludeGroqExplanation(v); void chrome.storage.local.set({ includeGroqExplanation: v }); }} />
          <span>Explain the evidence with Groq AI</span>
        </label>
        {(includeUrlscan || includeGoogleSafeBrowsing || includeDomainAge || includeUrlvet || includeGroqExplanation) && <p className="privacy-note external-note">Checking the exact link sends its full URL, including path and query, to this backend. Google and url.vet receive the full URL when selected; url.vet may fetch the page during its live scan. urlscan and RDAP receive the hostname. Groq receives the hostname and findings only. These checks are optional.</p>}
      </section>

      {analysis && <section className={`result result-${assessmentTone(analysis)}`}>
        <div className="section-title"><h2>Assessment</h2><span className={assessmentTone(analysis) === 'high' ? 'risk-red' : ''}>{assessmentLabel(analysis)}</span></div>
        <p className="score">Risk score {analysis.risk_score}/100 - {analysis.confidence} confidence</p>
        {analysis.signals.length > 0 ? <ul className="signals">{analysis.signals.map((signal) => <li key={signal.code}><span>{signal.summary}</span><b>{signal.points > 0 ? `+${signal.points}` : signal.points}</b></li>)}</ul> : <p className="empty">No rule matched this request pattern. That is not a guarantee that the page is safe.</p>}
        <div className="sources-list">
          {analysis.sources.map((source) => (
            <p className="source" key={source.name}>
              <span>{source.name}: </span>
              <span className="source-status">{source.status}</span>
              {source.detail ? ` — ${source.detail}` : ''}
            </p>
          ))}
        </div>
        {analysis.ai_explanation && <div className="ai-box"><strong>AI explanation:</strong> {renderBoldSegments(analysis.ai_explanation)}</div>}
        <p className="recommendation">{analysis.recommendation}</p>
        {analysis.verdict === 'high' && (
          <button
            className="secondary"
            style={{ marginTop: '10px', background: '#451a1a', color: '#fca5a5', borderColor: '#7f1d1d' }}
            onClick={async () => {
              const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
              const targetUrl = tab?.url || '';
              const signalSummaries = analysis.signals.map((s) => s.summary);
              const warningUrl = chrome.runtime.getURL(
                `warning.html?url=${encodeURIComponent(targetUrl)}&score=${analysis.risk_score}&signals=${encodeURIComponent(JSON.stringify(signalSummaries))}`
              );
              await chrome.tabs.create({ url: warningUrl });
            }}
          >
            Open Full Warning Interstitial
          </button>
        )}
      </section>}

      <footer>Metadata is kept temporarily in this browser session.</footer>
    </main>
  );
}

createRoot(document.getElementById('root')!).render(<Popup />);
