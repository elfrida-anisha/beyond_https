import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';

interface MonitorStatus {
  monitoring: boolean;
  hasSiteAccess: boolean;
}

interface TabSummary {
  requestCount: number;
  domains: Record<string, number>;
}

function Popup() {
  const [status, setStatus] = useState<MonitorStatus>({ monitoring: false, hasSiteAccess: false });
  const [summary, setSummary] = useState<TabSummary>({ requestCount: 0, domains: {} });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function refresh() {
    const current = await chrome.runtime.sendMessage({ type: 'GET_MONITOR_STATUS' }) as MonitorStatus;
    setStatus(current);
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id !== undefined) {
      const currentSummary = await chrome.runtime.sendMessage({ type: 'GET_TAB_SUMMARY', tabId: tab.id }) as TabSummary;
      setSummary(currentSummary);
    }
  }

  useEffect(() => { void refresh(); }, []);

  async function toggleMonitoring() {
    setBusy(true);
    setError('');
    try {
      if (!status.hasSiteAccess) {
        const granted = await chrome.permissions.request({
          permissions: ['webRequest'],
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

  const domains = Object.entries(summary.domains).sort((a, b) => b[1] - a[1]).slice(0, 6);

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
        {busy ? 'Updating…' : status.monitoring ? 'Pause monitoring' : 'Enable all-site monitoring'}
      </button>
      <p className="privacy-note">Collects request destinations only. Does not read request bodies or message content.</p>
      {error && <p className="error" role="alert">{error}</p>}

      <section className="activity">
        <div className="section-title"><h2>Current tab</h2><span>{summary.requestCount} requests</span></div>
        {domains.length === 0 ? (
          <p className="empty">Request activity will appear while monitoring is on.</p>
        ) : (
          <ul>{domains.map(([domain, count]) => <li key={domain}><span>{domain}</span><b>{count}</b></li>)}</ul>
        )}
      </section>

      <footer>Metadata is kept temporarily in this browser session.</footer>
    </main>
  );
}

createRoot(document.getElementById('root')!).render(<Popup />);
