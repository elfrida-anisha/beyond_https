import React from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';

function WarningPage() {
  const params = new URLSearchParams(window.location.search);
  const targetUrl = params.get('url') || 'https://unknown-target.site';
  const score = params.get('score') || 'High';
  let signals: string[] = [];
  try {
    const rawSignals = params.get('signals');
    if (rawSignals) signals = JSON.parse(rawSignals) as string[];
  } catch {
    signals = ['Multiple severe deception or request patterns were detected.'];
  }

  function handleGoBack() {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.close();
    }
  }

  async function handleProceed() {
    try {
      await chrome.runtime.sendMessage({ type: 'ALLOW_BYPASS', url: targetUrl });
    } catch {
      // Ignore message transport failure
    }
    window.location.href = targetUrl;
  }

  return (
    <div className="warning-container">
      <div className="icon-badge">🛑</div>
      <h1>Warning: Potential Deceptive Site Ahead</h1>
      <p className="description">
        Beyond HTTPS flagged this site with elevated risk indicators. It may be attempting to impersonate a legitimate service, capture credentials, or execute deceptive request behaviors.
      </p>

      <div className="target-card">
        <div className="target-url">{targetUrl}</div>
        <span className="score-badge">Risk Score: {score}/100</span>

        {signals.length > 0 && (
          <>
            <div className="signals-title">Detected Threat Signals:</div>
            <ul className="signals-list">
              {signals.map((sig, idx) => (
                <li key={idx}>{sig}</li>
              ))}
            </ul>
          </>
        )}
      </div>

      <div className="action-row">
        <button className="btn-safety" onClick={handleGoBack}>
          Back to Safety (Recommended)
        </button>
        <button className="btn-proceed" onClick={handleProceed}>
          Proceed Anyway (Unsafe)
        </button>
      </div>
    </div>
  );
}

const rootEl = document.getElementById('root');
if (rootEl) {
  createRoot(rootEl).render(<WarningPage />);
}
