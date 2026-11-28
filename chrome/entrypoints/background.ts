import type { AnalyzeLinkRequest, BrowserSessionAnalysisRequest, BrowserSessionAnalysisResponse, PageFormMetadata } from '../src/shared/contracts';

const API_BASE_URL = (import.meta.env.WXT_API_BASE_URL || 'https://beyond-https.vercel.app').replace(/\/$/, '');

interface DomainSummary {
  request_count: number;
  resource_types: string[];
}

interface TabSummary {
  top_level_host?: string;
  mainFrameRequestId?: string;
  requestCount: number;
  domains: Record<string, DomainSummary>;
  crossHostPostCount: number;
  redirects: Array<{ from_host: string; to_host: string }>;
  tlsState?: 'secure' | 'insecure' | 'broken';
  tlsCertificateSha256?: string;
  page_forms?: PageFormMetadata | null;
  lastAnalysis?: BrowserSessionAnalysisResponse | null;
  lastUpdated: number;
}

const summaries = new Map<number, TabSummary>();
const bypassedHosts = new Set<string>();
const DISMISSED_TOAST_HOSTS_KEY = 'dismissedToastHosts';
let monitoring = false;
let tlsMonitoring = false;

interface TlsResponseDetails extends chrome.webRequest.WebResponseHeadersDetails {
  securityInfo?: {
    state?: 'secure' | 'insecure' | 'broken';
    certificates?: Array<{ fingerprint?: { sha256?: string } }>;
  };
}

function updateBadge(tabId: number, verdict: string, riskScore: number, canonicalDomain = false): void {
  if (tabId < 0) return;
  try {
    if (verdict === 'high' || riskScore >= 35) {
      void chrome.action.setBadgeText({ tabId, text: `${riskScore}` });
      void chrome.action.setBadgeBackgroundColor({ tabId, color: '#dc2626' });
    } else if (verdict === 'caution') {
      void chrome.action.setBadgeText({ tabId, text: `${riskScore}` });
      void chrome.action.setBadgeBackgroundColor({ tabId, color: '#ea580c' });
    } else if (verdict === 'low') {
      void chrome.action.setBadgeText({ tabId, text: canonicalDomain ? 'TOP' : 'OK' });
      void chrome.action.setBadgeBackgroundColor({ tabId, color: '#16a34a' });
    } else {
      void chrome.action.setBadgeText({ tabId, text: '?' });
      void chrome.action.setBadgeBackgroundColor({ tabId, color: '#6b7280' });
    }
  } catch {
    // Tab might have closed.
  }
}

function getHost(value: string | undefined): string | undefined {
  if (!value) return undefined;
  try {
    return new URL(value).hostname.toLowerCase();
  } catch {
    return undefined;
  }
}

function getOrCreateSummary(tabId: number): TabSummary {
  const existing = summaries.get(tabId);
  if (existing) return existing;
  const fresh: TabSummary = {
    requestCount: 0,
    domains: {},
    crossHostPostCount: 0,
    redirects: [],
    lastUpdated: Date.now(),
  };
  summaries.set(tabId, fresh);
  return fresh;
}

function collectRequest(details: chrome.webRequest.WebRequestDetails): void {
  if (details.tabId < 0) return;
  const hostname = getHost(details.url);
  if (!hostname) return;
  if (details.type === 'main_frame') {
    void chrome.action.setBadgeText({ tabId: details.tabId, text: '' }).catch(() => {});
    const current = summaries.get(details.tabId);
    if (!current || current.mainFrameRequestId !== details.requestId) {
      summaries.set(details.tabId, {
        requestCount: 0,
        domains: {},
        crossHostPostCount: 0,
        redirects: [],
        mainFrameRequestId: details.requestId,
        top_level_host: hostname,
        lastUpdated: Date.now(),
      });
    } else {
      current.top_level_host = hostname;
    }
  }
  const summary = getOrCreateSummary(details.tabId);
  if (details.type === 'main_frame') summary.top_level_host = hostname;
  summary.requestCount += 1;
  const domain = summary.domains[hostname] ?? { request_count: 0, resource_types: [] };
  domain.request_count += 1;
  if (!domain.resource_types.includes(details.type)) domain.resource_types.push(details.type);
  summary.domains[hostname] = domain;
  const initiatorHost = getHost(details.initiator);
  if (details.method === 'POST' && initiatorHost && initiatorHost !== hostname) {
    summary.crossHostPostCount += 1;
  }
  summary.lastUpdated = Date.now();
}

function collectRedirect(details: chrome.webRequest.WebRedirectionResponseDetails): void {
  if (details.tabId < 0) return;
  if (details.type !== 'main_frame') return;
  const fromHost = getHost(details.url);
  const toHost = getHost(details.redirectUrl);
  if (!fromHost || !toHost) return;
  const summary = getOrCreateSummary(details.tabId);
  if (summary.redirects.length < 20) summary.redirects.push({ from_host: fromHost, to_host: toHost });
  summary.lastUpdated = Date.now();
}

async function syncCompletedVisit(details: chrome.webRequest.WebRequestDetails): Promise<void> {
  if (details.tabId < 0 || details.type !== 'main_frame' || !/^https?:\/\//i.test(details.url)) return;
  const { dashboardSyncEnabled = false, historySyncKey = '' } = await chrome.storage.local.get([
    'dashboardSyncEnabled',
    'historySyncKey',
  ]);
  if (!dashboardSyncEnabled || !historySyncKey) return;
  try {
    await fetch(`${API_BASE_URL}/v1/history`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${historySyncKey}`,
      },
      body: JSON.stringify({ url: details.url }),
    });
  } catch {
    // A failed sync should not interrupt page loading or browser monitoring.
  }
}

function collectTls(details: TlsResponseDetails): void {
  if (details.tabId < 0 || details.type !== 'main_frame' || !details.securityInfo) return;
  const state = details.securityInfo.state;
  if (state !== 'secure' && state !== 'insecure' && state !== 'broken') return;
  const summary = summaries.get(details.tabId);
  if (!summary) return;
  summary.tlsState = state;
  const fingerprint = details.securityInfo.certificates?.[0]?.fingerprint?.sha256;
  if (fingerprint && /^[a-fA-F0-9]{64}$/.test(fingerprint)) {
    summary.tlsCertificateSha256 = fingerprint.toLowerCase();
  }
  summary.lastUpdated = Date.now();
}

function startMonitoring(): void {
  if (monitoring) return;
  chrome.webRequest.onBeforeRequest.addListener(collectRequest, {
    urls: ['http://*/*', 'https://*/*'],
  });
  chrome.webRequest.onBeforeRedirect.addListener(collectRedirect, {
    urls: ['http://*/*', 'https://*/*'],
  });
  chrome.webRequest.onCompleted.addListener(syncCompletedVisit, {
    urls: ['http://*/*', 'https://*/*'],
    types: ['main_frame'],
  });
  try {
    chrome.webRequest.onHeadersReceived.addListener(
      collectTls,
      { urls: ['https://*/*'], types: ['main_frame'] },
      ['securityInfo'],
    );
    tlsMonitoring = true;
  } catch {
    // Chrome versions without webRequest securityInfo retain request monitoring without TLS details.
    tlsMonitoring = false;
  }
  monitoring = true;
}

function stopMonitoring(): void {
  if (!monitoring) return;
  chrome.webRequest.onBeforeRequest.removeListener(collectRequest);
  chrome.webRequest.onBeforeRedirect.removeListener(collectRedirect);
  chrome.webRequest.onCompleted.removeListener(syncCompletedVisit);
  if (tlsMonitoring) chrome.webRequest.onHeadersReceived.removeListener(collectTls);
  tlsMonitoring = false;
  summaries.clear();
  monitoring = false;
}

async function refreshMonitoring(): Promise<void> {
  // monitoringEnabled defaults to true — auto-start on first install.
  const { monitoringEnabled = true, dashboardSyncEnabled = false } = await chrome.storage.local.get([
    'monitoringEnabled',
    'dashboardSyncEnabled',
  ]);
  // Permissions are declared in manifest so contains() always returns true for a correctly-installed extension.
  const hasRequestAccess = await chrome.permissions.contains({
    permissions: ['webRequest'],
    origins: ['http://*/*', 'https://*/*'],
  }).catch(() => false);
  const hasScriptAccess = await chrome.permissions.contains({ permissions: ['scripting'] }).catch(() => false);

  if (hasRequestAccess && (monitoringEnabled || dashboardSyncEnabled)) startMonitoring();
  else if (!hasRequestAccess) stopMonitoring();
  // Keep monitoring running even if scripting is unavailable — webRequest data is still collected.
  void hasScriptAccess; // used by autoAnalyzeTab inline try/catch
}

export default defineBackground(() => {
  void refreshMonitoring();
  chrome.permissions.onAdded.addListener(() => void refreshMonitoring());
  chrome.permissions.onRemoved.addListener(() => void refreshMonitoring());
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && (changes.monitoringEnabled || changes.dashboardSyncEnabled)) void refreshMonitoring();
  });
  chrome.tabs.onRemoved.addListener((tabId) => summaries.delete(tabId));
  chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === 'complete' && tab.url && /^https?:\/\//i.test(tab.url)) {
      void autoAnalyzeTab(tabId, tab.url);
    }
  });

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type === 'GET_TAB_ANALYSIS' && Number.isInteger(message.tabId)) {
      sendResponse(summaries.get(message.tabId)?.lastAnalysis ?? null);
      return false;
    }

    if (message?.type === 'ALLOW_BYPASS' && typeof message.url === 'string') {
      const host = getHost(message.url);
      if (host) bypassedHosts.add(host);
      sendResponse({ ok: true });
      return false;
    }

    if (message?.type === 'DISMISS_SITE_TOAST' && typeof message.host === 'string') {
      void chrome.storage.session.get({ [DISMISSED_TOAST_HOSTS_KEY]: [] }).then((stored) => {
        const hosts = stored[DISMISSED_TOAST_HOSTS_KEY] as string[];
        if (!hosts.includes(message.host)) {
          return chrome.storage.session.set({ [DISMISSED_TOAST_HOSTS_KEY]: [...hosts, message.host] });
        }
      });
      sendResponse({ ok: true });
      return false;
    }

    if (message?.type === 'GET_MONITOR_STATUS') {
      void chrome.permissions.contains({
      permissions: ['webRequest', 'scripting'],
        origins: ['http://*/*', 'https://*/*'],
      }).then((hasSiteAccess) => sendResponse({ monitoring, hasSiteAccess }));
      return true;
    }

    if (message?.type === 'GET_TAB_SUMMARY' && Number.isInteger(message.tabId)) {
      sendResponse(summaries.get(message.tabId) ?? {
        requestCount: 0,
        domains: {},
        crossHostPostCount: 0,
        redirects: [],
      });
      return false;
    }

    if (message?.type === 'ANALYZE_TAB' && Number.isInteger(message.tabId)) {
      void analyzeTab(
        message.tabId,
        message.includeUrlscan === true,
        message.includeGoogleSafeBrowsing === true,
        message.includeDomainAge === true,
        message.includeUrlvet === true,
        message.includeGroqExplanation === true,
      ).then(sendResponse).catch((error: unknown) => {
        sendResponse({ error: error instanceof Error ? error.message : 'Analysis request failed.' });
      });
      return true;
    }
    if (message?.type === 'ANALYZE_LINK' && Number.isInteger(message.tabId)) {
      void analyzeActiveLink(
        message.tabId,
        message.includeUrlscan === true,
        message.includeGoogleSafeBrowsing === true,
        message.includeDomainAge === true,
        message.includeUrlvet === true,
        message.includeGroqExplanation === true,
      ).then(sendResponse).catch((error: unknown) => {
        sendResponse({ error: error instanceof Error ? error.message : 'Link analysis failed.' });
      });
      return true;
    }
    return false;
  });
});

async function autoAnalyzeTab(tabId: number, url: string): Promise<void> {
  const host = getHost(url);
  if (!host || host === 'localhost' || host === '127.0.0.1') return;
  if (url.startsWith('chrome://') || url.startsWith('chrome-extension://') || url.startsWith('about:')) return;
  if (bypassedHosts.has(host)) return;

  try {
    const summary = summaries.get(tabId) ?? getOrCreateSummary(tabId);
    if (!summary.top_level_host) summary.top_level_host = host;

    let pageForms: PageFormMetadata | null = null;
    try {
      const [injection] = await chrome.scripting.executeScript({
        target: { tabId },
        func: () => {
          const forms = Array.from(document.forms).slice(0, 100);
          let passwordFormCount = 0;
          let crossHostPasswordFormCount = 0;
          for (const form of forms) {
            if (!form.querySelector('input[type="password"]')) continue;
            passwordFormCount += 1;
            try {
              const action = new URL(form.getAttribute('action') || location.href, location.href);
              if (action.hostname.toLowerCase() !== location.hostname.toLowerCase()) crossHostPasswordFormCount += 1;
            } catch { /* ignore */ }
          }
          let bitbDetected = false;
          try {
            const authRegex = /https:\/\/(accounts\.google\.com|login\.microsoftonline\.com|appleid\.apple\.com|auth\.okta\.com|login\.live\.com|www\.paypal\.com)/i;
            const candidates = document.querySelectorAll('div, section, aside, [role="dialog"]');
            for (const el of Array.from(candidates).slice(0, 50)) {
              const content = el.textContent || '';
              if (content.length > 8 && content.length < 250 && authRegex.test(content)) {
                if (!location.hostname.toLowerCase().includes('google.com') && !location.hostname.toLowerCase().includes('microsoft.com')) {
                  const style = window.getComputedStyle(el);
                  if (style.position === 'fixed' || style.position === 'absolute' || style.zIndex !== 'auto') {
                    bitbDetected = true;
                    break;
                  }
                }
              }
            }
          } catch { /* ignore */ }

          return {
            form_count: forms.length,
            password_form_count: passwordFormCount,
            cross_host_password_form_count: crossHostPasswordFormCount,
            bitb_detected: bitbDetected,
          };
        },
      });
      pageForms = injection?.result ?? null;
    } catch {
      // Ignored if permissions are not granted yet
    }

    const prefs = await chrome.storage.local.get({
      includeUrlscan: true,
      includeGoogleSafeBrowsing: true,
      includeDomainAge: true,
      includeUrlvet: true,
      includeGroqExplanation: true,
    });

    const payload: BrowserSessionAnalysisRequest = {
      top_level_host: summary.top_level_host,
      domains: Object.entries(summary.domains)
        .sort((a, b) => b[1].request_count - a[1].request_count)
        .slice(0, 100)
        .map(([h, data]) => ({ host: h, ...data })),
      cross_host_post_count: summary.crossHostPostCount,
      redirects: summary.redirects,
      page_forms: pageForms,
      include_urlscan: prefs.includeUrlscan === true,
      include_google_safe_browsing: prefs.includeGoogleSafeBrowsing === true,
      include_domain_age: prefs.includeDomainAge === true,
      include_urlvet: prefs.includeUrlvet === true,
      include_groq_explanation: prefs.includeGroqExplanation === true,
      tls_state: summary.tlsState,
      tls_certificate_sha256: summary.tlsCertificateSha256,
    };

    const response = await fetch(`${API_BASE_URL}/v1/analyze-browser-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });

    if (!response.ok) return;
    const data = await response.json() as BrowserSessionAnalysisResponse;
    summary.lastAnalysis = data;
    const canonicalDomain = data.signals.some((signal) => signal.code === 'verified_canonical_domain');
    updateBadge(tabId, data.verdict, data.risk_score, canonicalDomain);

    if (data.verdict === 'high' && !bypassedHosts.has(host)) {
      const signalSummaries = data.signals.map((s) => s.summary);
      const warningUrl = chrome.runtime.getURL(
        `warning.html?url=${encodeURIComponent(url)}&score=${data.risk_score}&signals=${encodeURIComponent(JSON.stringify(signalSummaries))}`
      );
      void chrome.tabs.update(tabId, { url: warningUrl });
      return;
    }

    const { [DISMISSED_TOAST_HOSTS_KEY]: dismissedToastHosts = [] } = await chrome.storage.session.get({
      [DISMISSED_TOAST_HOSTS_KEY]: [],
    });
    if (!(dismissedToastHosts as string[]).includes(host)) {
      await showPageToast(tabId, host, data);
    }
  } catch {
    // Keep browsing responsive if API is temporarily unavailable
  }
}

async function showPageToast(tabId: number, host: string, data: BrowserSessionAnalysisResponse): Promise<void> {
  try {
    await chrome.scripting.executeScript({
      target: { tabId },
      args: [
        host,
        data.verdict,
        data.risk_score,
        data.recommendation,
        data.signals.map((s) => ({ code: s.code, summary: s.summary, points: s.points })),
        data.ai_explanation ?? '',
      ],
      func: (
        siteHost: string,
        verdict: string,
        score: number,
        recommendation: string,
        signals: Array<{ code: string; summary: string; points: number }>,
        aiExplanation: string,
      ) => {
        const existing = document.getElementById('beyond-https-toast-root');
        if (existing) existing.remove();

        const container = document.createElement('div');
        container.id = 'beyond-https-toast-root';
        const shadow = container.attachShadow({ mode: 'open' });

        const defaultTheme = { border: 'rgba(56, 189, 248, 0.35)', badge: '#38bdf8', label: 'NO THREATS FOUND', dot: '#38bdf8' };
        const lowTheme = { border: 'rgba(0, 255, 178, 0.35)', badge: '#00ffb2', label: 'LOW RISK INDICATORS', dot: '#00ffb2' };
        const highTheme = { border: 'rgba(244, 63, 94, 0.5)', badge: '#f43f5e', label: 'HIGH RISK DETECTED', dot: '#f43f5e' };
        const colors: Record<string, { border: string; badge: string; label: string; dot: string }> = {
          low: lowTheme,
          caution: { border: 'rgba(251, 191, 36, 0.45)', badge: '#fbbf24', label: 'CAUTION ADVISED', dot: '#fbbf24' },
          high: highTheme,
          unknown: defaultTheme,
        };
        const isCanonicalDomain = signals.some((signal) => signal.code === 'verified_canonical_domain');
        const theme = verdict === 'high'
          ? highTheme
          : score >= 35
            ? { ...highTheme, label: 'ELEVATED RISK · REVIEW' }
            : verdict === 'low' && isCanonicalDomain
              ? { ...lowTheme, label: 'RECOGNIZED DOMAIN · LOW OBSERVED RISK' }
              : colors[verdict] ?? defaultTheme;

        const style = document.createElement('style');
        style.textContent = `
          .toast {
            position: fixed;
            top: 20px;
            right: 20px;
            z-index: 2147483647;
            width: 460px;
            max-width: calc(100vw - 32px);
            max-height: 88vh;
            overflow-y: auto;
            background: rgba(10, 14, 22, 0.98);
            backdrop-filter: blur(16px);
            border: 1.5px solid ${theme.border};
            border-radius: 16px;
            padding: 18px 20px;
            color: #f8fafc;
            font-family: ui-monospace, "JetBrains Mono", Menlo, Consolas, monospace;
            box-shadow: 0 24px 60px rgba(0, 0, 0, 0.7), 0 0 0 1px rgba(255,255,255,0.04);
            transform: translateX(500px);
            opacity: 0;
            transition: transform 0.32s cubic-bezier(0.16, 1, 0.3, 1), opacity 0.32s ease;
          }
          .toast.visible {
            transform: translateX(0);
            opacity: 1;
          }
          .top {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
            margin-bottom: 10px;
          }
          .title {
            display: flex;
            align-items: center;
            gap: 8px;
            font-size: 13px;
            font-weight: 800;
            letter-spacing: 0.08em;
            color: ${theme.badge};
          }
          .dot {
            width: 9px;
            height: 9px;
            border-radius: 50%;
            background: ${theme.dot};
            box-shadow: 0 0 10px ${theme.dot};
            animation: pulse 2s ease-in-out infinite;
          }
          @keyframes pulse {
            0%, 100% { opacity: 1; }
            50% { opacity: 0.4; }
          }
          .close {
            background: rgba(255,255,255,0.06);
            border: 1px solid rgba(255,255,255,0.1);
            color: #8b9bb4;
            cursor: pointer;
            font-size: 16px;
            line-height: 1;
            padding: 2px 7px;
            border-radius: 6px;
            transition: background 0.15s, color 0.15s;
          }
          .close:hover { color: #fff; background: rgba(255,255,255,0.12); }
          .host {
            font-size: 16px;
            font-weight: 700;
            color: #f8fafc;
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
            margin-bottom: 4px;
          }
          .score-row {
            display: flex;
            align-items: center;
            gap: 10px;
            margin-bottom: 10px;
          }
          .score-num {
            font-size: 13px;
            font-weight: 700;
            color: ${theme.badge};
            white-space: nowrap;
          }
          .score-track {
            flex: 1;
            height: 5px;
            background: rgba(255,255,255,0.08);
            border-radius: 99px;
            overflow: hidden;
          }
          .score-fill {
            height: 100%;
            border-radius: 99px;
            background: ${theme.badge};
            box-shadow: 0 0 8px ${theme.badge};
            transition: width 0.5s ease;
          }
          .meta {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
            font-size: 13px;
            line-height: 1.5;
            color: #94a3b8;
            margin-bottom: 4px;
          }
          .actions {
            display: flex;
            gap: 8px;
            margin-top: 14px;
          }
          .why-btn {
            flex: 1;
            background: rgba(56, 189, 248, 0.10);
            border: 1px solid rgba(56, 189, 248, 0.35);
            color: #38bdf8;
            border-radius: 9px;
            padding: 10px 14px;
            font-family: inherit;
            font-size: 13px;
            font-weight: 700;
            cursor: pointer;
            text-align: center;
            transition: background 0.15s, border-color 0.15s;
            letter-spacing: 0.03em;
          }
          .why-btn:hover {
            background: rgba(56, 189, 248, 0.22);
            border-color: rgba(56, 189, 248, 0.6);
          }
          .details {
            display: none;
            margin-top: 14px;
            padding-top: 14px;
            border-top: 1px solid rgba(255, 255, 255, 0.08);
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
            font-size: 13px;
            line-height: 1.5;
            color: #e2e8f0;
          }
          .details.open {
            display: block;
          }
          .sig-list {
            list-style: none;
            margin: 0 0 12px;
            padding: 0;
            display: grid;
            gap: 6px;
          }
          .sig-item {
            display: flex;
            justify-content: space-between;
            gap: 10px;
            background: rgba(255, 255, 255, 0.04);
            border: 1px solid rgba(255, 255, 255, 0.07);
            border-radius: 8px;
            padding: 8px 12px;
            font-size: 12.5px;
            color: #cbd5e1;
          }
          .sig-pts {
            color: #fbbf24;
            font-family: ui-monospace, Menlo, monospace;
            font-weight: 700;
            white-space: nowrap;
          }
          .ai-summary {
            background: rgba(56, 189, 248, 0.07);
            border: 1px solid rgba(56, 189, 248, 0.22);
            border-radius: 9px;
            padding: 12px 14px;
            font-size: 13px;
            line-height: 1.55;
            color: #e2e8f0;
          }
          .ai-label {
            display: block;
            font-family: ui-monospace, Menlo, monospace;
            font-size: 11px;
            font-weight: 700;
            color: #38bdf8;
            margin-bottom: 6px;
            letter-spacing: 0.06em;
          }
        `;

        const toast = document.createElement('div');
        toast.className = 'toast';

        const top = document.createElement('div');
        top.className = 'top';
        const title = document.createElement('span');
        title.className = 'title';
        const dot = document.createElement('span');
        dot.className = 'dot';
        title.append(dot, document.createTextNode(theme.label));

        const closeBtn = document.createElement('button');
        closeBtn.className = 'close';
        closeBtn.setAttribute('aria-label', 'Dismiss');
        closeBtn.textContent = '\u00d7';
        top.append(title, closeBtn);

        const hostEl = document.createElement('div');
        hostEl.className = 'host';
        hostEl.textContent = siteHost;

        // Score row with animated progress bar
        const scoreRow = document.createElement('div');
        scoreRow.className = 'score-row';
        const scoreNum = document.createElement('span');
        scoreNum.className = 'score-num';
        scoreNum.textContent = `Risk ${score}/100`;
        const scoreTrack = document.createElement('div');
        scoreTrack.className = 'score-track';
        const scoreFill = document.createElement('div');
        scoreFill.className = 'score-fill';
        scoreFill.style.width = '0%';
        scoreTrack.appendChild(scoreFill);
        scoreRow.append(scoreNum, scoreTrack);
        // Animate bar after mount
        requestAnimationFrame(() => requestAnimationFrame(() => {
          scoreFill.style.width = `${Math.min(100, score)}%`;
        }));

        const metaEl = document.createElement('div');
        metaEl.className = 'meta';
        metaEl.textContent = recommendation;

        const actions = document.createElement('div');
        actions.className = 'actions';
        const whyBtn = document.createElement('button');
        whyBtn.className = 'why-btn';
        whyBtn.textContent = 'Why? AI Summary';
        actions.append(whyBtn);

        const details = document.createElement('div');
        details.className = 'details';

        if (signals.length > 0) {
          const ul = document.createElement('ul');
          ul.className = 'sig-list';
          for (const sig of signals) {
            const li = document.createElement('li');
            li.className = 'sig-item';
            const txt = document.createElement('span');
            txt.textContent = sig.summary;
            const pts = document.createElement('span');
            pts.className = 'sig-pts';
            pts.textContent = sig.points > 0 ? `+${sig.points}` : `${sig.points}`;
            li.append(txt, pts);
            ul.append(li);
          }
          details.append(ul);
        }

        const aiBox = document.createElement('div');
        aiBox.className = 'ai-summary';
        const aiLabel = document.createElement('span');
        aiLabel.className = 'ai-label';
        aiLabel.textContent = 'AI SUMMARY';
        const aiText = document.createElement('span');
        const cleanedAi = (aiExplanation || recommendation).replace(/\*\*([^*]+)\*\*/g, '$1');
        aiText.textContent = cleanedAi;
        aiBox.append(aiLabel, aiText);
        details.append(aiBox);

        toast.append(top, hostEl, metaEl, actions, details);

        let autoHideTimer: number | undefined = window.setTimeout(() => dismiss(), 6000);
        let pinned = false;

        const dismiss = () => {
          if (autoHideTimer !== undefined) {
            window.clearTimeout(autoHideTimer);
            autoHideTimer = undefined;
          }
          toast.classList.remove('visible');
          setTimeout(() => container.remove(), 280);
        };

        toast.addEventListener('mouseenter', () => {
          if (autoHideTimer !== undefined) {
            window.clearTimeout(autoHideTimer);
            autoHideTimer = undefined;
          }
        });

        toast.addEventListener('mouseleave', () => {
          if (!pinned && autoHideTimer === undefined) {
            autoHideTimer = window.setTimeout(() => dismiss(), 3000);
          }
        });

        whyBtn.addEventListener('click', () => {
          pinned = true;
          if (autoHideTimer !== undefined) {
            window.clearTimeout(autoHideTimer);
            autoHideTimer = undefined;
          }
          const isOpen = details.classList.toggle('open');
          whyBtn.textContent = isOpen ? 'Hide AI Summary' : 'Why? AI Summary';
        });

        closeBtn.addEventListener('click', () => {
          chrome.runtime.sendMessage({ type: 'DISMISS_SITE_TOAST', host: siteHost });
          dismiss();
        });

        shadow.append(style, toast);
        document.documentElement.appendChild(container);
        requestAnimationFrame(() => toast.classList.add('visible'));
      },
    });
  } catch {
    // Protected or non-scriptable pages skip toast injection.
  }
}

async function analyzeTab(tabId: number, includeUrlscan: boolean, includeGoogleSafeBrowsing: boolean, includeDomainAge: boolean, includeUrlvet: boolean, includeGroqExplanation: boolean): Promise<BrowserSessionAnalysisResponse | { error: string }> {
  const summary = summaries.get(tabId);
  if (!summary?.top_level_host) return { error: 'No page request data yet. Reload this tab with monitoring enabled.' };

  let pageForms: PageFormMetadata | null = null;
  try {
    const [injection] = await chrome.scripting.executeScript({
      target: { tabId },
      func: () => {
        const forms = Array.from(document.forms).slice(0, 100);
        let passwordFormCount = 0;
        let crossHostPasswordFormCount = 0;
        for (const form of forms) {
          if (!form.querySelector('input[type="password"]')) continue;
          passwordFormCount += 1;
          try {
            const action = new URL(form.getAttribute('action') || location.href, location.href);
            if (action.hostname.toLowerCase() !== location.hostname.toLowerCase()) crossHostPasswordFormCount += 1;
          } catch { /* Ignore malformed form actions. */ }
        }

        // Browser-in-the-Browser (BitB) detection: simulated popup window with fake address bar
        let bitbDetected = false;
        try {
          const authRegex = /https:\/\/(accounts\.google\.com|login\.microsoftonline\.com|appleid\.apple\.com|auth\.okta\.com|login\.live\.com|www\.paypal\.com)/i;
          const candidates = document.querySelectorAll('div, section, aside, [role="dialog"]');
          for (const el of Array.from(candidates).slice(0, 50)) {
            const content = el.textContent || '';
            if (content.length > 8 && content.length < 250 && authRegex.test(content)) {
              if (!location.hostname.toLowerCase().includes('google.com') && !location.hostname.toLowerCase().includes('microsoft.com')) {
                const style = window.getComputedStyle(el);
                if (style.position === 'fixed' || style.position === 'absolute' || style.zIndex !== 'auto') {
                  bitbDetected = true;
                  break;
                }
              }
            }
          }
        } catch { /* Ignore DOM query errors */ }

        return {
          form_count: forms.length,
          password_form_count: passwordFormCount,
          cross_host_password_form_count: crossHostPasswordFormCount,
          bitb_detected: bitbDetected,
        };
      },
    });
    pageForms = injection?.result ?? null;
  } catch {
    // Protected pages and unsupported Chrome versions may deny script injection.
  }

  const payload: BrowserSessionAnalysisRequest = {
    top_level_host: summary.top_level_host,
    domains: Object.entries(summary.domains)
      .sort((a, b) => b[1].request_count - a[1].request_count)
      .slice(0, 100)
      .map(([host, data]) => ({ host, ...data })),
    cross_host_post_count: summary.crossHostPostCount,
    redirects: summary.redirects,
    page_forms: pageForms,
    include_urlscan: includeUrlscan,
    include_google_safe_browsing: includeGoogleSafeBrowsing,
    include_domain_age: includeDomainAge,
    include_urlvet: includeUrlvet,
    include_groq_explanation: includeGroqExplanation,
    tls_state: summary.tlsState,
    tls_certificate_sha256: summary.tlsCertificateSha256,
  };

  const response = await fetch(`${API_BASE_URL}/v1/analyze-browser-session`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!response.ok) throw new Error(`Analysis API returned ${response.status}. Check the configured backend URL and retry.`);
  const data = await response.json() as BrowserSessionAnalysisResponse;
  summary.lastAnalysis = data;
  updateBadge(tabId, data.verdict, data.risk_score, data.signals.some((signal) => signal.code === 'verified_canonical_domain'));
  return data;
}

async function analyzeActiveLink(tabId: number, includeUrlscan: boolean, includeGoogleSafeBrowsing: boolean, includeDomainAge: boolean, includeUrlvet: boolean, includeGroqExplanation: boolean): Promise<BrowserSessionAnalysisResponse | { error: string }> {
  const tab = await chrome.tabs.get(tabId);
  if (!tab.url || !/^https?:\/\//i.test(tab.url)) return { error: 'Only HTTP and HTTPS page links can be checked.' };
  const payload: AnalyzeLinkRequest = {
    url: tab.url,
    include_urlscan: includeUrlscan,
    include_google_safe_browsing: includeGoogleSafeBrowsing,
    include_domain_age: includeDomainAge,
    include_urlvet: includeUrlvet,
    include_groq_explanation: includeGroqExplanation,
  };
  const response = await fetch(`${API_BASE_URL}/v1/analyze-link`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!response.ok) throw new Error(`Link analysis API returned ${response.status}. Check the configured backend URL and retry.`);
  const data = await response.json() as BrowserSessionAnalysisResponse;
  const summary = summaries.get(tabId) ?? getOrCreateSummary(tabId);
  summary.lastAnalysis = data;
  updateBadge(tabId, data.verdict, data.risk_score, data.signals.some((signal) => signal.code === 'verified_canonical_domain'));
  return data;
}
