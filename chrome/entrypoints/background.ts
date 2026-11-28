import type { AnalyzeLinkRequest, BrowserSessionAnalysisRequest, BrowserSessionAnalysisResponse, PageFormMetadata } from '../src/shared/contracts';

const API_BASE_URL = (import.meta.env.WXT_API_BASE_URL || 'http://127.0.0.1:8000').replace(/\/$/, '');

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
  lastUpdated: number;
}

const summaries = new Map<number, TabSummary>();
let monitoring = false;
let tlsMonitoring = false;

interface TlsResponseDetails extends chrome.webRequest.WebResponseHeadersDetails {
  securityInfo?: {
    state?: 'secure' | 'insecure' | 'broken';
    certificates?: Array<{ fingerprint?: { sha256?: string } }>;
  };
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
  const { monitoringEnabled = false, dashboardSyncEnabled = false } = await chrome.storage.local.get([
    'monitoringEnabled',
    'dashboardSyncEnabled',
  ]);
  const hasRequestAccess = await chrome.permissions.contains({
    permissions: ['webRequest'],
    origins: ['http://*/*', 'https://*/*'],
  });
  const hasScriptAccess = await chrome.permissions.contains({ permissions: ['scripting'] });

  if (hasRequestAccess && ((monitoringEnabled && hasScriptAccess) || dashboardSyncEnabled)) startMonitoring();
  else stopMonitoring();
}

export default defineBackground(() => {
  void refreshMonitoring();
  chrome.permissions.onAdded.addListener(() => void refreshMonitoring());
  chrome.permissions.onRemoved.addListener(() => void refreshMonitoring());
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && (changes.monitoringEnabled || changes.dashboardSyncEnabled)) void refreshMonitoring();
  });
  chrome.tabs.onRemoved.addListener((tabId) => summaries.delete(tabId));

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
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
        return {
          form_count: forms.length,
          password_form_count: passwordFormCount,
          cross_host_password_form_count: crossHostPasswordFormCount,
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
  return await response.json() as BrowserSessionAnalysisResponse;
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
  return await response.json() as BrowserSessionAnalysisResponse;
}
