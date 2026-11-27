interface TabSummary {
  requestCount: number;
  domains: Record<string, number>;
  lastUpdated: number;
}

const summaries = new Map<number, TabSummary>();
let monitoring = false;

function collectRequest(details: chrome.webRequest.WebRequestBodyDetails): void {
  if (details.tabId < 0) return;

  let hostname: string;
  try {
    hostname = new URL(details.url).hostname.toLowerCase();
  } catch {
    return;
  }

  if (!hostname) return;
  const summary = summaries.get(details.tabId) ?? {
    requestCount: 0,
    domains: {},
    lastUpdated: Date.now(),
  };

  summary.requestCount += 1;
  summary.domains[hostname] = (summary.domains[hostname] ?? 0) + 1;
  summary.lastUpdated = Date.now();
  summaries.set(details.tabId, summary);
}

function startMonitoring(): void {
  if (monitoring) return;
  chrome.webRequest.onBeforeRequest.addListener(collectRequest, {
    urls: ['http://*/*', 'https://*/*'],
  });
  monitoring = true;
}

function stopMonitoring(): void {
  if (!monitoring) return;
  chrome.webRequest.onBeforeRequest.removeListener(collectRequest);
  summaries.clear();
  monitoring = false;
}

async function refreshMonitoring(): Promise<void> {
  const { monitoringEnabled = false } = await chrome.storage.local.get('monitoringEnabled');
  const hasAccess = await chrome.permissions.contains({
    permissions: ['webRequest'],
    origins: ['http://*/*', 'https://*/*'],
  });

  if (monitoringEnabled && hasAccess) startMonitoring();
  else stopMonitoring();
}

export default defineBackground(() => {
  void refreshMonitoring();
  chrome.permissions.onAdded.addListener(() => void refreshMonitoring());
  chrome.permissions.onRemoved.addListener(() => void refreshMonitoring());
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && changes.monitoringEnabled) void refreshMonitoring();
  });
  chrome.tabs.onRemoved.addListener((tabId) => summaries.delete(tabId));

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type === 'GET_MONITOR_STATUS') {
      void chrome.permissions.contains({
        permissions: ['webRequest'],
        origins: ['http://*/*', 'https://*/*'],
      }).then((hasSiteAccess) => sendResponse({ monitoring, hasSiteAccess }));
      return true;
    }

    if (message?.type === 'GET_TAB_SUMMARY' && Number.isInteger(message.tabId)) {
      sendResponse(summaries.get(message.tabId) ?? { requestCount: 0, domains: {} });
    }
    return false;
  });
});
