# Chrome extension architecture

## Product goal

Continuously assess the security behavior of pages the user visits and explain the evidence in plain language. The extension combines the active page URL, its observed network-request metadata, local rules, backend threat intelligence, and optional urlscan.io scan results. HTTPS is one transport signal; it is not treated as proof that a site is legitimate.

The user can choose a monitor scope: per-site or all supported sites. All-site monitoring requires broad host access and must be clearly disclosed in onboarding and Chrome's permission prompt. Monitoring only applies while Chrome is running and to requests Chrome exposes to the extension APIs; it is not a system-wide VPN or packet inspector.

## Chosen technology stack

- **Extension:** WXT + TypeScript + React for the toolbar-opened Chrome side panel/settings, targeting Chrome Manifest V3. Use Chrome `webRequest` for permitted metadata observation and `declarativeNetRequest` for rule-based blocking/redirects.
- **Backend:** Python 3 + FastAPI + Pydantic, with versioned REST endpoints and provider adapters for urlscan.io and Google Safe Browsing, plus an optional Groq explanation layer.
- **Data:** PostgreSQL for minimal operational data and feedback; Redis only if distributed rate limits or shared short-lived caching require it.
- **Detection:** deterministic URL/domain/request-graph rules, threat-intelligence lookups, and a calibrated ML classifier for supporting evidence. Do not make an LLM the real-time blocking authority.
- **Mobile:** Android Kotlin + Jetpack Compose with a Kotlin client for the same API contract. An iOS app/share extension would be a separate Swift client.
- **Contracts:** FastAPI OpenAPI schema, generated TypeScript/Kotlin clients or shared JSON fixtures to keep response models aligned.

## System architecture

```mermaid
flowchart LR
  Browser[Chrome tabs and network events] --> Worker[MV3 service worker]
  Page[Content scripts on permitted pages] --> Worker
  Worker --> Fast[Local rules, tab correlation, cache]
  Worker --> UI[Popup, warning page, settings]
  Fast -->|bounded evidence bundle| API[FastAPI gateway]
  API --> Pipeline[Analysis orchestrator]
  Pipeline --> Rules[URL, domain, redirect, request-pattern rules]
  Pipeline --> Intel[Threat feeds and reputation]
  Pipeline --> ML[Explainable classifiers]
  Pipeline --> Scan[urlscan.io provider]
  Pipeline --> DB[(PostgreSQL: minimal operational metadata)]
  Pipeline --> API
  API --> Worker
  Worker --> DNR[declarativeNetRequest rules]
  DNR --> Browser
```

## Chrome extension components

- **Manifest V3 service worker:** subscribes to `webRequest` and navigation lifecycle events, correlates events by tab/request ID, maintains short-lived per-tab state, calls the analysis API, and updates dynamic `declarativeNetRequest` rules. It is event-driven and can be suspended; persist only the minimal state needed to recover safely.
- **Request monitor:** observes permitted request metadata such as destination URL/hostname, initiator, resource type, method, status, redirect chain, and timing. It filters noise (same-site static assets, known browser endpoints) and aggregates into an ephemeral per-tab graph: page → contacted domains → redirects. It does not capture request or response bodies, cookies, form values, credentials, or WebSocket message contents.
- **Page structure check:** only after the user selects request analysis, inject a short script to count forms and detect password forms whose action targets another host. Do not read field values, form text, or mail/chat contents. Chrome may deny this on protected pages; that result stays unavailable.
- **Local engine:** uses bundled rules and cached reputation to make fast decisions, deduplicates noisy events, and raises a local warning for high-confidence known threats. Cache verdicts for a bounded TTL and keep raw request URLs only in memory for the active tab.
- **Popup and warning UI:** present a live page summary, severity, confidence, evidence, timestamps, and recommended actions. Warnings explain which signals triggered them and offer “go back,” “allow this time,” and report controls. Never silently redirect or block based only on a model prediction.
- **Settings and controls:** provide per-site/all-site scope, pause monitoring, clear local state, and separate controls for external deep scans and message checks.

### What request monitoring can and cannot see

Chrome's `webRequest` API requires the `webRequest` permission plus host access to both the requested URL and its initiator for subresources. It can expose request lifecycle metadata, redirects, and some headers, but not all headers or application payloads. It does not expose messages within an established WebSocket. In Manifest V3, ordinary extensions cannot use `webRequestBlocking`; use `declarativeNetRequest` for declarative blocking rules. [Chrome webRequest reference](https://developer.chrome.com/docs/extensions/reference/api/webRequest)

The API can optionally expose some POST/PUT bodies when `requestBody` is requested, but support varies by content type. This product deliberately does not request or transmit request bodies: form submissions can contain credentials, personal data, and payment details. Use the request destination, initiator, method, resource type, redirect sequence, and page-level signals instead.

Chrome 144+ can expose a TLS security state and certificate SHA-256 fingerprint through `webRequest` response security information. The extension records only the state and leaf fingerprint; it does not inspect encrypted content or claim that a valid certificate proves site legitimacy. Older Chrome versions and inaccessible requests report TLS as unavailable. [Chrome webRequest reference](https://developer.chrome.com/docs/extensions/reference/api/webRequest)

Consequently, describe this feature as **browser request metadata monitoring**, not packet capture, full HTTPS inspection, or monitoring every app on the device.

## Analysis and verdict pipeline

1. The worker observes a top-level navigation and permitted requests, then correlates them to the owning tab and page.
2. The analysis layer validates and normalizes hostnames, then checks for raw IP hosts, internationalized domain labels, deeply nested hostnames, cross-host POST requests, multi-host main-frame redirect chains, and unusually large destination-host sets. These are explainable indicators, not proofs of malicious intent.
3. The worker sends a compact evidence bundle to the backend: normalized hostnames, initiator relationships, resource types, redirect hosts, and rule identifiers. Strip fragments, credentials, and sensitive query values. Do not upload raw page contents or every raw URL by default.
4. The backend runs deterministic checks and threat-intelligence lookups in parallel, then invokes classifiers where useful. Every model/rule contribution maps to evidence codes and a confidence. Confirmed feed matches, heuristic suspicion, and unavailable data are distinct outcomes.
5. Reputation checks are opt-in for each analysis. The exact-link action sends the selected full URL to the backend; Google Safe Browsing checks that URL, while urlscan.io searches existing reports by hostname and RDAP checks public registration metadata. If selected, the self-hosted url.vet scanner receives the URL and may fetch the page. Request-graph analysis checks the HTTPS host root. Groq receives the hostname and findings and can explain them, but cannot add points or change the verdict.
6. The backend returns a versioned verdict with score, confidence, evidence, source freshness, and recommendation. `unknown` means evidence was unavailable or inconclusive; it must never be converted to `safe`.
7. The extension displays the explanation. Only deterministic, high-confidence threat rules may be installed as temporary DNR blocks, with an expiry and user override. Model-only suspicion produces a warning, not an automatic block.

## urlscan.io integration

urlscan.io runs a submitted URL in a headless Chrome environment, records the page's internet interactions, and annotates the scan with additional data. Its API accepts a URL, returns a scan ID, and has result endpoints for the completed scan. This can add redirect/resource observations and phishing or brand-impersonation evidence to the extension's own request graph. [urlscan.io FAQ](https://docs.urlscan.io/pages/faq), [Scan API](https://docs.urlscan.io/apis/urlscan-openapi/scanning/submitscan)

- Integrate through a backend provider adapter, never call urlscan.io directly from the extension and never ship its API key in the extension package.
- The current integration searches existing scan/reputation data only. Active scanning is not part of the current browser-analysis endpoint.
- Google Safe Browsing receives the HTTPS root URL for the observed hostname. This host-only design protects paths and query values but can miss threats registered only for a specific URL path.
- Groq receives the hostname, generated rule findings, and provider statuses only when selected. Its response is explanatory text; it is not an independent reputation check and does not alter risk scoring.
- A scan's URL can contain personal or confidential data. Public is the Scan API default and is visible in public search. Unlisted is visible to vetted Pro researchers; private is restricted visibility, subject to the provider's retention terms. Make visibility explicit and use private where supported for user-triggered scans; do not submit sensitive URLs without clear consent. [Visibility documentation](https://docs.urlscan.io/pages/visibility)
- Treat urlscan.io results as third-party evidence, not ground truth. Its FAQ notes possible false positives and does not recommend unattended blocking from its malicious verdict alone. [urlscan.io FAQ](https://docs.urlscan.io/pages/faq)
- Apply provider timeouts, quotas, caching, retries with backoff, result freshness, and graceful `unknown` behavior. Do not make navigation depend on a live scan completing.

## Backend services

- **FastAPI gateway:** device/client authentication, schema validation, payload limits, rate limits, abuse controls, and a stable versioned contract.
- **Analysis orchestrator:** URL normalization, domain/brand impersonation checks, request-graph analysis, redirect checks, reputation lookups, optional ML, and evidence aggregation.
- **Provider adapters:** urlscan.io and other threat feeds behind isolated interfaces with per-provider quotas, timeouts, caching, and source/freshness metadata.
- **Additional checks:** Safe Browsing v5 URL search, IANA-bootstrap RDAP domain age, local HTTP and brand-lookalike checks. RDAP age is a weak signal and never proves fraud. Safe Browsing v4 is deprecated; Google directs commercial deployments to Web Risk. [Safe Browsing overview](https://developers.google.com/safe-browsing/v4), [Web Risk Lookup API](https://docs.cloud.google.com/web-risk/docs/lookup-api)
- **Self-hosted url.vet:** optional live URL scan with explainable URL, network, TLS, domain, content, and feed signals. It runs as a separate Docker service with its own egress controls and feed configuration. Its public API response is returned as supplementary evidence, not treated as our sole verdict. [url.vet project](https://github.com/urlvet/urlvet), [API reference](https://github.com/urlvet/urlvet/blob/main/docs/api.md)
- **PostgreSQL:** minimal operational metadata, feedback labels, and aggregate service metrics. Avoid retaining browsing histories, raw page text, or full URLs with query strings.

Example response:

```json
{
  "schema_version": "1",
  "verdict": "caution",
  "risk_score": 62,
  "confidence": "medium",
  "signals": [
    {"code": "redirect_chain_mismatch", "summary": "The page redirected across unrelated domains."},
    {"code": "lookalike_domain", "summary": "The final domain resembles a known brand."}
  ],
  "sources": [{"name": "urlscan.io", "status": "not_submitted"}],
  "recommendation": "Check the final domain before entering credentials.",
  "checked_at": "2026-11-27T00:00:00Z",
  "expires_in_seconds": 300
}
```

## Permissions, privacy, and safety

- All-site monitoring needs broad host permissions; explain the value and scope before asking Chrome for access. Support per-site access so users can narrow scope without losing functionality.
- Collect only request metadata required for detection. Exclude bodies, cookies, credentials, password fields, and private messaging content. Keep raw per-tab telemetry in memory and discard it when tabs close or monitoring is paused.
- Send domain-level or feature-level summaries by default. Strip URL fragments, credentials, and sensitive query parameters. Disclose external URL submission before urlscan.io scans; offer a way to disable external scans.
- Redact domains and user-linked identifiers from logs where possible. Use short retention, a clear local clear-data action, and no analytics that record browsing activity.
- Keep backend and provider secrets server-side. Use TLS, short-lived client credentials, request limits, and provider-specific quotas.
- Preserve Chrome's certificate validation. A benign result is not a guarantee, and HTTPS does not prove that a page or sender is legitimate.
- Optional dashboard history sync records completed top-level HTTP(S) visits only after the user turns it on. The extension creates a per-device random bearer key, stored in `chrome.storage.local`; the user copies it into the dashboard to read or delete this device's history. Saved URLs preserve the path but blank query values and remove fragments; records expire after 90 days. Request metadata and subresource URLs are not added to this history.

## Suggested code layout

```text
chrome/
  ARCHITECTURE.md
  package.json
  wxt.config.ts
  entrypoints/
    background.ts
    sidepanel/{index.html,main.tsx,style.css}
backend/
  app/{main.py,schemas.py,analyzer.py}
  app/providers/urlscan.py
  requirements.txt
```
