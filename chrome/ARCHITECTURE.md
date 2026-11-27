# Chrome extension architecture

## Product goal

Continuously assess the security behavior of pages the user visits and explain the evidence in plain language. The extension combines the active page URL, its observed network-request metadata, local rules, backend threat intelligence, and optional urlscan.io scan results. HTTPS is one transport signal; it is not treated as proof that a site is legitimate.

The user can choose a monitor scope: per-site or all supported sites. All-site monitoring requires broad host access and must be clearly disclosed in onboarding and Chrome's permission prompt. Monitoring only applies while Chrome is running and to requests Chrome exposes to the extension APIs; it is not a system-wide VPN or packet inspector.

## Chosen technology stack

- **Extension:** WXT + TypeScript + React for popup/settings, targeting Chrome Manifest V3. Use Chrome `webRequest` for permitted metadata observation and `declarativeNetRequest` for rule-based blocking/redirects.
- **Backend:** Python 3 + FastAPI + Pydantic, with versioned REST endpoints and provider adapters for urlscan.io and threat feeds.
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
- **Content scripts:** on permitted origins, collect page-level indicators such as form presence, visible link destinations, and brand/domain mismatch. Never read password inputs or mail/chat content as part of normal browsing monitoring. Webmail scanning is a separate explicit user-selected feature.
- **Local engine:** uses bundled rules and cached reputation to make fast decisions, deduplicates noisy events, and raises a local warning for high-confidence known threats. Cache verdicts for a bounded TTL and keep raw request URLs only in memory for the active tab.
- **Popup and warning UI:** present a live page summary, severity, confidence, evidence, timestamps, and recommended actions. Warnings explain which signals triggered them and offer “go back,” “allow this time,” and report controls. Never silently redirect or block based only on a model prediction.
- **Settings and controls:** provide per-site/all-site scope, pause monitoring, clear local state, and separate controls for external deep scans and message checks.

### What request monitoring can and cannot see

Chrome's `webRequest` API requires the `webRequest` permission plus host access to both the requested URL and its initiator for subresources. It can expose request lifecycle metadata, redirects, and some headers, but not all headers or application payloads. It does not expose messages within an established WebSocket. In Manifest V3, ordinary extensions cannot use `webRequestBlocking`; use `declarativeNetRequest` for declarative blocking rules. [Chrome webRequest reference](https://developer.chrome.com/docs/extensions/reference/api/webRequest)

The API can optionally expose some POST/PUT bodies when `requestBody` is requested, but support varies by content type. This product deliberately does not request or transmit request bodies: form submissions can contain credentials, personal data, and payment details. Use the request destination, initiator, method, resource type, redirect sequence, and page-level signals instead.

Consequently, describe this feature as **browser request metadata monitoring**, not packet capture, full HTTPS inspection, or monitoring every app on the device. Certificate-chain details not provided by Chrome APIs remain `unknown`.

## Analysis and verdict pipeline

1. The worker observes a top-level navigation and permitted requests, then correlates them to the owning tab and page.
2. Local checks score the URL, redirect pattern, destination-domain novelty/reputation, mixed brand signals, and suspicious request relationships. Request patterns are features, not proof: analytics, CDNs, and advertising can create many third-party requests legitimately.
3. The worker sends a compact evidence bundle to the backend: normalized hostnames, initiator relationships, resource types, redirect hosts, and rule identifiers. Strip fragments, credentials, and sensitive query values. Do not upload raw page contents or every raw URL by default.
4. The backend runs deterministic checks and threat-intelligence lookups in parallel, then invokes classifiers where useful. Every model/rule contribution maps to evidence codes and a confidence. Confirmed feed matches, heuristic suspicion, and unavailable data are distinct outcomes.
5. When appropriate, the backend checks existing urlscan.io results. A fresh scan is submitted only under the user's configured consent policy; the extension shows that the URL will be sent to an external scanning service.
6. The backend returns a versioned verdict with score, confidence, evidence, source freshness, and recommendation. `unknown` means evidence was unavailable or inconclusive; it must never be converted to `safe`.
7. The extension displays the explanation. Only deterministic, high-confidence threat rules may be installed as temporary DNR blocks, with an expiry and user override. Model-only suspicion produces a warning, not an automatic block.

## urlscan.io integration

urlscan.io runs a submitted URL in a headless Chrome environment, records the page's internet interactions, and annotates the scan with additional data. Its API accepts a URL, returns a scan ID, and has result endpoints for the completed scan. This can add redirect/resource observations and phishing or brand-impersonation evidence to the extension's own request graph. [urlscan.io FAQ](https://docs.urlscan.io/pages/faq), [Scan API](https://docs.urlscan.io/apis/urlscan-openapi/scanning/submitscan)

- Integrate through a backend provider adapter, never call urlscan.io directly from the extension and never ship its API key in the extension package.
- Prefer searching existing scan/reputation data before submitting a new scan. Submit a live scan when it adds value, not for every request observed.
- A scan's URL can contain personal or confidential data. Public is the Scan API default and is visible in public search. Unlisted is visible to vetted Pro researchers; private is restricted visibility, subject to the provider's retention terms. Make visibility explicit and use private where supported for user-triggered scans; do not submit sensitive URLs without clear consent. [Visibility documentation](https://docs.urlscan.io/pages/visibility)
- Treat urlscan.io results as third-party evidence, not ground truth. Its FAQ notes possible false positives and does not recommend unattended blocking from its malicious verdict alone. [urlscan.io FAQ](https://docs.urlscan.io/pages/faq)
- Apply provider timeouts, quotas, caching, retries with backoff, result freshness, and graceful `unknown` behavior. Do not make navigation depend on a live scan completing.

## Backend services

- **FastAPI gateway:** device/client authentication, schema validation, payload limits, rate limits, abuse controls, and a stable versioned contract.
- **Analysis orchestrator:** URL normalization, domain/brand impersonation checks, request-graph analysis, redirect checks, reputation lookups, optional ML, and evidence aggregation.
- **Provider adapters:** urlscan.io and other threat feeds behind isolated interfaces with per-provider quotas, timeouts, caching, and source/freshness metadata.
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

## Suggested code layout

```text
chrome/
  ARCHITECTURE.md
  package.json
  wxt.config.ts
  entrypoints/
    background.ts
    popup/{index.html,main.tsx,style.css}
  src/
    background/request-monitor.ts
    background/tab-session-store.ts
    rules/{local-rules.ts,dnr-manager.ts}
    shared/{contracts.ts,url.ts,privacy.ts}
```
