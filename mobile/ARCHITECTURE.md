# Beyond HTTPS mobile architecture

## Current classification design

There is **no machine-learning model classifying message text today**. The mobile app uses transparent on-device phrase rules. The URL backend uses deterministic rules and optional threat-intelligence providers. Groq is an optional explanation layer for URL evidence only; it does not decide the verdict, change the score, or receive the shared message body.

```mermaid
flowchart TD
  Input[User shares or pastes text] --> Local[On-device phrase rules]
  Input --> Extract[Bounded URL extraction]
  Local --> TextHints[Wording hints, no message verdict]
  Extract --> Choose[User selects a URL]
  Choose --> Redact[Strip query values by default]
  Redact --> API[POST /v1/analyze-link]
  API --> Rules[Deterministic URL and domain rules]
  API --> Feeds[Opt-in reputation lookups]
  Rules --> Score[Weighted evidence aggregation]
  Feeds --> Score
  Score --> Explain[Optional Groq explanation]
  Score --> Result[Verdict, confidence, evidence]
  Explain --> Result
```

### What happens today

- **Message text:** `MessageRules` looks for a small set of urgency, credential, payment, and prize phrases. It returns named clues for the UI; it does not calculate a malicious probability or call a model. No match means only “no known phrase matched,” not “safe.”
- **URL:** the API checks deterministic URL/domain indicators, then optionally calls urlscan.io, Google Safe Browsing, RDAP domain age, and the configured url.vet service. The user enables optional providers. Provider failures are shown as source statuses, not safe results.
- **Verdict:** `aggregate_findings` adds rule points and maps the score to low/caution/high; no findings produce `unknown`. A low verdict is not a safety guarantee.
- **Groq:** when requested, the backend sends the host and collected signals/source statuses to Groq for a short explanation. It does not send the raw message, and the generated text cannot alter the score or verdict.

## Proposed message-model extension

If we want actual message classification, add a separate `POST /v1/analyze-message` endpoint. Do not silently add message text to the URL endpoint. The app should show the exact text and ask separately before sending it. Redact likely phone numbers, email addresses, and one-time codes where possible; disclose that an external service will process the remaining text.

Prefer a compact, evaluated **text classifier** for categories such as credential theft, payment scam, impersonation, delivery scam, and benign/uncertain. It should return calibrated scores, category, model version, and abstain when confidence is weak. Keep deterministic clues as readable evidence. Combine message-model output with the URL result as two separately labeled evidence groups; use explicit thresholds and an `unknown` outcome. Never let a general-purpose generative model independently pronounce a message safe or malicious.

Before deployment, benchmark a small multilingual model against a reviewed, representative dataset that includes noisy messages and regional language/code-switching. Compare it with the existing rules and measure false positives and false negatives by category and language. Until that evaluation and endpoint exist, the app must call its text feature **local wording clues**, not AI phishing detection.

An on-device model is a possible later choice if offline operation and keeping text local are priorities. It adds model size, update, device-performance, and evaluation work. The current rule-only local pass is fast and private; keep it as a transparent baseline even if a model is added.

## Components

```mermaid
flowchart LR
  Share[Android Sharesheet / paste] --> App[Compose app]
  App --> Review[Review shared text and select link]
  Review --> Rules[On-device wording clues and URL extraction]
  Rules --> SDK[Kotlin API client, selected URL only]
  SDK --> API[FastAPI analysis API]
  API --> Analyze[Deterministic URL analysis]
  Analyze --> Intel[User-enabled threat-intelligence feeds]
  API --> SDK
  SDK --> Result[Risk, evidence, recommendation]
  Result --> App
```

## Mobile components

- **Android app (Kotlin + Jetpack Compose):** paste/share flow, review of extracted URLs, optional provider switches, explainable result details, and local history the user can clear.
- **On-device processing:** detect a small set of urgency, credential, payment, and prize phrases. These are clues with false positives, not a malware verdict. Raw text stays in the visible editor and app memory until the user clears it or closes the app; it is neither sent nor saved. URLs are selected individually; query values are removed before submission by default.
- **Kotlin API client:** submits one explicitly selected URL to `POST /v1/analyze-link`, asks for only the user-enabled optional checks, and maps transport failures to a visible unavailable state.
- **Backend API:** same versioned URL and browser-session analysis service used by the extension. It currently does not accept message text. It returns deterministic evidence, provider statuses, and a score; optional Groq only explains URL findings.

## User flow and data handling

1. User shares selected text from a messaging/mail app or pastes it into Beyond HTTPS.
2. Local wording clues appear immediately. The app lists extracted URLs and lets the user choose one to assess.
3. The user sees that only the selected URL is sent. Query values stay excluded unless they opt in. The message body is not sent to the current API.
4. The backend combines deterministic rules and explicitly selected reputation checks. It returns risk, confidence, evidence, and recommended next steps.
5. The app explains the result. It never opens a link automatically. Saving a result is opt-in and stores a query-redacted URL only.

## Platform constraints

- Android Sharesheet and selected-text actions provide only content another app explicitly shares; they do not grant general access to private conversations.
- Do not request SMS, notification-listener, accessibility, or mail-account permissions for this opt-in flow. They are unnecessary and would increase privacy risk.
- iOS can support a companion app and Share Extension for user-selected content, but it needs a separate Swift implementation and extension-specific memory/network constraints. The Kotlin SDK does not run on iOS; share the API contract and test vectors across platforms instead.
- A mobile library cannot be embedded into WhatsApp, Gmail, or another third-party app without that app developer's cooperation. A user-facing checker can still accept content through the OS share flow.

## API contract

`POST /v1/analyze-link` accepts one absolute HTTP/HTTPS URL and provider opt-ins. `POST /v1/analyze-browser-session` accepts aggregated browser request metadata. Message phrase checks are local-only in the Android app for now. A future message endpoint requires separate explicit consent and must return model version, calibrated category scores, and an abstain/unknown state. Treat network errors and insufficient evidence as `unknown`; do not label them safe.

## Security and privacy

- Keep provider/API secrets on the backend; never package them in the app.
- Do not persist or log submitted text on device or server by default. Saved results contain no message body and redact URL query values.
- Scrub email addresses, phone numbers, URL query values, and message text from diagnostics and crash reports.
- Use TLS-only networking, API timeouts, request-size limits, rate limits, and an explicit retention policy. Avoid analytics that capture screen contents or pasted text.
- A low-risk result and a valid TLS certificate do not establish that a site or sender is legitimate.

## Suggested folder layout

```text
mobile/
  ARCHITECTURE.md
  app/                 # Android Compose app
    src/main/java/...  # screens, share intent, navigation
  sdk/                 # Kotlin client, models, URL extraction
  shared-contract/     # API schema and cross-platform fixtures
  ios-share-extension/ # later, separate Swift implementation
```

## Implementation scope

The Android app currently implements share/paste, local wording clues, URL assessment, and local optional history. A calibrated message model/API and the iOS Share Extension are future work, not existing capabilities.
