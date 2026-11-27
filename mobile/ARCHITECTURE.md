# Mobile app and phishing-detection SDK architecture

## Product shape

Build an Android app first, with a reusable Kotlin SDK/API client for integration into compatible apps. The app lets a user paste or share suspicious text or a URL, reviews the exact material to be submitted, and returns an explainable risk assessment. This is an opt-in checker, not an always-on reader of SMS, email, or third-party chat apps.

## Components

```mermaid
flowchart LR
  Share[Android Sharesheet / paste] --> App[Compose app]
  App --> Review[Review and redact screen]
  Review --> SDK[Kotlin SDK: validation, URL extraction, API client]
  SDK --> Rules[On-device checks and cache]
  SDK --> API[FastAPI analysis API]
  API --> Analyze[Message + URL analysis]
  Analyze --> Intel[Optional threat-intelligence feeds]
  API --> SDK
  SDK --> Result[Risk, evidence, recommendation]
  Result --> App
```

## Mobile components

- **Android app (Kotlin + Jetpack Compose):** home/paste flow, Android Sharesheet target for shared text/URLs, review-and-consent screen, result details, and local history that users can clear.
- **Kotlin SDK:** a small integration surface such as `analyzeSharedContent(text)` returning a typed result. It validates size, extracts URLs, applies inexpensive local checks, calls the shared API, and maps failures to explicit `unknown` results.
- **On-device processing:** normalize URLs, remove tracking parameters for lookup where possible, detect simple urgency/payment/credential language, and cache verdicts briefly. Keep raw message text in memory only and discard it after analysis unless the user explicitly saves it locally.
- **Backend API:** same versioned threat-analysis service used by the extension. Analyze extracted URLs and message indicators; return evidence codes and plain-language explanations, not an opaque AI score alone.

## User flow and data handling

1. User taps **Share** in a messaging/mail app and selects the checker, or pastes text into the app.
2. The app displays the exact text and links that will be checked. Let the user remove private details or cancel.
3. On confirmation, the SDK applies size limits and local checks, then sends only the confirmed URL over HTTPS using `POST /v1/analyze-link`. Message-text analysis is a future API feature and must be a separate, explicit consent choice.
4. The backend combines deterministic rules, reputation feeds, domain analysis, and optional ML. It returns risk, confidence, evidence, and recommended next steps.
5. The app explains the result and provides actions such as copy/report. Do not open a link automatically.

## Platform constraints

- Android Sharesheet gives the app only content another app explicitly shares; it does not grant general access to private conversations.
- Do not request SMS, notification-listener, accessibility, or mail-account permissions for the opt-in share flow. These permissions are unnecessary for user-shared content and would increase privacy risk.
- iOS can support a companion app and Share Extension for user-selected content, but it needs a separate Swift implementation and extension-specific memory/network constraints. The Kotlin SDK does not run on iOS; share the API contract and test vectors across platforms instead.
- A mobile library cannot be embedded into WhatsApp, Gmail, or another third-party app without that app developer's cooperation. A user-facing checker app can still accept content through the OS share flow.

## API contract

Use versioned endpoints with bounded payloads. `POST /v1/analyze-link` accepts a single explicit HTTP/HTTPS URL and provider opt-ins; `POST /v1/analyze-browser-session` accepts the browser's aggregated request metadata. Both return the same verdict schema. Message-text analysis is not implemented by these endpoints. Treat network errors and insufficient evidence as `unknown`; do not label them safe.

## Security and privacy

- Use Android Keystore-backed storage for any refresh credential. Keep server/feed secrets only on the backend.
- Do not persist or log submitted text on device or server by default. If users save results, store them locally with a delete-all control and no message body.
- Scrub email addresses, phone numbers, URL query values, and message text from diagnostic logs and crash reports.
- Set TLS-only networking, API timeouts, request-size limits, rate limits, and an explicit retention policy. Avoid third-party analytics that capture screen contents or pasted text.
- Clearly state that a low-risk result is not a guarantee and that TLS/HTTPS does not establish that a site or sender is legitimate.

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

The complete mobile product includes the Android app, share flow, Kotlin SDK and partner sample, plus an iOS app/share extension implemented in Swift against the shared API contract. Both platforms provide URL-only and explicit message-text analysis, redaction controls, explainable results, and user-controlled local history.
