# Chrome URL phishing-check workflow

```mermaid
flowchart TD
  A[User opens a web page] --> B[Chrome extension observes permitted request metadata]
  B --> C[Collect top-level host, request counts, redirects, POST counts, form metadata, and available TLS details]
  C --> D{Monitoring enabled and permission granted?}
  D -- No --> E[Do not send analysis request]
  D -- Yes --> F[Build bounded browser-session payload]
  F --> G[POST /v1/analyze-browser-session over HTTPS]

  G --> H[Backend deterministic checks]
  H --> H1[Domain and URL signals]
  H --> H2[Request and redirect behavior]
  H --> H3[Forms, spoofing, and TLS metadata]
  H --> H4[Canonical-domain lookup]

  H1 --> I[Optional reputation checks selected by user]
  H2 --> I
  H3 --> I
  H4 --> J[Aggregate evidence into score, verdict, confidence, and recommendation]
  I --> J
  I -. optional .-> I1[urlscan.io]
  I -. optional .-> I2[Google Safe Browsing]
  I -. optional .-> I3[RDAP domain age]
  I -. optional .-> I4[Self-hosted url.vet]

  J --> K{Groq explanation enabled?}
  K -- Yes --> L[Explain existing findings only]
  K -- No --> M[Return assessment without AI explanation]
  L --> N[Return structured assessment]
  M --> N

  N --> O[Extension updates badge and shows a dismissible page toast; scores 35+ use red styling]
  O --> P[Keep page open; closing the toast suppresses it for this host during the browser session]
  N --> S[Side panel displays signals, sources, score, and recommendation when opened by the user]
  S --> Q[User can open the warning interstitial from the side panel for a high-risk result]

  T[User enters URL in side panel] --> U[POST /v1/analyze-link]
  U --> H
```

## Data boundaries

- The extension sends aggregated request metadata; it does not send page text, form values, passwords, or message contents.
- The URL entered by the user is submitted to the backend for link analysis. Optional external providers run only when enabled.
- Groq receives the host, collected findings, and provider statuses to explain them. It does not choose the verdict or change the score.
- A canonical-domain match is supporting reputation evidence, not proof that a page is safe. High-risk signals can still override it.
- Red styling begins at 35 points as an elevated-risk visual cue. Automatic browsing shows a toast and does not redirect the current tab; users can open the warning interstitial from the extension side panel for a high-risk result.
- Network failures or missing evidence should be presented as unavailable or unknown, never as proof of safety.
