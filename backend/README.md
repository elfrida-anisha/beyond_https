# Analysis API

Development server for the browser-session and explicit link-analysis endpoints. It does not accept request bodies or page contents.

## Deploy to Vercel

This folder is the Vercel project root. Import the repository and set **Root Directory** to `backend`. Vercel detects the FastAPI application exported as `app` from `index.py`; dependencies are installed from `requirements.txt`. After deployment, the dashboard is at `/`, and the API docs are at `/docs` on the assigned `*.vercel.app` domain.

For persistent visit history, install a Postgres integration such as Neon or Supabase from the Vercel Marketplace, connect it to this project, and ensure `POSTGRES_URL` is present in the Vercel environment. Run [`migrations/001_visit_history.sql`](migrations/001_visit_history.sql) once in the database SQL editor. History stores a SHA-256 hash of the extension's random sync key, page URLs with query values removed, and timestamps; it retains 90 days and the dashboard key is required to read or clear it. No account is created. Sync is off until the user enables it in the extension.

Add provider credentials as Vercel environment variables from `.env.example` (do not upload `.env`). Set `CHROME_EXTENSION_ID` to the stable Chrome extension ID when available. The extension must be built separately with `WXT_API_BASE_URL` set to the deployed API origin; copy `chrome/.env.example` to `chrome/.env.local`, edit the URL, and run `npm run build` in `chrome/`.

The link-analysis endpoints have no client authentication or distributed rate limiting, so treat this as a demo deployment and monitor usage. History operations require the unguessable per-device sync key and are capped at 2,000 writes per key per day. Do not enable `URLVET_API_BASE_URL` with a localhost address on Vercel: the scanner must be separately hosted at a reachable HTTPS address. Keep provider keys server-side.

From this directory, create and activate a virtual environment, install `requirements.txt`, then run:

```powershell
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

For the optional self-hosted scanner, run [url.vet](https://github.com/urlvet/urlvet) separately. Its documented quick start is to clone that repository and run `make start`; the API listens on port 8080. Set `URLVET_API_BASE_URL=http://127.0.0.1:8080` in this backend's `.env`. The Docker daemon must be running for url.vet's stack. Keep its scan service isolated: it actively fetches submitted URLs and follows redirects.

The API docs are available at `http://127.0.0.1:8000/docs`. Provider checks are opt-in per analysis in the extension. Put keys in `backend/.env` (copy the field names from `.env.example`); the backend loads that file on startup. Never commit or share this file:

- `URLSCAN_API_KEY` searches recent historical reports by hostname; it does not submit a new scan.
- `URLVET_API_BASE_URL` points to your self-hosted url.vet API (default example: `http://127.0.0.1:8080`). The lookup is opt-in and sends the exact URL to that service. url.vet performs a live scan and may fetch the target page; isolate the scanner and restrict its network access.
- `GOOGLE_SAFE_BROWSING_API_KEY` uses Safe Browsing v5. Request-graph analysis checks the HTTPS host root; the explicit “Check this exact link” action checks the selected full URL, including path and query. Only enable that provider after reviewing the disclosure. Google Safe Browsing is non-commercial; Google recommends Web Risk for commercial deployments.
- RDAP domain-age checks use public IANA RDAP bootstrap data and registry services; no key is required. Age is only a weak heuristic.
- `GROQ_API_KEY` enables a short evidence explanation. `GROQ_MODEL` defaults to `openai/gpt-oss-20b`. Groq receives the hostname plus generated findings and provider statuses; its output does not affect the score or verdict.

`POST /v1/analyze-link` accepts one absolute HTTP/HTTPS URL and provider opt-ins. It rejects credentials and strips the fragment while preserving path and query. `POST /v1/analyze-browser-session` accepts aggregated request metadata, form structure counts (never values), and optional TLS state/fingerprint from Chrome. The optional url.vet adapter sends the submitted URL to your configured self-hosted scanner and converts its verdict into supporting evidence. Groq explains findings only; it cannot change the score or verdict.

Each provider's response and failures are shown separately. A provider match is evidence, not a guarantee, and a no-match response is not proof of safety. Never place provider keys in the extension.

Keep this development service bound to `127.0.0.1`; it has no client authentication yet. Production authentication, broader reputation providers, database persistence, and model calibration remain to be added.
