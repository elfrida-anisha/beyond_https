# Beyond HTTPS Chrome Extension

This extension is built with [WXT](https://wxt.dev) + Vite + React (Manifest V3).

## Why is there no `manifest.json` in the root `chrome/` folder?

In WXT projects, `manifest.json` is not kept as a static source file. Instead, it is dynamically generated from `wxt.config.ts` during build time into:

```
chrome/.output/chrome-mv3/manifest.json
```

## How to Load into Google Chrome

1. Build the extension:
   ```bash
   cd chrome
   npm install
   npm run build
   ```
2. Open Google Chrome and navigate to:
   ```
   chrome://extensions
   ```
3. Enable **Developer mode** (toggle in the top-right corner).
4. Click **Load unpacked** (top-left button).
5. In the file picker, select the build output directory:
   ```
   C:\Users\prajw\Documents\beyond_git\chrome\.output\chrome-mv3
   ```
   *(Do NOT select the `chrome/` root folder, select `chrome/.output/chrome-mv3` where `manifest.json` lives)*.
6. Click the **Beyond HTTPS** toolbar icon to open its Chrome side panel. Chrome requires this click; extensions cannot force the native side panel open on every page load.

## Development Mode

To start WXT development server with live reload:
```bash
npm run dev
```
WXT will automatically launch or reload Chrome with the unpacked extension loaded from `.output/chrome-mv3`.

The production build uses `https://beyond-https.vercel.app` by default. For a production build in PowerShell, override any local env file with:

```powershell
$env:WXT_API_BASE_URL = 'https://beyond-https.vercel.app'
npm run build
```

To test against a local backend, set `WXT_API_BASE_URL=http://127.0.0.1:8000` before building. A low-risk result is labeled as a recognized domain only when the API includes the `verified_canonical_domain` evidence signal; otherwise it remains a regular low-risk result.
