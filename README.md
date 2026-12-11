# CyberFeed CRXVet

**CyberFeed CRXVet** is a 100% free, zero-paid-API, static client-side browser extension security & privacy auditor built under the **CyberFeed** umbrella and designed to deploy directly to **GitHub Pages**.

## Key Capabilities

- **Zero Paid APIs & 100% Client-Side:** Every parser, static scanner, permission auditor, privacy verifier, and scoring engine runs directly in the browser without paid SaaS SDKs, LLM APIs, or backend proxies.
- **Extension ID & Chrome Web Store URL Parser:** Validates 32-character Chrome Extension IDs (`[a-p]{32}`) and Chrome Web Store URLs, with clear CORS-aware guidance for local `.crx` / `.zip` / `manifest.json` inspection or manual permission input.
- **In-Memory CRX2 / CRX3 & ZIP Unpacker:** Strips `Cr24` binary headers (CRX2 and CRX3) and unpacks ZIP archives in browser memory using pure JavaScript without executing any uploaded code.
- **Permission, Manifest & Code Risk Auditor:** Scores dangerous permissions and combinations (`<all_urls>`, `cookies`, `webRequest`, `clipboardRead`, `debugger`, `nativeMessaging`, `management`, `scripting`, etc.), MV2 vs MV3 compliance, CSP (`unsafe-eval`, `unsafe-inline`, `http://`), broad `web_accessible_resources`, outbound endpoints (trackers, webhooks, external AI APIs), and static code risk patterns (`eval`, `new Function`, `innerHTML`, remote scripts).
- **Bundled Library & Keyless OSV.dev CVE Mapper:** Detects bundled JS libraries (`jQuery`, `Lodash`, `Axios`, `Moment`, `Handlebars`, `PDF.js`, `AngularJS`, `Bootstrap`, etc.) and queries `https://api.osv.dev/v1/querybatch` directly from the browser with automatic fallback to a bundled offline advisory DB.
- **Deterministic Privacy Policy & Contradiction Engine:** Analyzes Privacy Policy claims deterministically and flags **Critical** / **High** contradictions when a policy claims "zero data collection / local-only" despite requesting invasive permissions or contacting external trackers/AI APIs.
- **0–100 Security Score & Exportable Reports:** Produces **Safe to Use**, **Use With Caution (Review Issues)**, or **Do Not Install** verdicts plus downloadable JSON and Markdown reports.

## Deploying to GitHub Pages

1. Push this repository to GitHub.
2. Open **Settings → Pages** in your GitHub repository.
3. Under **Build and deployment**, select **Deploy from a branch**, choose `main` and `/ (root)`, and save.
4. No build step is required (`.nojekyll` and relative `./` paths are included).

## Local Testing

```bash
npm test
```
