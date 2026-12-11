# CyberFeed CRXVet

**CyberFeed CRXVet** is a 100% client-side, static Chrome extension security & privacy auditor built under the **CyberFeed Security Suite** and deployed directly on **GitHub Pages**.

- **Live App (with Built-In Demo Video):** https://ihackpy.github.io/CyberFeedCRXVet/
- **Direct Demo Video (WebM):** [Watch or Download Demo](https://ihackpy.github.io/CyberFeedCRXVet/demo/cyberfeed-crxvet-realworld-demo.webm) — audits **Dark Reader v4.9.137** (`.zip`), **uBlock Origin v1.77.4** (`.crx` CRX3), and the built-in **Critical CVE** OSV.dev lookup.

## Key Capabilities

- **Client-Side & Zero Execution:** Every parser, static scanner, permission auditor, privacy verifier, and scoring engine runs directly in browser memory without executing uploaded extension code.
- **Extension ID & Chrome Web Store URL Parser:** Validates 32-character Chrome Extension IDs (`[a-p]{32}`) and Chrome Web Store URLs, with CORS guidance for dropping `.crx` / `.zip` / `manifest.json` packages or pasting store permissions manually.
- **In-Memory CRX2 / CRX3 & ZIP Unpacker:** Strips `Cr24` binary headers (CRX2 and CRX3) and decompresses ZIP entries in browser memory with path-traversal and decompression-budget guards.
- **Permission, Manifest & Comment-Safe Code Auditor:** Scores risky permissions and combinations (`<all_urls>`, `cookies`, `webRequest`, `clipboardRead`, `debugger`, `nativeMessaging`, `management`, `scripting`), MV2 vs MV3 compliance, CSP directives (`unsafe-eval`, `unsafe-inline`, `http://`), `web_accessible_resources`, outbound endpoints (trackers, webhooks, external AI APIs), and static code sinks (`eval`, `new Function`, `innerHTML`, remote script loading) with linear comment stripping.
- **Bundled Library & Keyless OSV.dev CVE Mapper:** Detects bundled JS libraries (`jQuery`, `Lodash`, `Axios`, `Moment`, `Handlebars`, `PDF.js`, `AngularJS`, `Bootstrap`, etc.) and queries `https://api.osv.dev/v1/querybatch` directly from the browser with offline advisory fallback.
- **Deterministic Privacy Policy & Contradiction Engine:** Inspects Privacy Policy claims deterministically and flags **Critical** / **High** contradictions when "zero data collection / local-only" claims conflict with invasive permissions or outbound endpoints.
- **0–100 Security Score & Exportable Reports:** Computes **Safe to Use**, **Use With Caution (Review Issues)**, or **Do Not Install** verdicts plus downloadable JSON and Markdown reports.

## CyberFeed Security Suite

- **CyberFeed** (*Daily Threat Intelligence Brain Map*): https://ihackpy.github.io/CyberFeed/
- **ScopeGuard** (*Zero-Trust AI Agent & MCP Permission Auditor*): https://ihackpy.github.io/ScopeGuard/
- **CyberFeed CRXVet** (*Chrome Extension Security & Privacy Auditor*): https://ihackpy.github.io/CyberFeedCRXVet/

## Running Tests Locally

```bash
node tests/run-tests.mjs
```
