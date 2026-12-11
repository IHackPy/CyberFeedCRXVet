/**
 * Permission risk weights, descriptions, combination rules, and outbound domain classifiers.
 */

export const PERMISSION_CATALOG = {
  "<all_urls>": {
    severity: "Critical",
    category: "Host Access",
    weight: 28,
    summary: "Grants read/write access to every website URL, including banking, email, and intranet apps.",
  },
  "*://*/*": {
    severity: "Critical",
    category: "Host Access",
    weight: 28,
    summary: "Wildcard host access across all HTTP and HTTPS domains.",
  },
  "http://*/*": {
    severity: "High",
    category: "Host Access",
    weight: 20,
    summary: "Broad wildcard access to all unencrypted HTTP sites.",
  },
  "https://*/*": {
    severity: "Critical",
    category: "Host Access",
    weight: 26,
    summary: "Wildcard access across all HTTPS sites.",
  },
  debugger: {
    severity: "Critical",
    category: "Instrumentation",
    weight: 30,
    summary: "Attaches Chrome DevTools debugger to read/modify network traffic, DOM, cookies, and JS execution across tabs.",
  },
  nativeMessaging: {
    severity: "High",
    category: "OS Bridge",
    weight: 22,
    summary: "Communicates directly with native OS executables outside the browser sandbox.",
  },
  cookies: {
    severity: "High",
    category: "Session & Auth",
    weight: 20,
    summary: "Reads and modifies HTTP cookies, including session and authentication tokens for permitted hosts.",
  },
  webRequestBlocking: {
    severity: "High",
    category: "Network Interception",
    weight: 20,
    summary: "Intercepts, blocks, redirects, or modifies live HTTP requests and headers synchronously (MV2).",
  },
  webRequest: {
    severity: "High",
    category: "Network Interception",
    weight: 16,
    summary: "Observes and inspects live network requests, headers, and URLs across permitted hosts.",
  },
  declarativeNetRequest: {
    severity: "Medium",
    category: "Network Filtering",
    weight: 9,
    summary: "Blocks or modifies network requests using declarative rules (safer MV3 model).",
  },
  declarativeNetRequestWithHostAccess: {
    severity: "High",
    category: "Network Filtering",
    weight: 15,
    summary: "Modifies or redirects requests dynamically on permitted host origins.",
  },
  clipboardRead: {
    severity: "High",
    category: "Sensitive Data",
    weight: 20,
    summary: "Reads clipboard contents silently, risking exposure of copied passwords, keys, and PII.",
  },
  clipboardWrite: {
    severity: "Low",
    category: "Clipboard",
    weight: 4,
    summary: "Writes content to the system clipboard.",
  },
  scripting: {
    severity: "High",
    category: "Code Injection",
    weight: 14,
    summary: "Injects JavaScript and CSS dynamically into web pages matching host permissions.",
  },
  management: {
    severity: "High",
    category: "Browser Control",
    weight: 18,
    summary: "Lists, enables, disables, or uninstalls other installed browser extensions.",
  },
  proxy: {
    severity: "Critical",
    category: "Network Routing",
    weight: 26,
    summary: "Reconfigures browser proxy settings, capable of routing all traffic through an attacker-controlled server.",
  },
  privacy: {
    severity: "High",
    category: "Browser Security",
    weight: 16,
    summary: "Modifies sensitive Chrome privacy/security settings (Safe Browsing, autofill, network prediction).",
  },
  history: {
    severity: "High",
    category: "Browsing Telemetry",
    weight: 16,
    summary: "Reads and modifies the user's full Chrome browsing history.",
  },
  downloads: {
    severity: "Medium",
    category: "File System",
    weight: 12,
    summary: "Initiates, monitors, and opens downloaded files.",
  },
  "downloads.open": {
    severity: "High",
    category: "File System",
    weight: 18,
    summary: "Can automatically open downloaded files on the user's operating system.",
  },
  tabs: {
    severity: "Medium",
    category: "Browsing Metadata",
    weight: 10,
    summary: "Reads full URLs, titles, and favicons of all open browser tabs.",
  },
  bookmarks: {
    severity: "Medium",
    category: "User Data",
    weight: 8,
    summary: "Reads and modifies saved bookmarks.",
  },
  geolocation: {
    severity: "Medium",
    category: "Location",
    weight: 10,
    summary: "Accesses the user's physical geolocation.",
  },
  desktopCapture: {
    severity: "High",
    category: "Screen Capture",
    weight: 18,
    summary: "Captures video/screenshots of the user's entire desktop or application windows.",
  },
  tabCapture: {
    severity: "High",
    category: "Media Capture",
    weight: 15,
    summary: "Captures live audio/video streams from browser tabs.",
  },
  pageCapture: {
    severity: "Medium",
    category: "Page Access",
    weight: 12,
    summary: "Saves full MHTML snapshots of web pages.",
  },
  identity: {
    severity: "Medium",
    category: "Authentication",
    weight: 10,
    summary: "Requests OAuth2 tokens and signed-in browser profile identity.",
  },
  browsingData: {
    severity: "Medium",
    category: "Browser State",
    weight: 9,
    summary: "Clears browsing history, cache, and cookies.",
  },
  webNavigation: {
    severity: "Medium",
    category: "Browsing Telemetry",
    weight: 10,
    summary: "Tracks every page navigation event in real time.",
  },
  activeTab: {
    severity: "Low",
    category: "Scoped Access",
    weight: 2,
    summary: "Temporary access to the active tab only when explicitly invoked by the user.",
  },
  storage: {
    severity: "Low",
    category: "Storage",
    weight: 1,
    summary: "Stores extension state and user preferences locally or via Chrome sync.",
  },
  alarms: {
    severity: "Low",
    category: "Scheduling",
    weight: 1,
    summary: "Schedules periodic background wakeups.",
  },
  contextMenus: {
    severity: "Low",
    category: "UI",
    weight: 1,
    summary: "Adds entries to the browser right-click context menu.",
  },
};

export const DANGEROUS_COMBINATIONS = [
  {
    id: "combo-cookie-webrequest-allurls",
    severity: "Critical",
    title: "Full Session & Traffic Interception Combination",
    requiresBroadHost: true,
    requiredAll: ["cookies"],
    requiredAny: ["webRequest", "webRequestBlocking"],
    detail:
      "Combining wildcard host access with `cookies` and `webRequest` allows reading/exfiltrating authenticated session tokens and live request payloads across every website.",
  },
  {
    id: "combo-allurls-cookies",
    severity: "Critical",
    title: "Cross-Site Cookie Harvesting Surface",
    requiresBroadHost: true,
    requiredAll: ["cookies"],
    requiredAny: [],
    detail:
      "Broad host access paired with `cookies` permits reading authentication cookies for arbitrary third-party websites.",
  },
  {
    id: "combo-allurls-clipboard",
    severity: "Critical",
    title: "Broad Host Access + Silent Clipboard Reading",
    requiresBroadHost: true,
    requiredAll: ["clipboardRead"],
    requiredAny: [],
    detail:
      "Combining `clipboardRead` with broad host/background access allows silent capture of copied passwords, 2FA codes, and wallet seed phrases.",
  },
  {
    id: "combo-debugger-broad",
    severity: "Critical",
    title: "Unrestricted DevTools Debugger Instrumentation",
    requiresBroadHost: false,
    requiredAll: ["debugger"],
    requiredAny: [],
    detail:
      "The `debugger` permission bypasses standard content-script isolation and can inspect/modify any tab's memory, DOM, and network responses.",
  },
  {
    id: "combo-native-broad",
    severity: "Critical",
    title: "Wildcard Web Access + Native OS Messaging Bridge",
    requiresBroadHost: true,
    requiredAll: ["nativeMessaging"],
    requiredAny: [],
    detail:
      "Untrusted web data from arbitrary hosts could be bridged to a native OS binary via `nativeMessaging`.",
  },
  {
    id: "combo-proxy-intercept",
    severity: "Critical",
    title: "Proxy Routing + Network Inspection",
    requiresBroadHost: false,
    requiredAll: ["proxy"],
    requiredAny: ["webRequest", "webRequestBlocking", "cookies"],
    detail:
      "Controlling browser `proxy` configuration alongside request/cookie permissions enables full traffic interception.",
  },
  {
    id: "combo-management-downloads",
    severity: "High",
    title: "Extension Management + File Downloads",
    requiresBroadHost: false,
    requiredAll: ["management", "downloads"],
    requiredAny: [],
    detail:
      "Ability to alter/disable security extensions while triggering downloads increases risk of malicious payload delivery.",
  },
  {
    id: "combo-scripting-broad",
    severity: "High",
    title: "Dynamic Script Injection Across All Websites",
    requiresBroadHost: true,
    requiredAll: ["scripting"],
    requiredAny: [],
    detail:
      "`scripting` combined with broad host permissions allows injecting arbitrary code into every visited site.",
  },
  {
    id: "combo-tabs-history",
    severity: "High",
    title: "Full Browsing Activity & History Profiling",
    requiresBroadHost: false,
    requiredAll: ["tabs", "history"],
    requiredAny: [],
    detail:
      "Together, `tabs` and `history` expose comprehensive historical and real-time browsing behavior.",
  },
];

export const TRACKER_DOMAINS = [
  "google-analytics.com",
  "analytics.google.com",
  "googletagmanager.com",
  "region1.google-analytics.com",
  "segment.io",
  "api.segment.io",
  "mixpanel.com",
  "api.mixpanel.com",
  "amplitude.com",
  "api.amplitude.com",
  "hotjar.com",
  "clarity.ms",
  "sentry.io",
  "fullstory.com",
  "posthog.com",
  "heapanalytics.com",
  "connect.facebook.net",
  "doubleclick.net",
  "plausible.io",
];

export const AI_INFERENCE_DOMAINS = [
  "api.openai.com",
  "api.anthropic.com",
  "generativelanguage.googleapis.com",
  "api-inference.huggingface.co",
  "openrouter.ai",
  "api.cohere.ai",
  "api.groq.com",
  "api.mistral.ai",
  "api.together.xyz",
  "api.deepseek.com",
];

export const EXFIL_WEBHOOK_DOMAINS = [
  "webhook.site",
  "ngrok.io",
  "ngrok-free.app",
  "api.telegram.org",
  "discord.com",
  "discordapp.com",
  "pastebin.com",
  "pipedream.net",
  "requestbin.com",
];
