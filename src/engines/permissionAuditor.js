/**
 * Permission, Manifest, CSP, Web Accessible Resources, and Outbound Endpoint Auditor.
 */

import {
  AI_INFERENCE_DOMAINS,
  DANGEROUS_COMBINATIONS,
  EXFIL_WEBHOOK_DOMAINS,
  PERMISSION_CATALOG,
  TRACKER_DOMAINS,
} from "../data/permissionRules.js";

const BROAD_HOST_PATTERNS = new Set([
  "<all_urls>",
  "*://*/*",
  "http://*/*",
  "https://*/*",
  "*://*.com/*",
]);

const URL_REGEX = /\b(https?:\/\/[^\s"'`<>()[\]{}\\]+|wss?:\/\/[^\s"'`<>()[\]{}\\]+)/gi;

function isBroadHost(pattern) {
  if (typeof pattern !== "string") return false;
  const p = pattern.trim();
  if (BROAD_HOST_PATTERNS.has(p)) return true;
  return /^\*:\/\/\*(?:\/\*|$)/.test(p) || /^https?:\/\/\*(?:\/\*|$)/.test(p);
}

function classifyHostname(hostname, fullUrl) {
  const host = hostname.toLowerCase();
  const lowerUrl = fullUrl.toLowerCase();

  // Ignore common schema/standard/example namespaces
  if (
    host === "www.w3.org" ||
    host === "schemas.openxmlformats.org" ||
    host === "json-schema.org" ||
    host === "localhost" ||
    host === "127.0.0.1"
  ) {
    return { category: "Benign / Standard", risk: "Low" };
  }

  if (
    EXFIL_WEBHOOK_DOMAINS.some((d) => host === d || host.endsWith(`.${d}`)) ||
    lowerUrl.includes("/api/webhooks/")
  ) {
    return { category: "Webhook / Exfil Risk", risk: "Critical" };
  }

  if (AI_INFERENCE_DOMAINS.some((d) => host === d || host.endsWith(`.${d}`))) {
    return { category: "External AI API", risk: "High" };
  }

  if (
    TRACKER_DOMAINS.some((d) => host === d || host.endsWith(`.${d}`)) ||
    /^(analytics|telemetry|metrics|tracking|tracker|stats)\./i.test(host)
  ) {
    return { category: "Tracker / Telemetry", risk: "High" };
  }

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    return { category: "Raw IP Endpoint", risk: "High" };
  }

  if (lowerUrl.startsWith("http://")) {
    return { category: "Insecure HTTP", risk: "High" };
  }

  if (host === "chromewebstore.google.com" || host === "chrome.google.com") {
    return { category: "Chrome Web Store", risk: "Low" };
  }

  return { category: "External Domain", risk: "Medium" };
}

function extractEndpointsFromText(text, sourceLocation, endpointMap) {
  if (typeof text !== "string" || !text) return;
  URL_REGEX.lastIndex = 0;
  let match;
  while ((match = URL_REGEX.exec(text)) !== null) {
    let rawUrl = match[1].replace(/[.,;:'")]+$/, "");
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      continue;
    }

    const hostname = parsed.hostname;
    if (
      !hostname ||
      hostname.includes("*") ||
      !/^[a-z0-9.-]+$/i.test(hostname) ||
      (!hostname.includes(".") && hostname !== "localhost")
    ) {
      continue;
    }

    const classification = classifyHostname(hostname, rawUrl);
    const key = `${parsed.protocol}//${hostname}${parsed.pathname}`;

    if (!endpointMap.has(key)) {
      endpointMap.set(key, {
        url: rawUrl,
        origin: `${parsed.protocol}//${hostname}`,
        hostname,
        protocol: parsed.protocol,
        category: classification.category,
        risk: classification.risk,
        locations: new Set([sourceLocation]),
      });
    } else {
      endpointMap.get(key).locations.add(sourceLocation);
    }
  }
}

function analyzeCspString(cspString, location, findings) {
  if (typeof cspString !== "string" || !cspString.trim()) return;
  const lower = cspString.toLowerCase();

  if (lower.includes("'unsafe-eval'") || lower.includes("unsafe-eval")) {
    findings.push({
      id: `csp-unsafe-eval-${location}`,
      severity: "Critical",
      category: "CSP",
      title: "Content Security Policy allows 'unsafe-eval'",
      detail:
        "Allowing 'unsafe-eval' in extension CSP enables eval() and dynamic code execution, increasing XSS and RCE exposure.",
      location,
      remediation: "Remove 'unsafe-eval' from content_security_policy.",
    });
  }

  if (lower.includes("'unsafe-inline'") || lower.includes("unsafe-inline")) {
    findings.push({
      id: `csp-unsafe-inline-${location}`,
      severity: "High",
      category: "CSP",
      title: "Content Security Policy allows 'unsafe-inline'",
      detail:
        "Allowing 'unsafe-inline' permits inline script or style execution inside extension pages, weakening XSS defenses.",
      location,
      remediation: "Move inline scripts to external bundled files and remove 'unsafe-inline'.",
    });
  }

  if (/\bhttp:\/\/[^\s;]+/i.test(cspString)) {
    findings.push({
      id: `csp-http-source-${location}`,
      severity: "Critical",
      category: "CSP",
      title: "CSP permits insecure http:// source",
      detail:
        "Unencrypted http:// script or object sources in CSP allow MitM attackers to inject malicious code into the extension.",
      location,
      remediation: "Remove all http:// sources from CSP and prohibit remote script execution.",
    });
  }

  if (/script-src[^;]*https:\/\//i.test(cspString)) {
    findings.push({
      id: `csp-remote-script-${location}`,
      severity: "High",
      category: "CSP",
      title: "CSP allows remote HTTPS script loading",
      detail:
        "Remotely hosted scripts bypass static review and violate Manifest V3 security guarantees.",
      location,
      remediation: "Bundle all JavaScript locally inside the extension package.",
    });
  }
}

/**
 * Runs manifest, permission, CSP, WAR, and outbound endpoint audit.
 * @param {object} pkg - Output from inspectExtensionPackage
 * @param {{ manualPermissions?: string[], manualHosts?: string[] }} [manual]
 */
export function auditPermissionsAndManifest(pkg, manual = {}) {
  const manifest = pkg.manifest || {};
  const findings = [];

  const rawPermissions = new Set([
    ...(Array.isArray(manifest.permissions) ? manifest.permissions : []),
    ...(Array.isArray(manual.manualPermissions) ? manual.manualPermissions : []),
  ]);

  const optionalPermissions = new Set(
    Array.isArray(manifest.optional_permissions) ? manifest.optional_permissions : []
  );

  // Separate host patterns placed inside MV2 `permissions` from API permissions
  const apiPermissions = new Set();
  const hostPermissions = new Set([
    ...(Array.isArray(manifest.host_permissions) ? manifest.host_permissions : []),
    ...(Array.isArray(manual.manualHosts) ? manual.manualHosts : []),
  ]);

  for (const perm of rawPermissions) {
    if (typeof perm !== "string") continue;
    const trimmed = perm.trim();
    if (!trimmed) continue;
    if (trimmed === "<all_urls>" || trimmed.includes("://")) {
      hostPermissions.add(trimmed);
    } else {
      apiPermissions.add(trimmed);
    }
  }

  if (Array.isArray(manifest.content_scripts)) {
    for (const cs of manifest.content_scripts) {
      if (Array.isArray(cs?.matches)) {
        for (const m of cs.matches) {
          if (typeof m === "string" && m.trim()) {
            hostPermissions.add(m.trim());
          }
        }
      }
    }
  }

  // Build normalized permission inventory
  const evaluatedPermissions = [];
  let hasBroadHostAccess = false;

  for (const host of hostPermissions) {
    const broad = isBroadHost(host);
    if (broad) hasBroadHostAccess = true;
    const catalog = Object.hasOwn(PERMISSION_CATALOG, host)
      ? PERMISSION_CATALOG[host]
      : null;
    const severity = catalog?.severity || (broad ? "Critical" : "Medium");
    const summary =
      catalog?.summary ||
      (broad
        ? "Wildcard host permission grants access across virtually all websites."
        : `Grants host access to ${host}.`);
    evaluatedPermissions.push({
      name: host,
      type: "Host Pattern",
      severity,
      category: "Host Access",
      weight: catalog?.weight ?? (broad ? 26 : 8),
      summary,
      optional: false,
    });

    if (broad) {
      findings.push({
        id: `perm-broad-host-${host}`,
        severity: "High",
        category: "Permissions",
        title: `Broad host permission requested: ${host}`,
        detail: summary,
        location: "manifest.json (host_permissions / content_scripts)",
        remediation:
          "Restrict host permissions to specific required domains or use activeTab instead of wildcard access.",
      });
    } else if (/^http:\/\//i.test(host)) {
      findings.push({
        id: `perm-insecure-host-${host}`,
        severity: "Medium",
        category: "Permissions",
        title: `Unencrypted HTTP host pattern: ${host}`,
        detail: "Extension explicitly requests host access over unencrypted http://.",
        location: "manifest.json",
        remediation: "Prefer https:// host patterns where possible.",
      });
    }
  }

  for (const perm of apiPermissions) {
    const catalog = Object.hasOwn(PERMISSION_CATALOG, perm)
      ? PERMISSION_CATALOG[perm]
      : null;
    const severity = catalog?.severity || "Low";
    evaluatedPermissions.push({
      name: perm,
      type: "API Permission",
      severity,
      category: catalog?.category || "Extension API",
      weight: catalog?.weight ?? 3,
      summary: catalog?.summary || `Standard extension API permission (${perm}).`,
      optional: false,
    });

    if (severity === "Critical" || severity === "High") {
      findings.push({
        id: `perm-api-${perm}`,
        severity,
        category: "Permissions",
        title: `High-risk API permission: ${perm}`,
        detail: catalog.summary,
        location: "manifest.json (permissions)",
        remediation: `Verify that the extension's core functionality strictly requires '${perm}'.`,
      });
    }
  }

  for (const perm of optionalPermissions) {
    const catalog = Object.hasOwn(PERMISSION_CATALOG, perm)
      ? PERMISSION_CATALOG[perm]
      : null;
    evaluatedPermissions.push({
      name: perm,
      type: "Optional Permission",
      severity: catalog?.severity || "Low",
      category: catalog?.category || "Optional API",
      weight: Math.ceil((catalog?.weight ?? 2) * 0.5),
      summary: catalog?.summary || `Optional permission (${perm}) requested at runtime.`,
      optional: true,
    });
  }

  // Check dangerous combinations
  const matchedCombinations = [];
  for (const combo of DANGEROUS_COMBINATIONS) {
    if (combo.requiresBroadHost && !hasBroadHostAccess) continue;
    const hasAll = combo.requiredAll.every((p) => apiPermissions.has(p));
    const hasAny =
      combo.requiredAny.length === 0 ||
      combo.requiredAny.some((p) => apiPermissions.has(p));

    if (hasAll && hasAny) {
      matchedCombinations.push(combo);
      findings.push({
        id: combo.id,
        severity: combo.severity,
        category: "Permission Combination",
        title: combo.title,
        detail: combo.detail,
        location: "manifest.json",
        remediation:
          "Avoid pairing broad host permissions with sensitive APIs like cookies, webRequest, clipboardRead, or debugger.",
      });
    }
  }

  // Manifest V2 vs V3 checks
  const mv = manifest.manifest_version;
  if (mv === 2) {
    findings.push({
      id: "manifest-mv2-deprecated",
      severity: "Medium",
      category: "Manifest Compliance",
      title: "Deprecated Manifest V2 architecture",
      detail:
        "Extension uses Manifest V2, which Chrome has deprecated in favor of Manifest V3's stricter service-worker and CSP security model.",
      location: "manifest.json (manifest_version)",
      remediation: "Migrate to Manifest V3 with declarativeNetRequest and isolated service workers.",
    });
    if (manifest.background?.persistent === true) {
      findings.push({
        id: "manifest-mv2-persistent-bg",
        severity: "Low",
        category: "Manifest Compliance",
        title: "Persistent MV2 background page enabled",
        detail: "Persistent background pages remain loaded continuously in memory.",
        location: "manifest.json (background.persistent)",
        remediation: "Use an event page or MV3 service_worker.",
      });
    }
  }

  // CSP analysis
  const csp = manifest.content_security_policy;
  if (typeof csp === "string") {
    analyzeCspString(csp, "manifest.json (content_security_policy)", findings);
  } else if (csp && typeof csp === "object") {
    if (csp.extension_pages) {
      analyzeCspString(
        csp.extension_pages,
        "manifest.json (content_security_policy.extension_pages)",
        findings
      );
    }
    if (csp.sandbox) {
      analyzeCspString(
        csp.sandbox,
        "manifest.json (content_security_policy.sandbox)",
        findings
      );
    }
  }

  // Web Accessible Resources analysis
  const war = manifest.web_accessible_resources;
  if (Array.isArray(war) && war.length > 0) {
    if (typeof war[0] === "string") {
      const hasWildcard = war.some((r) => r.includes("*") || /\.(js|json)$/i.test(r));
      if (hasWildcard) {
        findings.push({
          id: "war-mv2-broad",
          severity: "Medium",
          category: "Manifest Exposure",
          title: "Broad MV2 web_accessible_resources exposure",
          detail:
            "Exposing wildcard or script/JSON resources globally allows any visited website to fingerprint or probe extension internals.",
          location: "manifest.json (web_accessible_resources)",
          remediation: "Limit exposed resources to strictly necessary non-sensitive assets.",
        });
      }
    } else {
      for (let i = 0; i < war.length; i++) {
        const entry = war[i];
        const matches = Array.isArray(entry?.matches) ? entry.matches : [];
        if (matches.some((m) => isBroadHost(m))) {
          findings.push({
            id: `war-mv3-broad-${i}`,
            severity: "Medium",
            category: "Manifest Exposure",
            title: "web_accessible_resources exposed to all origins",
            detail: `Resources (${(entry.resources || []).slice(0, 4).join(", ")}) are exposed to ${matches.join(", ")}, enabling cross-site extension fingerprinting.`,
            location: `manifest.json (web_accessible_resources[${i}])`,
            remediation: "Restrict 'matches' to specific trusted domains and set use_dynamic_url where appropriate.",
          });
        }
      }
    }
  }

  // Externally connectable
  if (Array.isArray(manifest.externally_connectable?.matches)) {
    const broadExt = manifest.externally_connectable.matches.filter((m) => isBroadHost(m));
    if (broadExt.length > 0) {
      findings.push({
        id: "manifest-ext-connectable-broad",
        severity: "High",
        category: "Manifest Exposure",
        title: "Wildcard externally_connectable matches",
        detail: `Arbitrary websites (${broadExt.join(", ")}) can send runtime messages directly to this extension's background context.`,
        location: "manifest.json (externally_connectable.matches)",
        remediation: "Restrict externally_connectable.matches to explicitly owned domains.",
      });
    }
  }

  // Extract & classify outbound endpoints across manifest + JS/HTML
  const endpointMap = new Map();
  if (pkg.manifest) {
    extractEndpointsFromText(JSON.stringify(pkg.manifest), "manifest.json", endpointMap);
  }
  for (const js of pkg.jsFiles || []) {
    extractEndpointsFromText(js.content, js.path, endpointMap);
  }
  for (const html of pkg.htmlFiles || []) {
    extractEndpointsFromText(html.content, html.path, endpointMap);
  }

  const endpoints = Array.from(endpointMap.values()).map((ep) => ({
    ...ep,
    locations: Array.from(ep.locations),
  }));

  for (const ep of endpoints) {
    if (ep.category === "Webhook / Exfil Risk") {
      findings.push({
        id: `endpoint-exfil-${ep.hostname}`,
        severity: "Critical",
        category: "Suspicious Endpoint",
        title: `Suspicious webhook / exfiltration endpoint: ${ep.hostname}`,
        detail: `Extension references ${ep.url}, commonly abused for unauthenticated telemetry exfiltration.`,
        location: ep.locations.slice(0, 3).join(", "),
        remediation: "Remove webhook/tunnel endpoints and audit all outbound data transmissions.",
      });
    } else if (ep.category === "External AI API") {
      findings.push({
        id: `endpoint-ai-${ep.hostname}`,
        severity: "High",
        category: "External AI Endpoint",
        title: `External AI inference API detected: ${ep.hostname}`,
        detail: `Extension references ${ep.origin}, indicating page or user data may be sent to external LLM/AI servers.`,
        location: ep.locations.slice(0, 3).join(", "),
        remediation: "Ensure external AI data sharing is explicitly disclosed in the Privacy Policy with opt-in consent.",
      });
    } else if (ep.category === "Tracker / Telemetry") {
      findings.push({
        id: `endpoint-tracker-${ep.hostname}`,
        severity: "High",
        category: "Telemetry & Trackers",
        title: `Third-party analytics / tracker endpoint: ${ep.hostname}`,
        detail: `Extension embeds references to tracking/telemetry domain ${ep.origin}.`,
        location: ep.locations.slice(0, 3).join(", "),
        remediation: "Remove third-party trackers or clearly disclose analytics collection in the Privacy Policy.",
      });
    } else if (ep.category === "Raw IP Endpoint") {
      findings.push({
        id: `endpoint-rawip-${ep.hostname}`,
        severity: "High",
        category: "Suspicious Endpoint",
        title: `Hardcoded raw IP address endpoint: ${ep.hostname}`,
        detail: `Communicating with raw IP (${ep.url}) bypasses domain reputation & certificate transparency checks.`,
        location: ep.locations.slice(0, 3).join(", "),
        remediation: "Use TLS-verified named endpoints owned by the publisher.",
      });
    } else if (ep.category === "Insecure HTTP") {
      findings.push({
        id: `endpoint-http-${ep.hostname}`,
        severity: "Medium",
        category: "Transport Security",
        title: `Unencrypted http:// endpoint referenced: ${ep.hostname}`,
        detail: `URL ${ep.url} uses plaintext HTTP without TLS encryption.`,
        location: ep.locations.slice(0, 3).join(", "),
        remediation: "Upgrade all outbound endpoints to HTTPS.",
      });
    }
  }

  return {
    manifestVersion: mv || null,
    apiPermissions: Array.from(apiPermissions),
    hostPermissions: Array.from(hostPermissions),
    optionalPermissions: Array.from(optionalPermissions),
    hasBroadHostAccess,
    evaluatedPermissions,
    matchedCombinations,
    endpoints,
    findings,
  };
}
