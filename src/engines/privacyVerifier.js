/**
 * Deterministic Privacy Policy & Data-Sniffing Verifier (Zero Paid AI).
 * Performs rule/keyword/phrase analysis and detects Policy-vs-Permission & Code contradictions.
 */

const ZERO_COLLECTION_PATTERNS = [
  /\bwe\s+do\s+not\s+collect(?:\s+or\s+(?:store|transmit|share))?\s+any(?:\s+personal|\s+user|\s+browsing)?\s+data\b/i,
  /\b(?:has\s+)?never\s+collected(?:\s+and\s+will\s+never\s+collect)?\s+any(?:\s+personal|\s+user|\s+browsing)?\s+data\b/i,
  /\bnever\s+collects?\s+(?:any\s+)?(?:personal\s+|user\s+|browsing\s+)?data\b/i,
  /\bno\s+(?:user\s+|personal\s+|browsing\s+)?data\s+is\s+collected\b/i,
  /\bzero\s+data\s+collection\b/i,
  /\bdoes\s+not\s+collect(?:\s+or\s+transmit)?\s+any\s+(?:personal\s+)?data\b/i,
  /\b100%\s+(?:local|offline|private)\b/i,
  /\ball\s+data\s+(?:stays|remains|is\s+processed)\s+locally\b/i,
  /\bnever\s+(?:leaves|transmits|sends)\s+your\s+(?:browser|device|computer)\b/i,
];

const DATA_COLLECTION_PATTERNS = [
  /\bcollect(?:s|ing)?\s+(?:personal\s+information|browsing\s+history|urls?|web\s+pages?|page\s+content|cookies|ip\s+address|usage\s+data|device\s+information|email)\b/i,
  /\bwe\s+(?:may\s+)?collect\s+(?:and\s+process\s+)?(?:information|data)\b/i,
  /\bgather(?:s|ing)?\s+(?:analytics|telemetry|browsing|usage)\b/i,
];

const NO_SHARING_PATTERNS = [
  /\b(?:do\s+not|never|will\s+not)\s+(?:sell|share|transfer|disclose)\s+(?:your\s+)?(?:data|information)\s+(?:to|with)\s+third\s+parties\b/i,
  /\bno\s+third[- ]party\s+(?:sharing|tracking|analytics)\b/i,
];

const THIRD_PARTY_SHARING_PATTERNS = [
  /\bshare\s+(?:your\s+)?(?:data|information)\s+with\s+(?:third[- ]party|partners|affiliates|advertisers|service\s+providers|vendors)\b/i,
  /\bmay\s+(?:sell|monetize|license)\s+(?:data|information)\b/i,
  /\bthird[- ]party\s+(?:analytics|advertising|service\s+providers|ai\s+providers)\b/i,
];

const TELEMETRY_PATTERNS = [
  /\b(?:google\s+analytics|mixpanel|amplitude|sentry|telemetry|crash\s+reports?|usage\s+statistics|diagnostic\s+data)\b/i,
];

const NO_TELEMETRY_PATTERNS = [
  /\bno\s+(?:analytics|telemetry|tracking)\b/i,
  /\bdo\s+not\s+use\s+(?:analytics|cookies|trackers)\b/i,
];

const AI_DISCLOSURE_PATTERNS = [
  /\b(?:openai|anthropic|gemini|llm|large\s+language\s+model|artificial\s+intelligence|ai\s+(?:api|model|service|provider)|remote\s+server\s+processing)\b/i,
];

const NO_AI_REMOTE_PATTERNS = [
  /\bno\s+(?:[a-z]+\s+){0,4}(?:remote\s+server|cloud|external\s+ai)\s+processing\b/i,
  /\bprocessed\s+(?:strictly|entirely|only)\s+(?:on[- ]device|locally)\b/i,
];

const RETENTION_DELETION_PATTERNS = [
  /\b(?:retention|retain(?:ed)?\s+for|delete\s+your\s+data|data\s+deletion|opt[- ]out|gdpr|ccpa|right\s+to\s+erasure)\b/i,
];

function findMatchedSnippet(text, patterns) {
  for (const re of patterns) {
    const match = text.match(re);
    if (match) {
      const idx = match.index || 0;
      const start = Math.max(0, idx - 30);
      const end = Math.min(text.length, idx + match[0].length + 50);
      return text.slice(start, end).replace(/\s+/g, " ").trim();
    }
  }
  return null;
}

/**
 * Verifies privacy policy text deterministically and checks contradictions
 * against audited permissions, endpoints, and static code patterns.
 *
 * @param {string} policyText
 * @param {object} permAudit
 * @param {object} codeAudit
 */
export function verifyPrivacyPolicy(policyText, permAudit, codeAudit) {
  const text = typeof policyText === "string" ? policyText.trim() : "";
  const hasPolicy = text.length >= 25;
  const findings = [];
  const contradictions = [];

  const apiSet = new Set(permAudit.apiPermissions || []);
  const hasBroadHost = Boolean(permAudit.hasBroadHostAccess);
  const endpoints = permAudit.endpoints || [];

  const trackerEndpoints = endpoints.filter(
    (e) => e.category === "Tracker / Telemetry" || e.category === "Webhook / Exfil Risk"
  );
  const aiEndpoints = endpoints.filter((e) => e.category === "External AI API");
  const rawIpEndpoints = endpoints.filter((e) => e.category === "Raw IP Endpoint");
  const externalNonBenignEndpoints = endpoints.filter(
    (e) =>
      e.category !== "Benign / Standard" &&
      e.category !== "Chrome Web Store"
  );
  const hasBeaconOrSocket = (codeAudit.findings || []).some(
    (f) => f.ruleId === "code-outbound-send"
  );

  const claimsZeroCollection = hasPolicy
    ? findMatchedSnippet(text, ZERO_COLLECTION_PATTERNS)
    : null;
  const disclosesCollection = hasPolicy
    ? findMatchedSnippet(text, DATA_COLLECTION_PATTERNS)
    : null;
  const claimsNoSharing = hasPolicy
    ? findMatchedSnippet(text, NO_SHARING_PATTERNS)
    : null;
  const disclosesSharing = hasPolicy
    ? findMatchedSnippet(text, THIRD_PARTY_SHARING_PATTERNS)
    : null;
  const disclosesTelemetry = hasPolicy
    ? findMatchedSnippet(text, TELEMETRY_PATTERNS)
    : null;
  const claimsNoTelemetry = hasPolicy
    ? findMatchedSnippet(text, NO_TELEMETRY_PATTERNS)
    : null;
  const disclosesAi = hasPolicy
    ? findMatchedSnippet(text, AI_DISCLOSURE_PATTERNS)
    : null;
  const claimsNoRemoteAi = hasPolicy
    ? findMatchedSnippet(text, NO_AI_REMOTE_PATTERNS)
    : null;
  const disclosesRetention = hasPolicy
    ? findMatchedSnippet(text, RETENTION_DELETION_PATTERNS)
    : null;

  // Missing policy when sensitive permissions/endpoints exist
  const sensitiveApis = ["cookies", "webRequest", "webRequestBlocking", "clipboardRead", "history", "debugger", "identity", "geolocation"];
  const activeSensitive = sensitiveApis.filter((p) => apiSet.has(p));

  if (!hasPolicy) {
    if (hasBroadHost || activeSensitive.length > 0 || externalNonBenignEndpoints.length > 0) {
      findings.push({
        id: "privacy-missing-policy",
        severity: "High",
        category: "Privacy Policy",
        title: "No Privacy Policy provided for sensitive extension capabilities",
        detail: `Extension requests sensitive capabilities (${[
          hasBroadHost ? "broad host access" : null,
          ...activeSensitive,
        ]
          .filter(Boolean)
          .join(", ")}) without a verified Privacy Policy.`,
        location: "Privacy Policy Input",
        remediation:
          "Paste the extension's Privacy Policy text to verify data handling and permission disclosures.",
      });
    }
  } else {
    // 1. Contradiction: Claims zero data collection / 100% local WHILE accessing sensitive APIs + outbound network/trackers
    if (claimsZeroCollection) {
      const sensitiveDataSurface =
        (hasBroadHost &&
          (apiSet.has("cookies") ||
            apiSet.has("webRequest") ||
            apiSet.has("webRequestBlocking") ||
            apiSet.has("clipboardRead") ||
            apiSet.has("history") ||
            apiSet.has("debugger"))) ||
        trackerEndpoints.length > 0 ||
        aiEndpoints.length > 0 ||
        rawIpEndpoints.length > 0 ||
        hasBeaconOrSocket;

      if (sensitiveDataSurface) {
        const evidenceParts = [];
        if (hasBroadHost) evidenceParts.push("broad host access (<all_urls>/*://*/*)");
        if (activeSensitive.length > 0) evidenceParts.push(`sensitive APIs (${activeSensitive.join(", ")})`);
        if (trackerEndpoints.length > 0) {
          evidenceParts.push(`tracker domains (${trackerEndpoints.map((e) => e.hostname).join(", ")})`);
        }
        if (aiEndpoints.length > 0) {
          evidenceParts.push(`external AI APIs (${aiEndpoints.map((e) => e.hostname).join(", ")})`);
        }
        if ((codeAudit.outboundCallsDetected || []).length > 0) {
          evidenceParts.push(`outbound network calls in ${codeAudit.outboundCallsDetected.slice(0, 3).join(", ")}`);
        }

        const contradiction = {
          id: "contradiction-zero-collection",
          severity: "Critical",
          title: "Privacy Policy claims 'no data collection / local-only' but extension transmits or accesses sensitive data",
          policyClaim: claimsZeroCollection,
          technicalEvidence: evidenceParts.join("; "),
          detail: `Policy states "${claimsZeroCollection}", directly contradicting observed technical capabilities: ${evidenceParts.join("; ")}.`,
        };
        contradictions.push(contradiction);
        findings.push({
          id: contradiction.id,
          severity: "Critical",
          category: "Policy Contradiction",
          title: contradiction.title,
          detail: contradiction.detail,
          location: "Privacy Policy vs Manifest/Code",
          remediation:
            "Do not trust extensions whose privacy claims contradict requested permissions and outbound endpoints.",
        });
      }
    }

    // 2. Contradiction: Claims no third-party sharing / no telemetry WHILE contacting trackers or AI APIs
    if ((claimsNoSharing || claimsNoTelemetry) && (trackerEndpoints.length > 0 || aiEndpoints.length > 0)) {
      const thirdPartyList = [...trackerEndpoints, ...aiEndpoints].map((e) => e.hostname);
      const claim = claimsNoSharing || claimsNoTelemetry;
      const contradiction = {
        id: "contradiction-third-party-sharing",
        severity: "Critical",
        title: "Policy denies third-party sharing/tracking while contacting external tracker or AI APIs",
        policyClaim: claim,
        technicalEvidence: thirdPartyList.join(", "),
        detail: `Policy states "${claim}", yet code references third-party domains: ${thirdPartyList.join(", ")}.`,
      };
      contradictions.push(contradiction);
      findings.push({
        id: contradiction.id,
        severity: "Critical",
        category: "Policy Contradiction",
        title: contradiction.title,
        detail: contradiction.detail,
        location: "Privacy Policy vs Endpoints",
        remediation: "Audit outbound requests or avoid installing the extension.",
      });
    }

    // 3. Contradiction: Claims local-only AI / no remote processing while calling external AI inference API
    if (claimsNoRemoteAi && aiEndpoints.length > 0) {
      const contradiction = {
        id: "contradiction-remote-ai",
        severity: "Critical",
        title: "Policy claims on-device/local processing while calling external AI API",
        policyClaim: claimsNoRemoteAi,
        technicalEvidence: aiEndpoints.map((e) => e.hostname).join(", "),
        detail: `Policy states "${claimsNoRemoteAi}", while external AI endpoint(s) were found: ${aiEndpoints.map((e) => e.hostname).join(", ")}.`,
      };
      contradictions.push(contradiction);
      findings.push({
        id: contradiction.id,
        severity: "Critical",
        category: "Policy Contradiction",
        title: contradiction.title,
        detail: contradiction.detail,
        location: "Privacy Policy vs AI Endpoints",
        remediation: "Confirm whether page data is sent to remote AI providers.",
      });
    }

    // 4. Undisclosed external AI usage
    if (aiEndpoints.length > 0 && !disclosesAi && !claimsNoRemoteAi) {
      findings.push({
        id: "privacy-undisclosed-ai",
        severity: "High",
        category: "Missing Disclosure",
        title: "External AI API usage not disclosed in Privacy Policy",
        detail: `Extension references ${aiEndpoints.map((e) => e.hostname).join(", ")} without mentioning AI/LLM or remote model processing in its Privacy Policy.`,
        location: "Privacy Policy",
        remediation: "Require explicit disclosure of what user/page data is sent to AI providers.",
      });
    }

    // 5. Undisclosed sensitive permission data categories
    const categoryChecks = [
      { perm: "cookies", regex: /\bcookies?|session\s+tokens?\b/i, label: "cookies/session data" },
      { perm: "history", regex: /\b(?:browsing\s+)?history\b/i, label: "browsing history" },
      { perm: "clipboardRead", regex: /\bclipboard\b/i, label: "clipboard contents" },
      { perm: "geolocation", regex: /\b(?:geo)?location\b/i, label: "physical location" },
    ];
    for (const chk of categoryChecks) {
      if (apiSet.has(chk.perm) && !chk.regex.test(text) && !claimsZeroCollection) {
        findings.push({
          id: `privacy-undisclosed-${chk.perm}`,
          severity: "High",
          category: "Missing Disclosure",
          title: `Permission '${chk.perm}' is not disclosed in Privacy Policy`,
          detail: `Extension requests '${chk.perm}' access (${chk.label}), but the Privacy Policy never mentions ${chk.label}.`,
          location: "Privacy Policy vs manifest.json",
          remediation: `Verify why '${chk.perm}' is needed if omitted from the Privacy Policy.`,
        });
      }
    }

    // 6. Missing retention / deletion section when data collection IS disclosed
    if (disclosesCollection && !disclosesRetention) {
      findings.push({
        id: "privacy-missing-retention",
        severity: "Medium",
        category: "Policy Completeness",
        title: "Privacy Policy lacks data retention or deletion disclosures",
        detail:
          "Policy acknowledges collecting data but does not describe retention timelines or user deletion/opt-out rights.",
        location: "Privacy Policy",
        remediation: "Look for clear retention limits and deletion request instructions.",
      });
    }
  }

  const checklist = [
    {
      dimension: "Data Collection Stance",
      status: !hasPolicy
        ? "Not Provided"
        : claimsZeroCollection
        ? "Claims Zero Collection"
        : disclosesCollection
        ? "Discloses Collection"
        : "Unclear / Vague",
      evidence: claimsZeroCollection || disclosesCollection || "No explicit collection statement matched.",
    },
    {
      dimension: "Third-Party Sharing / Selling",
      status: !hasPolicy
        ? "Not Provided"
        : disclosesSharing
        ? "Discloses Sharing"
        : claimsNoSharing
        ? "States No Sharing"
        : "Not Mentioned",
      evidence: disclosesSharing || claimsNoSharing || "No explicit sharing/selling clause found.",
    },
    {
      dimension: "Telemetry & Analytics",
      status: !hasPolicy
        ? "Not Provided"
        : disclosesTelemetry
        ? "Discloses Analytics"
        : claimsNoTelemetry
        ? "States No Analytics"
        : "Not Mentioned",
      evidence: disclosesTelemetry || claimsNoTelemetry || "No analytics/telemetry disclosure found.",
    },
    {
      dimension: "External AI / Cloud Processing",
      status: !hasPolicy
        ? "Not Provided"
        : claimsNoRemoteAi
        ? "Claims On-Device Only"
        : disclosesAi
        ? "Discloses AI / Cloud"
        : aiEndpoints.length > 0
        ? "Missing AI Disclosure"
        : "N/A (No AI Endpoints)",
      evidence: claimsNoRemoteAi || disclosesAi || (aiEndpoints.length > 0 ? "AI endpoints detected without policy disclosure." : "No external AI API endpoints detected."),
    },
    {
      dimension: "Retention & Deletion Rights",
      status: !hasPolicy
        ? "Not Provided"
        : disclosesRetention
        ? "Disclosed"
        : "Missing",
      evidence: disclosesRetention || "No retention duration, GDPR/CCPA, or deletion mechanism stated.",
    },
  ];

  return {
    hasPolicy,
    wordCount: text ? text.split(/\s+/).length : 0,
    claimsZeroCollection: Boolean(claimsZeroCollection),
    disclosesCollection: Boolean(disclosesCollection),
    disclosesSharing: Boolean(disclosesSharing),
    disclosesTelemetry: Boolean(disclosesTelemetry),
    disclosesAi: Boolean(disclosesAi),
    disclosesRetention: Boolean(disclosesRetention),
    contradictions,
    checklist,
    findings,
  };
}
