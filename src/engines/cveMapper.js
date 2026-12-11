/**
 * Bundled Third-Party Library Detector & Free OSV.dev CVE Mapper
 * Queries https://api.osv.dev/v1/querybatch (keyless, CORS-enabled)
 * with graceful offline fallback to bundled LOCAL_ADVISORIES.
 */

import { LOCAL_ADVISORIES } from "../data/localAdvisories.js";

const OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL = "https://api.osv.dev/v1/vulns/";

const FILENAME_PATTERNS = [
  { pkg: "jquery", regex: /(?:^|\/)jquery[-.]v?(\d+\.\d+\.\d+)(?:\.min)?\.js$/i },
  { pkg: "lodash", regex: /(?:^|\/)lodash(?:[-.]core)?[-.]v?(\d+\.\d+\.\d+)(?:\.min)?\.js$/i },
  { pkg: "axios", regex: /(?:^|\/)axios[-.]v?(\d+\.\d+\.\d+)(?:\.min)?\.js$/i },
  { pkg: "moment", regex: /(?:^|\/)moment(?:[-.]with[-.]locales)?[-.]v?(\d+\.\d+\.\d+)(?:\.min)?\.js$/i },
  { pkg: "handlebars", regex: /(?:^|\/)handlebars(?:\.runtime)?[-.]v?(\d+\.\d+\.\d+)(?:\.min)?\.js$/i },
  { pkg: "pdfjs-dist", regex: /(?:^|\/)(?:pdf|pdfjs|pdf\.worker)[-.]v?(\d+\.\d+\.\d+)(?:\.min)?\.js$/i },
  { pkg: "angular", regex: /(?:^|\/)angular[-.]v?(\d+\.\d+\.\d+)(?:\.min)?\.js$/i },
  { pkg: "bootstrap", regex: /(?:^|\/)bootstrap(?:\.bundle)?[-.]v?(\d+\.\d+\.\d+)(?:\.min)?\.(?:js|css)$/i },
  { pkg: "dompurify", regex: /(?:^|\/)(?:purify|dompurify)[-.]v?(\d+\.\d+\.\d+)(?:\.min)?\.js$/i },
  { pkg: "marked", regex: /(?:^|\/)marked[-.]v?(\d+\.\d+\.\d+)(?:\.min)?\.js$/i },
  { pkg: "jszip", regex: /(?:^|\/)jszip[-.]v?(\d+\.\d+\.\d+)(?:\.min)?\.js$/i },
  { pkg: "crypto-js", regex: /(?:^|\/)crypto-js[-.]v?(\d+\.\d+\.\d+)(?:\.min)?\.js$/i },
  { pkg: "underscore", regex: /(?:^|\/)underscore[-.]v?(\d+\.\d+\.\d+)(?:\.min)?\.js$/i },
];

const BANNER_PATTERNS = [
  { pkg: "jquery", regex: /jQuery\s+(?:JavaScript\s+Library\s+)?v?(\d+\.\d+\.\d+)/i },
  { pkg: "lodash", regex: /(?:lodash\.com|Lodash)\D{0,40}v?(\d+\.\d+\.\d+)|VERSION\s*=\s*['"](\d+\.\d+\.\d+)['"][\s\S]{0,120}lodash/i },
  { pkg: "axios", regex: /\baxios\s+v?(\d+\.\d+\.\d+)/i },
  { pkg: "moment", regex: /moment\.js\s*(?:\|\s*)?v?(\d+\.\d+\.\d+)|moment\.version\s*=\s*['"](\d+\.\d+\.\d+)['"]/i },
  { pkg: "handlebars", regex: /handlebars\s+v(\d+\.\d+\.\d+)|Handlebars\.VERSION\s*=\s*['"](\d+\.\d+\.\d+)['"]/i },
  { pkg: "pdfjs-dist", regex: /pdfjsVersion\s*=\s*['"](\d+\.\d+\.\d+)['"]|PDF\.js\s+v?(\d+\.\d+\.\d+)/i },
  { pkg: "angular", regex: /AngularJS\s+v(\d+\.\d+\.\d+)/i },
  { pkg: "bootstrap", regex: /Bootstrap\s+v(\d+\.\d+\.\d+)/i },
  { pkg: "dompurify", regex: /DOMPurify\s+v?(\d+\.\d+\.\d+)/i },
  { pkg: "marked", regex: /marked\s+v?(\d+\.\d+\.\d+)/i },
  { pkg: "jszip", regex: /JSZip\s+v?(\d+\.\d+\.\d+)/i },
  { pkg: "crypto-js", regex: /CryptoJS\s+v?(\d+\.\d+\.\d+)/i },
  { pkg: "underscore", regex: /Underscore\.js\s+(\d+\.\d+\.\d+)/i },
];

function cleanVersion(raw) {
  if (typeof raw !== "string") return null;
  const m = raw.trim().match(/(\d+\.\d+\.\d+)/);
  return m ? m[1] : null;
}

export function compareSemver(a, b) {
  const pa = (cleanVersion(a) || "0.0.0").split(".").map(Number);
  const pb = (cleanVersion(b) || "0.0.0").split(".").map(Number);
  for (let i = 0; i < 3; i++) {
    if (pa[i] > pb[i]) return 1;
    if (pa[i] < pb[i]) return -1;
  }
  return 0;
}

/**
 * Scans extracted package files for bundled third-party libraries and versions.
 * @param {object} pkg
 * @returns {Array<{ name: string, version: string, ecosystem: string, evidence: string }>}
 */
export function detectBundledLibraries(pkg) {
  const detected = new Map();

  function addLib(name, version, evidence) {
    const cleanVer = cleanVersion(version);
    if (!name || !cleanVer) return;
    const normName = name.toLowerCase();
    const key = `${normName}@${cleanVer}`;
    if (!detected.has(key)) {
      detected.set(key, {
        name: normName,
        version: cleanVer,
        ecosystem: "npm",
        evidence: [evidence],
      });
    } else if (!detected.get(key).evidence.includes(evidence)) {
      detected.get(key).evidence.push(evidence);
    }
  }

  // 1. Inspect bundled package.json / package-lock.json
  for (const jsonFile of pkg.jsonFiles || []) {
    if (jsonFile.path === "manifest.json") continue;
    if (jsonFile.path.endsWith("package.json")) {
      try {
        const parsed = JSON.parse(jsonFile.content);
        const deps = {
          ...(parsed.dependencies || {}),
          ...(parsed.devDependencies || {}),
        };
        for (const [depName, depVer] of Object.entries(deps)) {
          const clean = cleanVersion(depVer);
          if (clean) addLib(depName, clean, `${jsonFile.path} (${depVer})`);
        }
      } catch {
        // Ignore malformed package.json
      }
    } else if (jsonFile.path.endsWith("package-lock.json")) {
      try {
        const parsed = JSON.parse(jsonFile.content);
        if (parsed.dependencies && typeof parsed.dependencies === "object") {
          for (const [depName, info] of Object.entries(parsed.dependencies)) {
            if (info?.version) addLib(depName, info.version, jsonFile.path);
          }
        }
      } catch {
        // Ignore malformed lockfile
      }
    }
  }

  // 2. Inspect JS/CSS filenames and file headers
  const allTextEntries = pkg.textFiles ? Array.from(pkg.textFiles.entries()) : [];
  for (const [path, content] of allTextEntries) {
    for (const fp of FILENAME_PATTERNS) {
      const m = path.match(fp.regex);
      if (m?.[1]) {
        addLib(fp.pkg, m[1], `Filename: ${path}`);
      }
    }

    if (/\.(?:js|mjs|cjs|css)$/i.test(path)) {
      // Inspect first 4KB and first 40 lines for version banners
      const head = content.slice(0, 4096);
      for (const bp of BANNER_PATTERNS) {
        const m = head.match(bp.regex);
        const ver = m?.[1] || m?.[2];
        if (ver) {
          addLib(bp.pkg, ver, `Version banner in ${path}`);
        }
      }
    }
  }

  return Array.from(detected.values()).map((item) => ({
    ...item,
    evidence: item.evidence.join("; "),
  }));
}

function normalizeSeverityLabel(raw) {
  const up = String(raw || "").toUpperCase();
  if (up === "CRITICAL" || up === "HIGH" || up === "MEDIUM" || up === "LOW") {
    return up;
  }
  if (up === "MODERATE") return "MEDIUM";
  return "MEDIUM";
}

function titleCaseSeverity(sev) {
  const up = normalizeSeverityLabel(sev);
  return up.charAt(0) + up.slice(1).toLowerCase();
}

function parseOsvVulnDetails(vuln, lib) {
  const cveAlias = (vuln.aliases || []).find((a) => /^CVE-/i.test(a));
  const id = cveAlias || vuln.id;
  const aliases = [vuln.id, ...(vuln.aliases || [])].filter((a) => a !== id);

  let severity = normalizeSeverityLabel(vuln.database_specific?.severity);
  let cvss = null;
  if (Array.isArray(vuln.severity) && vuln.severity.length > 0) {
    const cvssEntry = vuln.severity[0];
    // If numeric score provided or CVSS vector
    const scoreNum = Number(cvssEntry.score);
    if (!Number.isNaN(scoreNum)) {
      cvss = scoreNum;
      if (scoreNum >= 9.0) severity = "CRITICAL";
      else if (scoreNum >= 7.0) severity = "HIGH";
      else if (scoreNum >= 4.0) severity = "MEDIUM";
      else severity = "LOW";
    }
  }

  let fixed = "See advisory";
  let affectedRange = `<= ${lib.version}`;
  if (Array.isArray(vuln.affected)) {
    for (const aff of vuln.affected) {
      if (aff.package?.name?.toLowerCase() !== lib.name) continue;
      for (const range of aff.ranges || []) {
        const events = range.events || [];
        const intro = events.find((e) => e.introduced)?.introduced;
        const fixEvt = events.find((e) => e.fixed)?.fixed;
        if (fixEvt) {
          fixed = fixEvt;
          affectedRange = intro ? `${intro} – <${fixEvt}` : `< ${fixEvt}`;
          break;
        }
      }
    }
  }

  const refUrl =
    vuln.references?.find((r) => r.type === "ADVISORY")?.url ||
    vuln.references?.[0]?.url ||
    `https://osv.dev/vulnerability/${vuln.id}`;

  return {
    id,
    osvId: vuln.id,
    aliases,
    package: lib.name,
    detectedVersion: lib.version,
    evidence: lib.evidence,
    severity,
    cvss,
    affectedRange,
    fixed,
    summary: vuln.summary || vuln.details?.slice(0, 260) || "Known vulnerability reported in OSV.dev.",
    reference: refUrl,
    source: "osv.dev",
  };
}

function queryLocalAdvisories(libraries) {
  const matches = [];
  for (const lib of libraries) {
    const advisories = Object.hasOwn(LOCAL_ADVISORIES, lib.name)
      ? LOCAL_ADVISORIES[lib.name]
      : [];
    for (const adv of advisories) {
      if (compareSemver(lib.version, adv.affectedBelow) < 0) {
        matches.push({
          id: adv.id,
          osvId: adv.aliases?.[0] || adv.id,
          aliases: adv.aliases || [],
          package: lib.name,
          detectedVersion: lib.version,
          evidence: lib.evidence,
          severity: adv.severity,
          cvss: adv.cvss,
          affectedRange: `< ${adv.affectedBelow}`,
          fixed: adv.fixed,
          summary: adv.summary,
          reference: adv.reference,
          source: "offline-advisory-db",
        });
      }
    }
  }
  return matches;
}

/**
 * Maps detected bundled libraries to CVEs via keyless OSV.dev API + offline advisory DB.
 * @param {object} pkg
 * @param {{ useRemoteOsv?: boolean, timeoutMs?: number }} [options]
 */
export async function mapBundledCves(pkg, options = {}) {
  const { useRemoteOsv = true, timeoutMs = 6000 } = options;
  const libraries = detectBundledLibraries(pkg);
  const localCves = queryLocalAdvisories(libraries);

  let osvStatus = "skipped";
  let osvError = null;
  const remoteCves = [];

  if (libraries.length === 0) {
    return {
      libraries: [],
      cves: [],
      findings: [],
      osvStatus: "no-libraries-detected",
      osvError: null,
    };
  }

  if (useRemoteOsv && typeof fetch === "function") {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const queries = libraries.map((lib) => ({
        version: lib.version,
        package: {
          name: lib.name,
          ecosystem: "npm",
        },
      }));

      const resp = await fetch(OSV_BATCH_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ queries }),
        signal: controller.signal,
      });

      if (!resp.ok) {
        throw new Error(`OSV.dev returned HTTP ${resp.status}`);
      }

      const data = await resp.json();
      const results = Array.isArray(data?.results) ? data.results : [];

      // Collect unique vuln IDs mapped back to detected library
      const vulnTargets = [];
      const seenIds = new Set();
      results.forEach((res, idx) => {
        const lib = libraries[idx];
        for (const v of res?.vulns || []) {
          if (v?.id && !seenIds.has(`${v.id}@${lib.name}@${lib.version}`)) {
            seenIds.add(`${v.id}@${lib.name}@${lib.version}`);
            vulnTargets.push({ vulnId: v.id, lib });
          }
        }
      });

      // Fetch details for up to 15 unique vulnerabilities in parallel
      const detailTargets = vulnTargets.slice(0, 15);
      const details = await Promise.all(
        detailTargets.map(async ({ vulnId, lib }) => {
          try {
            const dResp = await fetch(`${OSV_VULN_URL}${encodeURIComponent(vulnId)}`, {
              signal: controller.signal,
            });
            if (!dResp.ok) return null;
            const vulnObj = await dResp.json();
            return parseOsvVulnDetails(vulnObj, lib);
          } catch {
            return null;
          }
        })
      );

      for (const parsed of details) {
        if (parsed) remoteCves.push(parsed);
      }
      osvStatus = "live-osv";
    } catch (err) {
      osvStatus = "offline-fallback";
      osvError = err?.name === "AbortError" ? "OSV.dev request timed out" : err.message;
    } finally {
      clearTimeout(timer);
    }
  } else {
    osvStatus = "offline-fallback";
  }

  // Merge remote OSV results and local advisories without duplicating same CVE/GHSA
  const mergedMap = new Map();
  for (const cve of localCves) {
    mergedMap.set(`${cve.package}:${cve.id}`, cve);
  }
  for (const cve of remoteCves) {
    const existingByCve = mergedMap.get(`${cve.package}:${cve.id}`);
    const existingByAlias = (cve.aliases || []).find((a) =>
      mergedMap.has(`${cve.package}:${a}`)
    );
    if (existingByCve) {
      // Preserve higher-fidelity local CVSS/summary if OSV lacked numeric CVSS
      mergedMap.set(`${cve.package}:${cve.id}`, {
        ...existingByCve,
        ...cve,
        cvss: cve.cvss ?? existingByCve.cvss,
        severity: cve.cvss ? cve.severity : existingByCve.severity,
        source: "osv.dev + local",
      });
    } else if (!existingByAlias) {
      mergedMap.set(`${cve.package}:${cve.id}`, cve);
    }
  }

  const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  const cves = Array.from(mergedMap.values()).sort(
    (a, b) => (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9)
  );

  // Convert CVEs into unified findings list
  const findings = cves.map((cve) => ({
    id: `cve-${cve.package}-${cve.id}`,
    severity: titleCaseSeverity(cve.severity),
    category: "Vulnerable Library (CVE)",
    title: `${cve.id} in ${cve.package}@${cve.detectedVersion}`,
    detail: `${cve.summary} Affected: ${cve.affectedRange}. Fixed in: ${cve.fixed}.`,
    location: cve.evidence,
    remediation: `Upgrade ${cve.package} to ${cve.fixed} or later.`,
  }));

  return {
    libraries,
    cves,
    findings,
    osvStatus,
    osvError,
  };
}
