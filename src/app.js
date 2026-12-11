/**
 * CyberFeed CRXVet — Main Client-Side UI Controller
 * Strictly uses safe DOM creation (textContent / createTextNode) with zero innerHTML.
 */

import { clearElement, el, safeHttpUrl, safePublicHttpsUrl } from "./utils/dom.js";
import { parseExtensionIdentifier } from "./utils/extensionId.js";
import { runFullAudit } from "./engines/auditPipeline.js";
import { exportAuditJson, exportAuditMarkdown } from "./engines/reportExporter.js";
import { SAMPLE_EXTENSIONS } from "./samples/sampleExtensions.js";

const state = {
  uploadedArchiveBytes: null,
  uploadedArchiveName: null,
  uploadedLooseFiles: null,
  activeSampleId: null,
  activeTab: "overview",
  issueFilter: "critical-high",
  lastReport: null,
};

const dom = {
  extIdInput: document.getElementById("ext-id-input"),
  extIdFeedback: document.getElementById("ext-id-feedback"),
  dropzone: document.getElementById("dropzone"),
  fileInput: document.getElementById("pkg-file-input"),
  fileStatus: document.getElementById("pkg-file-status"),
  manualExpander: document.getElementById("manual-expander"),
  manualNameInput: document.getElementById("manual-name-input"),
  manualPermsInput: document.getElementById("manual-perms-input"),
  manualManifestInput: document.getElementById("manual-manifest-input"),
  policyUrlInput: document.getElementById("policy-url-input"),
  policyFetchBtn: document.getElementById("btn-fetch-policy"),
  policyFetchStatus: document.getElementById("policy-fetch-status"),
  policyTextInput: document.getElementById("policy-text-input"),
  chkLiveOsv: document.getElementById("chk-live-osv"),
  runBtn: document.getElementById("btn-run-audit"),
  resetBtn: document.getElementById("btn-reset"),
  errorBanner: document.getElementById("input-error-banner"),
  resultsSection: document.getElementById("results-section"),
  resTitle: document.getElementById("res-ext-title"),
  resSubtitle: document.getElementById("res-ext-subtitle"),
  tabBadgeIssues: document.getElementById("tab-badge-issues"),
  tabBadgeCves: document.getElementById("tab-badge-cves"),
  tabBadgePrivacy: document.getElementById("tab-badge-privacy"),
  exportJsonBtn: document.getElementById("btn-export-json"),
  exportMdBtn: document.getElementById("btn-export-md"),
  copyMdBtn: document.getElementById("btn-copy-md"),
  tabButtons: Array.from(document.querySelectorAll(".tab-btn")),
  tabPanels: {
    overview: document.getElementById("tab-panel-overview"),
    issues: document.getElementById("tab-panel-issues"),
    cves: document.getElementById("tab-panel-cves"),
    privacy: document.getElementById("tab-panel-privacy"),
    permissions: document.getElementById("tab-panel-permissions"),
  },
};

function showError(message) {
  dom.errorBanner.textContent = message;
  dom.errorBanner.classList.remove("hidden");
}

function clearError() {
  dom.errorBanner.textContent = "";
  dom.errorBanner.classList.add("hidden");
}

function severityClass(sev) {
  const s = String(sev || "low").toLowerCase();
  if (s === "critical") return "sev-critical";
  if (s === "high") return "sev-high";
  if (s === "medium") return "sev-medium";
  if (s === "safe") return "sev-safe";
  return "sev-low";
}

function scoreToneClass(score) {
  if (score >= 75) return "tone-safe";
  if (score >= 45) return "tone-caution";
  return "tone-danger";
}

function updateExtensionIdFeedback() {
  const raw = dom.extIdInput.value.trim();
  clearElement(dom.extIdFeedback);

  if (!raw) {
    dom.extIdFeedback.className = "field-hint";
    dom.extIdFeedback.append(
      "Static GitHub Pages runs without a paid proxy, and Chrome Web Store blocks cross-origin browser fetches (CORS). Drop a ",
      el("code", { text: ".crx" }),
      " / ",
      el("code", { text: ".zip" }),
      " / ",
      el("code", { text: "manifest.json" }),
      " below or paste store permissions manually."
    );
    return null;
  }

  const parsed = parseExtensionIdentifier(raw);
  if (parsed.valid) {
    dom.extIdFeedback.className = "field-hint ok";
    dom.extIdFeedback.append(
      "Validated 32-char Extension ID: ",
      el("code", { text: parsed.extensionId }),
      " (",
      el("a", {
        href: parsed.cwsUrl,
        target: "_blank",
        rel: "noopener noreferrer",
        text: "Open CWS Listing",
      }),
      "). Upload the ",
      el("code", { text: ".crx/.zip" }),
      " or paste permissions & policy below to run the client-side audit."
    );
    return parsed;
  }

  dom.extIdFeedback.className = "field-hint err";
  dom.extIdFeedback.textContent = parsed.error;
  return parsed;
}

async function handleSelectedFiles(fileList) {
  clearError();
  const files = Array.from(fileList || []);
  if (files.length === 0) return;

  state.activeSampleId = null;

  if (
    files.length === 1 &&
    /\.(crx|zip)$/i.test(files[0].name)
  ) {
    const file = files[0];
    const buffer = await file.arrayBuffer();
    state.uploadedArchiveBytes = new Uint8Array(buffer);
    state.uploadedArchiveName = file.name;
    state.uploadedLooseFiles = null;

    dom.fileStatus.textContent = `Loaded archive: ${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
    return;
  }

  // Handle single manifest.json or multiple loose files
  const looseMap = new Map();
  for (const file of files) {
    const path = file.webkitRelativePath || file.name;
    if (/\.(crx|zip)$/i.test(file.name)) {
      showError("Please upload a single .crx/.zip archive by itself, or select extracted extension files.");
      return;
    }
    const text = await file.text();
    looseMap.set(path, text);
  }

  state.uploadedArchiveBytes = null;
  state.uploadedArchiveName = null;
  state.uploadedLooseFiles = looseMap;
  dom.fileStatus.textContent = `Loaded ${looseMap.size} file(s): ${Array.from(looseMap.keys()).slice(0, 4).join(", ")}${looseMap.size > 4 ? "..." : ""}`;
}

async function handleFetchPolicyUrl() {
  const rawUrl = dom.policyUrlInput.value.trim();
  const cleanUrl = safePublicHttpsUrl(rawUrl);
  if (!cleanUrl) {
    dom.policyFetchStatus.className = "field-hint err";
    dom.policyFetchStatus.textContent =
      "Enter a valid public https:// Privacy Policy URL (local/private network addresses are blocked).";
    return;
  }

  dom.policyFetchBtn.disabled = true;
  dom.policyFetchStatus.className = "field-hint";
  dom.policyFetchStatus.textContent = "Fetching Privacy Policy directly from browser...";

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);

  try {
    const resp = await fetch(cleanUrl, {
      signal: controller.signal,
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const contentType = resp.headers.get("content-type") || "";
    const rawBody = (await resp.text()).slice(0, 512 * 1024);
    let extractedText = rawBody;

    if (contentType.includes("text/html") || /<html|<body/i.test(rawBody)) {
      const parser = new DOMParser();
      const doc = parser.parseFromString(rawBody, "text/html");
      // Remove script/style nodes before reading textContent
      doc.querySelectorAll("script, style, noscript").forEach((n) => n.remove());
      extractedText = (doc.body?.textContent || "").replace(/\s+/g, " ").trim();
    }

    dom.policyTextInput.value = extractedText;
    dom.policyFetchStatus.className = "field-hint ok";
    dom.policyFetchStatus.textContent = `Fetched ${extractedText.length} characters from policy URL.`;
  } catch (err) {
    dom.policyFetchStatus.className = "field-hint err";
    const reason = err?.name === "AbortError" ? "Request timed out" : err.message;
    dom.policyFetchStatus.textContent = `Direct browser fetch blocked or failed (${reason}). Due to CORS, copy and paste the Privacy Policy text directly below.`;
  } finally {
    clearTimeout(timer);
    dom.policyFetchBtn.disabled = false;
  }
}

function parseManualPermissionsList(raw) {
  return String(raw || "")
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

async function executeAudit(overrideInput = null) {
  clearError();

  const idInfo = updateExtensionIdFeedback();
  if (dom.extIdInput.value.trim() && idInfo && !idInfo.valid && !overrideInput) {
    showError(idInfo.error);
    return;
  }

  let auditInput;
  if (overrideInput) {
    auditInput = overrideInput;
  } else {
    const manualManifestText = dom.manualManifestInput.value.trim();
    const manualPerms = parseManualPermissionsList(dom.manualPermsInput.value);
    const hasUploadedPkg = Boolean(state.uploadedArchiveBytes || state.uploadedLooseFiles);

    if (!hasUploadedPkg && !manualManifestText && manualPerms.length === 0) {
      showError(
        "Provide a .crx / .zip / manifest.json package, paste permissions manually, or click one of the built-in Sample buttons."
      );
      return;
    }

    const manualApi = [];
    const manualHosts = [];
    for (const item of manualPerms) {
      if (item === "<all_urls>" || item.includes("://")) {
        manualHosts.push(item);
      } else {
        manualApi.push(item);
      }
    }

    auditInput = {
      extensionId: idInfo?.valid ? idInfo.extensionId : null,
      cwsUrl: idInfo?.valid ? idInfo.cwsUrl : null,
      archiveBytes: state.uploadedArchiveBytes || undefined,
      looseFiles: state.uploadedLooseFiles || undefined,
      manifestText: !hasUploadedPkg && manualManifestText ? manualManifestText : undefined,
      manualPermissions: manualApi,
      manualHosts,
      manualPermissionsMode: !hasUploadedPkg && !manualManifestText && manualPerms.length > 0,
      fallbackName: dom.manualNameInput.value.trim() || undefined,
      policyText: dom.policyTextInput.value,
      useRemoteOsv: dom.chkLiveOsv.checked,
    };
  }

  dom.runBtn.disabled = true;
  dom.runBtn.textContent = "Auditing...";

  try {
    const report = await runFullAudit(auditInput);
    state.lastReport = report;
    state.issueFilter =
      report.scoring.counts.Critical + report.scoring.counts.High > 0
        ? "critical-high"
        : "all";
    renderAuditReport(report);
    dom.resultsSection.classList.remove("hidden");
    dom.resultsSection.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    showError(`Audit failed: ${err.message}`);
  } finally {
    dom.runBtn.disabled = false;
    dom.runBtn.textContent = "Run Security & Privacy Audit";
  }
}

async function loadAndAuditSample(sampleKey) {
  const sample = SAMPLE_EXTENSIONS[sampleKey];
  if (!sample) return;

  state.activeSampleId = sample.id;
  state.uploadedArchiveBytes = null;
  state.uploadedArchiveName = null;
  state.uploadedLooseFiles = sample.looseFiles;

  dom.extIdInput.value = sample.cwsUrl;
  updateExtensionIdFeedback();
  dom.policyTextInput.value = sample.policyText;
  dom.policyUrlInput.value = "";
  dom.policyFetchStatus.textContent = "";
  dom.fileStatus.textContent = `Loaded sample package (${sample.looseFiles.size} virtual files)`;

  await executeAudit({
    extensionId: sample.extensionId,
    cwsUrl: sample.cwsUrl,
    looseFiles: sample.looseFiles,
    policyText: sample.policyText,
    policySource: "Built-in Sample",
    useRemoteOsv: dom.chkLiveOsv.checked,
  });
}

function resetAll() {
  clearError();
  state.uploadedArchiveBytes = null;
  state.uploadedArchiveName = null;
  state.uploadedLooseFiles = null;
  state.activeSampleId = null;
  state.lastReport = null;

  dom.extIdInput.value = "";
  dom.fileInput.value = "";
  dom.fileStatus.textContent = "Supports CRX2, CRX3, ZIP archives, or standalone manifest.json";
  dom.manualNameInput.value = "";
  dom.manualPermsInput.value = "";
  dom.manualManifestInput.value = "";
  dom.policyUrlInput.value = "";
  dom.policyFetchStatus.textContent = "";
  dom.policyTextInput.value = "";
  dom.resultsSection.classList.add("hidden");
  updateExtensionIdFeedback();
}

function setActiveTab(tabId) {
  state.activeTab = tabId;
  for (const btn of dom.tabButtons) {
    const isTarget = btn.dataset.tab === tabId;
    btn.classList.toggle("active", isTarget);
    btn.setAttribute("aria-selected", String(isTarget));
  }
  for (const [id, panel] of Object.entries(dom.tabPanels)) {
    panel.classList.toggle("active", id === tabId);
  }
}

function buildFindingCard(f) {
  return el(
    "article",
    { className: "finding-card" },
    el(
      "div",
      { className: "finding-head" },
      el(
        "div",
        { className: "finding-title-row" },
        el("span", { className: `sev-badge ${severityClass(f.severity)}`, text: f.severity }),
        el("span", { className: "finding-title", text: f.title })
      ),
      el("span", { className: "finding-meta", text: `${f.category} • ${f.location}` })
    ),
    el("p", { className: "finding-detail", text: f.detail }),
    f.remediation
      ? el("p", { className: "finding-remediation", text: `Remediation: ${f.remediation}` })
      : null
  );
}

function renderOverviewTab(report) {
  const container = dom.tabPanels.overview;
  clearElement(container);

  const { target, scoring, allFindings } = report;

  const scoreCard = el(
    "div",
    { className: `score-card tone-${scoring.verdictTone}` },
    el("div", { className: "score-number", text: String(scoring.score) }),
    el("div", { className: "score-denom", text: "out of 100" }),
    el("span", {
      className: `verdict-badge tone-${scoring.verdictTone}`,
      text: scoring.verdict,
    })
  );

  const sevStrip = el(
    "div",
    { className: "severity-strip" },
    ...[
      ["Critical", scoring.counts.Critical, "sev-critical"],
      ["High", scoring.counts.High, "sev-high"],
      ["Medium", scoring.counts.Medium, "sev-medium"],
      ["Low", scoring.counts.Low, "sev-low"],
    ].map(([label, count]) =>
      el(
        "div",
        { className: "sev-stat" },
        el("div", { className: "sev-stat-num", text: String(count) }),
        el("div", { className: "sev-stat-label", text: label })
      )
    )
  );

  const breakdownGrid = el(
    "div",
    { className: "breakdown-grid" },
    ...scoring.breakdown.map((b) => {
      const fill = el("div", {
        className: `progress-fill ${scoreToneClass(b.score)}`,
      });
      fill.style.width = `${b.score}%`;
      return el(
        "div",
        { className: "breakdown-item" },
        el(
          "div",
          { className: "breakdown-top" },
          el("span", { text: `${b.label} (${b.weight})` }),
          el("span", { text: `${b.score}/100` })
        ),
        el("div", { className: "progress-track" }, fill)
      );
    })
  );

  const detailsCard = el(
    "div",
    { className: "overview-details" },
    el("p", { className: "verdict-summary-text", text: scoring.verdictSummary }),
    scoring.ceilingApplied
      ? el("div", { className: "alert alert-caution", text: scoring.ceilingApplied })
      : null,
    sevStrip,
    breakdownGrid
  );

  const metaGrid = el(
    "div",
    { className: "meta-grid" },
    el(
      "div",
      { className: "meta-box" },
      el("div", { className: "meta-box-label", text: "Extension ID" }),
      el("div", { className: "meta-box-val code-font", text: target.extensionId || "Not specified" })
    ),
    el(
      "div",
      { className: "meta-box" },
      el("div", { className: "meta-box-label", text: "Manifest / Format" }),
      el("div", {
        className: "meta-box-val",
        text: `MV${target.manifestVersion ?? "?"} • ${target.packageFormat}`,
      })
    ),
    el(
      "div",
      { className: "meta-box" },
      el("div", { className: "meta-box-label", text: "Files Inspected" }),
      el("div", { className: "meta-box-val", text: String(target.totalFiles) })
    ),
    el(
      "div",
      { className: "meta-box" },
      el("div", { className: "meta-box-label", text: "OSV.dev CVE Lookup" }),
      el("div", { className: "meta-box-val", text: report.cveResult.osvStatus })
    )
  );

  container.append(el("div", { className: "overview-hero" }, scoreCard, detailsCard));
  if (target.manifestError) {
    container.append(el("div", { className: "alert alert-caution", text: target.manifestError }));
  }
  container.append(
    metaGrid,
    el("h3", { className: "section-heading", text: "Top Highlighted Findings" })
  );

  if (allFindings.length === 0) {
    container.append(
      el("div", {
        className: "alert alert-info",
        text: "Zero security, CVE, or privacy issues detected across all four engines.",
      })
    );
  } else {
    container.append(
      el("div", { className: "card-list" }, ...allFindings.slice(0, 6).map(buildFindingCard))
    );
  }
}

function renderIssuesTab(report) {
  const container = dom.tabPanels.issues;
  clearElement(container);

  const filters = [
    ["critical-high", `Critical & High (${report.scoring.counts.Critical + report.scoring.counts.High})`],
    ["all", `All Issues (${report.allFindings.length})`],
    ["Critical", `Critical (${report.scoring.counts.Critical})`],
    ["High", `High (${report.scoring.counts.High})`],
    ["Medium", `Medium (${report.scoring.counts.Medium})`],
    ["Low", `Low (${report.scoring.counts.Low})`],
  ];

  const filterBar = el(
    "div",
    { className: "filter-bar" },
    ...filters.map(([key, label]) =>
      el("button", {
        type: "button",
        className: `filter-pill ${state.issueFilter === key ? "active" : ""}`,
        text: label,
        onClick: () => {
          state.issueFilter = key;
          renderIssuesTab(report);
        },
      })
    )
  );

  const filtered = report.allFindings.filter((f) => {
    if (state.issueFilter === "all") return true;
    if (state.issueFilter === "critical-high") {
      return f.severity === "Critical" || f.severity === "High";
    }
    return f.severity === state.issueFilter;
  });

  container.append(filterBar);

  if (filtered.length === 0) {
    container.append(
      el("div", {
        className: "alert alert-info",
        text: "No findings match the selected severity filter.",
      })
    );
    return;
  }

  container.append(el("div", { className: "card-list" }, ...filtered.map(buildFindingCard)));
}

function renderCvesTab(report) {
  const container = dom.tabPanels.cves;
  clearElement(container);

  const { libraries, cves, osvStatus, osvError } = report.cveResult;

  const statusMsg =
    osvStatus === "live-osv"
      ? "Queried live keyless OSV.dev batch API (merged with local advisory enrichment)."
      : osvStatus === "offline-fallback"
      ? `Used bundled offline advisory database (${osvError || "live OSV.dev skipped or unavailable"}).`
      : "No known third-party library filenames or version banners detected.";

  container.append(el("div", { className: "alert alert-info", text: statusMsg }));

  container.append(el("h3", { className: "section-heading", text: `Detected Bundled Libraries (${libraries.length})` }));
  if (libraries.length === 0) {
    container.append(
      el("p", {
        className: "muted",
        text: "No bundled third-party JavaScript libraries detected via filenames, version headers, or package metadata.",
      })
    );
  } else {
    const table = el(
      "table",
      { className: "data-table" },
      el(
        "thead",
        null,
        el(
          "tr",
          null,
          el("th", { text: "Package (npm)" }),
          el("th", { text: "Detected Version" }),
          el("th", { text: "Detection Evidence" })
        )
      ),
      el(
        "tbody",
        null,
        ...libraries.map((lib) =>
          el(
            "tr",
            null,
            el("td", null, el("code", { text: lib.name })),
            el("td", null, el("code", { text: lib.version })),
            el("td", { text: lib.evidence })
          )
        )
      )
    );
    container.append(el("div", { className: "data-table-wrap" }, table));
  }

  container.append(el("h3", { className: "section-heading", text: `Mapped CVEs & GHSAs (${cves.length})` }));
  if (cves.length === 0) {
    container.append(
      el("div", {
        className: "alert alert-info",
        text: "No known CVEs mapped to detected libraries.",
      })
    );
  } else {
    const list = el(
      "div",
      { className: "card-list" },
      ...cves.map((c) => {
        const refLink = safeHttpUrl(c.reference);
        return el(
          "article",
          { className: "finding-card" },
          el(
            "div",
            { className: "finding-head" },
            el(
              "div",
              { className: "finding-title-row" },
              el("span", { className: `sev-badge ${severityClass(c.severity)}`, text: c.severity }),
              el("span", { className: "finding-title", text: `${c.id} — ${c.package}@${c.detectedVersion}` }),
              c.cvss ? el("span", { className: "pill pill-neutral", text: `CVSS ${c.cvss}` }) : null
            ),
            el("span", { className: "finding-meta", text: `Source: ${c.source}` })
          ),
          el("p", { className: "finding-detail", text: c.summary }),
          el(
            "p",
            { className: "finding-remediation" },
            `Affected: ${c.affectedRange} • Fixed in: ${c.fixed} `,
            refLink
              ? el("a", {
                  href: refLink,
                  target: "_blank",
                  rel: "noopener noreferrer",
                  text: "View Advisory",
                })
              : null
          )
        );
      })
    );
    container.append(list);
  }
}

function renderPrivacyTab(report) {
  const container = dom.tabPanels.privacy;
  clearElement(container);

  const { privacyResult } = report;

  if (privacyResult.contradictions.length > 0) {
    container.append(
      el("div", {
        className: "alert alert-danger",
        text: `Policy-vs-Permission Contradiction Engine flagged ${privacyResult.contradictions.length} severe mismatch(es)!`,
      }),
      el(
        "div",
        { className: "card-list" },
        ...privacyResult.contradictions.map((con) =>
          el(
            "article",
            { className: "finding-card" },
            el(
              "div",
              { className: "finding-head" },
              el(
                "div",
                { className: "finding-title-row" },
                el("span", { className: `sev-badge ${severityClass(con.severity)}`, text: con.severity }),
                el("span", { className: "finding-title", text: con.title })
              )
            ),
            el("p", { className: "finding-detail", text: con.detail }),
            el("p", {
              className: "finding-remediation",
              text: `Technical Evidence: ${con.technicalEvidence}`,
            })
          )
        )
      )
    );
  }

  container.append(
    el("h3", { className: "section-heading", text: "Deterministic Privacy Policy Verification Checklist" })
  );

  const table = el(
    "table",
    { className: "data-table" },
    el(
      "thead",
      null,
      el(
        "tr",
        null,
        el("th", { text: "Audit Dimension" }),
        el("th", { text: "Status" }),
        el("th", { text: "Matched Policy Evidence" })
      )
    ),
    el(
      "tbody",
      null,
      ...privacyResult.checklist.map((row) =>
        el(
          "tr",
          null,
          el("td", { text: row.dimension }),
          el("td", null, el("strong", { text: row.status })),
          el("td", { text: row.evidence })
        )
      )
    )
  );
  container.append(el("div", { className: "data-table-wrap" }, table));

  if (privacyResult.findings.length > 0) {
    container.append(
      el("h3", { className: "section-heading", text: "Privacy Audit Findings" }),
      el("div", { className: "card-list" }, ...privacyResult.findings.map(buildFindingCard))
    );
  }
}

function renderPermissionsTab(report) {
  const container = dom.tabPanels.permissions;
  clearElement(container);

  const { permAudit, filesInventory } = report;

  if (permAudit.matchedCombinations.length > 0) {
    container.append(
      el("h3", { className: "section-heading", text: "Dangerous Permission Combinations" }),
      el(
        "div",
        { className: "card-list" },
        ...permAudit.matchedCombinations.map((combo) =>
          el(
            "article",
            { className: "finding-card" },
            el(
              "div",
              { className: "finding-head" },
              el(
                "div",
                { className: "finding-title-row" },
                el("span", { className: `sev-badge ${severityClass(combo.severity)}`, text: combo.severity }),
                el("span", { className: "finding-title", text: combo.title })
              )
            ),
            el("p", { className: "finding-detail", text: combo.detail })
          )
        )
      )
    );
  }

  container.append(
    el("h3", {
      className: "section-heading",
      text: `Evaluated Permissions & Host Patterns (${permAudit.evaluatedPermissions.length})`,
    })
  );

  if (permAudit.evaluatedPermissions.length === 0) {
    container.append(el("p", { className: "muted", text: "No API or host permissions declared." }));
  } else {
    const permTable = el(
      "table",
      { className: "data-table" },
      el(
        "thead",
        null,
        el(
          "tr",
          null,
          el("th", { text: "Permission / Host" }),
          el("th", { text: "Type" }),
          el("th", { text: "Risk" }),
          el("th", { text: "Security Impact" })
        )
      ),
      el(
        "tbody",
        null,
        ...permAudit.evaluatedPermissions.map((p) =>
          el(
            "tr",
            null,
            el("td", null, el("code", { text: p.name })),
            el("td", { text: p.optional ? `${p.type} (Optional)` : p.type }),
            el("td", null, el("span", { className: `sev-badge ${severityClass(p.severity)}`, text: p.severity })),
            el("td", { text: p.summary })
          )
        )
      )
    );
    container.append(el("div", { className: "data-table-wrap" }, permTable));
  }

  container.append(
    el("h3", {
      className: "section-heading",
      text: `Detected Outbound Endpoints (${permAudit.endpoints.length})`,
    })
  );

  if (permAudit.endpoints.length === 0) {
    container.append(
      el("p", { className: "muted", text: "No hardcoded HTTP/HTTPS/WS endpoints detected in manifest or source." })
    );
  } else {
    const epTable = el(
      "table",
      { className: "data-table" },
      el(
        "thead",
        null,
        el(
          "tr",
          null,
          el("th", { text: "Endpoint URL" }),
          el("th", { text: "Category" }),
          el("th", { text: "Risk" }),
          el("th", { text: "Found In" })
        )
      ),
      el(
        "tbody",
        null,
        ...permAudit.endpoints.map((ep) =>
          el(
            "tr",
            null,
            el("td", null, el("code", { text: ep.url })),
            el("td", { text: ep.category }),
            el("td", null, el("span", { className: `sev-badge ${severityClass(ep.risk)}`, text: ep.risk })),
            el("td", { text: ep.locations.join(", ") })
          )
        )
      )
    );
    container.append(el("div", { className: "data-table-wrap" }, epTable));
  }

  container.append(
    el("h3", { className: "section-heading", text: `Inspected Package Files (${filesInventory.length})` }),
    el(
      "div",
      { className: "inventory-list" },
      ...filesInventory.slice(0, 80).map((f) => el("span", { className: "inventory-chip", text: f }))
    )
  );
}

function renderAuditReport(report) {
  dom.resTitle.textContent = `${report.target.name} (v${report.target.version})`;
  dom.resSubtitle.textContent =
    report.target.description ||
    `Audited via ${report.target.packageFormat} • ${new Date(report.generatedAt).toLocaleString()}`;

  const critHigh = report.scoring.counts.Critical + report.scoring.counts.High;
  dom.tabBadgeIssues.textContent = String(critHigh);
  dom.tabBadgeCves.textContent = String(report.cveResult.cves.length);
  dom.tabBadgePrivacy.textContent = String(report.privacyResult.contradictions.length);

  renderOverviewTab(report);
  renderIssuesTab(report);
  renderCvesTab(report);
  renderPrivacyTab(report);
  renderPermissionsTab(report);
  setActiveTab("overview");
}

function downloadFile(content, filename, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function slugifyName(name) {
  return String(name || "extension")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "") || "extension";
}

// Wire up events
dom.extIdInput.addEventListener("input", updateExtensionIdFeedback);

dom.dropzone.addEventListener("click", () => dom.fileInput.click());
dom.dropzone.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    dom.fileInput.click();
  }
});
dom.dropzone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dom.dropzone.classList.add("drag-over");
});
dom.dropzone.addEventListener("dragleave", () => {
  dom.dropzone.classList.remove("drag-over");
});
dom.dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dom.dropzone.classList.remove("drag-over");
  handleSelectedFiles(e.dataTransfer?.files);
});
dom.fileInput.addEventListener("change", (e) => {
  handleSelectedFiles(e.target.files);
});

dom.policyFetchBtn.addEventListener("click", handleFetchPolicyUrl);
dom.runBtn.addEventListener("click", () => executeAudit());
dom.resetBtn.addEventListener("click", resetAll);

document.getElementById("btn-sample-safe").addEventListener("click", () => loadAndAuditSample("safe"));
document.getElementById("btn-sample-mismatch").addEventListener("click", () => loadAndAuditSample("mismatch"));
document.getElementById("btn-sample-cve").addEventListener("click", () => loadAndAuditSample("cve"));

for (const btn of dom.tabButtons) {
  btn.addEventListener("click", () => setActiveTab(btn.dataset.tab));
}

dom.exportJsonBtn.addEventListener("click", () => {
  if (!state.lastReport) return;
  const slug = slugifyName(state.lastReport.target.name);
  downloadFile(exportAuditJson(state.lastReport), `crxvet-${slug}-audit.json`, "application/json");
});

dom.exportMdBtn.addEventListener("click", () => {
  if (!state.lastReport) return;
  const slug = slugifyName(state.lastReport.target.name);
  downloadFile(exportAuditMarkdown(state.lastReport), `crxvet-${slug}-audit.md`, "text/markdown");
});

dom.copyMdBtn.addEventListener("click", async () => {
  if (!state.lastReport) return;
  try {
    await navigator.clipboard.writeText(exportAuditMarkdown(state.lastReport));
    dom.copyMdBtn.textContent = "Copied!";
    setTimeout(() => {
      dom.copyMdBtn.textContent = "Copy Markdown";
    }, 1800);
  } catch {
    showError("Clipboard write not permitted in this browser context. Use Export Markdown instead.");
  }
});

// Initialize feedback hint cleanly
updateExtensionIdFeedback();
