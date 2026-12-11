/**
 * Generates exportable JSON and Markdown audit reports.
 */

export function exportAuditJson(report) {
  return JSON.stringify(report, null, 2);
}

function cleanMdLine(val) {
  return String(val ?? "")
    .replace(/[\r\n]+/g, " ")
    .replace(/\|/g, "/")
    .trim();
}

export function exportAuditMarkdown(report) {
  const { target, scoring, allFindings, cveResult, privacyResult, permAudit } = report;
  const lines = [];

  lines.push(`# CyberFeed CRXVet — Extension Security Audit Report`);
  lines.push("");
  lines.push(`- **Extension:** ${cleanMdLine(target.name)} (v${cleanMdLine(target.version)})`);
  if (target.extensionId) {
    lines.push(`- **Extension ID:** \`${cleanMdLine(target.extensionId)}\``);
  }
  lines.push(`- **Manifest Version:** ${target.manifestVersion ?? "N/A"}`);
  lines.push(`- **Package Format:** ${cleanMdLine(target.packageFormat)}`);
  lines.push(`- **Audited At:** ${report.generatedAt}`);
  lines.push("");
  lines.push(`## Verdict: **${scoring.verdict}** (Score: ${scoring.score}/100)`);
  lines.push("");
  lines.push(cleanMdLine(scoring.verdictSummary));
  if (scoring.ceilingApplied) {
    lines.push(`> *${cleanMdLine(scoring.ceilingApplied)}*`);
  }
  lines.push("");
  lines.push("### Score Breakdown");
  lines.push("| Category | Weight | Sub-Score |");
  lines.push("| --- | --- | --- |");
  for (const b of scoring.breakdown) {
    lines.push(`| ${cleanMdLine(b.label)} | ${b.weight} | ${b.score}/100 |`);
  }
  lines.push("");
  lines.push(
    `**Issue Counts:** Critical: ${scoring.counts.Critical} | High: ${scoring.counts.High} | Medium: ${scoring.counts.Medium} | Low: ${scoring.counts.Low}`
  );
  lines.push("");

  lines.push("## Findings");
  if (allFindings.length === 0) {
    lines.push("No security or privacy issues were flagged.");
  } else {
    for (const f of allFindings) {
      lines.push(`- **[${f.severity.toUpperCase()}] ${cleanMdLine(f.title)}** (\`${cleanMdLine(f.category)}\`)`);
      lines.push(`  - Location: \`${cleanMdLine(f.location)}\``);
      lines.push(`  - Detail: ${cleanMdLine(f.detail)}`);
      if (f.remediation) {
        lines.push(`  - Remediation: ${cleanMdLine(f.remediation)}`);
      }
    }
  }
  lines.push("");

  lines.push("## Mapped CVEs & Bundled Libraries");
  lines.push(`- **OSV.dev Status:** ${cveResult.osvStatus}`);
  if (cveResult.cves.length === 0) {
    lines.push("No vulnerable bundled libraries mapped.");
  } else {
    for (const c of cveResult.cves) {
      lines.push(
        `- **${cleanMdLine(c.id)}** (${c.severity}) — \`${cleanMdLine(c.package)}@${cleanMdLine(c.detectedVersion)}\` | Fixed: \`${cleanMdLine(c.fixed)}\` | ${cleanMdLine(c.summary)}`
      );
    }
  }
  lines.push("");

  lines.push("## Privacy Policy Audit");
  if (privacyResult.contradictions.length > 0) {
    lines.push("### Policy-vs-Permission Contradictions");
    for (const con of privacyResult.contradictions) {
      lines.push(`- **[${con.severity}] ${cleanMdLine(con.title)}**: ${cleanMdLine(con.detail)}`);
    }
  }
  lines.push("");
  lines.push("| Check | Status | Evidence |");
  lines.push("| --- | --- | --- |");
  for (const item of privacyResult.checklist) {
    lines.push(`| ${cleanMdLine(item.dimension)} | ${cleanMdLine(item.status)} | ${cleanMdLine(item.evidence)} |`);
  }
  lines.push("");

  lines.push("## Permissions & Outbound Endpoints");
  lines.push(
    `- **API Permissions:** ${permAudit.apiPermissions.length ? permAudit.apiPermissions.map(cleanMdLine).join(", ") : "None"}`
  );
  lines.push(
    `- **Host Permissions:** ${permAudit.hostPermissions.length ? permAudit.hostPermissions.map(cleanMdLine).join(", ") : "None"}`
  );
  lines.push(`- **Detected Outbound Endpoints:** ${permAudit.endpoints.length}`);
  for (const ep of permAudit.endpoints) {
    lines.push(`  - \`${cleanMdLine(ep.url)}\` (${cleanMdLine(ep.category)} — ${ep.risk})`);
  }

  return lines.join("\n");
}
