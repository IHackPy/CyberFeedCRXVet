/**
 * Computes an explainable 0–100 Security Score and actionable verdict:
 *   - Safe to Use
 *   - Use With Caution (Review Issues)
 *   - Do Not Install
 */

const SEVERITY_DEDUCTION = {
  Critical: 35,
  High: 18,
  Medium: 7,
  Low: 2,
};

function clampScore(n) {
  return Math.max(0, Math.min(100, Math.round(n)));
}

function deductFromFindings(base, findings) {
  let score = base;
  for (const f of findings) {
    score -= SEVERITY_DEDUCTION[f.severity] ?? 5;
  }
  return clampScore(score);
}

/**
 * Computes overall score, category breakdown, and decision verdict.
 */
export function computeSecurityScore({
  permAudit,
  codeAudit,
  cveResult,
  privacyResult,
  allFindings,
}) {
  // 1. Permission & Manifest sub-score (30%)
  const permWeightSum = (permAudit.evaluatedPermissions || []).reduce(
    (sum, p) => sum + (p.weight || 0),
    0
  );
  const permNonCspFindings = (permAudit.findings || []).filter(
    (f) => f.category !== "CSP"
  );
  let permScore = 100 - Math.min(40, Math.round(permWeightSum * 0.55));
  permScore = deductFromFindings(permScore, permNonCspFindings);

  // 2. Code & CSP sub-score (25%)
  const cspFindings = (permAudit.findings || []).filter(
    (f) => f.category === "CSP"
  );
  const codeAndCspFindings = [...(codeAudit.findings || []), ...cspFindings];
  const codeScore = deductFromFindings(100, codeAndCspFindings);

  // 3. Mapped CVEs sub-score (25%)
  let cveScore = 100;
  for (const cve of cveResult.cves || []) {
    if (cve.severity === "CRITICAL") cveScore -= 45;
    else if (cve.severity === "HIGH") cveScore -= 25;
    else if (cve.severity === "MEDIUM") cveScore -= 10;
    else cveScore -= 4;
  }
  cveScore = clampScore(cveScore);

  // 4. Privacy Policy Compliance sub-score (20%)
  let privacyScore = 100;
  for (const f of privacyResult.findings || []) {
    if (f.severity === "Critical") privacyScore -= 55;
    else if (f.severity === "High") privacyScore -= 24;
    else if (f.severity === "Medium") privacyScore -= 10;
    else privacyScore -= 3;
  }
  privacyScore = clampScore(privacyScore);

  const weightedRaw = Math.round(
    permScore * 0.3 + codeScore * 0.25 + cveScore * 0.25 + privacyScore * 0.2
  );

  const counts = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
  };
  for (const f of allFindings) {
    if (Object.hasOwn(counts, f.severity)) counts[f.severity]++;
  }

  let finalScore = weightedRaw;
  let ceilingApplied = null;

  if (counts.Critical > 0) {
    if (finalScore > 38) {
      finalScore = 38;
      ceilingApplied = "Score capped at 38 due to Critical severity finding(s).";
    }
  } else if (counts.High > 0) {
    if (finalScore > 72) {
      finalScore = 72;
      ceilingApplied = "Score capped at 72 due to High severity finding(s).";
    }
  }

  let verdict = "Safe to Use";
  let verdictTone = "safe";
  let verdictSummary =
    "No Critical or High risk findings detected. Permissions, code patterns, dependencies, and privacy posture appear low-risk.";

  if (counts.Critical > 0 || finalScore < 45) {
    verdict = "Do Not Install";
    verdictTone = "danger";
    verdictSummary =
      counts.Critical > 0
        ? `${counts.Critical} Critical issue(s) detected (severe permission risk, unsafe code, Critical CVE, or privacy contradiction). Avoid installing.`
        : "Aggregate risk score falls below safe threshold (< 45).";
  } else if (counts.High > 0 || finalScore < 75) {
    verdict = "Use With Caution (Review Issues)";
    verdictTone = "caution";
    verdictSummary =
      "High or Medium risk items require review before trusting this extension with sensitive browsing sessions.";
  }

  return {
    score: clampScore(finalScore),
    weightedRaw,
    ceilingApplied,
    verdict,
    verdictTone,
    verdictSummary,
    counts,
    breakdown: [
      {
        label: "Permissions & Manifest",
        weight: "30%",
        score: permScore,
      },
      {
        label: "Code & CSP Security",
        weight: "25%",
        score: codeScore,
      },
      {
        label: "Mapped CVEs",
        weight: "25%",
        score: cveScore,
      },
      {
        label: "Privacy Policy Compliance",
        weight: "20%",
        score: privacyScore,
      },
    ],
  };
}
