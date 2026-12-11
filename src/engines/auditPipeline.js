/**
 * Unified CyberFeed CRXVet Audit Pipeline
 */

import { inspectExtensionPackage } from "../parsers/packageInspector.js";
import { auditPermissionsAndManifest } from "./permissionAuditor.js";
import { auditStaticCode } from "./codeAuditor.js";
import { mapBundledCves } from "./cveMapper.js";
import { verifyPrivacyPolicy } from "./privacyVerifier.js";
import { computeSecurityScore } from "./scoringEngine.js";

const SEVERITY_RANK = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
};

/**
 * Executes the full client-side security & privacy audit pipeline.
 * @param {{
 *   extensionId?: string|null,
 *   cwsUrl?: string|null,
 *   archiveBytes?: Uint8Array,
 *   looseFiles?: Map<string, string|Uint8Array>,
 *   manifestText?: string,
 *   manualPermissions?: string[],
 *   manualHosts?: string[],
 *   manualPermissionsMode?: boolean,
 *   fallbackName?: string,
 *   policyText?: string,
 *   policySource?: string,
 *   useRemoteOsv?: boolean,
 * }} input
 */
export async function runFullAudit(input) {
  const pkg = await inspectExtensionPackage(input);

  const permAudit = auditPermissionsAndManifest(pkg, {
    manualPermissions: input.manualPermissions || [],
    manualHosts: input.manualHosts || [],
  });

  const codeAudit = auditStaticCode(pkg);

  const cveResult = await mapBundledCves(pkg, {
    useRemoteOsv: input.useRemoteOsv !== false,
  });

  const privacyResult = verifyPrivacyPolicy(
    input.policyText || "",
    permAudit,
    codeAudit
  );

  // Merge and sort all findings by severity
  const allFindings = [
    ...privacyResult.findings,
    ...cveResult.findings,
    ...permAudit.findings,
    ...codeAudit.findings,
  ].sort(
    (a, b) => (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9)
  );

  const scoring = computeSecurityScore({
    permAudit,
    codeAudit,
    cveResult,
    privacyResult,
    allFindings,
  });

  return {
    generatedAt: new Date().toISOString(),
    tool: "CyberFeed CRXVet",
    target: {
      extensionId: input.extensionId || null,
      cwsUrl: input.cwsUrl || null,
      name: pkg.name,
      version: pkg.version,
      manifestVersion: pkg.manifestVersion,
      description: pkg.description,
      packageFormat: pkg.packageFormat,
      crxVersion: pkg.crxVersion,
      totalFiles: pkg.totalFiles,
      manifestError: pkg.manifestError,
      warnings: pkg.warnings,
      policySource: input.policySource || (privacyResult.hasPolicy ? "Pasted text" : "None"),
    },
    scoring,
    allFindings,
    permAudit,
    codeAudit,
    cveResult,
    privacyResult,
    filesInventory: Array.from(pkg.textFiles.keys()).concat(
      pkg.binaryFiles.map((b) => b.path)
    ),
  };
}
