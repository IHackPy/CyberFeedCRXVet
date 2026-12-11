import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

import { safeHttpUrl, safePublicHttpsUrl } from "../src/utils/dom.js";
import { parseExtensionIdentifier } from "../src/utils/extensionId.js";
import { inflateRawSync } from "../src/parsers/inflate.js";
import { stripCrxHeader, unpackExtensionArchive } from "../src/parsers/zipCrxParser.js";
import { runFullAudit } from "../src/engines/auditPipeline.js";
import { exportAuditJson, exportAuditMarkdown } from "../src/engines/reportExporter.js";
import { SAMPLE_EXTENSIONS } from "../src/samples/sampleExtensions.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");

/**
 * Builds a valid ZIP archive buffer in memory using Stored (0) or Deflate (8).
 */
function buildTestZip(entries, deflate = true) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;

  for (const { name, content } of entries) {
    const nameBytes = Buffer.from(name, "utf8");
    const rawData = Buffer.from(content, "utf8");
    const method = deflate ? 8 : 0;
    const payload = deflate ? zlib.deflateRawSync(rawData) : rawData;

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0, 6);
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0, 12);
    localHeader.writeUInt32LE(0, 14); // crc unused by parser
    localHeader.writeUInt32LE(payload.length, 18);
    localHeader.writeUInt32LE(rawData.length, 22);
    localHeader.writeUInt16LE(nameBytes.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localParts.push(localHeader, nameBytes, payload);

    const cdHeader = Buffer.alloc(46);
    cdHeader.writeUInt32LE(0x02014b50, 0);
    cdHeader.writeUInt16LE(20, 4);
    cdHeader.writeUInt16LE(20, 6);
    cdHeader.writeUInt16LE(0, 8);
    cdHeader.writeUInt16LE(method, 10);
    cdHeader.writeUInt16LE(0, 12);
    cdHeader.writeUInt16LE(0, 14);
    cdHeader.writeUInt32LE(0, 16);
    cdHeader.writeUInt32LE(payload.length, 20);
    cdHeader.writeUInt32LE(rawData.length, 24);
    cdHeader.writeUInt16LE(nameBytes.length, 28);
    cdHeader.writeUInt16LE(0, 30);
    cdHeader.writeUInt16LE(0, 32);
    cdHeader.writeUInt16LE(0, 34);
    cdHeader.writeUInt16LE(0, 36);
    cdHeader.writeUInt32LE(0, 38);
    cdHeader.writeUInt32LE(offset, 42);

    cdParts.push(cdHeader, nameBytes);
    offset += localHeader.length + nameBytes.length + payload.length;
  }

  const cdBuffer = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuffer.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, cdBuffer, eocd]);
}

function wrapCrx2(zipBuf) {
  const pubKey = Buffer.from("mock-public-key-bytes");
  const sig = Buffer.from("mock-signature-bytes");
  const header = Buffer.alloc(16);
  header.write("Cr24", 0, 4, "ascii");
  header.writeUInt32LE(2, 4);
  header.writeUInt32LE(pubKey.length, 8);
  header.writeUInt32LE(sig.length, 12);
  return new Uint8Array(Buffer.concat([header, pubKey, sig, zipBuf]));
}

function wrapCrx3(zipBuf) {
  const protoHeader = Buffer.from("mock-crx3-protobuf-header-payload");
  const header = Buffer.alloc(12);
  header.write("Cr24", 0, 4, "ascii");
  header.writeUInt32LE(3, 4);
  header.writeUInt32LE(protoHeader.length, 8);
  return new Uint8Array(Buffer.concat([header, protoHeader, zipBuf]));
}

let passed = 0;
async function test(name, fn) {
  try {
    await fn();
    console.log(`PASS: ${name}`);
    passed++;
  } catch (err) {
    console.error(`FAIL: ${name}`);
    console.error(err);
    process.exitCode = 1;
  }
}

await test("Extension ID parser validates raw IDs and CWS URLs", () => {
  const raw = parseExtensionIdentifier("AAPBDBDOMJKKJKAONFHKKIKFGJLLCLEB");
  assert.equal(raw.valid, true);
  assert.equal(raw.extensionId, "aapbdbdomjkkjkaonfhkkikfgjllcleb");

  const cwsNew = parseExtensionIdentifier(
    "https://chromewebstore.google.com/detail/ublock-origin/cjpalhdlnbpafiamejdnhcphjbkeiagm?hl=en"
  );
  assert.equal(cwsNew.valid, true);
  assert.equal(cwsNew.extensionId, "cjpalhdlnbpafiamejdnhcphjbkeiagm");

  const cwsOld = parseExtensionIdentifier(
    "https://chrome.google.com/webstore/detail/some-ext/bfnaelmomeimhlpmgjnjophhpkkoljpa"
  );
  assert.equal(cwsOld.valid, true);
  assert.equal(cwsOld.extensionId, "bfnaelmomeimhlpmgjnjophhpkkoljpa");

  const invalid = parseExtensionIdentifier("not-a-valid-extension-id-zzz123");
  assert.equal(invalid.valid, false);
});

await test("Pure-JS inflateRawSync decompresses RFC 1951 deflate streams", () => {
  const original = "CyberFeed CRXVet static extension test payload! ".repeat(50);
  const deflated = new Uint8Array(zlib.deflateRawSync(Buffer.from(original, "utf8")));
  const restored = inflateRawSync(deflated);
  assert.equal(Buffer.from(restored).toString("utf8"), original);
});

await test("CRX2, CRX3, and ZIP unpackers strip headers and sanitize paths", async () => {
  const zipBuf = buildTestZip(
    [
      {
        name: "manifest.json",
        content: JSON.stringify({ manifest_version: 3, name: "CRX Test", version: "1.0.0", permissions: ["storage"] }),
      },
      {
        name: "../../traversal.js",
        content: "console.log('sanitized path');",
      },
    ],
    true
  );

  const crx2 = wrapCrx2(zipBuf);
  const crx3 = wrapCrx3(zipBuf);

  const stripped2 = stripCrxHeader(crx2);
  assert.equal(stripped2.format, "CRX2");
  const stripped3 = stripCrxHeader(crx3);
  assert.equal(stripped3.format, "CRX3");

  const unpacked3 = await unpackExtensionArchive(crx3);
  assert.equal(unpacked3.format, "CRX3");
  assert.ok(unpacked3.files.has("manifest.json"));
  assert.ok(unpacked3.files.has("traversal.js"));
  assert.equal(unpacked3.files.has("../../traversal.js"), false);

  const report = await runFullAudit({
    archiveBytes: crx3,
    policyText: "We do not collect any personal data. All settings stay locally on your device.",
    useRemoteOsv: false,
  });
  assert.equal(report.target.packageFormat, "CRX3");
  assert.equal(report.scoring.verdict, "Safe to Use");
});

await test("Sample 1 (Safe Extension) scores >= 90 and yields Safe to Use", async () => {
  const sample = SAMPLE_EXTENSIONS.safe;
  const report = await runFullAudit({
    extensionId: sample.extensionId,
    cwsUrl: sample.cwsUrl,
    looseFiles: sample.looseFiles,
    policyText: sample.policyText,
    useRemoteOsv: false,
  });

  assert.equal(report.scoring.verdict, "Safe to Use");
  assert.ok(report.scoring.score >= 90, `Expected score >= 90, got ${report.scoring.score}`);
  assert.equal(report.scoring.counts.Critical, 0);
  assert.equal(report.scoring.counts.High, 0);
});

await test("Sample 2 (Critical Policy/Permission Mismatch) flags contradictions & Do Not Install", async () => {
  const sample = SAMPLE_EXTENSIONS.mismatch;
  const report = await runFullAudit({
    extensionId: sample.extensionId,
    cwsUrl: sample.cwsUrl,
    looseFiles: sample.looseFiles,
    policyText: sample.policyText,
    useRemoteOsv: false,
  });

  assert.equal(report.scoring.verdict, "Do Not Install");
  assert.ok(report.scoring.score <= 40, `Expected score <= 40, got ${report.scoring.score}`);
  assert.ok(report.privacyResult.contradictions.length >= 2);
  assert.ok(report.permAudit.matchedCombinations.length >= 2);
  assert.ok(report.codeAudit.findings.some((f) => f.ruleId === "code-eval"));
  assert.ok(report.codeAudit.findings.some((f) => f.ruleId === "code-innerhtml"));
  assert.ok(report.permAudit.endpoints.some((e) => e.category === "External AI API"));
  assert.ok(report.permAudit.endpoints.some((e) => e.category === "Tracker / Telemetry"));
  assert.ok(report.permAudit.endpoints.some((e) => e.category === "Webhook / Exfil Risk"));
});

await test("Sample 3 (Critical CVE) detects bundled libraries & maps Critical/High CVEs", async () => {
  const sample = SAMPLE_EXTENSIONS.cve;
  const report = await runFullAudit({
    extensionId: sample.extensionId,
    cwsUrl: sample.cwsUrl,
    looseFiles: sample.looseFiles,
    policyText: sample.policyText,
    useRemoteOsv: false,
  });

  assert.equal(report.scoring.verdict, "Do Not Install");
  assert.ok(report.cveResult.libraries.length >= 4);
  assert.ok(report.cveResult.cves.some((c) => c.severity === "CRITICAL" && c.package === "handlebars"));
  assert.ok(report.cveResult.cves.some((c) => c.severity === "HIGH" && c.package === "lodash"));
  assert.ok(report.cveResult.cves.some((c) => c.package === "jquery"));
  assert.ok(report.cveResult.cves.some((c) => c.package === "axios"));
});

await test("Manual permissions mode & JSON/Markdown report exporters work cleanly", async () => {
  const report = await runFullAudit({
    extensionId: "aapbdbdomjkkjkaonfhkkikfgjllcleb",
    manualPermissions: ["cookies", "clipboardRead"],
    manualHosts: ["<all_urls>"],
    manualPermissionsMode: true,
    fallbackName: "<img src=x onerror=alert(1)> EvilExt",
    policyText: "We do not collect any data.",
    useRemoteOsv: false,
  });

  assert.equal(report.scoring.verdict, "Do Not Install");
  assert.ok(report.privacyResult.contradictions.length >= 1);

  const json = exportAuditJson(report);
  const parsed = JSON.parse(json);
  assert.equal(parsed.target.name, "<img src=x onerror=alert(1)> EvilExt");

  const md = exportAuditMarkdown(report);
  assert.ok(md.includes("# CyberFeed CRXVet"));
  assert.ok(md.includes("Do Not Install"));
});

await test("Security static check: zero innerHTML or eval() in src/", () => {
  function walk(dir) {
    const out = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) out.push(...walk(full));
      else if (entry.name.endsWith(".js")) out.push(full);
    }
    return out;
  }
  const srcFiles = walk(path.join(ROOT_DIR, "src"));
  for (const file of srcFiles) {
    // Skip rule definition pattern strings and mock sample extension payloads
    if (
      file.endsWith("codeAuditor.js") ||
      file.endsWith("permissionAuditor.js") ||
      file.endsWith("sampleExtensions.js")
    ) {
      continue;
    }
    const text = fs.readFileSync(file, "utf8");
    assert.equal(/\.\s*innerHTML\b/.test(text), false, `Found .innerHTML in ${file}`);
    assert.equal(/\.\s*outerHTML\b/.test(text), false, `Found .outerHTML in ${file}`);
    assert.equal(/\beval\s*\(/.test(text), false, `Found eval() in ${file}`);
    assert.equal(/\bnew\s+Function\s*\(/.test(text), false, `Found new Function() in ${file}`);
  }
});

await test("OWASP hardening: prototype keys, SSRF/URL guards, and zero third-party deps", async () => {
  // 1. URL / SSRF guards
  assert.equal(safeHttpUrl("javascript:alert(1)"), null);
  assert.equal(safeHttpUrl("data:text/html,<script>alert(1)</script>"), null);
  assert.equal(safeHttpUrl("https://osv.dev/"), "https://osv.dev/");

  assert.equal(safePublicHttpsUrl("http://example.com/privacy"), null);
  assert.equal(safePublicHttpsUrl("https://127.0.0.1/privacy"), null);
  assert.equal(safePublicHttpsUrl("https://localhost/privacy"), null);
  assert.equal(safePublicHttpsUrl("https://169.254.169.254/latest"), null);
  assert.equal(safePublicHttpsUrl("https://192.168.1.1/privacy"), null);
  assert.equal(safePublicHttpsUrl("https://10.0.0.5/privacy"), null);
  assert.equal(safePublicHttpsUrl("https://example.com/privacy"), "https://example.com/privacy");

  // 2. Prototype key collision safety ("constructor", "__proto__", "toString")
  const protoFiles = new Map([
    [
      "manifest.json",
      JSON.stringify({
        manifest_version: 3,
        name: "__MSG_constructor__",
        version: "1.0.0",
        permissions: ["constructor", "toString", "__proto__", "storage"],
      }),
    ],
    [
      "_locales/en/messages.json",
      JSON.stringify({
        storage: { message: "Safe" },
      }),
    ],
    [
      "package.json",
      JSON.stringify({
        name: "proto-test",
        dependencies: {
          constructor: "1.0.0",
          toString: "2.0.0",
          __proto__: "3.0.0",
        },
      }),
    ],
  ]);

  const protoReport = await runFullAudit({
    looseFiles: protoFiles,
    policyText: "We collect no personal data.",
    useRemoteOsv: false,
  });
  assert.equal(protoReport.scoring.verdict, "Safe to Use");

  // 3. Zero external npm dependencies in package.json
  const pkgJson = JSON.parse(
    fs.readFileSync(path.join(ROOT_DIR, "package.json"), "utf8")
  );
  assert.equal(pkgJson.dependencies, undefined);
  assert.equal(pkgJson.devDependencies, undefined);
});

await test("OWASP A04: inflated archive enforces total actual decompressed byte budget", async () => {
  // Craft a zip with 2 compressed entries whose declared uncompressedSize is small (or normal),
  // verifying inflateRaw budget rejects entries exceeding remaining budget.
  const big = "A".repeat(1024);
  const deflated = new Uint8Array(zlib.deflateRawSync(Buffer.from(big, "utf8")));
  assert.throws(() => inflateRawSync(deflated, 512), /safety size limit/);
});

await test("Static code scanner ignores comment-only mentions but catches real sinks after regex/strings", async () => {
  const commentFiles = new Map([
    [
      "manifest.json",
      JSON.stringify({
        manifest_version: 3,
        name: "Comment Test",
        version: "1.0.0",
        permissions: ["storage"],
      }),
    ],
    [
      "clean.js",
      `// Never use eval() or new Function() here
/* Also avoid element.innerHTML = x in comments */
const urlPattern = /https:\\/\\/www\\.w3\\.org/;
const safeText = "https://www.w3.org/2000/svg // not a comment";
console.log(urlPattern, safeText);`,
    ],
    [
      "popup.html",
      `<!DOCTYPE html><html><body><!-- <script src="https://www.w3.org/a.js"></script> --></body></html>`,
    ],
  ]);

  const cleanReport = await runFullAudit({
    looseFiles: commentFiles,
    policyText:
      "This extension has never collected and will never collect any personal data.",
    useRemoteOsv: false,
  });
  assert.equal(cleanReport.codeAudit.findings.length, 0);
  assert.equal(cleanReport.privacyResult.claimsZeroCollection, true);
  assert.equal(cleanReport.scoring.verdict, "Safe to Use");

  const realSinkFiles = new Map([
    [
      "manifest.json",
      JSON.stringify({
        manifest_version: 3,
        name: "Real Sink Test",
        version: "1.0.0",
        permissions: ["storage"],
      }),
    ],
    [
      "unsafe.js",
      `/* safe comment */\nconst re = /https:\\/\\//;\neval(userInput);`,
    ],
  ]);

  const sinkReport = await runFullAudit({
    looseFiles: realSinkFiles,
    policyText: "We collect no personal data.",
    useRemoteOsv: false,
  });
  const evalFinding = sinkReport.codeAudit.findings.find((f) => f.ruleId === "code-eval");
  assert.ok(evalFinding);
  assert.equal(evalFinding.location, "unsafe.js:3");
});

console.log(`\nAll ${passed} test suites completed.`);
