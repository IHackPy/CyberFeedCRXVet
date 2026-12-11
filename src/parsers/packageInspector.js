/**
 * Inspects unpacked extension files (or standalone manifest.json / multiple files)
 * purely as inert data — never executing uploaded code.
 */

import { unpackExtensionArchive } from "./zipCrxParser.js";

const TEXT_EXTENSIONS = new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".json",
  ".html",
  ".htm",
  ".css",
  ".txt",
  ".md",
]);

function getExtension(path) {
  const idx = path.lastIndexOf(".");
  return idx >= 0 ? path.slice(idx).toLowerCase() : "";
}

function isTextFile(path) {
  return TEXT_EXTENSIONS.has(getExtension(path));
}

function resolveDefaultLocaleMessage(rawName, textFiles) {
  if (typeof rawName !== "string") return "";
  const match = rawName.match(/^__MSG_([A-Za-z0-9_@]+)__$/);
  if (!match) return rawName;
  const key = match[1];
  for (const [path, content] of textFiles.entries()) {
    if (/^_locales\/en(?:_US|_GB)?\/messages\.json$/i.test(path)) {
      try {
        const msgs = JSON.parse(content);
        if (msgs && typeof msgs === "object" && Object.hasOwn(msgs, key) && msgs[key]?.message) {
          return msgs[key].message;
        }
      } catch {
        // Ignore malformed locale file
      }
    }
  }
  return rawName;
}

/**
 * Normalizes uploaded File(s) or pre-built file map into an inspectable package object.
 * @param {{ archiveBytes?: Uint8Array, fileName?: string, looseFiles?: Map<string, string|Uint8Array>, manifestText?: string }} input
 */
export async function inspectExtensionPackage(input) {
  const decoder = new TextDecoder("utf-8", { fatal: false });
  const textFiles = new Map();
  const binaryFiles = [];
  const warnings = [];
  let packageFormat = "Unknown";
  let crxVersion = null;

  if (input.archiveBytes) {
    const unpacked = await unpackExtensionArchive(input.archiveBytes);
    packageFormat = unpacked.format;
    crxVersion = unpacked.crxVersion;
    warnings.push(...unpacked.warnings);

    for (const [path, bytes] of unpacked.files.entries()) {
      if (isTextFile(path)) {
        textFiles.set(path, decoder.decode(bytes));
      } else {
        binaryFiles.push({ path, size: bytes.byteLength });
      }
    }
  } else if (input.looseFiles) {
    packageFormat = "Files";
    for (const [path, content] of input.looseFiles.entries()) {
      const cleanPath = String(path).replace(/\\/g, "/").replace(/^\/+/, "");
      if (typeof content === "string") {
        textFiles.set(cleanPath, content);
      } else if (content instanceof Uint8Array) {
        if (isTextFile(cleanPath)) {
          textFiles.set(cleanPath, decoder.decode(content));
        } else {
          binaryFiles.push({ path: cleanPath, size: content.byteLength });
        }
      }
    }
  } else if (input.manifestText) {
    packageFormat = "Manifest Only";
    textFiles.set("manifest.json", input.manifestText);
  }

  // Locate manifest.json (at root, or inside single top-level directory if zipped from folder)
  let manifestPath = null;
  if (textFiles.has("manifest.json")) {
    manifestPath = "manifest.json";
  } else {
    for (const path of textFiles.keys()) {
      if (path.toLowerCase().endsWith("/manifest.json")) {
        const depth = path.split("/").length;
        if (depth === 2) {
          manifestPath = path;
          break;
        }
      }
    }
  }

  // If zipped with a top-level folder wrapper, strip that wrapper prefix cleanly
  if (manifestPath && manifestPath !== "manifest.json") {
    const prefix = manifestPath.slice(0, manifestPath.length - "manifest.json".length);
    const normalizedText = new Map();
    for (const [path, content] of textFiles.entries()) {
      normalizedText.set(
        path.startsWith(prefix) ? path.slice(prefix.length) : path,
        content
      );
    }
    textFiles.clear();
    for (const [k, v] of normalizedText.entries()) textFiles.set(k, v);
    for (const bin of binaryFiles) {
      if (bin.path.startsWith(prefix)) {
        bin.path = bin.path.slice(prefix.length);
      }
    }
    manifestPath = "manifest.json";
  }

  let manifest = null;
  let manifestError = null;
  if (manifestPath && textFiles.has(manifestPath)) {
    try {
      manifest = JSON.parse(textFiles.get(manifestPath));
    } catch (err) {
      manifestError = `Invalid JSON in manifest.json: ${err.message}`;
    }
  } else if (!input.manualPermissionsMode) {
    manifestError = "No manifest.json found in the provided extension package.";
  }

  const jsFiles = [];
  const htmlFiles = [];
  const jsonFiles = [];

  for (const [path, content] of textFiles.entries()) {
    const ext = getExtension(path);
    if (ext === ".js" || ext === ".mjs" || ext === ".cjs") {
      jsFiles.push({ path, content, size: content.length });
    } else if (ext === ".html" || ext === ".htm") {
      htmlFiles.push({ path, content, size: content.length });
    } else if (ext === ".json") {
      jsonFiles.push({ path, content, size: content.length });
    }
  }

  const name = manifest
    ? resolveDefaultLocaleMessage(manifest.name || "Unnamed Extension", textFiles)
    : input.fallbackName || "Manual Store Inspection";

  return {
    packageFormat,
    crxVersion,
    manifest,
    manifestError,
    name,
    version: manifest?.version || "N/A",
    manifestVersion: manifest?.manifest_version || null,
    description: manifest
      ? resolveDefaultLocaleMessage(manifest.description || "", textFiles)
      : "",
    textFiles,
    jsFiles,
    htmlFiles,
    jsonFiles,
    binaryFiles,
    warnings,
    totalFiles: textFiles.size + binaryFiles.length,
  };
}
