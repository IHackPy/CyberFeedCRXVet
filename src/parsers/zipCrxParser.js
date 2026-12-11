/**
 * Client-side CRX2/CRX3 header stripper and ZIP unpacker.
 * Unpacks extension archives purely in browser memory without executing code.
 */

import { inflateRaw } from "./inflate.js";

const CRX_MAGIC = 0x34327243; // "Cr24" little-endian
const ZIP_LOCAL_SIG = 0x04034b50; // PK\x03\x04
const ZIP_CD_SIG = 0x02014b50; // PK\x01\x02
const ZIP_EOCD_SIG = 0x06054b50; // PK\x05\x06

const MAX_FILES = 5000;
const MAX_TOTAL_UNCOMPRESSED = 64 * 1024 * 1024; // 64 MB safety guard

function sanitizeEntryPath(rawPath) {
  return String(rawPath || "")
    .replace(/\\/g, "/")
    .replace(/^\/+/, "")
    .split("/")
    .filter((seg) => seg && seg !== "." && seg !== "..")
    .join("/");
}

/**
 * Strips CRX2 or CRX3 binary headers and returns metadata + ZIP payload slice.
 * @param {Uint8Array} bytes
 * @returns {{ format: string, crxVersion: number|null, headerBytes: number, zipBytes: Uint8Array }}
 */
export function stripCrxHeader(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < 16) {
    throw new Error("File is too small to be a valid .crx or .zip archive.");
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = view.getUint32(0, true);

  if (magic === CRX_MAGIC) {
    const version = view.getUint32(4, true);

    if (version === 2) {
      if (bytes.byteLength < 16) {
        throw new Error("Truncated CRX2 header.");
      }
      const pubKeyLen = view.getUint32(8, true);
      const sigLen = view.getUint32(12, true);
      const zipOffset = 16 + pubKeyLen + sigLen;
      if (zipOffset >= bytes.byteLength) {
        throw new Error("CRX2 header lengths exceed archive size.");
      }
      return {
        format: "CRX2",
        crxVersion: 2,
        headerBytes: zipOffset,
        zipBytes: bytes.subarray(zipOffset),
      };
    }

    if (version === 3) {
      if (bytes.byteLength < 12) {
        throw new Error("Truncated CRX3 header.");
      }
      const headerLen = view.getUint32(8, true);
      const zipOffset = 12 + headerLen;
      if (zipOffset >= bytes.byteLength) {
        throw new Error("CRX3 header length exceeds archive size.");
      }
      return {
        format: "CRX3",
        crxVersion: 3,
        headerBytes: zipOffset,
        zipBytes: bytes.subarray(zipOffset),
      };
    }

    throw new Error(`Unsupported CRX format version: ${version}`);
  }

  // Check if already a raw ZIP (PK\x03\x04 or PK\x05\x06)
  const firstU32 = view.getUint32(0, true);
  if (firstU32 === ZIP_LOCAL_SIG || firstU32 === ZIP_EOCD_SIG) {
    return {
      format: "ZIP",
      crxVersion: null,
      headerBytes: 0,
      zipBytes: bytes,
    };
  }

  throw new Error("Unrecognized archive signature. Expected .crx (Cr24) or .zip (PK) file.");
}

function findEocdOffset(view, length) {
  const minOffset = Math.max(0, length - 65557);
  for (let offset = length - 22; offset >= minOffset; offset--) {
    if (view.getUint32(offset, true) === ZIP_EOCD_SIG) {
      const commentLen = view.getUint16(offset + 20, true);
      if (offset + 22 + commentLen === length) {
        return offset;
      }
    }
  }
  return -1;
}

/**
 * Unpacks a .crx or .zip Uint8Array purely in memory.
 * @param {Uint8Array|ArrayBuffer} input
 * @returns {Promise<{ format: string, crxVersion: number|null, headerBytes: number, files: Map<string, Uint8Array>, warnings: string[] }>}
 */
export async function unpackExtensionArchive(input) {
  const rawBytes =
    input instanceof Uint8Array ? input : new Uint8Array(input);
  const { format, crxVersion, headerBytes, zipBytes } = stripCrxHeader(rawBytes);

  const view = new DataView(
    zipBytes.buffer,
    zipBytes.byteOffset,
    zipBytes.byteLength
  );
  const eocdOffset = findEocdOffset(view, zipBytes.byteLength);
  if (eocdOffset < 0) {
    throw new Error("Could not locate ZIP End of Central Directory record.");
  }

  const totalEntries = view.getUint16(eocdOffset + 10, true);
  const cdSize = view.getUint32(eocdOffset + 12, true);
  const cdOffset = view.getUint32(eocdOffset + 16, true);

  if (totalEntries > MAX_FILES) {
    throw new Error(`Archive contains too many entries (${totalEntries} > ${MAX_FILES}).`);
  }
  if (cdOffset + cdSize > zipBytes.byteLength) {
    throw new Error("ZIP Central Directory extends past end of archive.");
  }

  const decoder = new TextDecoder("utf-8", { fatal: false });
  const files = new Map();
  const warnings = [];
  let totalUncompressed = 0;
  let ptr = cdOffset;

  for (let i = 0; i < totalEntries; i++) {
    if (ptr + 46 > zipBytes.byteLength) {
      throw new Error("Truncated ZIP Central Directory entry.");
    }
    const sig = view.getUint32(ptr, true);
    if (sig !== ZIP_CD_SIG) {
      throw new Error("Invalid ZIP Central Directory signature.");
    }

    const flags = view.getUint16(ptr + 8, true);
    const method = view.getUint16(ptr + 10, true);
    const compressedSize = view.getUint32(ptr + 20, true);
    const uncompressedSize = view.getUint32(ptr + 24, true);
    const nameLen = view.getUint16(ptr + 28, true);
    const extraLen = view.getUint16(ptr + 30, true);
    const commentLen = view.getUint16(ptr + 32, true);
    const localOffset = view.getUint32(ptr + 42, true);

    const nextPtr = ptr + 46 + nameLen + extraLen + commentLen;
    if (nextPtr > zipBytes.byteLength) {
      throw new Error("Truncated ZIP Central Directory variable fields.");
    }

    const nameBytes = zipBytes.subarray(ptr + 46, ptr + 46 + nameLen);
    const rawName = decoder.decode(nameBytes);
    ptr = nextPtr;

    // Skip directory entries
    if (rawName.endsWith("/")) continue;

    const cleanName = sanitizeEntryPath(rawName);
    if (!cleanName) continue;

    if ((flags & 1) !== 0) {
      warnings.push(`Skipped encrypted ZIP entry: ${cleanName}`);
      continue;
    }

    if (localOffset + 30 > zipBytes.byteLength) {
      warnings.push(`Skipped truncated entry: ${cleanName}`);
      continue;
    }
    if (view.getUint32(localOffset, true) !== ZIP_LOCAL_SIG) {
      warnings.push(`Skipped entry with invalid local header: ${cleanName}`);
      continue;
    }

    const localNameLen = view.getUint16(localOffset + 26, true);
    const localExtraLen = view.getUint16(localOffset + 28, true);
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compressedSize;

    if (dataEnd > zipBytes.byteLength) {
      warnings.push(`Skipped truncated payload for: ${cleanName}`);
      continue;
    }

    if (totalUncompressed + uncompressedSize > MAX_TOTAL_UNCOMPRESSED) {
      throw new Error("Archive uncompressed size exceeds 64 MB safety limit.");
    }

    const remainingBudget = MAX_TOTAL_UNCOMPRESSED - totalUncompressed;
    if (compressedSize > MAX_TOTAL_UNCOMPRESSED || remainingBudget <= 0) {
      throw new Error("Archive uncompressed size exceeds 64 MB safety limit.");
    }

    const compressedSlice = zipBytes.subarray(dataStart, dataEnd);
    let content;
    if (method === 0) {
      if (compressedSlice.byteLength > remainingBudget) {
        throw new Error("Archive uncompressed size exceeds 64 MB safety limit.");
      }
      content = compressedSlice.slice();
    } else if (method === 8) {
      content = await inflateRaw(compressedSlice, remainingBudget);
    } else {
      warnings.push(`Unsupported compression method (${method}) for: ${cleanName}`);
      continue;
    }

    totalUncompressed += content.byteLength;
    if (totalUncompressed > MAX_TOTAL_UNCOMPRESSED) {
      throw new Error("Archive uncompressed size exceeds 64 MB safety limit.");
    }

    files.set(cleanName, content);
  }

  return {
    format,
    crxVersion,
    headerBytes,
    files,
    warnings,
  };
}
