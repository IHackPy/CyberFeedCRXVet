/**
 * Pure-JS RFC 1951 (deflate-raw) decompressor with optional native
 * DecompressionStream fast path. Zero external dependencies.
 */

const LENGTH_BASE = [
  3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
  35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
];
const LENGTH_EXTRA = [
  0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
  3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE = [
  1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
  257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA = [
  0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
  7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
];
const CL_ORDER = [
  16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

function buildHuffmanTable(lengths) {
  let maxLen = 0;
  for (let i = 0; i < lengths.length; i++) {
    if (lengths[i] > maxLen) maxLen = lengths[i];
  }
  if (maxLen === 0) {
    return { maxLen: 1, counts: new Int32Array(2), symbols: new Int32Array(0) };
  }

  const counts = new Int32Array(maxLen + 1);
  for (let i = 0; i < lengths.length; i++) {
    if (lengths[i] > 0) counts[lengths[i]]++;
  }

  const offsets = new Int32Array(maxLen + 1);
  let total = 0;
  for (let bits = 1; bits <= maxLen; bits++) {
    offsets[bits] = total;
    total += counts[bits];
  }

  const symbols = new Int32Array(total);
  for (let sym = 0; sym < lengths.length; sym++) {
    const len = lengths[sym];
    if (len > 0) {
      symbols[offsets[len]++] = sym;
    }
  }

  return { maxLen, counts, symbols };
}

const FIXED_LIT_TABLE = (() => {
  const lengths = new Uint8Array(288);
  for (let i = 0; i <= 143; i++) lengths[i] = 8;
  for (let i = 144; i <= 255; i++) lengths[i] = 9;
  for (let i = 256; i <= 279; i++) lengths[i] = 7;
  for (let i = 280; i <= 287; i++) lengths[i] = 8;
  return buildHuffmanTable(lengths);
})();

const FIXED_DIST_TABLE = (() => {
  const lengths = new Uint8Array(32);
  lengths.fill(5);
  return buildHuffmanTable(lengths);
})();

class BitReader {
  constructor(bytes) {
    this.bytes = bytes;
    this.pos = 0;
    this.bitBuf = 0;
    this.bitCount = 0;
  }

  ensureBits(n) {
    while (this.bitCount < n && this.pos < this.bytes.length) {
      this.bitBuf |= this.bytes[this.pos++] << this.bitCount;
      this.bitCount += 8;
    }
  }

  readBits(n) {
    if (n === 0) return 0;
    this.ensureBits(n);
    if (this.bitCount < n) {
      throw new Error("Unexpected end of deflate stream");
    }
    const val = this.bitBuf & ((1 << n) - 1);
    this.bitBuf >>>= n;
    this.bitCount -= n;
    return val;
  }

  alignToByte() {
    const discard = this.bitCount & 7;
    if (discard > 0) {
      this.bitBuf >>>= discard;
      this.bitCount -= discard;
    }
  }

  readByte() {
    this.alignToByte();
    if (this.bitCount >= 8) {
      const b = this.bitBuf & 0xff;
      this.bitBuf >>>= 8;
      this.bitCount -= 8;
      return b;
    }
    if (this.pos >= this.bytes.length) {
      throw new Error("Unexpected end of deflate stream");
    }
    return this.bytes[this.pos++];
  }

  readUint16LE() {
    const lo = this.readByte();
    const hi = this.readByte();
    return lo | (hi << 8);
  }

  decodeSymbol(table) {
    let code = 0;
    let first = 0;
    let index = 0;
    for (let len = 1; len <= table.maxLen; len++) {
      code |= this.readBits(1);
      const count = table.counts[len];
      if (code - count < first) {
        return table.symbols[index + (code - first)];
      }
      index += count;
      first += count;
      first <<= 1;
      code <<= 1;
    }
    throw new Error("Invalid Huffman code in deflate stream");
  }
}

/**
 * Pure-JS synchronous RFC 1951 deflate-raw decompressor.
 * @param {Uint8Array} compressed
 * @param {number} [maxOutputBytes=67108864]
 * @returns {Uint8Array}
 */
export function inflateRawSync(compressed, maxOutputBytes = 64 * 1024 * 1024) {
  const reader = new BitReader(compressed);
  let out = new Uint8Array(Math.min(Math.max(compressed.length * 3, 256), maxOutputBytes));
  let outLen = 0;

  function ensureCapacity(needed) {
    if (outLen + needed > maxOutputBytes) {
      throw new Error("Decompressed file exceeds safety size limit");
    }
    if (outLen + needed <= out.length) return;
    let newSize = out.length * 2;
    while (newSize < outLen + needed) newSize *= 2;
    newSize = Math.min(newSize, maxOutputBytes);
    const next = new Uint8Array(newSize);
    next.set(out.subarray(0, outLen));
    out = next;
  }

  let isFinal = 0;
  do {
    isFinal = reader.readBits(1);
    const btype = reader.readBits(2);

    if (btype === 0) {
      const len = reader.readUint16LE();
      const nlen = reader.readUint16LE();
      if ((len ^ 0xffff) !== nlen) {
        throw new Error("Corrupt stored deflate block length");
      }
      ensureCapacity(len);
      for (let i = 0; i < len; i++) {
        out[outLen++] = reader.readByte();
      }
    } else if (btype === 1 || btype === 2) {
      let litTable = FIXED_LIT_TABLE;
      let distTable = FIXED_DIST_TABLE;

      if (btype === 2) {
        const hlit = reader.readBits(5) + 257;
        const hdist = reader.readBits(5) + 1;
        const hclen = reader.readBits(4) + 4;

        const clLengths = new Uint8Array(19);
        for (let i = 0; i < hclen; i++) {
          clLengths[CL_ORDER[i]] = reader.readBits(3);
        }
        const clTable = buildHuffmanTable(clLengths);

        const lengths = new Uint8Array(hlit + hdist);
        let idx = 0;
        while (idx < lengths.length) {
          const sym = reader.decodeSymbol(clTable);
          if (sym < 16) {
            lengths[idx++] = sym;
          } else if (sym === 16) {
            if (idx === 0) throw new Error("Invalid repeat code in Huffman table");
            const prev = lengths[idx - 1];
            const repeat = 3 + reader.readBits(2);
            for (let r = 0; r < repeat && idx < lengths.length; r++) {
              lengths[idx++] = prev;
            }
          } else if (sym === 17) {
            const repeat = 3 + reader.readBits(3);
            for (let r = 0; r < repeat && idx < lengths.length; r++) {
              lengths[idx++] = 0;
            }
          } else if (sym === 18) {
            const repeat = 11 + reader.readBits(7);
            for (let r = 0; r < repeat && idx < lengths.length; r++) {
              lengths[idx++] = 0;
            }
          }
        }

        litTable = buildHuffmanTable(lengths.subarray(0, hlit));
        distTable = buildHuffmanTable(lengths.subarray(hlit));
      }

      while (true) {
        const sym = reader.decodeSymbol(litTable);
        if (sym < 256) {
          ensureCapacity(1);
          out[outLen++] = sym;
        } else if (sym === 256) {
          break;
        } else {
          const lenIdx = sym - 257;
          if (lenIdx >= LENGTH_BASE.length) {
            throw new Error("Invalid length symbol in deflate stream");
          }
          const length = LENGTH_BASE[lenIdx] + reader.readBits(LENGTH_EXTRA[lenIdx]);
          const distSym = reader.decodeSymbol(distTable);
          if (distSym >= DIST_BASE.length) {
            throw new Error("Invalid distance symbol in deflate stream");
          }
          const distance = DIST_BASE[distSym] + reader.readBits(DIST_EXTRA[distSym]);
          if (distance > outLen) {
            throw new Error("Invalid back-reference distance in deflate stream");
          }
          ensureCapacity(length);
          for (let i = 0; i < length; i++) {
            out[outLen] = out[outLen - distance];
            outLen++;
          }
        }
      }
    } else {
      throw new Error("Reserved deflate block type (3)");
    }
  } while (!isFinal);

  return out.subarray(0, outLen);
}

/**
 * Async deflate-raw decompressor using native DecompressionStream when available,
 * falling back cleanly to pure-JS inflateRawSync.
 * @param {Uint8Array} compressed
 * @param {number} [maxOutputBytes=67108864]
 * @returns {Promise<Uint8Array>}
 */
export async function inflateRaw(compressed, maxOutputBytes = 64 * 1024 * 1024) {
  if (typeof DecompressionStream !== "undefined") {
    try {
      const ds = new DecompressionStream("deflate-raw");
      const writer = ds.writable.getWriter();
      writer.write(compressed);
      writer.close();

      const reader = ds.readable.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxOutputBytes) {
          await reader.cancel();
          throw new Error("Decompressed file exceeds safety size limit");
        }
        chunks.push(value);
      }
      const merged = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        merged.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return merged;
    } catch (err) {
      if (err?.message?.includes("safety size limit")) throw err;
      // Fall back to pure-JS RFC 1951 decoder
    }
  }
  return inflateRawSync(compressed, maxOutputBytes);
}
