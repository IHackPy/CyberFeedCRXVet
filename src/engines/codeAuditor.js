/**
 * Static JavaScript & HTML risk pattern scanner.
 * Never executes uploaded code; performs pure regex/line scanning in memory.
 */

const CODE_RULES = [
  {
    id: "code-eval",
    severity: "Critical",
    category: "Dynamic Code Execution",
    title: "Unsafe eval() call detected",
    regex: /\b(?:window\.|globalThis\.)?eval\s*\(/g,
    detail:
      "eval() executes arbitrary strings as JavaScript, creating severe XSS/RCE risks and violating Manifest V3 policies.",
    remediation: "Replace eval() with safe JSON.parse() or structured logic.",
  },
  {
    id: "code-new-function",
    severity: "Critical",
    category: "Dynamic Code Execution",
    title: "Dynamic new Function() constructor detected",
    regex: /\bnew\s+Function\s*\(/g,
    detail:
      "new Function() compiles strings into executable code similarly to eval().",
    remediation: "Eliminate dynamic function compilation.",
  },
  {
    id: "code-remote-script",
    severity: "Critical",
    category: "Remote Code Loading",
    title: "Remote script loading pattern detected",
    regex:
      /(?:<script[^>]+src\s*=\s*["']https?:\/\/|\bimportScripts\s*\(\s*["']https?:\/\/|\.src\s*=\s*["']https?:\/\/[^"']+\.js)/gi,
    detail:
      "Loading executable JavaScript from remote URLs allows external servers to silently alter extension behavior after review.",
    remediation: "Bundle all scripts locally inside the extension archive.",
  },
  {
    id: "code-string-timer",
    severity: "High",
    category: "Dynamic Code Execution",
    title: "String-evaluated setTimeout/setInterval detected",
    regex: /\b(?:setTimeout|setInterval)\s*\(\s*["'`][^"'`]+["'`]/g,
    detail:
      "Passing a string literal to setTimeout/setInterval invokes implicit eval().",
    remediation: "Pass a function reference instead of a code string.",
  },
  {
    id: "code-innerhtml",
    severity: "High",
    category: "DOM XSS Sink",
    title: "Unsafe DOM HTML injection sink (innerHTML / document.write)",
    regex:
      /(?:\.innerHTML\s*=|\.outerHTML\s*=|\.insertAdjacentHTML\s*\(|\bdocument\.write(?:ln)?\s*\()/g,
    detail:
      "Writing unescaped strings to innerHTML/outerHTML/document.write can lead to Cross-Site Scripting (XSS) inside privileged extension pages.",
    remediation: "Use textContent, createElement, or strict DOM sanitization.",
  },
  {
    id: "code-cookie-exfil",
    severity: "High",
    category: "Sensitive Data Access",
    title: "Programmatic cookie reading API usage",
    regex: /\bchrome\.cookies\.(?:getAll|get)\s*\(/g,
    detail:
      "Code programmatically queries browser cookies, which may include session tokens.",
    remediation: "Verify cookie access is strictly scoped and disclosed in the Privacy Policy.",
  },
  {
    id: "code-clipboard-read",
    severity: "High",
    category: "Sensitive Data Access",
    title: "Programmatic clipboard read detected",
    regex: /\bnavigator\.clipboard\.read(?:Text)?\s*\(/g,
    detail:
      "Code reads user clipboard contents, which can capture copied passwords or secrets.",
    remediation: "Trigger clipboard reads only on explicit user action and disclose clearly.",
  },
  {
    id: "code-obfuscation",
    severity: "High",
    category: "Code Obfuscation",
    title: "Potential obfuscated string / hex-escape payload",
    regex: /(?:\\x[0-9a-fA-F]{2}){8,}|(?:\\u[0-9a-fA-F]{4}){8,}/g,
    detail:
      "Long sequences of hex/unicode escapes often hide payload URLs or API calls from static inspection.",
    remediation: "Audit unminified source code; avoid obfuscated bundles in extensions.",
  },
  {
    id: "code-outbound-send",
    severity: "Low",
    category: "Network Transmission",
    title: "Outbound network transmission call detected",
    regex: /\b(?:navigator\.sendBeacon|new\s+WebSocket)\s*\(/g,
    detail:
      "Code uses sendBeacon or WebSocket for background outbound data transmission.",
    remediation: "Confirm transmitted payloads align with Privacy Policy disclosures.",
  },
];

function stripHtmlCommentsPreservingLines(html) {
  return html.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, " "));
}

/**
 * Linear O(N) JS comment stripper that preserves exact character offsets and line numbers.
 */
function stripJsCommentsPreservingLines(src) {
  const out = new Array(src.length);
  const n = src.length;
  let i = 0;
  let state = "code"; // code | single | double | template | lineComment | blockComment | regex
  let lastSignificant = "";

  const REGEX_PREV_CHARS = new Set(["", "=", "(", ",", "[", "!", "&", "|", "?", ":", ";", "{", "}", "\n"]);

  while (i < n) {
    const ch = src[i];
    const next = i + 1 < n ? src[i + 1] : "";

    if (state === "lineComment") {
      if (ch === "\n") {
        out[i] = "\n";
        state = "code";
        lastSignificant = "\n";
      } else {
        out[i] = " ";
      }
      i++;
      continue;
    }

    if (state === "blockComment") {
      if (ch === "*" && next === "/") {
        out[i] = " ";
        out[i + 1] = " ";
        i += 2;
        state = "code";
      } else {
        out[i] = ch === "\n" ? "\n" : " ";
        i++;
      }
      continue;
    }

    if (state === "single" || state === "double" || state === "template" || state === "regex") {
      out[i] = ch;
      if (ch === "\\" && i + 1 < n) {
        out[i + 1] = next;
        i += 2;
        continue;
      }
      if (
        (state === "single" && ch === "'") ||
        (state === "double" && ch === '"') ||
        (state === "template" && ch === "`") ||
        (state === "regex" && ch === "/")
      ) {
        state = "code";
        lastSignificant = ch;
      }
      i++;
      continue;
    }

    // state === "code"
    if (ch === "/" && next === "/") {
      out[i] = " ";
      out[i + 1] = " ";
      i += 2;
      state = "lineComment";
      continue;
    }
    if (ch === "/" && next === "*") {
      out[i] = " ";
      out[i + 1] = " ";
      i += 2;
      state = "blockComment";
      continue;
    }
    if (ch === "'") {
      out[i] = ch;
      state = "single";
      i++;
      continue;
    }
    if (ch === '"') {
      out[i] = ch;
      state = "double";
      i++;
      continue;
    }
    if (ch === "`") {
      out[i] = ch;
      state = "template";
      i++;
      continue;
    }
    if (ch === "/" && REGEX_PREV_CHARS.has(lastSignificant)) {
      out[i] = ch;
      state = "regex";
      i++;
      continue;
    }

    out[i] = ch;
    if (ch !== " " && ch !== "\t" && ch !== "\r") {
      lastSignificant = ch;
    }
    i++;
  }

  return out.join("");
}

function getScannableText(file) {
  const raw = file.content || "";
  if (!raw) return "";
  if (/\.html?$/i.test(file.path)) {
    return stripHtmlCommentsPreservingLines(raw);
  }
  return stripJsCommentsPreservingLines(raw);
}

function findLineNumber(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function getSafeSnippet(text, index) {
  const start = Math.max(0, index - 25);
  const end = Math.min(text.length, index + 75);
  return text.slice(start, end).replace(/\s+/g, " ").trim();
}

/**
 * Audits extracted JS and HTML files statically without execution.
 * @param {object} pkg
 */
export function auditStaticCode(pkg) {
  const findings = [];
  const outboundCallsDetected = [];
  const filesToScan = [...(pkg.jsFiles || []), ...(pkg.htmlFiles || [])];

  for (const file of filesToScan) {
    const rawContent = file.content || "";
    if (!rawContent) continue;
    const scannable = getScannableText(file);

    // Track generic fetch / XMLHttpRequest presence for privacy contradiction correlation
    if (/\b(?:fetch\s*\(|new\s+XMLHttpRequest\s*\(|navigator\.sendBeacon\s*\(|new\s+WebSocket\s*\()/g.test(scannable)) {
      outboundCallsDetected.push(file.path);
    }

    for (const rule of CODE_RULES) {
      rule.regex.lastIndex = 0;
      const match = rule.regex.exec(scannable);
      if (!match) continue;

      const line = findLineNumber(rawContent, match.index);
      const snippet = getSafeSnippet(rawContent, match.index);

      // Count total occurrences in this file
      let count = 1;
      while (rule.regex.exec(scannable) !== null && count < 50) {
        count++;
      }

      findings.push({
        id: `${rule.id}-${file.path}`,
        ruleId: rule.id,
        severity: rule.severity,
        category: rule.category,
        title: `${rule.title} (${file.path}:${line})`,
        detail: `${rule.detail} Found ${count}${count >= 50 ? "+" : ""} match(es). Snippet: ${snippet}`,
        location: `${file.path}:${line}`,
        snippet,
        remediation: rule.remediation,
      });
    }
  }

  return {
    scannedFilesCount: filesToScan.length,
    outboundCallsDetected,
    findings,
  };
}
