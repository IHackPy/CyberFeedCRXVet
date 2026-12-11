/**
 * Extracts and validates 32-character Chrome Extension IDs
 * from raw IDs or Chrome Web Store URLs.
 * Chrome extension IDs use base16-a..p encoding: 32 chars in [a-p].
 */

const EXACT_ID_RE = /^[a-p]{32}$/;
const PATH_ID_RE = /\/([a-p]{32})(?:[/?#]|$)/i;
const QUERY_ID_RE = /[?&]id=([a-p]{32})(?:[&#]|$)/i;

/**
 * Parses a raw Extension ID or Chrome Web Store URL.
 * @param {string} input
 * @returns {{ valid: boolean, extensionId: string|null, sourceType: string, cwsUrl: string|null, error: string|null }}
 */
export function parseExtensionIdentifier(input) {
  const raw = typeof input === "string" ? input.trim() : "";
  if (!raw) {
    return {
      valid: false,
      extensionId: null,
      sourceType: "empty",
      cwsUrl: null,
      error: "Enter a 32-character Extension ID or Chrome Web Store URL.",
    };
  }

  const lower = raw.toLowerCase();
  if (EXACT_ID_RE.test(lower)) {
    return {
      valid: true,
      extensionId: lower,
      sourceType: "extension-id",
      cwsUrl: `https://chromewebstore.google.com/detail/${lower}`,
      error: null,
    };
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(raw);
  } catch {
    // Allow users who omit https:// for chromewebstore.google.com/...
    if (/^(chromewebstore\.google\.com|chrome\.google\.com)\//i.test(raw)) {
      try {
        parsedUrl = new URL(`https://${raw}`);
      } catch {
        parsedUrl = null;
      }
    }
  }

  if (parsedUrl) {
    const host = parsedUrl.hostname.toLowerCase();
    const isCwsHost =
      host === "chromewebstore.google.com" || host === "chrome.google.com";
    const pathMatch = parsedUrl.pathname.match(PATH_ID_RE);
    const queryMatch = parsedUrl.search.match(QUERY_ID_RE);
    const extracted = (pathMatch?.[1] || queryMatch?.[1] || "").toLowerCase();

    if (EXACT_ID_RE.test(extracted)) {
      return {
        valid: true,
        extensionId: extracted,
        sourceType: isCwsHost ? "chrome-web-store-url" : "url-with-id",
        cwsUrl: `https://chromewebstore.google.com/detail/${extracted}`,
        error: null,
      };
    }

    return {
      valid: false,
      extensionId: null,
      sourceType: "invalid-url",
      cwsUrl: null,
      error:
        "Could not find a valid 32-character Chrome Extension ID (letters a–p) in that URL.",
    };
  }

  return {
    valid: false,
    extensionId: null,
    sourceType: "invalid-id",
    cwsUrl: null,
    error:
      "Invalid Extension ID. Chrome Extension IDs must be exactly 32 characters using letters a–p.",
  };
}
