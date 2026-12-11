/**
 * Safe DOM helpers ensuring zero innerHTML XSS exposure when rendering
 * untrusted extension manifests, code snippets, or privacy policies.
 */

const SAFE_PROTOCOLS = new Set(["http:", "https:"]);

/**
 * Validates that a URL uses an explicit http: or https: protocol.
 * Returns null if unsafe (e.g., javascript:, data:, vbscript:).
 */
export function safeHttpUrl(rawUrl) {
  if (typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    return SAFE_PROTOCOLS.has(parsed.protocol) ? parsed.href : null;
  } catch {
    return null;
  }
}

/**
 * Validates that a URL uses HTTPS and targets a public host (not localhost/private IP).
 * Used before making client-side fetch() calls for user-supplied Privacy Policy URLs.
 */
export function safePublicHttpsUrl(rawUrl) {
  if (typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") return null;
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    host === "localhost" ||
    host === "0.0.0.0" ||
    host === "::1" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    /^127\./.test(host) ||
    /^10\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(host)
  ) {
    return null;
  }
  return parsed.href;
}

/**
 * Clears all child nodes of an element safely.
 */
export function clearElement(node) {
  if (node) {
    node.replaceChildren();
  }
}

/**
 * Creates a DOM element using strict safe APIs (createTextNode / textContent only).
 * Never uses innerHTML.
 */
export function el(tag, attrs = null, ...children) {
  const node = document.createElement(tag);

  if (attrs && typeof attrs === "object") {
    for (const [key, value] of Object.entries(attrs)) {
      if (value === undefined || value === null || value === false) continue;

      if (key === "className") {
        node.className = String(value);
      } else if (key === "text") {
        node.textContent = String(value);
      } else if (key === "dataset" && typeof value === "object") {
        for (const [dk, dv] of Object.entries(value)) {
          if (dv !== undefined && dv !== null) {
            node.dataset[dk] = String(dv);
          }
        }
      } else if (key.startsWith("on")) {
        if (typeof value === "function") {
          const eventName = key.slice(2).toLowerCase();
          node.addEventListener(eventName, value);
        }
      } else if (key === "src" || key === "srcdoc" || key === "action" || key === "formaction") {
        // Disallow untrusted script/frame/form attribute injection
      } else if (key === "href") {
        const cleanHref = safeHttpUrl(String(value));
        if (cleanHref) {
          node.setAttribute("href", cleanHref);
        }
      } else if (value === true) {
        node.setAttribute(key, "");
      } else {
        node.setAttribute(key, String(value));
      }
    }
  }

  appendChildren(node, children);
  return node;
}

function appendChildren(parent, children) {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (Array.isArray(child)) {
      appendChildren(parent, child);
    } else if (child instanceof Node) {
      parent.appendChild(child);
    } else {
      parent.appendChild(document.createTextNode(String(child)));
    }
  }
}
