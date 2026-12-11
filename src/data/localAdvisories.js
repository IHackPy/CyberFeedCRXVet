/**
 * Bundled offline CVE/GHSA advisory database for common extension libraries.
 * Used as a fast local enrichment & offline fallback when OSV.dev is unreachable.
 */

export const LOCAL_ADVISORIES = {
  jquery: [
    {
      id: "CVE-2020-11022",
      aliases: ["GHSA-gxr4-xjj5-5px2"],
      severity: "MEDIUM",
      cvss: 6.1,
      affectedBelow: "3.5.0",
      fixed: "3.5.0",
      summary:
        "jQuery before 3.5.0 executes untrusted HTML passed to DOM manipulation methods (html, append, etc.) even after sanitization, enabling XSS.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2020-11022",
    },
    {
      id: "CVE-2020-11023",
      aliases: ["GHSA-jpcq-cgw6-v4j6"],
      severity: "MEDIUM",
      cvss: 6.1,
      affectedBelow: "3.5.0",
      fixed: "3.5.0",
      summary:
        "Passing HTML containing <option> elements from untrusted sources to jQuery DOM manipulation methods may execute untrusted code.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2020-11023",
    },
    {
      id: "CVE-2019-11358",
      aliases: ["GHSA-6c3j-c64m-qhgq"],
      severity: "MEDIUM",
      cvss: 6.1,
      affectedBelow: "3.4.0",
      fixed: "3.4.0",
      summary:
        "jQuery before 3.4.0 mishandles jQuery.extend(true, {}, ...) leading to Object.prototype pollution.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2019-11358",
    },
    {
      id: "CVE-2015-9251",
      aliases: ["GHSA-rmxg-73gg-4p98"],
      severity: "MEDIUM",
      cvss: 6.1,
      affectedBelow: "3.0.0",
      fixed: "3.0.0",
      summary:
        "jQuery before 3.0.0 is vulnerable to Cross-Site Scripting (XSS) when cross-domain Ajax requests return text/javascript responses.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2015-9251",
    },
  ],
  lodash: [
    {
      id: "CVE-2020-8203",
      aliases: ["GHSA-p6mc-m468-83gw"],
      severity: "HIGH",
      cvss: 7.4,
      affectedBelow: "4.17.19",
      fixed: "4.17.19",
      summary:
        "Prototype pollution vulnerability in lodash via zipObjectDeep allows modification of Object.prototype.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2020-8203",
    },
    {
      id: "CVE-2021-23337",
      aliases: ["GHSA-35jh-r3h4-6jhm"],
      severity: "HIGH",
      cvss: 7.2,
      affectedBelow: "4.17.21",
      fixed: "4.17.21",
      summary:
        "Lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
    },
    {
      id: "CVE-2019-10744",
      aliases: ["GHSA-jf85-cpcp-j695"],
      severity: "CRITICAL",
      cvss: 9.1,
      affectedBelow: "4.17.12",
      fixed: "4.17.12",
      summary:
        "Lodash prior to 4.17.12 is vulnerable to Prototype Pollution via defaultsDeep, allowing property injection into Object.prototype.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2019-10744",
    },
  ],
  handlebars: [
    {
      id: "CVE-2021-23369",
      aliases: ["GHSA-f2jv-r9rf-7988"],
      severity: "CRITICAL",
      cvss: 9.8,
      affectedBelow: "4.7.7",
      fixed: "4.7.7",
      summary:
        "Handlebars before 4.7.7 allows Remote Code Execution / arbitrary JavaScript execution when compiling crafted templates.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-23369",
    },
    {
      id: "CVE-2019-19919",
      aliases: ["GHSA-w45g-5746-3522"],
      severity: "CRITICAL",
      cvss: 9.8,
      affectedBelow: "4.5.3",
      fixed: "4.5.3",
      summary:
        "Handlebars before 4.5.3 allows prototype pollution leading to arbitrary code execution via lookup helper.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2019-19919",
    },
  ],
  axios: [
    {
      id: "CVE-2023-45857",
      aliases: ["GHSA-wf5p-g6vw-rhxx"],
      severity: "MEDIUM",
      cvss: 6.5,
      affectedBelow: "1.6.0",
      fixed: "1.6.0",
      summary:
        "Axios prior to 1.6.0 inadvertently reveals confidential XSRF-TOKEN cookies in requests to third-party hosts.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-45857",
    },
    {
      id: "CVE-2021-3749",
      aliases: ["GHSA-cph5-m8f7-6c5x"],
      severity: "HIGH",
      cvss: 7.5,
      affectedBelow: "0.21.2",
      fixed: "0.21.2",
      summary:
        "Axios prior to 0.21.2 is vulnerable to Regular Expression Denial of Service (ReDoS) in trim().",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-3749",
    },
    {
      id: "CVE-2020-28168",
      aliases: ["GHSA-4w2v-q235-vp99"],
      severity: "MEDIUM",
      cvss: 5.9,
      affectedBelow: "0.21.1",
      fixed: "0.21.1",
      summary:
        "Axios prior to 0.21.1 allows Server-Side Request Forgery (SSRF) when proxy configuration is bypassed.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2020-28168",
    },
  ],
  moment: [
    {
      id: "CVE-2022-31129",
      aliases: ["GHSA-wc69-rhjr-hc9g"],
      severity: "HIGH",
      cvss: 7.5,
      affectedBelow: "2.29.4",
      fixed: "2.29.4",
      summary:
        "Moment.js before 2.29.4 has inefficient parsing complexity causing ReDoS on rfc2822 date strings.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2022-31129",
    },
    {
      id: "CVE-2022-24785",
      aliases: ["GHSA-8hfj-j24r-96c4"],
      severity: "HIGH",
      cvss: 7.5,
      affectedBelow: "2.29.2",
      fixed: "2.29.2",
      summary:
        "Moment.js before 2.29.2 is vulnerable to path traversal when user-provided locale strings are passed directly to moment.locale().",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2022-24785",
    },
  ],
  "pdfjs-dist": [
    {
      id: "CVE-2024-4367",
      aliases: ["GHSA-wgrm-67xf-hhpq"],
      severity: "HIGH",
      cvss: 8.8,
      affectedBelow: "4.2.67",
      fixed: "4.2.67",
      summary:
        "PDF.js before 4.2.67 allows arbitrary JavaScript execution when opening a maliciously crafted PDF due to unsafe font matrix evaluation.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-4367",
    },
  ],
  angular: [
    {
      id: "CVE-2023-26116",
      aliases: ["GHSA-2v6b-j254-7r88"],
      severity: "MEDIUM",
      cvss: 5.3,
      affectedBelow: "1.8.4",
      fixed: "No official 1.x fix (EOL)",
      summary:
        "AngularJS (1.x EOL) is vulnerable to Regular Expression Denial of Service (ReDoS) via angular.copy().",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-26116",
    },
    {
      id: "CVE-2020-7676",
      aliases: ["GHSA-89mq-4x3j-535h"],
      severity: "MEDIUM",
      cvss: 6.1,
      affectedBelow: "1.8.0",
      fixed: "1.8.0",
      summary:
        "AngularJS prior to 1.8.0 allows Cross-Site Scripting (XSS) in JQLite due to regex issues.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2020-7676",
    },
  ],
  bootstrap: [
    {
      id: "CVE-2019-8331",
      aliases: ["GHSA-9v3m-8fp8-mj99"],
      severity: "MEDIUM",
      cvss: 6.1,
      affectedBelow: "4.3.1",
      fixed: "4.3.1",
      summary:
        "Bootstrap before 3.4.1 / 4.3.1 is vulnerable to XSS in the tooltip and popover data-template attribute.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2019-8331",
    },
    {
      id: "CVE-2024-6484",
      aliases: ["GHSA-f7vh-w9g2-3773"],
      severity: "MEDIUM",
      cvss: 6.4,
      affectedBelow: "3.4.2",
      fixed: "4.6.2 / 5.3.0",
      summary:
        "Bootstrap 3.x carousel component is vulnerable to XSS via data-target / href attributes.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-6484",
    },
  ],
  dompurify: [
    {
      id: "CVE-2024-45801",
      aliases: ["GHSA-mmhx-hmjr-r674"],
      severity: "HIGH",
      cvss: 7.3,
      affectedBelow: "2.5.4",
      fixed: "2.5.4",
      summary:
        "DOMPurify before 2.5.4 / 3.1.3 allows prototype pollution / nesting-based mXSS bypass under certain configurations.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-45801",
    },
  ],
  marked: [
    {
      id: "CVE-2022-21680",
      aliases: ["GHSA-5v2h-r2cx-5xgj"],
      severity: "HIGH",
      cvss: 7.5,
      affectedBelow: "4.0.10",
      fixed: "4.0.10",
      summary:
        "Marked before 4.0.10 is vulnerable to ReDoS via block.def regex.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2022-21680",
    },
  ],
  jszip: [
    {
      id: "CVE-2021-23413",
      aliases: ["GHSA-jg8v-48h5-wgxg"],
      severity: "HIGH",
      cvss: 7.5,
      affectedBelow: "3.7.0",
      fixed: "3.7.0",
      summary:
        "JSZip before 3.7.0 is vulnerable to Prototype Pollution via crafted zip filenames (__proto__).",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-23413",
    },
    {
      id: "CVE-2022-48285",
      aliases: ["GHSA-36fh-84j7-cv5h"],
      severity: "MEDIUM",
      cvss: 5.3,
      affectedBelow: "3.8.0",
      fixed: "3.8.0",
      summary:
        "loadAsync in JSZip before 3.8.0 allows directory traversal via crafted zip archive entries.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2022-48285",
    },
  ],
  "crypto-js": [
    {
      id: "CVE-2023-46233",
      aliases: ["GHSA-xwcq-pm8m-c4vf"],
      severity: "CRITICAL",
      cvss: 9.1,
      affectedBelow: "4.2.0",
      fixed: "4.2.0",
      summary:
        "crypto-js PBKDF2 before 4.2.0 defaults to SHA1 with 1 iteration, severely weakening key derivation.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-46233",
    },
  ],
  underscore: [
    {
      id: "CVE-2021-23358",
      aliases: ["GHSA-cf4h-3jhx-xvhq"],
      severity: "CRITICAL",
      cvss: 9.8,
      affectedBelow: "1.12.1",
      fixed: "1.12.1",
      summary:
        "Underscore before 1.12.1 allows Arbitrary Code Execution via template variable property injection.",
      reference: "https://nvd.nist.gov/vuln/detail/CVE-2021-23358",
    },
  ],
};
