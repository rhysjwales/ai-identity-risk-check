# Security Policy

AI & Identity Risk Check is built as a 100% client-side, offline-safe, zero-data-sent browser application. This document describes its privacy and security model, how to independently verify those guarantees in your browser, supported versions, and how to report security issues.

## Client-Side Privacy & Security Model

All parsing, Microsoft Entra rule evaluation, UK PII redaction, token restoration, and Markdown report generation execute exclusively in JavaScript inside your browser tab's memory.

- **Zero network requests after page load:** There is no backend server, no telemetry, no analytics, and no external CDN scripts, stylesheets, or web fonts.
- **No external runtime dependencies beyond React:** Production runtime dependencies in `package.json` are limited to `react` and `react-dom`. Icons are inline SVGs, the favicon is an inline `data:image/svg+xml` URI, and typography uses local system font stacks defined in `src/index.css`.
- **Local file handling only:** Uploaded JSON and CSV files in Tab 1 are read directly in memory using `File.text()`. Downloaded Markdown reports are created from an in-memory `Blob` via `URL.createObjectURL()` and revoked immediately with `URL.revokeObjectURL()`.
- **Clipboard access on explicit user action only:** Clipboard writes (`navigator.clipboard.writeText()`) occur only when you click **Copy Markdown Report**, **Copy Sanitised Text**, or **Copy Restored Text**.

## Strict Content Security Policy (CSP)

`index.html` enforces the following Content Security Policy via an HTML `<meta http-equiv="Content-Security-Policy">` tag:

```text
default-src 'self'; connect-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self';
```

What each directive enforces:

| Directive | Effect |
| --- | --- |
| `default-src 'self'` | Restricts any fallback resource requests to the same origin serving the static bundle. |
| `connect-src 'none'` | Instructs the browser to block all programmatic network connections from page scripts, including `fetch()`, `XMLHttpRequest`, `WebSocket`, `EventSource`, and `navigator.sendBeacon()`. |
| `img-src 'self' data:` | Allows only same-origin images and inline `data:` URIs (used for the embedded SVG favicon). |
| `style-src 'self' 'unsafe-inline'` | Allows same-origin bundled styles and inline style attributes while blocking external stylesheet CDNs. |
| `script-src 'self'` | Allows only same-origin scripts built with the application, blocking third-party script hosts and inline script execution. |

## Zero Browser Storage Guarantee

The application never persists user inputs, uploaded tenant exports, analysis findings, sanitised prompts, token mappings, or UI preferences (such as dark mode or active tab) to browser storage:

- **No `localStorage`**
- **No `sessionStorage`**
- **No `IndexedDB`**
- **No cookies (`document.cookie`)**

All state lives strictly in React component memory (`useState` and `useMemo`) for the lifetime of the current page session. Refreshing the page, closing the tab, or clicking **Clear** wipes all data and in-memory token mappings.

## How to Independently Verify Zero Network & Storage Activity

You can verify both guarantees yourself using standard browser Developer Tools (Chrome, Edge, Brave, or Firefox).

### 1. Verify Zero Network Requests (Network Tab)

1. Open the application in your browser, then open **DevTools** (`F12` or `Ctrl+Shift+I` / `Cmd+Option+I`).
2. Select the **Network** tab, tick **Preserve log**, and click the clear icon to remove the initial static asset requests (`index.html`, JS, and CSS).
3. Exercise every feature in the tool:
   - In Tab 1, click **Load Sample Tenant Export**, upload or paste a test JSON/CSV export, filter findings, and click **Copy Markdown Report** and **Download Markdown Report**.
   - In Tab 2, click **Load Sample UK SME Prompt**, toggle redaction categories, copy sanitised output, paste a redacted reply into **Restore Tokens**, and copy restored output.
   - Toggle **Dark Mode** / **Light Mode** in the header.
4. Confirm that **zero network requests** appear in the Network log.
5. Optionally set the Network throttling dropdown to **Offline** and repeat step 3 to confirm the entire application continues to function with the network disconnected.

### 2. Verify Zero Storage Usage (Application / Storage Tab)

1. In DevTools, open the **Application** tab (Chromium-based browsers) or **Storage** tab (Firefox).
2. Expand **Local Storage**, **Session Storage**, **IndexedDB**, and **Cookies** for the site origin.
3. Confirm that every storage area is completely empty both before and after analysing exports, sanitising text, using **Restore Tokens**, and toggling dark mode.

### 3. Verify CSP Enforcement & Empty Storage (Console Tab)

In the DevTools **Console** tab, run the following checks:

```javascript
// Expect 0, 0, and ""
console.log({
  localStorageKeys: localStorage.length,
  sessionStorageKeys: sessionStorage.length,
  cookies: document.cookie,
});

// Expect a Content Security Policy violation error due to connect-src 'none'
fetch('https://github.com/rhysjwales').catch((err) => console.log('Blocked as expected:', err));
```

The first check should report `0` keys in `localStorage`, `0` keys in `sessionStorage`, and an empty cookie string. The `fetch` call should be blocked immediately by the browser with a CSP error referencing `connect-src 'none'`.

## Supported Versions

Security fixes are applied to the latest release on the `main` branch.

| Version | Supported |
| --- | --- |
| `1.x` (`main`) | Yes |
| `< 1.0` | No |

## Reporting a Security Issue

If you discover a security vulnerability, a privacy regression (such as an unexpected network request, storage write, or CSP weakening), or a false-negative flaw in the rule engines:

1. Open an issue at [github.com/rhysjwales/ai-identity-risk-check/issues](https://github.com/rhysjwales/ai-identity-risk-check/issues).
2. Include clear reproduction steps, the browser or Node.js version, and expected versus actual behaviour.
3. **Never include real tenant exports, real client secrets, API tokens, or real personal data in an issue.** Always reproduce the issue with fictional sample data.

For project ownership and general contact details, see [github.com/rhysjwales](https://github.com/rhysjwales) and [rhysj.wales](https://rhysj.wales).
