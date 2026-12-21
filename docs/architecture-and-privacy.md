# Architecture & Privacy Overview

This document summarises the technical architecture, repository layout, test and build pipeline, GitHub Pages deployment, Content Security Policy enforcement, and offline-use workflow for **AI & Identity Risk Check**.

## Technology Stack

Configured in `package.json`, `tsconfig.json`, and `vite.config.ts`:

- **UI Framework:** React 19 (`react`, `react-dom`)
- **Language:** TypeScript 5.8 with `strict: true` plus `noUnusedLocals`, `noUnusedParameters`, `noFallthroughCasesInSwitch`, and `noUncheckedSideEffectImports`
- **Bundler & Dev Server:** Vite 6 with `@vitejs/plugin-react`
- **Styling:** Tailwind CSS 4 via `@tailwindcss/vite`, using class-based dark mode (`@custom-variant dark (&:where(.dark, .dark *));`) and local system font stacks defined in `src/index.css`
- **Unit Testing:** Vitest 3 running in the `node` environment (`include: ['src/**/*.test.ts']`)
- **Zero extra runtime dependencies:** Only `react` and `react-dom` are shipped in production. No HTTP clients, analytics SDKs, icon CDNs, or third-party UI libraries are included.

## Repository Layout

```text
ai-identity-risk-check/
├── .github/
│   └── workflows/
│       └── deploy.yml                # CI test, production build, and GitHub Pages deploy
├── docs/
│   ├── architecture-and-privacy.md   # Technical architecture and offline guide (this file)
│   ├── entra-export-guide.md         # Microsoft Entra PowerShell, CSV, and Graph Explorer guide
│   ├── pii-redaction-guide.md        # Tab 2 categories, patterns, guards, and Restore Tokens guide
│   └── rules-reference.md            # Complete deterministic Entra rules and appRoleId GUID table
├── src/
│   ├── components/
│   │   ├── EntraCheckerTab.tsx       # Tab 1 UI: drag/drop upload, filters, search, Markdown export
│   │   └── PiiSanitiserTab.tsx       # Tab 2 UI: sanitiser, category toggles, Restore Tokens panel
│   ├── data/
│   │   └── samples.ts                # 100% fictional sample Entra export and UK SME prompt
│   ├── rules/
│   │   ├── entraRules.ts             # Pure JSON/CSV parser, Entra rule engine, Markdown generator
│   │   ├── entraRules.test.ts        # Unit tests and 500-record stress test for Entra rules
│   │   ├── piiRules.ts               # Pure UK PII sanitiser, false-positive guards, token restorer
│   │   └── piiRules.test.ts          # Unit tests for all 8 PII categories, guards, and restoration
│   ├── ui/
│   │   └── layoutOverflow.test.ts    # Asserts wrap rules for long unbroken names and result cells
│   ├── node-builtins.d.ts            # Ambient Node module types for file-based Vitest layout checks
│   ├── App.tsx                       # Root shell, header privacy badge, in-memory dark mode, tabs
│   ├── index.css                     # Tailwind CSS import, dark variant, system font stacks, wrap rules
│   ├── main.tsx                      # React 19 StrictMode entry point
│   └── vite-env.d.ts                 # Vite TypeScript client types
├── AGENTS.md                         # Project specification and privacy guardrails
├── README.md                         # Project overview and quick start
├── SECURITY.md                       # Security policy, CSP details, DevTools verification steps
├── index.html                        # HTML shell with strict CSP meta tag and inline SVG favicon
├── package.json                      # Scripts and dependencies
├── tsconfig.json                     # Strict TypeScript compiler configuration
└── vite.config.ts                    # Vite + Vitest configuration (base: './')
```

## Client-Side Architecture & Data Flow

The application separates pure analysis logic from presentation:

1. **Pure Rule Engines (`src/rules/`):**
   - `entraRules.ts` and `piiRules.ts` are deterministic TypeScript modules with no network calls, no DOM dependencies, and no browser storage access. They execute identically in the browser and in Vitest's `node` test runner.
2. **In-Memory UI Layer (`src/App.tsx`, `src/components/`):**
   - `App.tsx` manages tab switching (`entra` or `pii`) and the light/dark theme toggle exclusively in React `useState` (no persistence across reloads).
   - `EntraCheckerTab.tsx` reads uploaded files in memory with `File.text()`, runs `analyseEntraExport()` via `useMemo`, supports live severity pill filtering and search, and generates Markdown via `generateEntraMarkdownReport()` for clipboard copy or local `Blob` download (immediately revoking the temporary object URL).
   - `PiiSanitiserTab.tsx` runs `sanitiseUkPii()` and `restorePiiTokens()` via `useMemo`, keeping the original prompt, selected categories, and `tokenMap` strictly in React state.
3. **Zero External Assets:**
   - Header icons are inline `<svg>` elements.
   - The favicon in `index.html` is an inline `data:image/svg+xml` URI.
   - Fonts in `src/index.css` use native OS system sans-serif and monospace stacks.

## Strict Content Security Policy (CSP)

`index.html` embeds a strict Content Security Policy directly in the document `<head>`:

```text
default-src 'self'; connect-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self';
```

This provides browser-enforced defence in depth on top of the zero-network codebase:

- `connect-src 'none'` prevents any script on the page from making outbound `fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, or `sendBeacon` requests.
- `script-src 'self'` and `default-src 'self'` ensure only the bundled local assets can execute or load.
- `img-src 'self' data:` permits the inline SVG favicon without allowing external tracking pixels.
- `style-src 'self' 'unsafe-inline'` allows the compiled Tailwind stylesheet and inline styles without external font or CSS CDNs.

For step-by-step instructions on verifying zero network traffic and zero browser storage in DevTools, see [SECURITY.md](../SECURITY.md).

## Build & Test Pipeline

Scripts defined in `package.json`:

| Command | Action |
| --- | --- |
| `npm run dev` | Starts the local Vite development server. |
| `npm run test` | Runs the Vitest unit test suite (`vitest run`) across `src/rules/entraRules.test.ts`, `src/rules/piiRules.test.ts`, `src/utils/offlineStatus.test.ts`, and `src/ui/layoutOverflow.test.ts`. |
| `npm run test:watch` | Runs Vitest in interactive watch mode. |
| `npm run build` | Type-checks with `tsc --noEmit` (strict mode) and compiles the production static bundle into `dist/`. |
| `npm run preview` | Serves the compiled `dist/` bundle locally to verify production behaviour. |

## GitHub Pages Deployment

`.github/workflows/deploy.yml` automates testing, building, and deploying on every push to `main` (and supports manual triggers via `workflow_dispatch`):

1. **Permissions & Concurrency:** Grants minimal permissions (`contents: read`, `pages: write`, `id-token: write`) and uses concurrency group `pages` with `cancel-in-progress: true`.
2. **`build` job (`ubuntu-latest`, Node.js 22):**
   - Checks out the repository (`actions/checkout@v4`).
   - Sets up Node.js 22 with npm caching (`actions/setup-node@v4`).
   - Installs dependencies cleanly (`npm ci`).
   - Runs the unit test suite (`npm run test`).
   - Runs TypeScript checking and the production Vite build (`npm run build`).
   - Configures GitHub Pages (`actions/configure-pages@v5`) and uploads `dist/` (`actions/upload-pages-artifact@v3`).
3. **`deploy` job:**
   - Publishes the uploaded artifact to the `github-pages` environment (`actions/deploy-pages@v4`).

Because `vite.config.ts` configures a relative base path (`base: './'`), all generated script and stylesheet URLs resolve cleanly when hosted under `/tools/ai-identity-risk-check/` on `rhysj.wales`, under `/ai-identity-risk-check/` on GitHub Pages, or from any local static HTTP server path.

## Running Offline

Because the application has no backend and makes zero network requests after initial asset load, you can use it completely offline in two ways:

### Option A: Disconnect After Loading the Hosted Page

1. Open the hosted page while connected so your browser loads `index.html` and the static JS/CSS bundle.
2. Disconnect from Wi-Fi / Ethernet (or enable Offline mode in browser DevTools).
3. Upload or paste Entra exports, sanitise prompts, restore tokens, and download Markdown reports completely offline.

### Option B: Build and Serve `dist/` Locally Without Internet Access

Requires Node.js 20+ and npm (install dependencies once while online, then build and run offline anytime):

```bash
# Install dependencies (requires network once)
npm ci

# Build the production static bundle into dist/
npm run build

# Serve dist/ locally (works completely offline)
npm run preview
```

Vite Preview serves the built static site locally (by default at `http://localhost:4173/`).

Alternatively, copy `dist/` to an offline workstation and serve it from any local static HTTP server path (or drop it directly under `/tools/ai-identity-risk-check/` on a static host). Avoid opening `dist/index.html` directly via a `file://` URL, as modern browsers restrict ES module `<script type="module">` loading over `file://`.
