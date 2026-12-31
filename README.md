# AI & Identity Risk Check



> **Flagship hub:** Try the interactive cyber defence game, Identity Drill and offline Audit Workbench in [Agent Gate Audit Workbench](https://rhysj.wales/tools/agent-gate/?tab=audit) on [rhysj.wales](https://rhysj.wales/tools/agent-gate/).

AI Identity Risk Check is a browser tool with two jobs. It reviews Microsoft Entra exports for apps with risky permissions, and it hides UK personal details in text before that text is pasted into an AI tool. Everything runs in your browser.

[**Try the live demo**](https://rhysj.wales/tools/ai-identity-risk-check/) | [Read the case study](https://rhysj.wales/tools/ai-identity-risk-check/case-study/) | [More of my work on rhysj.wales](https://rhysj.wales)

![AI Identity Risk Check showing sample data](docs/screenshot.png)

Built for [github.com/rhysjwales](https://github.com/rhysjwales) and [rhysj.wales](https://rhysj.wales).

## Why it matters

Granting an app permission to read everyone's mail or files can expose a whole organisation. Pasting a support ticket into an AI chat can also reveal personal data without the person noticing.

## What this project shows

OAuth consent and Microsoft Graph permissions, writing and testing detection rules in TypeScript, and handling sensitive files entirely in the browser.

## Quick start

```bash
git clone https://github.com/rhysjwales/ai-identity-risk-check.git
cd ai-identity-risk-check
npm ci
npm test
npm run dev
```

The included sample data is fictional. No real people, companies or access records are used in the samples.

## Privacy & Security Guarantees

- **100% local execution:** All parsing, rule evaluation, redaction, and Markdown report generation happen strictly in browser memory.
- **Zero network requests:** No backend APIs, no telemetry, no analytics, and no external CDN fonts or scripts.
- **Strict Content Security Policy (CSP):** `index.html` enforces `default-src 'self'; connect-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self';`.
- **No browser persistence:** User inputs, analysis results, and light/dark theme state are never written to `localStorage`, `sessionStorage`, `IndexedDB`, or cookies. Refreshing the page clears everything from memory.
- **Offline-safe:** Once loaded, the application continues to operate with your network disconnected, and includes a live header **Offline Check** pill reflecting `navigator.onLine`.

## Features

### 1. Entra & OAuth Consent Export Checker (`src/rules/entraRules.ts`)

Inspect a local file in browser memory (never uploaded) or paste JSON (raw arrays, Microsoft Graph OData `{ "value": [...] }` wrappers, or combined exports) or CSV exports (including space- or semicolon-delimited `Scope` columns) of Microsoft Entra `servicePrincipals`, `oauth2PermissionGrants`, or `appRoleAssignments`, or click **Load Sample Tenant Export** to try a fictional tenant export. Built-in Microsoft Graph `appRoleId` GUID lookup ensures raw `appRoleAssignments` exports containing only GUIDs resolve and flag accurately.

Deterministically flags **Critical**, **High**, **Medium**, and **Low** findings with plain-English explanations and concrete remediation steps:

- **Critical:** High-impact directory privilege escalation scopes and app roles: `RoleManagement.ReadWrite.Directory`, `Directory.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All`, and `Application.ReadWrite.All`.
- **High:** Sensitive data and identity scopes (`Mail.ReadWrite`, `Mail.Read`, `Files.ReadWrite.All`, `User.ReadWrite.All`), `offline_access` paired with sensitive scopes, tenant-wide admin consent (`AllPrincipals`) with sensitive scopes, and active client secrets (`passwordCredentials`) valid for more than 365 days.
- **Medium:** Unverified application publishers (`verifiedPublisher` missing or `null`) and tenant-wide admin consent (`AllPrincipals`) on baseline scopes.
- **Low:** Expired client secrets (`passwordCredentials` past `endDateTime`) left on application objects.

Includes severity filter pills (`All`, `Critical`, `High`, `Medium`, `Low`), a quick search box above the findings list, clear error messages for malformed JSON/CSV files, and one-click **Copy Markdown Report** and **Download Markdown Report** actions.

### 2. UK PII & AI Prompt Sanitiser (`src/rules/piiRules.ts`)

Paste raw text, tickets, or logs (or click **Load Sample UK SME Prompt**) to redact sensitive identifiers locally into stable, deterministic numbered tokens (such as `[UK_NINO_1]`, `[EMAIL_1]`, and `[AZURE_GUID_1]`). Identical values reuse the same token so your sanitised prompt preserves context without exposing real data, with built-in false-positive guards for ordinary dates, invoice IDs, and software version numbers. Generated tokens skip any literal placeholder-like strings already present in the input so Restore cannot swap in the wrong original value.

Supported categories (each individually toggleable via checkboxes):

- UK National Insurance numbers (`[UK_NINO_1]`)
- UK postcodes, spaced and unspaced (`[UK_POSTCODE_1]`)
- UK sort codes (with dashes or spaces) and 8-digit bank account numbers (`[UK_SORT_CODE_1]`, `[UK_BANK_ACCOUNT_1]`)
- UK landlines, `+44`, and `07` mobile phone numbers (`[UK_PHONE_1]`)
- Email addresses (`[EMAIL_1]`)
- IPv4 addresses (`[IPV4_1]`)
- Azure / Entra GUIDs (`[AZURE_GUID_1]`)
- Common API keys and tokens (`sk-`, `ghp_`, `AKIA`, and JWTs as `[API_TOKEN_1]`)

Displays a per-category redaction count breakdown, provides one-click **Copy Sanitised Text**, and includes an in-memory **Restore Tokens** panel (zero browser storage) to paste an AI's redacted reply and swap placeholders back to their original values locally.

## Exporting Data from Microsoft Entra

You can supply individual JSON/CSV files from Microsoft Graph or combine all three collections into a single JSON file (`{ "servicePrincipals": [...], "oauth2PermissionGrants": [...], "appRoleAssignments": [...] }`). Combining them allows the tool to cross-reference service principal display names automatically.

### Option A: Microsoft Graph PowerShell (`Microsoft.Graph`)

Connect with read-only scopes:

```powershell
Connect-MgGraph -Scopes "Application.Read.All", "Directory.Read.All", "DelegatedPermissionGrant.Read.All"
```

Export all three datasets into a single combined JSON file (recommended):

```powershell
$servicePrincipals = Get-MgServicePrincipal -All | Select-Object Id, AppId, DisplayName, ServicePrincipalType, VerifiedPublisher, PasswordCredentials
$oauth2Grants      = Get-MgOauth2PermissionGrant -All | Select-Object Id, ClientId, ConsentType, PrincipalId, ResourceId, Scope
$appRoleAssignments = foreach ($sp in $servicePrincipals) {
  Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -All |
    Select-Object Id, PrincipalId, PrincipalDisplayName, ResourceId, ResourceDisplayName, AppRoleId
}

[PSCustomObject]@{
  servicePrincipals      = $servicePrincipals
  oauth2PermissionGrants = $oauth2Grants
  appRoleAssignments     = $appRoleAssignments
} | ConvertTo-Json -Depth 6 | Out-File -FilePath "entra-export.json" -Encoding utf8
```

Or export an individual CSV (for example, OAuth2 permission grants):

```powershell
Get-MgOauth2PermissionGrant -All |
  Select-Object Id, ClientId, ConsentType, PrincipalId, ResourceId, Scope |
  Export-Csv -Path "oauth2-grants.csv" -NoTypeInformation -Encoding utf8
```

### Option B: Microsoft Graph REST API / Graph Explorer

Run read-only `GET` queries in Microsoft Graph Explorer and paste the JSON response (`{ "value": [...] }`) directly into Tab 1:

- Service principals:
  `GET https://graph.microsoft.com/v1.0/servicePrincipals?$select=id,appId,displayName,servicePrincipalType,verifiedPublisher,passwordCredentials&$top=999`
- Delegated OAuth2 permission grants:
  `GET https://graph.microsoft.com/v1.0/oauth2PermissionGrants?$top=999`
- Application role assignments for a specific service principal:
  `GET https://graph.microsoft.com/v1.0/servicePrincipals/{servicePrincipalId}/appRoleAssignments`

## Local Development

Requirements: Node.js 20+ and npm.

```bash
npm install
npm run dev
```

### Testing & Production Build

```bash
# Run the Vitest unit test suite
npm run test

# Type-check with TypeScript (strict mode) and build the production bundle
npm run build

# Preview the built static site locally
npm run preview
```

## Documentation

- [Security Policy](./SECURITY.md) - Client-side privacy model, strict CSP, zero-storage guarantee, DevTools verification steps, and reporting security issues.
- [Microsoft Entra Export Guide](./docs/entra-export-guide.md) - PowerShell, CSV, and Graph Explorer export walkthroughs, accepted columns/fields, and troubleshooting.
- [Entra Risk Rules Reference](./docs/rules-reference.md) - Complete reference of every deterministic rule, severity, remediation step, and mapped Microsoft Graph `appRoleId` GUID.
- [UK PII & AI Prompt Redaction Guide](./docs/pii-redaction-guide.md) - Categories, token formats, supported UK patterns, false-positive guards, category toggles, and the in-memory Restore Tokens workflow.
- [Architecture & Privacy Overview](./docs/architecture-and-privacy.md) - Technical stack, repository layout, build/test pipeline, GitHub Pages deployment, and offline-use instructions.

## Deployment

`vite.config.ts` uses a relative base path (`base: './'`), so the built `dist/` bundle works identically whether dropped directly under `/tools/ai-identity-risk-check/` on [rhysj.wales](https://rhysj.wales) or published to `/ai-identity-risk-check/` on GitHub Pages.

`.github/workflows/deploy.yml` tests and builds the app on every push to `main` and on pull requests. The GitHub Pages demo at [https://rhysjwales.github.io/ai-identity-risk-check/](https://rhysjwales.github.io/ai-identity-risk-check/) is served from the `gh-pages` branch.
