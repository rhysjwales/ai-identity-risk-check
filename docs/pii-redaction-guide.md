# UK PII & AI Prompt Redaction Guide

This guide documents every detection category, placeholder token format, supported UK pattern, false-positive guard, category toggle, and token restoration step implemented in `src/rules/piiRules.ts` and `src/components/PiiSanitiserTab.tsx` (Tab 2: **UK PII & AI Prompt Sanitiser**).

All redaction and token restoration run locally in browser memory with zero network calls and zero browser storage.

## Supported Categories & Placeholder Tokens

When text is sanitised, candidate matches are collected for each enabled category, overlaps are resolved by priority (1 = highest priority, 9 = lowest, then longer span, then earlier position), and accepted spans are numbered sequentially from left to right starting at `1`.

Identical values (after category normalisation) always reuse the same numbered token so your prompt keeps its structure and cross-references intact.

If the original text already contains a literal placeholder-like string such as `[EMAIL_1]`, newly generated tokens skip that number (the first real email becomes `[EMAIL_2]`, or the next free number). Restore therefore never swaps a literal placeholder for a different original value.

| Category ID | UI Label | Token Format | Match Priority | Normalisation for Deduplication |
| --- | --- | --- | --- | --- |
| `api_token` | API Keys & Tokens | `[API_TOKEN_1]` | 1 | Exact match (case-sensitive) |
| `azure_guid` | Azure / Entra GUIDs | `[AZURE_GUID_1]` | 2 | Lowercased |
| `email` | Email Addresses | `[EMAIL_1]` | 3 | Lowercased |
| `uk_nino` | UK National Insurance Numbers | `[UK_NINO_1]` | 4 | Spaces and hyphens removed, uppercased |
| `uk_postcode` | UK Postcodes | `[UK_POSTCODE_1]` | 5 | Spaces removed, uppercased |
| `uk_bank_details` | UK Sort Codes & Bank Accounts | `[UK_SORT_CODE_1]` / `[UK_BANK_ACCOUNT_1]` | 6 (sort code), 7 (account) | Sort code: 6 digits only; Account: exact 8 digits |
| `uk_phone` | UK Phone Numbers | `[UK_PHONE_1]` | 8 | Canonical `0` + 9 or 10 national significant digits |
| `ipv4` | IPv4 Addresses | `[IPV4_1]` | 9 | Exact IPv4 string |

---

## Supported Patterns by Category

All examples below use 100% fictional data adapted from `src/data/samples.ts` and `src/rules/piiRules.test.ts`.

### 1. UK National Insurance Numbers (`uk_nino`)
- **Token:** `[UK_NINO_1]`
- **Supported formats:** Two prefix letters, six digits, and a final letter `A` to `D`, with optional spaces or hyphens between pairs (case-insensitive):
  - Spaced: `JX 48 21 90 B`
  - Unspaced / compact: `JX482190B`
  - Hyphenated: `AB-12-34-56-C`
- **HMRC validation rules enforced:**
  - Disallowed first letters excluded (`D`, `F`, `I`, `Q`, `U`, `V`).
  - Disallowed second letters excluded (`D`, `F`, `I`, `O`, `Q`, `U`, `V`).
  - Disallowed two-letter prefixes rejected (`BG`, `GB`, `NK`, `KN`, `TN`, `NT`, `ZZ`).
- **Deduplication example:** `JX 48 21 90 B` and `JX482190B` both map to `[UK_NINO_1]`.

### 2. UK Postcodes (`uk_postcode`)
- **Token:** `[UK_POSTCODE_1]`
- **Supported formats:** Royal Mail / BS 7666 outward and inward codes, spaced or unspaced, case-insensitive:
  - Spaced and unspaced: `CF10 1EP`, `cf101ep`, `CF31 1AA`, `CF311AA`, `SW1A 1AA`, `M1 4BT`
  - Historic Girobank format: `GIR 0AA` and `GIR0AA`
- **Area-code restriction:** Single-letter postcode areas are restricted to the 8 valid UK single-letter areas (`B`, `E`, `G`, `L`, `M`, `N`, `S`, `W`). Invalid single-letter codes such as `A1 2AB`, `P10 2AA`, or `T1 2AB` are ignored.
- **Deduplication example:** `CF31 1AA` and `CF311AA` both map to `[UK_POSTCODE_1]`.

### 3. UK Sort Codes & 8-Digit Bank Account Numbers (`uk_bank_details`)
- **Tokens:** `[UK_SORT_CODE_1]` and `[UK_BANK_ACCOUNT_1]`
- **Supported sort code formats:**
  - Hyphenated: `20-45-67`, `20-00-00`
  - Space-separated: `20 00 00`, `40 12 34`
  - Deduplication: `20-00-00` and `20 00 00` both normalise to `200000` and share `[UK_SORT_CODE_1]`.
- **Supported bank account format:**
  - 8 consecutive digits (for example, `87654321` or `12345678`).
  - Redacted only when accompanied by banking context in the same clause (up to 45 characters before the number: `account`, `acct`, `acc`, `a/c`, `bank`, `bacs`, `sort code`, `faster payment`, `remittance`, `beneficiary`, `payee`, `iban`) OR positioned near a detected sort code in the same sentence/line (within 55 characters after a sort code or 35 characters before one).

### 4. UK Phone Numbers (`uk_phone`)
- **Token:** `[UK_PHONE_1]`
- **Supported formats:**
  - `+44` and `0044` international prefixes (with optional `0` or `(0)`): `+44 7700 900123`, `+447700900123`, `+44 (0) 1656 123456`, `+44 (0) 20 7946 0123`
  - `07` UK mobiles: `07700900123`, `07700 900123`
  - `02` UK geographic numbers: `029 2018 0456`
  - `01` UK geographic landlines (including 4-digit, 5-digit, and 6-digit area codes, with or without parentheses around the area code): `01656 123456`, `(01656) 123456`, `(0161) 496 0123`, `016977 2345`
  - `03` and `08` non-geographic numbers (plus `09` when prefixed with `+44` or `0044`)
- **Separators:** Spaces and hyphens are accepted. Dots are intentionally excluded so dotted version numbers (such as `0123.456.789`) are not matched.
- **Length validation:** National significant numbers must be 9 or 10 digits (10 or 11 digits including the leading `0`), and `02`, `03`, and `07` numbers must be strictly 11 digits.
- **Outer prose parentheses preserved:** Wrapping a phone number in prose parentheses such as `office (01656 123456)` produces `office ([UK_PHONE_1])`, whereas area-code parentheses such as `(01656) 123456` are redacted as part of the phone number.
- **Deduplication example:** `+44 7700 900123`, `+447700900123`, and `07700900123` all normalise to `07700900123` and share `[UK_PHONE_1]`.

### 5. Email Addresses (`email`)
- **Token:** `[EMAIL_1]`
- **Supported format:** Standard email addresses matching `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}` (for example, `alex.morgan@cymruwidgets.example`).
- **Deduplication example:** `Alex.Morgan@cymruwidgets.example` and `alex.morgan@cymruwidgets.example` share `[EMAIL_1]`.

### 6. IPv4 Addresses (`ipv4`)
- **Token:** `[IPV4_1]`
- **Supported format:** Strict four-octet dotted decimals where every octet is `0` to `255` (for example, `198.51.100.42` and `10.24.8.15`).
- IPv4 addresses immediately followed by a sentence full stop (for example, `Call 105.202.159.220.`) are redacted while the trailing full stop is preserved (`Call [IPV4_1].`).
- Invalid octets (such as `999.10.10.1`) and 5-part dotted strings (such as `1.2.3.4.5`) are ignored.

### 7. Azure / Entra GUIDs (`azure_guid`)
- **Token:** `[AZURE_GUID_1]`
- **Supported format:** Standard 8-4-4-4-12 hexadecimal GUIDs (`a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d`), case-insensitive.
- Because `azure_guid` runs at Priority 2 (above bank details and phone numbers), GUIDs are redacted cleanly without triggering false sort-code or phone matches.

### 8. API Keys & Tokens (`api_token`)
- **Token:** `[API_TOKEN_1]`
- **Supported patterns:**
  - **JWTs:** Three Base64URL segments where both header and payload begin with `eyJ` (for example, `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c`).
  - **OpenAI / Stripe `sk` keys:** `sk-proj-...` (12+ chars), `sk-...` / `sk-live-...` / `sk-test-...` (12+ chars), and `sk_live_...` / `sk_test_...` (12+ chars).
  - **GitHub tokens:** `ghp_`, `gho_`, `ghu_`, `ghs_` (20+ alphanumeric chars) and fine-grained `github_pat_` (20+ `[A-Za-z0-9_]` chars).
  - **AWS Access Key IDs:** `AKIA` followed by 16 uppercase alphanumeric characters (for example, `AKIAIOSFODNN7EXAMPLE`).

---

## Built-In False-Positive Guards

To avoid corrupting ordinary business text, tickets, or technical logs, `src/rules/piiRules.ts` enforces the following guards:

- **Priority-based overlap resolution:** Higher-priority tokens (API tokens, GUIDs, emails, NINOs, postcodes) always take precedence over lower-priority numeric patterns (sort codes, account numbers, phones, IPv4).
- **Ordinary dates:**
  - Two-digit date patterns (`15-04-26`, `01-12-25`, `15 04 26`, `Date: 20-12-26`) are rejected as sort codes unless paired with banking context or a nearby 8-digit account number (and rejected when preceded by a date label without banking context).
  - Compact 8-digit `YYYYMMDD` dates (`19000101` to `20991231`, such as `20261220`) are rejected as bank account numbers unless adjacent to a sort code or immediately preceded by an explicit account label (`account`, `acct`, `acc`, `a/c`).
  - ISO dates such as `2026-12-20` and slash dates such as `15/04/2026` do not match sort code patterns.
- **Invoice, order, and reference numbers:**
  - Hyphen-prefixed codes such as `INV-20-00-00`, `PO-12-34-56`, `INV-CF311AA`, and `INV-B12AA` are excluded by negative boundary checks.
  - Non-international phone numbers, sort codes without banking context, and 8-digit numbers without an explicit account label are suppressed when preceded by reference labels (`inv`, `invoice`, `ref`, `reference`, `order`, `ord`, `po`, `sku`, `txn`, `transaction`, `receipt`, `policy`, `claim`, `ticket`, `case`, `build`, `ver`, `version`).
- **Software version numbers:**
  - IPv4 detection ignores `v`-prefixed versions (`v1.2.3.4`), prerelease suffixes (`1.2.3.4-rc1`), and four-part numbers preceded by software/version keywords (`version`, `ver`, `release`, `rel`, `build`, `revision`, `rev`, `pkg`, `package`, `sdk`, `cli`, `firmware`, `driver`, `runtime`, `library`, `module`, `plugin`, `extension`, `node`, `python`, `openssl`, `chrome`, `edge`, `firefox`, `windows`, `macos`, `ubuntu`, `kernel`, `dotnet`, `.net`, `react`, `vite`, `typescript`).
  - Leading-zero quads such as `0.14.2.1` (except `0.0.0.0`) are ignored unless preceded by an explicit IP label (`ip`, `ipv4`, `host`, `addr`, `address`, `bind`, `subnet`, `cidr`, `gateway`, `firewall`, `source`, `dest`, `destination`).
  - Dotted phone-like strings such as `0123.456.789` are ignored because `.` is excluded as a phone separator.
- **NINO digits when NINO redaction is toggled off:** Even if you untick `UK National Insurance Numbers`, the sort code detector checks immediate surrounding characters so the middle six digits of a NINO-shaped string (such as `JX 48 21 90 B` or `BG 12 34 56 A`) are not mistakenly redacted as a sort code.

---

## Category Toggles & Live Breakdown

Under **Redaction Categories & Breakdown**, all 8 categories are enabled by default:

- Tick or untick any individual category card to control which identifiers are redacted.
- Use **Select All** or **Deselect All** to toggle every category at once.
- The breakdown displays total redactions, total unique values redacted, and per-category match counts and unique counts in real time.
- Disabling a category immediately updates both **Sanitised Output** and the in-memory session token map used by **Restore Tokens**.

---

## Using the In-Memory Restore Tokens Workflow

The **Restore Tokens** panel lets you re-insert original values into an AI tool's reply locally without ever sending real identifiers to the AI service.

> **Important:** Token mappings exist **strictly in React memory** for the current browser tab session. Nothing is written to `localStorage`, `sessionStorage`, `IndexedDB`, or cookies. Refreshing the page, closing the tab, or clicking **Clear** permanently wipes all mappings.

### Step-by-Step Workflow

1. **Sanitise your prompt:** Paste your raw text into **Original Prompt / Text (Stays Local)** (or click **Load Sample UK SME Prompt** to test with fictional data).
2. **Verify redaction:** Check **Sanitised Output** and the **Redaction Categories & Breakdown** counts to confirm all sensitive values have been replaced with tokens such as `[EMAIL_1]`, `[UK_NINO_1]`, and `[UK_POSTCODE_1]`.
3. **Copy and send to your AI tool:** Click **Copy Sanitised Text** and paste the sanitised prompt into your AI assistant. Keep the AI & Identity Risk Check browser tab open (do not refresh or click **Clear**).
4. **Paste the AI's reply:** Copy the AI's response containing those placeholders and paste it into **AI Reply with Tokens** inside the **Restore Tokens** panel.
   - Example AI reply: `Confirmed for [EMAIL_1]. Update [UK_NINO_1] and post letter to [UK_POSTCODE_1].`
5. **Review restored output:** **Restored Local Output** immediately swaps every matching token back to the first raw value captured for that token in the current session, and reports how many tokens were restored.
   - If the AI invented or mistyped a token (for example, `[EMAIL_9]`), the panel leaves it untouched and lists it in the **Unmatched tokens** notice.
   - Restoration runs in a single non-recursive pass over recognised token formats, so if an original value itself happens to contain text looking like another placeholder, it will not be double-expanded.
6. **Copy and clear:** Click **Copy Restored Text** to use the completed reply locally. Click **Clear Reply** to wipe only the reply box, or click **Clear** (or close/refresh the tab) to wipe both the prompt and all session tokens from memory.
