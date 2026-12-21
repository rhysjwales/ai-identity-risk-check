export type PiiCategoryId =
  | 'uk_nino'
  | 'uk_postcode'
  | 'uk_bank_details'
  | 'uk_phone'
  | 'email'
  | 'ipv4'
  | 'azure_guid'
  | 'api_token';

export interface PiiCategorySummary {
  id: PiiCategoryId;
  label: string;
  tokenExample: string;
  count: number;
  uniqueCount: number;
}

export interface PiiRedactionMatch {
  category: PiiCategoryId;
  token: string;
  start: number;
  end: number;
  length: number;
}

export interface PiiSanitiseOptions {
  enabledCategories?: ReadonlySet<PiiCategoryId> | readonly PiiCategoryId[];
}

export interface PiiSanitiseResult {
  sanitisedText: string;
  totalRedactions: number;
  uniqueValuesRedacted: number;
  categories: PiiCategorySummary[];
  matches: PiiRedactionMatch[];
  tokenMap: Record<string, string>;
}

export interface PiiRestoreResult {
  restoredText: string;
  restoredCount: number;
  unmatchedTokens: string[];
}

interface CandidateSpan {
  start: number;
  end: number;
  category: PiiCategoryId;
  tokenPrefix: string;
  normalisedValue: string;
  priority: number;
}

interface CategoryMetadata {
  id: PiiCategoryId;
  label: string;
  tokenExample: string;
}

export const PII_CATEGORIES: readonly CategoryMetadata[] = [
  {
    id: 'uk_nino',
    label: 'UK National Insurance Numbers',
    tokenExample: '[UK_NINO_1]',
  },
  {
    id: 'uk_postcode',
    label: 'UK Postcodes',
    tokenExample: '[UK_POSTCODE_1]',
  },
  {
    id: 'uk_bank_details',
    label: 'UK Sort Codes & Bank Accounts',
    tokenExample: '[UK_SORT_CODE_1] / [UK_BANK_ACCOUNT_1]',
  },
  {
    id: 'uk_phone',
    label: 'UK Phone Numbers',
    tokenExample: '[UK_PHONE_1]',
  },
  {
    id: 'email',
    label: 'Email Addresses',
    tokenExample: '[EMAIL_1]',
  },
  {
    id: 'ipv4',
    label: 'IPv4 Addresses',
    tokenExample: '[IPV4_1]',
  },
  {
    id: 'azure_guid',
    label: 'Azure / Entra GUIDs',
    tokenExample: '[AZURE_GUID_1]',
  },
  {
    id: 'api_token',
    label: 'API Keys & Tokens',
    tokenExample: '[API_TOKEN_1]',
  },
] as const;

export const ALL_PII_CATEGORY_IDS: readonly PiiCategoryId[] =
  PII_CATEGORIES.map((category) => category.id);

// Pattern definitions (re-instantiated per call to avoid shared stateful regex cursors)
const JWT_REGEX =
  /\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b/g;

const API_KEY_REGEX =
  /\b(?:sk-proj-[A-Za-z0-9_-]{12,}|sk-(?:live|test)?-?[A-Za-z0-9_-]{12,}|sk_(?:live|test)_[A-Za-z0-9]{12,}|(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b/g;

const AZURE_GUID_REGEX =
  /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g;

const EMAIL_REGEX =
  /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

// Official UK NINO format excluding disallowed HMRC prefix letters and combinations
const UK_NINO_REGEX =
  /(?<![A-Za-z0-9])(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z][\s-]?\d{2}[\s-]?\d{2}[\s-]?\d{2}[\s-]?[A-D](?![A-Za-z0-9])/gi;

// Royal Mail / BS 7666 UK postcode format (spaced and unspaced, restricting single-letter areas to B, E, G, L, M, N, S, W)
const UK_POSTCODE_REGEX =
  /(?<![A-Za-z0-9])(?<![A-Za-z0-9]-)(?:GIR\s?0AA|(?:[BEGLMNSW]\d[A-Z\d]?|[A-PR-UWYZ][A-HK-Y]\d[A-Z\d]?)\s?\d[ABD-HJLNP-UW-Z]{2})(?!-[A-Za-z0-9])(?![A-Za-z0-9])/gi;

// Hyphenated UK sort code (e.g. 20-00-00 or 20-45-67), guarded against hyphenated IDs such as INV-20-00-00
const HYPHEN_SORT_CODE_REGEX =
  /(?<![A-Za-z0-9-])\d{2}-\d{2}-\d{2}(?![A-Za-z0-9-])/g;

// Space-separated UK sort code (e.g. 20 00 00), guarded against longer digit sequences
const SPACE_SORT_CODE_REGEX =
  /(?<![A-Za-z0-9-])(?<!\d\s)\d{2}\s\d{2}\s\d{2}(?!\s\d)(?![A-Za-z0-9-])/g;

// Candidate 8-digit UK bank account number
const EIGHT_DIGIT_NUMBER_REGEX = /(?<![A-Za-z0-9-])\d{8}(?![A-Za-z0-9-])/g;

// Banking context keywords for sort codes and 8-digit bank account detection
const BANK_CONTEXT_REGEX =
  /\b(?:account|acct|acc|a\/c|bank|bacs|sort[\s-]*code|faster\s*payment|remittance|beneficiary|payee|iban)\b/i;

const EXPLICIT_ACCOUNT_LABEL_REGEX =
  /\b(?:account|acct|acc|a\/c)(?:\s*(?:no|num|number))?\s*[:#-]?\s*$/i;

const DATE_PREFIX_REGEX =
  /\b(?:date|dated|dob|born|on|from|since|until|before|after|due|expires?|expiry|issued|valid|period|week|ending|created|updated)\s*[:#-]?\s*$/i;

const INVOICE_OR_REF_PREFIX_REGEX =
  /\b(?:inv(?:oice)?|ref(?:erence)?|order|ord|po|sku|txn|transaction|receipt|policy|claim|ticket|case|build|ver(?:sion)?)\s*(?:no|num|number|id)?\s*[:#-]?\s*$/i;

// UK phone numbers (+44, 0044, or leading 0 mobiles, landlines, and non-geographic numbers)
// Dots are intentionally excluded as separators to avoid matching software versions such as 0123.456.789.
const UK_PHONE_REGEX =
  /(?<![A-Za-z0-9+])(?<![A-Za-z0-9]-)(?:(?:\+44|0044)(?:[\s-]*\(0\)|[\s-]*0)?[\s-]*(?:(?:\((?:7\d{3}|2\d|[1389]\d{2,4})\)|(?:7\d{3}|2\d|[1389]\d{2,4}))[\s-]*(?:\d{3,4}[\s-]*\d{2,4}|\d{4,6})|\d{9,10})|(?:\(0(?:7\d{3}|2\d|1\d{2,4}|3\d{2}|8\d{2})\)|0(?:7\d{3}|2\d|1\d{2,4}|3\d{2}|8\d{2}))[\s-]*(?:\d{3,4}[\s-]*\d{2,4}|\d{4,6}))(?!-[A-Za-z0-9])(?![A-Za-z0-9])/g;

// Strict IPv4 address (0-255 per octet), guarded against v1.2.3.4 and prerelease suffixes like 1.2.3.4-rc1.
// A trailing sentence full stop is allowed (e.g. "Call 105.202.159.220.") while 5-part dotted
// strings such as 1.2.3.4.5 remain excluded via the (?!\.\d) lookahead.
const IPV4_REGEX =
  /(?<![A-Za-z0-9.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!-[A-Za-z])(?!\.\d)(?![A-Za-z0-9])/g;

const SOFTWARE_VERSION_PREFIX_REGEX =
  /\b(?:ver(?:sion)?|rel(?:ease)?|build|rev(?:ision)?|pkg|package|sdk|cli|firmware|driver|runtime|library|module|plugin|extension|node|python|openssl|chrome|edge|firefox|windows|macos|ubuntu|kernel|dotnet|\.net|react|vite|typescript)\s*[:=#v-]?\s*$/i;

const EXPLICIT_IP_PREFIX_REGEX =
  /\b(?:ip|ipv4|host|addr(?:ess)?|bind|subnet|cidr|gateway|firewall|source|dest(?:ination)?)\s*[:=#-]?\s*$/i;

const RESTORE_TOKEN_REGEX =
  /\[(?:UK_NINO|UK_POSTCODE|UK_SORT_CODE|UK_BANK_ACCOUNT|UK_PHONE|EMAIL|IPV4|AZURE_GUID|API_TOKEN)_\d+\]/g;

function overlapsExisting(
  accepted: CandidateSpan[],
  start: number,
  end: number
): boolean {
  for (const span of accepted) {
    if (start < span.end && end > span.start) {
      return true;
    }
  }
  return false;
}

function getPrecedingClause(text: string, index: number, maxChars: number): string {
  const slice = text.slice(Math.max(0, index - maxChars), index);
  const lastBreak = Math.max(
    slice.lastIndexOf('\n'),
    slice.lastIndexOf('. '),
    slice.lastIndexOf('! '),
    slice.lastIndexOf('? ')
  );
  if (lastBreak < 0) {
    return slice;
  }
  return slice.slice(lastBreak + (slice[lastBreak] === '\n' ? 1 : 2));
}

function getFollowingClause(text: string, index: number, maxChars: number): string {
  const slice = text.slice(index, Math.min(text.length, index + maxChars));
  const nextBreakMatch = /(?:\n|[.!?]\s)/.exec(slice);
  return nextBreakMatch ? slice.slice(0, nextBreakMatch.index) : slice;
}

function looksLikeTwoDigitDate(raw: string): boolean {
  const parts = raw.split(/[-\s]/).map((segment) => Number(segment));
  if (parts.length !== 3 || parts.some((n) => Number.isNaN(n))) {
    return false;
  }
  const [a, b, c] = parts;
  if (b < 1 || b > 12) {
    return false;
  }
  const ddMmYy = a >= 1 && a <= 31 && (c <= 35 || c >= 50);
  const yyMmDd = c >= 1 && c <= 31 && (a <= 35 || a >= 50);
  return ddMmYy || yyMmDd;
}

function looksLikeCompactYyyymmdd(digits: string): boolean {
  return /^(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])$/.test(digits);
}

function isLikelySortCode(
  text: string,
  start: number,
  end: number,
  raw: string
): boolean {
  // Guard against matching the 6 digits inside a UK NINO-shaped token (e.g. "BG 12 34 56 A" or "JX 48 21 90 B" when NINO redaction is disabled)
  const beforeImmediate = text.slice(Math.max(0, start - 4), start);
  const afterImmediate = text.slice(end, Math.min(text.length, end + 3));
  if (
    /(?:^|[^A-Za-z0-9])[A-Z]{2}[\s-]$/.test(beforeImmediate) &&
    /^[\s-][A-D](?:$|[^A-Za-z0-9])/.test(afterImmediate)
  ) {
    return false;
  }

  const preceding = getPrecedingClause(text, start, 45);
  const following = getFollowingClause(text, end, 45);
  const hasBankContext =
    BANK_CONTEXT_REGEX.test(preceding) ||
    BANK_CONTEXT_REGEX.test(following.slice(0, 25));

  if (!hasBankContext && INVOICE_OR_REF_PREFIX_REGEX.test(preceding)) {
    return false;
  }

  const nearEightDigitAccount =
    /(?<![A-Za-z0-9-])\d{8}(?![A-Za-z0-9-])/.test(following) ||
    /(?<![A-Za-z0-9-])\d{8}(?![A-Za-z0-9-])/.test(preceding.slice(-30));

  if (looksLikeTwoDigitDate(raw)) {
    if (DATE_PREFIX_REGEX.test(preceding) && !hasBankContext) {
      return false;
    }
    if (!hasBankContext && !nearEightDigitAccount) {
      return false;
    }
  }

  return true;
}

function normaliseUkPhone(
  raw: string,
  text: string,
  start: number
): string | null {
  const isInternational = raw.startsWith('+44') || raw.startsWith('0044');
  if (!isInternational) {
    const preceding = getPrecedingClause(text, start, 35);
    if (INVOICE_OR_REF_PREFIX_REGEX.test(preceding)) {
      return null;
    }
  }

  const digits = raw.replace(/\D/g, '');
  let national = digits;

  if (national.startsWith('0044')) {
    national = national.slice(4);
  } else if (national.startsWith('44')) {
    national = national.slice(2);
  }

  if (national.startsWith('0')) {
    national = national.slice(1);
  }

  // UK national significant numbers are 9 or 10 digits (10 or 11 with leading 0)
  if (national.length < 9 || national.length > 10) {
    return null;
  }

  const formatted = `0${national}`;
  // 07 mobiles, 02 geographic, and 03 non-geographic numbers are always 11 digits
  if (/^0[237]/.test(formatted) && formatted.length !== 11) {
    return null;
  }

  return formatted;
}

function isLikelyIpv4(raw: string, text: string, start: number): boolean {
  const preceding = getPrecedingClause(text, start, 40);
  if (SOFTWARE_VERSION_PREFIX_REGEX.test(preceding)) {
    return false;
  }

  if (raw.startsWith('0.') && raw !== '0.0.0.0') {
    return EXPLICIT_IP_PREFIX_REGEX.test(preceding);
  }

  return true;
}

function resolveEnabledCategories(
  options?: PiiSanitiseOptions
): Set<PiiCategoryId> {
  if (!options?.enabledCategories) {
    return new Set<PiiCategoryId>(ALL_PII_CATEGORY_IDS);
  }
  return new Set<PiiCategoryId>(options.enabledCategories);
}

function collectLiteralPlaceholderTokens(text: string): Set<string> {
  const reserved = new Set<string>();
  const regex = new RegExp(RESTORE_TOKEN_REGEX.source, RESTORE_TOKEN_REGEX.flags);
  let match: RegExpExecArray | null = regex.exec(text);
  while (match !== null) {
    reserved.add(match[0]);
    match = regex.exec(text);
  }
  return reserved;
}

function allocatePlaceholderToken(
  prefix: string,
  prefixCounters: Map<string, number>,
  reservedTokens: Set<string>
): string {
  let nextIndex = prefixCounters.get(prefix) ?? 0;
  let token = '';
  do {
    nextIndex += 1;
    token = `[${prefix}_${nextIndex}]`;
  } while (reservedTokens.has(token));
  prefixCounters.set(prefix, nextIndex);
  reservedTokens.add(token);
  return token;
}

function collectRegexSpans(
  text: string,
  pattern: RegExp,
  category: PiiCategoryId,
  tokenPrefix: string,
  priority: number,
  normaliser: (raw: string, start: number, end: number) => string | null
): CandidateSpan[] {
  const results: CandidateSpan[] = [];
  const regex = new RegExp(pattern.source, pattern.flags);
  let match: RegExpExecArray | null = regex.exec(text);

  while (match !== null) {
    const raw = match[0];
    const start = match.index;
    const end = start + raw.length;
    const normalised = normaliser(raw, start, end);
    if (normalised !== null) {
      results.push({
        start,
        end,
        category,
        tokenPrefix,
        normalisedValue: normalised,
        priority,
      });
    }
    match = regex.exec(text);
  }

  return results;
}

export function sanitiseUkPii(
  input: string,
  options?: PiiSanitiseOptions
): PiiSanitiseResult {
  if (!input) {
    return {
      sanitisedText: '',
      totalRedactions: 0,
      uniqueValuesRedacted: 0,
      categories: PII_CATEGORIES.map((meta) => ({
        ...meta,
        count: 0,
        uniqueCount: 0,
      })),
      matches: [],
      tokenMap: {},
    };
  }

  const enabled = resolveEnabledCategories(options);
  const candidates: CandidateSpan[] = [];

  // Priority 1: API keys, secrets, and JWTs
  if (enabled.has('api_token')) {
    candidates.push(
      ...collectRegexSpans(
        input,
        JWT_REGEX,
        'api_token',
        'API_TOKEN',
        1,
        (raw) => raw
      ),
      ...collectRegexSpans(
        input,
        API_KEY_REGEX,
        'api_token',
        'API_TOKEN',
        1,
        (raw) => raw
      )
    );
  }

  // Priority 2: Azure / Entra GUIDs
  if (enabled.has('azure_guid')) {
    candidates.push(
      ...collectRegexSpans(
        input,
        AZURE_GUID_REGEX,
        'azure_guid',
        'AZURE_GUID',
        2,
        (raw) => raw.toLowerCase()
      )
    );
  }

  // Priority 3: Email addresses
  if (enabled.has('email')) {
    candidates.push(
      ...collectRegexSpans(
        input,
        EMAIL_REGEX,
        'email',
        'EMAIL',
        3,
        (raw) => raw.toLowerCase()
      )
    );
  }

  // Priority 4: UK National Insurance numbers
  if (enabled.has('uk_nino')) {
    candidates.push(
      ...collectRegexSpans(
        input,
        UK_NINO_REGEX,
        'uk_nino',
        'UK_NINO',
        4,
        (raw) => raw.replace(/[\s-]+/g, '').toUpperCase()
      )
    );
  }

  // Priority 5: UK Postcodes (spaced and unspaced)
  if (enabled.has('uk_postcode')) {
    candidates.push(
      ...collectRegexSpans(
        input,
        UK_POSTCODE_REGEX,
        'uk_postcode',
        'UK_POSTCODE',
        5,
        (raw) => raw.replace(/\s+/g, '').toUpperCase()
      )
    );
  }

  // Priority 6 & 7: UK Sort Codes (dashes or spaces) and 8-digit Bank Account Numbers
  if (enabled.has('uk_bank_details')) {
    const sortCodeSpans: CandidateSpan[] = [];

    sortCodeSpans.push(
      ...collectRegexSpans(
        input,
        HYPHEN_SORT_CODE_REGEX,
        'uk_bank_details',
        'UK_SORT_CODE',
        6,
        (raw, start, end) =>
          isLikelySortCode(input, start, end, raw)
            ? raw.replace(/\D/g, '')
            : null
      ),
      ...collectRegexSpans(
        input,
        SPACE_SORT_CODE_REGEX,
        'uk_bank_details',
        'UK_SORT_CODE',
        6,
        (raw, start, end) =>
          isLikelySortCode(input, start, end, raw)
            ? raw.replace(/\D/g, '')
            : null
      )
    );

    candidates.push(...sortCodeSpans);

    const regex = new RegExp(
      EIGHT_DIGIT_NUMBER_REGEX.source,
      EIGHT_DIGIT_NUMBER_REGEX.flags
    );
    let match: RegExpExecArray | null = regex.exec(input);
    while (match !== null) {
      const raw = match[0];
      const start = match.index;
      const end = start + raw.length;

      const nearSortCode = sortCodeSpans.some((sc) => {
        if (sc.end <= start && start - sc.end <= 55) {
          const between = input.slice(sc.end, start);
          return !/(?:\n|[.!?]\s)/.test(between);
        }
        if (end <= sc.start && sc.start - end <= 35) {
          const between = input.slice(end, sc.start);
          return !/(?:\n|[.!?]\s)/.test(between);
        }
        return false;
      });

      const relevantPreceding = getPrecedingClause(input, start, 45);
      const hasBankContext = BANK_CONTEXT_REGEX.test(relevantPreceding);
      const hasExplicitAccountLabel =
        EXPLICIT_ACCOUNT_LABEL_REGEX.test(relevantPreceding);

      const isBlockedByNonBankLabel =
        !hasExplicitAccountLabel &&
        (INVOICE_OR_REF_PREFIX_REGEX.test(relevantPreceding) ||
          DATE_PREFIX_REGEX.test(relevantPreceding) ||
          (looksLikeCompactYyyymmdd(raw) && !nearSortCode));

      if (!isBlockedByNonBankLabel && (nearSortCode || hasBankContext)) {
        candidates.push({
          start,
          end,
          category: 'uk_bank_details',
          tokenPrefix: 'UK_BANK_ACCOUNT',
          normalisedValue: raw,
          priority: 7,
        });
      }
      match = regex.exec(input);
    }
  }

  // Priority 8: UK Phone Numbers (+44, 0044, 07 mobiles, and UK landlines)
  if (enabled.has('uk_phone')) {
    candidates.push(
      ...collectRegexSpans(
        input,
        UK_PHONE_REGEX,
        'uk_phone',
        'UK_PHONE',
        8,
        (raw, start) => normaliseUkPhone(raw, input, start)
      )
    );
  }

  // Priority 9: IPv4 Addresses
  if (enabled.has('ipv4')) {
    candidates.push(
      ...collectRegexSpans(
        input,
        IPV4_REGEX,
        'ipv4',
        'IPV4',
        9,
        (raw, start) => (isLikelyIpv4(raw, input, start) ? raw : null)
      )
    );
  }

  // Resolve overlapping spans by priority (lowest number first), then longer span, then earlier start
  candidates.sort((a, b) => {
    if (a.priority !== b.priority) return a.priority - b.priority;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const accepted: CandidateSpan[] = [];
  for (const candidate of candidates) {
    if (!overlapsExisting(accepted, candidate.start, candidate.end)) {
      accepted.push(candidate);
    }
  }

  // Sort accepted spans left-to-right for deterministic sequential token numbering
  accepted.sort((a, b) => a.start - b.start);

  const prefixCounters = new Map<string, number>();
  const valueToToken = new Map<string, string>();
  const tokenMap: Record<string, string> = {};
  const reservedTokens = collectLiteralPlaceholderTokens(input);
  const categoryCounts = new Map<PiiCategoryId, number>();
  const categoryUniqueTokens = new Map<PiiCategoryId, Set<string>>();

  for (const meta of PII_CATEGORIES) {
    categoryCounts.set(meta.id, 0);
    categoryUniqueTokens.set(meta.id, new Set<string>());
  }

  let output = '';
  let cursor = 0;
  const matches: PiiRedactionMatch[] = [];

  for (const span of accepted) {
    const lookupKey = `${span.tokenPrefix}:${span.normalisedValue}`;
    let token = valueToToken.get(lookupKey);

    if (!token) {
      token = allocatePlaceholderToken(
        span.tokenPrefix,
        prefixCounters,
        reservedTokens
      );
      valueToToken.set(lookupKey, token);
      tokenMap[token] = input.slice(span.start, span.end);
    }

    output += input.slice(cursor, span.start);
    output += token;
    cursor = span.end;

    categoryCounts.set(
      span.category,
      (categoryCounts.get(span.category) ?? 0) + 1
    );
    categoryUniqueTokens.get(span.category)?.add(token);

    matches.push({
      category: span.category,
      token,
      start: span.start,
      end: span.end,
      length: span.end - span.start,
    });
  }

  output += input.slice(cursor);

  const categories: PiiCategorySummary[] = PII_CATEGORIES.map((meta) => ({
    ...meta,
    count: categoryCounts.get(meta.id) ?? 0,
    uniqueCount: categoryUniqueTokens.get(meta.id)?.size ?? 0,
  }));

  return {
    sanitisedText: output,
    totalRedactions: matches.length,
    uniqueValuesRedacted: valueToToken.size,
    categories,
    matches,
    tokenMap,
  };
}

/**
 * Locally restores redaction tokens (such as [EMAIL_1] or [UK_NINO_1]) back to
 * their original values using an in-memory token map in a single non-recursive pass.
 */
export function restorePiiTokens(
  redactedText: string,
  tokenMap: ReadonlyMap<string, string> | Readonly<Record<string, string>>
): PiiRestoreResult {
  if (!redactedText) {
    return {
      restoredText: '',
      restoredCount: 0,
      unmatchedTokens: [],
    };
  }

  const isReadonlyMap = (
    value: ReadonlyMap<string, string> | Readonly<Record<string, string>>
  ): value is ReadonlyMap<string, string> => value instanceof Map;

  const lookup = isReadonlyMap(tokenMap)
    ? (token: string) => tokenMap.get(token)
    : (token: string) =>
        Object.prototype.hasOwnProperty.call(tokenMap, token)
          ? tokenMap[token]
          : undefined;

  let restoredCount = 0;
  const unmatchedSet = new Set<string>();
  const unmatchedTokens: string[] = [];

  const restoredText = redactedText.replace(
    new RegExp(RESTORE_TOKEN_REGEX.source, RESTORE_TOKEN_REGEX.flags),
    (token) => {
      const original = lookup(token);
      if (original !== undefined) {
        restoredCount += 1;
        return original;
      }
      if (!unmatchedSet.has(token)) {
        unmatchedSet.add(token);
        unmatchedTokens.push(token);
      }
      return token;
    }
  );

  return {
    restoredText,
    restoredCount,
    unmatchedTokens,
  };
}
