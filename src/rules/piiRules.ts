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

export interface PiiSanitiseResult {
  sanitisedText: string;
  totalRedactions: number;
  uniqueValuesRedacted: number;
  categories: PiiCategorySummary[];
  matches: PiiRedactionMatch[];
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

// Pattern definitions (all created fresh per run to avoid stateful regex issues)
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

// Royal Mail / BS 7666 UK postcode format
const UK_POSTCODE_REGEX =
  /(?<![A-Za-z0-9])(?:GIR\s?0AA|(?:[A-PR-UWYZ][A-HK-Y]?\d[A-Z\d]?)\s?\d[ABD-HJLNP-UW-Z]{2})(?![A-Za-z0-9])/gi;

// Hyphenated UK sort code (e.g. 20-45-67)
const HYPHEN_SORT_CODE_REGEX = /(?<!\d)\d{2}-\d{2}-\d{2}(?!\d)/g;

// Space-separated sort code when preceded by "sort code" label
const LABELLED_SPACE_SORT_CODE_REGEX =
  /(?:sort[\s-]*code(?:\s*(?:no|num|number))?\s*[:#-]?\s*)(\d{2}\s\d{2}\s\d{2})(?!\d)/gi;

// Candidate 8-digit UK bank account number
const EIGHT_DIGIT_NUMBER_REGEX = /(?<!\d)\d{8}(?!\d)/g;

// Banking context keywords for 8-digit bank account detection
const BANK_CONTEXT_REGEX =
  /\b(?:account|acct|acc|a\/c|bank|bacs|sort[\s-]*code|faster\s*payment|remittance|beneficiary|payee|iban)\b/i;

// UK phone numbers (+44, 0044, or leading 0 mobile/landline/non-geographic)
const UK_PHONE_REGEX =
  /(?<![\d+])(?:(?:\+44|0044)(?:[\s().-]*0)?[\s().-]*(?:7\d{3}|2\d|[1389]\d{2,3})[\s().-]*\d{3,4}[\s().-]*\d{3,4}|\(?0(?:7\d{3}|2\d|1\d{2,3}|3\d{2}|8\d{2})\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4})(?!\d)/g;

// Strict IPv4 address (0-255 per octet)
const IPV4_REGEX =
  /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])/g;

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

function normaliseUkPhone(raw: string): string | null {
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

  return `0${national}`;
}

function collectRegexSpans(
  text: string,
  pattern: RegExp,
  category: PiiCategoryId,
  tokenPrefix: string,
  priority: number,
  normaliser: (raw: string) => string | null
): CandidateSpan[] {
  const results: CandidateSpan[] = [];
  const regex = new RegExp(pattern.source, pattern.flags);
  let match: RegExpExecArray | null = regex.exec(text);

  while (match !== null) {
    const raw = match[0];
    const normalised = normaliser(raw);
    if (normalised !== null) {
      results.push({
        start: match.index,
        end: match.index + raw.length,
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

export function sanitiseUkPii(input: string): PiiSanitiseResult {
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
    };
  }

  const candidates: CandidateSpan[] = [];

  // Priority 1: API keys, secrets, and JWTs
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

  // Priority 2: Azure / Entra GUIDs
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

  // Priority 3: Email addresses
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

  // Priority 4: UK National Insurance numbers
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

  // Priority 5: UK Postcodes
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

  // Priority 6: UK Sort Codes (hyphenated or labelled space-separated)
  const sortCodeSpans: CandidateSpan[] = [];

  sortCodeSpans.push(
    ...collectRegexSpans(
      input,
      HYPHEN_SORT_CODE_REGEX,
      'uk_bank_details',
      'UK_SORT_CODE',
      6,
      (raw) => raw.replace(/\D/g, '')
    )
  );

  {
    const regex = new RegExp(
      LABELLED_SPACE_SORT_CODE_REGEX.source,
      LABELLED_SPACE_SORT_CODE_REGEX.flags
    );
    let match: RegExpExecArray | null = regex.exec(input);
    while (match !== null) {
      const captured = match[1];
      const offsetInMatch = match[0].lastIndexOf(captured);
      const start = match.index + offsetInMatch;
      const end = start + captured.length;
      sortCodeSpans.push({
        start,
        end,
        category: 'uk_bank_details',
        tokenPrefix: 'UK_SORT_CODE',
        normalisedValue: captured.replace(/\D/g, ''),
        priority: 6,
      });
      match = regex.exec(input);
    }
  }

  candidates.push(...sortCodeSpans);

  // Priority 7: 8-digit UK bank account numbers (near a sort code or banking context)
  {
    const regex = new RegExp(
      EIGHT_DIGIT_NUMBER_REGEX.source,
      EIGHT_DIGIT_NUMBER_REGEX.flags
    );
    let match: RegExpExecArray | null = regex.exec(input);
    while (match !== null) {
      const start = match.index;
      const end = start + match[0].length;

      const nearSortCode = sortCodeSpans.some((sc) => {
        if (sc.end <= start && start - sc.end <= 55) {
          const between = input.slice(sc.end, start);
          return !/[.!?]\s/.test(between);
        }
        if (end <= sc.start && sc.start - end <= 35) {
          const between = input.slice(end, sc.start);
          return !/[.!?]\s/.test(between);
        }
        return false;
      });

      const contextStart = Math.max(0, start - 45);
      const precedingText = input.slice(contextStart, start);
      const lastSentenceBreak = Math.max(
        precedingText.lastIndexOf('. '),
        precedingText.lastIndexOf('! '),
        precedingText.lastIndexOf('? ')
      );
      const relevantPreceding =
        lastSentenceBreak >= 0
          ? precedingText.slice(lastSentenceBreak + 2)
          : precedingText;
      const hasBankContext = BANK_CONTEXT_REGEX.test(relevantPreceding);

      if (nearSortCode || hasBankContext) {
        candidates.push({
          start,
          end,
          category: 'uk_bank_details',
          tokenPrefix: 'UK_BANK_ACCOUNT',
          normalisedValue: match[0],
          priority: 7,
        });
      }
      match = regex.exec(input);
    }
  }

  // Priority 8: UK Phone Numbers
  candidates.push(
    ...collectRegexSpans(
      input,
      UK_PHONE_REGEX,
      'uk_phone',
      'UK_PHONE',
      8,
      normaliseUkPhone
    )
  );

  // Priority 9: IPv4 Addresses
  candidates.push(
    ...collectRegexSpans(
      input,
      IPV4_REGEX,
      'ipv4',
      'IPV4',
      9,
      (raw) => raw
    )
  );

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
      const nextIndex = (prefixCounters.get(span.tokenPrefix) ?? 0) + 1;
      prefixCounters.set(span.tokenPrefix, nextIndex);
      token = `[${span.tokenPrefix}_${nextIndex}]`;
      valueToToken.set(lookupKey, token);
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
  };
}
