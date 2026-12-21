import { describe, expect, it } from 'vitest';
import {
  restorePiiTokens,
  sanitiseUkPii,
  type PiiCategoryId,
} from './piiRules';
import { SAMPLE_UK_SME_PROMPT } from '../data/samples';

describe('piiRules - UK PII & Token Sanitiser', () => {
  it('redacts UK National Insurance numbers with stable deduplication and rejects disallowed prefixes', () => {
    const input =
      'Employee NINO: JX 48 21 90 B (compact JX482190B) and second: AB-12-34-56-C. Invalid prefixes: BG 12 34 56 A, TN 12 34 56 B, ZZ 99 99 99 D.';
    const result = sanitiseUkPii(input);

    expect(result.sanitisedText).toContain('[UK_NINO_1] (compact [UK_NINO_1])');
    expect(result.sanitisedText).toContain('[UK_NINO_2]');
    expect(result.sanitisedText).toContain('BG 12 34 56 A');
    expect(result.sanitisedText).toContain('TN 12 34 56 B');
    expect(result.sanitisedText).toContain('ZZ 99 99 99 D');

    const ninoCat = result.categories.find((c) => c.id === 'uk_nino');
    expect(ninoCat?.count).toBe(3);
    expect(ninoCat?.uniqueCount).toBe(2);
  });

  it('redacts UK postcodes regardless of spacing or case, including Bridgend CF31 1AA and CF311AA', () => {
    const input =
      'Sites: CF31 1AA, CF311AA, CF10 1EP, cf101ep, SW1A 1AA, M1 4BT, GIR 0AA, GIR0AA.';
    const result = sanitiseUkPii(input);

    expect(result.sanitisedText).toBe(
      'Sites: [UK_POSTCODE_1], [UK_POSTCODE_1], [UK_POSTCODE_2], [UK_POSTCODE_2], [UK_POSTCODE_3], [UK_POSTCODE_4], [UK_POSTCODE_5], [UK_POSTCODE_5].'
    );
    const postcodeCat = result.categories.find((c) => c.id === 'uk_postcode');
    expect(postcodeCat?.count).toBe(8);
    expect(postcodeCat?.uniqueCount).toBe(5);
  });

  it('redacts UK sort codes with dashes or spaces (20-00-00 and 20 00 00) and 8-digit bank account numbers without corrupting ordinary dates or invoice IDs', () => {
    const input =
      'Date: 2026-04-15 and 15-04-26 and 01-12-25 and 15 04 26. Ref: 20261220. Invoice INV-20-00-00. BACS 20-00-00 and spaced 20 00 00 / 87654321 and Sort code: 40 12 34, Account number: 12345678.';
    const result = sanitiseUkPii(input);

    expect(result.sanitisedText).toContain(
      'Date: 2026-04-15 and 15-04-26 and 01-12-25 and 15 04 26.'
    );
    expect(result.sanitisedText).toContain('Ref: 20261220.');
    expect(result.sanitisedText).toContain('Invoice INV-20-00-00.');
    expect(result.sanitisedText).toContain(
      'BACS [UK_SORT_CODE_1] and spaced [UK_SORT_CODE_1] / [UK_BANK_ACCOUNT_1]'
    );
    expect(result.sanitisedText).toContain(
      'Sort code: [UK_SORT_CODE_2], Account number: [UK_BANK_ACCOUNT_2].'
    );

    const bankCat = result.categories.find((c) => c.id === 'uk_bank_details');
    expect(bankCat?.count).toBe(5);
    expect(bankCat?.uniqueCount).toBe(4);
  });

  it('redacts UK landlines (e.g. 01656 123456), +44 and 07 mobiles, and preserves outer prose parentheses', () => {
    const input =
      'Call +44 7700 900123, +447700900123, or 07700900123; Bridgend 01656 123456 and (01656) 123456 and +44 (0) 1656 123456; office (01656 123456); Cardiff 029 2018 0456; Manchester (0161) 496 0123; Brampton 016977 2345; or +44 (0) 20 7946 0123.';
    const result = sanitiseUkPii(input);

    expect(result.sanitisedText).toBe(
      'Call [UK_PHONE_1], [UK_PHONE_1], or [UK_PHONE_1]; Bridgend [UK_PHONE_2] and [UK_PHONE_2] and [UK_PHONE_2]; office ([UK_PHONE_2]); Cardiff [UK_PHONE_3]; Manchester [UK_PHONE_4]; Brampton [UK_PHONE_5]; or [UK_PHONE_6].'
    );
    const phoneCat = result.categories.find((c) => c.id === 'uk_phone');
    expect(phoneCat?.count).toBe(11);
    expect(phoneCat?.uniqueCount).toBe(6);
  });

  it('redacts email addresses case-insensitively with stable tokens', () => {
    const input =
      'Email Alex.Morgan@cymruwidgets.example and cc payroll@cymruwidgets.example and alex.morgan@cymruwidgets.example.';
    const result = sanitiseUkPii(input);

    expect(result.sanitisedText).toBe(
      'Email [EMAIL_1] and cc [EMAIL_2] and [EMAIL_1].'
    );
  });

  it('redacts valid IPv4 addresses while ignoring invalid octets or 5-part version strings', () => {
    const input =
      'Allow 198.51.100.42 and 10.24.8.15, ignore 999.10.10.1 and 1.2.3.4.5.';
    const result = sanitiseUkPii(input);

    expect(result.sanitisedText).toBe(
      'Allow [IPV4_1] and [IPV4_2], ignore 999.10.10.1 and 1.2.3.4.5.'
    );
  });

  it('redacts IPv4 addresses immediately followed by a trailing full stop while keeping the sentence full stop intact', () => {
    const input = 'Call 105.202.159.220.';
    const result = sanitiseUkPii(input);

    expect(result.sanitisedText).toBe('Call [IPV4_1].');
    expect(result.tokenMap).toEqual({
      '[IPV4_1]': '105.202.159.220',
    });
    expect(result.totalRedactions).toBe(1);

    const midSentence = sanitiseUkPii(
      'Host 10.24.8.15. Next hop 198.51.100.42. Ignore 1.2.3.4.5.'
    );
    expect(midSentence.sanitisedText).toBe(
      'Host [IPV4_1]. Next hop [IPV4_2]. Ignore 1.2.3.4.5.'
    );
  });

  it('redacts Azure / Entra GUIDs cleanly without triggering bank or phone patterns', () => {
    const input =
      'Tenant a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d matches A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D.';
    const result = sanitiseUkPii(input);

    expect(result.sanitisedText).toBe(
      'Tenant [AZURE_GUID_1] matches [AZURE_GUID_1].'
    );
    expect(result.totalRedactions).toBe(2);
    expect(result.uniqueValuesRedacted).toBe(1);
  });

  it('redacts OpenAI sk-, GitHub ghp_, AWS AKIA, and JWT tokens', () => {
    const jwt =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
    const input = [
      'OpenAI: sk-proj-9a8b7c6d5e4f3a2b1c0d9e8f',
      'GitHub: ghp_1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P',
      'AWS: AKIAIOSFODNN7EXAMPLE',
      `JWT: ${jwt}`,
    ].join('\n');

    const result = sanitiseUkPii(input);
    expect(result.sanitisedText).toBe(
      [
        'OpenAI: [API_TOKEN_1]',
        'GitHub: [API_TOKEN_2]',
        'AWS: [API_TOKEN_3]',
        'JWT: [API_TOKEN_4]',
      ].join('\n')
    );

    const tokenCat = result.categories.find((c) => c.id === 'api_token');
    expect(tokenCat?.count).toBe(4);
  });

  it('sanitises every category in the fictional UK SME sample prompt with zero raw leakage', () => {
    const result = sanitiseUkPii(SAMPLE_UK_SME_PROMPT);

    for (const cat of result.categories) {
      expect(cat.count).toBeGreaterThan(0);
    }

    // Verify no raw sensitive values remain in the sanitised output
    const forbiddenSubstrings = [
      'alex.morgan@cymruwidgets.example',
      'payroll@cymruwidgets.example',
      'JX 48 21 90 B',
      'JX482190B',
      'CF10 1EP',
      'M1 4BT',
      '7700 900123',
      '029 2018 0456',
      '20-45-67',
      '87654321',
      '40-12-34',
      '12345678',
      'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d',
      '198.51.100.42',
      '10.24.8.15',
      'sk-proj-',
      'ghp_',
      'AKIAIOSFODNN7EXAMPLE',
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
    ];

    for (const secret of forbiddenSubstrings) {
      expect(result.sanitisedText).not.toContain(secret);
    }
    expect(result.sanitisedText).not.toContain('\u2014');
  });

  it('avoids false positives on ordinary dates, invoice IDs, invalid single-letter postcodes, and software version numbers', () => {
    const input = [
      'Dates: 2026-12-20, 15-04-26, 01-12-25, 15/04/2026, Date: 20-12-26, 15 04 26.',
      'Bank transfer dated 20261220 for Invoice #01656123456 and Invoice 12345678.',
      'IDs: INV-20-00-00, PO-12-34-56, INV-CF311AA, INV-B12AA, A1 2AB, P10 2AA, T1 2AB.',
      'Versions: v1.2.3.4, version 2.4.1.0, OpenSSL 3.0.12.1, build 1.0.0.12, 0.14.2.1, 1.2.3.4-rc1, 0123.456.789.',
    ].join('\n');

    const result = sanitiseUkPii(input);
    expect(result.totalRedactions).toBe(0);
    expect(result.sanitisedText).toBe(input);
  });

  it('respects individual category toggles via enabledCategories', () => {
    const input =
      'Contact alex.morgan@cymruwidgets.example on 01656 123456 at CF31 1AA (NINO JX 48 21 90 B, sort code 20 00 00).';

    const onlyEmailAndPostcode = sanitiseUkPii(input, {
      enabledCategories: new Set<PiiCategoryId>(['email', 'uk_postcode']),
    });
    expect(onlyEmailAndPostcode.sanitisedText).toBe(
      'Contact [EMAIL_1] on 01656 123456 at [UK_POSTCODE_1] (NINO JX 48 21 90 B, sort code 20 00 00).'
    );
    expect(onlyEmailAndPostcode.totalRedactions).toBe(2);

    const bankWithoutNino = sanitiseUkPii(input, {
      enabledCategories: ['uk_bank_details'],
    });
    expect(bankWithoutNino.sanitisedText).toBe(
      'Contact alex.morgan@cymruwidgets.example on 01656 123456 at CF31 1AA (NINO JX 48 21 90 B, sort code [UK_SORT_CODE_1]).'
    );
    expect(bankWithoutNino.totalRedactions).toBe(1);

    const noneEnabled = sanitiseUkPii(input, { enabledCategories: [] });
    expect(noneEnabled.sanitisedText).toBe(input);
    expect(noneEnabled.totalRedactions).toBe(0);
    expect(Object.keys(noneEnabled.tokenMap)).toHaveLength(0);
  });

  it('restores tokens locally from the in-memory tokenMap without double substitution and reports unmatched tokens', () => {
    const original =
      'Please email alex.morgan@cymruwidgets.example regarding NINO JX 48 21 90 B and postcode CF31 1AA.';
    const sanitised = sanitiseUkPii(original);

    expect(sanitised.tokenMap).toEqual({
      '[EMAIL_1]': 'alex.morgan@cymruwidgets.example',
      '[UK_NINO_1]': 'JX 48 21 90 B',
      '[UK_POSTCODE_1]': 'CF31 1AA',
    });

    const aiReply =
      'Confirmed for [EMAIL_1]. Update [UK_NINO_1] and post letter to [UK_POSTCODE_1]. Copy [EMAIL_1]. Unknown ref: [EMAIL_9].';
    const restored = restorePiiTokens(aiReply, sanitised.tokenMap);

    expect(restored.restoredText).toBe(
      'Confirmed for alex.morgan@cymruwidgets.example. Update JX 48 21 90 B and post letter to CF31 1AA. Copy alex.morgan@cymruwidgets.example. Unknown ref: [EMAIL_9].'
    );
    expect(restored.restoredCount).toBe(4);
    expect(restored.unmatchedTokens).toEqual(['[EMAIL_9]']);

    // Single-pass safety: if a mapped value itself contains another token string, do not re-expand it
    const nonRecursive = restorePiiTokens(
      '[EMAIL_1] and [EMAIL_2]',
      new Map<string, string>([
        ['[EMAIL_1]', 'literal-[EMAIL_2]'],
        ['[EMAIL_2]', 'second@example.test'],
      ])
    );
    expect(nonRecursive.restoredText).toBe(
      'literal-[EMAIL_2] and second@example.test'
    );
    expect(nonRecursive.restoredCount).toBe(2);

    // Empty input
    expect(restorePiiTokens('', sanitised.tokenMap)).toEqual({
      restoredText: '',
      restoredCount: 0,
      unmatchedTokens: [],
    });
  });

  it('never generates placeholder tokens that collide with literal placeholder-like strings already in the input', () => {
    const original =
      'Template uses [EMAIL_1] as a literal. Real contact: alex.morgan@cymruwidgets.example. Backup [EMAIL_2] stays literal.';
    const sanitised = sanitiseUkPii(original);

    expect(sanitised.sanitisedText).toBe(
      'Template uses [EMAIL_1] as a literal. Real contact: [EMAIL_3]. Backup [EMAIL_2] stays literal.'
    );
    expect(sanitised.tokenMap).toEqual({
      '[EMAIL_3]': 'alex.morgan@cymruwidgets.example',
    });
    expect(sanitised.tokenMap['[EMAIL_1]']).toBeUndefined();
    expect(sanitised.tokenMap['[EMAIL_2]']).toBeUndefined();

    const restoredSanitised = restorePiiTokens(
      sanitised.sanitisedText,
      sanitised.tokenMap
    );
    expect(restoredSanitised.restoredText).toBe(original);
    expect(restoredSanitised.restoredCount).toBe(1);

    const aiReply =
      'Keep literal [EMAIL_1] and [EMAIL_2]. Reply to [EMAIL_3] please.';
    const restoredReply = restorePiiTokens(aiReply, sanitised.tokenMap);
    expect(restoredReply.restoredText).toBe(
      'Keep literal [EMAIL_1] and [EMAIL_2]. Reply to alex.morgan@cymruwidgets.example please.'
    );
    expect(restoredReply.restoredCount).toBe(1);
    expect(restoredReply.unmatchedTokens).toEqual(['[EMAIL_1]', '[EMAIL_2]']);
  });

  it('handles empty input gracefully', () => {
    const result = sanitiseUkPii('');
    expect(result.sanitisedText).toBe('');
    expect(result.totalRedactions).toBe(0);
    expect(result.uniqueValuesRedacted).toBe(0);
    expect(result.categories).toHaveLength(8);
    expect(result.tokenMap).toEqual({});
  });
});
