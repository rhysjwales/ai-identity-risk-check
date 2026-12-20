import { describe, expect, it } from 'vitest';
import { sanitiseUkPii } from './piiRules';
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

  it('redacts UK postcodes regardless of spacing or case', () => {
    const input = 'Sites: CF10 1EP, cf101ep, SW1A 1AA, M1 4BT, GIR 0AA.';
    const result = sanitiseUkPii(input);

    expect(result.sanitisedText).toBe(
      'Sites: [UK_POSTCODE_1], [UK_POSTCODE_1], [UK_POSTCODE_2], [UK_POSTCODE_3], [UK_POSTCODE_4].'
    );
    const postcodeCat = result.categories.find((c) => c.id === 'uk_postcode');
    expect(postcodeCat?.count).toBe(5);
    expect(postcodeCat?.uniqueCount).toBe(4);
  });

  it('redacts UK sort codes and 8-digit bank account numbers without corrupting ISO dates or unrelated 8-digit numbers', () => {
    const input =
      'Date: 2026-04-15. Ref: 20261220. BACS sort code 20-45-67 / 87654321 and Sort code: 40 12 34, Account number: 12345678.';
    const result = sanitiseUkPii(input);

    expect(result.sanitisedText).toContain('Date: 2026-04-15.');
    expect(result.sanitisedText).toContain('Ref: 20261220.');
    expect(result.sanitisedText).toContain(
      '[UK_SORT_CODE_1] / [UK_BANK_ACCOUNT_1]'
    );
    expect(result.sanitisedText).toContain(
      'Sort code: [UK_SORT_CODE_2], Account number: [UK_BANK_ACCOUNT_2].'
    );

    const bankCat = result.categories.find((c) => c.id === 'uk_bank_details');
    expect(bankCat?.count).toBe(4);
    expect(bankCat?.uniqueCount).toBe(4);
  });

  it('redacts UK mobile and landline phone numbers and normalises +44 equivalents', () => {
    const input =
      'Call +44 7700 900123 or 07700900123, Cardiff 029 2018 0456, Manchester (0161) 496 0123, or +44 (0) 20 7946 0123.';
    const result = sanitiseUkPii(input);

    expect(result.sanitisedText).toBe(
      'Call [UK_PHONE_1] or [UK_PHONE_1], Cardiff [UK_PHONE_2], Manchester [UK_PHONE_3], or [UK_PHONE_4].'
    );
    const phoneCat = result.categories.find((c) => c.id === 'uk_phone');
    expect(phoneCat?.count).toBe(5);
    expect(phoneCat?.uniqueCount).toBe(4);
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

  it('handles empty input gracefully', () => {
    const result = sanitiseUkPii('');
    expect(result.sanitisedText).toBe('');
    expect(result.totalRedactions).toBe(0);
    expect(result.uniqueValuesRedacted).toBe(0);
    expect(result.categories).toHaveLength(8);
  });
});
