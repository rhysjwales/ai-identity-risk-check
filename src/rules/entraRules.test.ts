import { describe, expect, it } from 'vitest';
import {
  analyseEntraExport,
  generateEntraMarkdownReport,
  MICROSOFT_GRAPH_APP_ROLE_IDS,
  parseCsvRecords,
} from './entraRules';
import { SAMPLE_ENTRA_TENANT_EXPORT } from '../data/samples';

const FIXED_DATE = new Date('2026-12-20T12:00:00Z');

describe('entraRules - Dangerous Graph Scopes & App Role Assignments', () => {
  it('flags all four Critical directory privilege escalation scopes in oauth2PermissionGrants', () => {
    const payload = JSON.stringify({
      value: [
        {
          id: 'g1',
          clientId: 'sp-1',
          appDisplayName: 'Privilege App',
          consentType: 'Principal',
          scope:
            'RoleManagement.ReadWrite.Directory Directory.ReadWrite.All AppRoleAssignment.ReadWrite.All Application.ReadWrite.All',
        },
      ],
    });

    const result = analyseEntraExport(payload, { referenceDate: FIXED_DATE });
    expect(result.error).toBeUndefined();
    expect(result.summary.countsBySeverity.Critical).toBe(4);
    expect(result.findings.map((f) => f.title)).toEqual(
      expect.arrayContaining([
        'Dangerous Graph scope granted: RoleManagement.ReadWrite.Directory',
        'Dangerous Graph scope granted: Directory.ReadWrite.All',
        'Dangerous Graph scope granted: AppRoleAssignment.ReadWrite.All',
        'Dangerous Graph scope granted: Application.ReadWrite.All',
      ])
    );
  });

  it('flags Mail.ReadWrite, Mail.Read, Files.ReadWrite.All, and User.ReadWrite.All as High', () => {
    const payload = JSON.stringify([
      {
        id: 'g2',
        clientId: 'sp-2',
        appDisplayName: 'Data Connector',
        consentType: 'Principal',
        scope: 'Mail.ReadWrite Mail.Read Files.ReadWrite.All User.ReadWrite.All',
      },
    ]);

    const result = analyseEntraExport(payload, { referenceDate: FIXED_DATE });
    expect(result.summary.countsBySeverity.High).toBe(4);
    expect(result.summary.countsBySeverity.Critical).toBe(0);
  });

  it('maps well-known Microsoft Graph appRoleId GUIDs in appRoleAssignments', () => {
    const assignments = Object.entries(MICROSOFT_GRAPH_APP_ROLE_IDS).map(
      ([guid], index) => ({
        id: `assign-${index}`,
        principalId: `sp-${index}`,
        principalDisplayName: `Bot ${index}`,
        appRoleId: guid,
      })
    );

    const result = analyseEntraExport(
      JSON.stringify({ appRoleAssignments: assignments }),
      { referenceDate: FIXED_DATE }
    );

    expect(result.summary.appRoleAssignmentsCount).toBe(8);
    expect(result.summary.countsBySeverity.Critical).toBe(4);
    expect(result.summary.countsBySeverity.High).toBe(4);
  });
});

describe('entraRules - offline_access and AllPrincipals rules', () => {
  it('flags offline_access when paired with sensitive scopes, but not with benign User.Read', () => {
    const payload = JSON.stringify({
      oauth2PermissionGrants: [
        {
          id: 'g-risky',
          clientId: 'sp-risky',
          appDisplayName: 'Risky Sync',
          consentType: 'Principal',
          scope: 'Mail.Read offline_access',
        },
        {
          id: 'g-benign',
          clientId: 'sp-benign',
          appDisplayName: 'Benign Portal',
          consentType: 'Principal',
          scope: 'openid profile User.Read offline_access',
        },
      ],
    });

    const result = analyseEntraExport(payload, { referenceDate: FIXED_DATE });
    const offlineFindings = result.findings.filter(
      (f) => f.ruleId === 'ENTRA-OFFLINE-ACCESS-SENSITIVE'
    );
    expect(offlineFindings).toHaveLength(1);
    expect(offlineFindings[0].appName).toBe('Risky Sync');
    expect(offlineFindings[0].severity).toBe('High');
  });

  it('flags AllPrincipals consent as High with sensitive scopes and Medium with baseline scopes', () => {
    const payload = JSON.stringify({
      oauth2PermissionGrants: [
        {
          id: 'g-all-high',
          clientId: 'sp-a',
          appDisplayName: 'Tenant Mail App',
          consentType: 'AllPrincipals',
          scope: 'Mail.Read User.Read',
        },
        {
          id: 'g-all-med',
          clientId: 'sp-b',
          appDisplayName: 'Tenant Profile App',
          consentType: 'AllPrincipals',
          scope: 'openid profile User.Read',
        },
      ],
    });

    const result = analyseEntraExport(payload, { referenceDate: FIXED_DATE });
    const allPrincipalFindings = result.findings.filter(
      (f) => f.ruleId === 'ENTRA-ALL-PRINCIPALS-CONSENT'
    );
    expect(allPrincipalFindings).toHaveLength(2);
    expect(
      allPrincipalFindings.find((f) => f.appName === 'Tenant Mail App')
        ?.severity
    ).toBe('High');
    expect(
      allPrincipalFindings.find((f) => f.appName === 'Tenant Profile App')
        ?.severity
    ).toBe('Medium');
  });
});

describe('entraRules - Unverified Publishers and Client Secrets', () => {
  it('flags missing or null verifiedPublisher as Medium and skips verified apps and ManagedIdentity', () => {
    const payload = JSON.stringify({
      servicePrincipals: [
        {
          id: 'sp-1',
          appId: 'app-1',
          displayName: 'Unverified Null App',
          servicePrincipalType: 'Application',
          verifiedPublisher: null,
        },
        {
          id: 'sp-2',
          appId: 'app-2',
          displayName: 'Unverified Empty Object App',
          servicePrincipalType: 'Application',
          verifiedPublisher: { displayName: null, verifiedPublisherId: null },
        },
        {
          id: 'sp-3',
          appId: 'app-3',
          displayName: 'Verified Vendor App',
          servicePrincipalType: 'Application',
          verifiedPublisher: {
            displayName: 'Trusted Vendor Ltd',
            verifiedPublisherId: '5551234',
          },
        },
        {
          id: 'sp-4',
          appId: 'app-4',
          displayName: 'Azure Function MI',
          servicePrincipalType: 'ManagedIdentity',
          verifiedPublisher: null,
        },
      ],
    });

    const result = analyseEntraExport(payload, { referenceDate: FIXED_DATE });
    const unverified = result.findings.filter(
      (f) => f.ruleId === 'ENTRA-UNVERIFIED-PUBLISHER'
    );
    expect(unverified).toHaveLength(2);
    expect(unverified.every((f) => f.severity === 'Medium')).toBe(true);
    expect(unverified.map((f) => f.appName)).toEqual([
      'Unverified Empty Object App',
      'Unverified Null App',
    ]);
  });

  it('flags expired secrets as Low, >365-day active secrets as High, and ignores compliant <=365-day secrets', () => {
    const payload = JSON.stringify({
      servicePrincipals: [
        {
          id: 'sp-secrets',
          appId: 'app-secrets',
          displayName: 'Secret Hygiene App',
          verifiedPublisher: {
            displayName: 'Cymru Cloud Widgets Ltd',
            verifiedPublisherId: '123456',
          },
          passwordCredentials: [
            {
              keyId: 'k-expired',
              displayName: 'Expired Key',
              startDateTime: '2024-01-01T00:00:00Z',
              endDateTime: '2025-01-01T00:00:00Z',
            },
            {
              keyId: 'k-long',
              displayName: 'Two Year Key',
              startDateTime: '2026-01-01T00:00:00Z',
              endDateTime: '2028-01-02T00:00:00Z',
            },
            {
              keyId: 'k-good',
              displayName: 'Rotated 180d Key',
              startDateTime: '2026-10-01T00:00:00Z',
              endDateTime: '2027-03-30T00:00:00Z',
            },
          ],
        },
      ],
    });

    const result = analyseEntraExport(payload, { referenceDate: FIXED_DATE });
    expect(result.summary.totalFindings).toBe(2);
    expect(result.findings[0].ruleId).toBe('ENTRA-LONG-LIVED-SECRET');
    expect(result.findings[0].severity).toBe('High');
    expect(result.findings[1].ruleId).toBe('ENTRA-EXPIRED-SECRET');
    expect(result.findings[1].severity).toBe('Low');
  });
});

describe('entraRules - CSV parsing, error handling, sample data, and Markdown report', () => {
  it('parses RFC 4180 CSV with quoted commas and evaluates Entra rules', () => {
    const csv = [
      'displayName,consentType,scope,verifiedPublisher,secretStartDateTime,secretEndDateTime',
      '"Acme, Ltd. Mail Tool",AllPrincipals,"Mail.ReadWrite offline_access",null,2026-01-01T00:00:00Z,2028-06-01T00:00:00Z',
    ].join('\r\n');

    const rows = parseCsvRecords(csv);
    expect(rows).toHaveLength(1);
    expect(rows[0].displayName).toBe('Acme, Ltd. Mail Tool');

    const result = analyseEntraExport(csv, { referenceDate: FIXED_DATE });
    expect(result.format).toBe('csv');
    expect(result.error).toBeUndefined();
    expect(result.findings.some((f) => f.ruleId === 'ENTRA-UNVERIFIED-PUBLISHER')).toBe(true);
    expect(result.findings.some((f) => f.ruleId === 'ENTRA-LONG-LIVED-SECRET')).toBe(true);
    expect(result.findings.some((f) => f.ruleId === 'ENTRA-OFFLINE-ACCESS-SENSITIVE')).toBe(true);
    expect(result.findings.some((f) => f.ruleId === 'ENTRA-ALL-PRINCIPALS-CONSENT')).toBe(true);
    expect(result.findings.some((f) => f.ruleId === 'ENTRA-SCOPE-MAIL_READWRITE')).toBe(true);
  });

  it('returns clear errors on empty or invalid JSON input', () => {
    expect(analyseEntraExport('').error).toBeDefined();
    expect(analyseEntraExport('{ invalid json').error).toContain('Unable to parse JSON');
    expect(analyseEntraExport('[{"unrelated": 123}]').error).toContain('No recognised');
  });

  it('analyses the fictional sample tenant export deterministically across all severities and generates clean Markdown', () => {
    const result = analyseEntraExport(SAMPLE_ENTRA_TENANT_EXPORT, {
      referenceDate: FIXED_DATE,
    });

    expect(result.error).toBeUndefined();
    expect(result.summary.countsBySeverity.Critical).toBeGreaterThan(0);
    expect(result.summary.countsBySeverity.High).toBeGreaterThan(0);
    expect(result.summary.countsBySeverity.Medium).toBeGreaterThan(0);
    expect(result.summary.countsBySeverity.Low).toBeGreaterThan(0);

    // Ensure findings are deterministically sorted from Critical down to Low
    const order = ['Critical', 'High', 'Medium', 'Low'];
    for (let i = 1; i < result.findings.length; i += 1) {
      expect(order.indexOf(result.findings[i].severity)).toBeGreaterThanOrEqual(
        order.indexOf(result.findings[i - 1].severity)
      );
    }

    const report = generateEntraMarkdownReport(result, FIXED_DATE);
    expect(report).toContain('# Microsoft Entra & OAuth Consent Risk Report');
    expect(report).toContain('2026-12-20');
    expect(report).toContain('Recommended Remediation');
    expect(report).not.toContain('\u2014');
  });
});
