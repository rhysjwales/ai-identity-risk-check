export const SAMPLE_ENTRA_TENANT_EXPORT = JSON.stringify(
  {
    tenantNote: 'Fictional UK SME sample tenant export (Cymru Cloud Widgets Ltd)',
    servicePrincipals: [
      {
        id: '11111111-aaaa-4111-8111-111111111111',
        appId: '22222222-bbbb-4222-8222-222222222222',
        displayName: 'QuickInvoice Sync Connector',
        servicePrincipalType: 'Application',
        verifiedPublisher: null,
        passwordCredentials: [
          {
            keyId: 'aa000001-0000-4000-8000-000000000001',
            displayName: 'Legacy Production Secret',
            startDateTime: '2025-01-15T09:00:00Z',
            endDateTime: '2029-01-15T09:00:00Z',
          },
          {
            keyId: 'aa000002-0000-4000-8000-000000000002',
            displayName: 'Old Migration Secret',
            startDateTime: '2022-03-01T09:00:00Z',
            endDateTime: '2023-03-01T09:00:00Z',
          },
        ],
      },
      {
        id: '33333333-cccc-4333-8333-333333333333',
        appId: '44444444-dddd-4444-8444-444444444444',
        displayName: 'ShadowAI Inbox Copilot',
        servicePrincipalType: 'Application',
        verifiedPublisher: {
          displayName: null,
          verifiedPublisherId: null,
        },
        passwordCredentials: [],
      },
      {
        id: '55555555-eeee-4555-8555-555555555555',
        appId: '66666666-ffff-4666-8666-666666666666',
        displayName: 'Severn HR Provisioning Bot',
        servicePrincipalType: 'Application',
        verifiedPublisher: {
          displayName: 'Severn Software Solutions Ltd',
          verifiedPublisherId: '9876543',
        },
        passwordCredentials: [
          {
            keyId: 'bb000001-0000-4000-8000-000000000001',
            displayName: 'Short-Lived Rotated Secret',
            startDateTime: '2026-10-01T09:00:00Z',
            endDateTime: '2027-03-30T09:00:00Z',
          },
        ],
      },
      {
        id: '77777777-1111-4777-8777-777777777777',
        appId: '88888888-2222-4888-8888-888888888888',
        displayName: 'Cymru Intranet Directory Reader',
        servicePrincipalType: 'Application',
        verifiedPublisher: {
          displayName: 'Cymru Cloud Widgets Ltd',
          verifiedPublisherId: '1234567',
        },
        passwordCredentials: [],
      },
    ],
    oauth2PermissionGrants: [
      {
        id: 'grant-001',
        clientId: '33333333-cccc-4333-8333-333333333333',
        consentType: 'AllPrincipals',
        principalId: null,
        resourceDisplayName: 'Microsoft Graph',
        scope: 'Mail.ReadWrite Files.ReadWrite.All offline_access User.Read',
      },
      {
        id: 'grant-002',
        clientId: '11111111-aaaa-4111-8111-111111111111',
        consentType: 'Principal',
        principalId: '99999999-3333-4999-8999-999999999999',
        resourceDisplayName: 'Microsoft Graph',
        scope: 'Mail.Read offline_access',
      },
      {
        id: 'grant-003',
        clientId: '77777777-1111-4777-8777-777777777777',
        consentType: 'AllPrincipals',
        principalId: null,
        resourceDisplayName: 'Microsoft Graph',
        scope: 'openid profile User.Read',
      },
    ],
    appRoleAssignments: [
      {
        id: 'role-001',
        principalId: '55555555-eeee-4555-8555-555555555555',
        principalDisplayName: 'Severn HR Provisioning Bot',
        resourceDisplayName: 'Microsoft Graph',
        appRoleId: '9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8',
      },
      {
        id: 'role-002',
        principalId: '11111111-aaaa-4111-8111-111111111111',
        principalDisplayName: 'QuickInvoice Sync Connector',
        resourceDisplayName: 'Microsoft Graph',
        appRoleId: '19dbc75e-c2e2-444c-a770-ec69d8559fc7',
      },
      {
        id: 'role-003',
        principalId: '55555555-eeee-4555-8555-555555555555',
        principalDisplayName: 'Severn HR Provisioning Bot',
        resourceDisplayName: 'Microsoft Graph',
        appRoleId: '741f803b-c850-494e-b5df-cde7c675a1ca',
      },
    ],
  },
  null,
  2
);

export const SAMPLE_UK_SME_PROMPT = `Hi AI assistant, please draft a short incident summary and payroll reconciliation note for our fictional UK SME, Cymru Cloud Widgets Ltd.

1. Employee onboarding ticket:
   - Contact email: alex.morgan@cymruwidgets.example (cc: payroll@cymruwidgets.example)
   - Follow-up email to alex.morgan@cymruwidgets.example once verified
   - UK National Insurance number: JX 48 21 90 B (also entered as JX482190B in HR export)
   - Office postcode: CF10 1EP (warehouse depot postcode: M1 4BT)
   - Mobile: +44 7700 900123 | Cardiff desk: 029 2018 0456

2. Supplier BACS remittance verification:
   - Sort code: 20-45-67
   - Account number: 87654321
   - Secondary remittance reference: 40-12-34 / 12345678

3. Microsoft Entra & Cloud diagnostics:
   - Tenant ID: a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d
   - Service Principal Object ID: 11111111-aaaa-4111-8111-111111111111
   - Source firewall IP: 198.51.100.42 -> internal jump host 10.24.8.15
   - Leaked OpenAI key found in test script: sk-proj-9a8b7c6d5e4f3a2b1c0d9e8f7a6b
   - Legacy GitHub PAT: ghp_1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R
   - AWS IAM key from CI log: AKIAIOSFODNN7EXAMPLE
   - Bearer token fragment: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkZha2UgVXNlciJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c

Please summarise the next three remediation actions in plain British English without including any sensitive identifiers.`;
