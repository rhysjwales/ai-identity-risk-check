export type RiskSeverity = 'Critical' | 'High' | 'Medium' | 'Low';

export type EntraRecordType =
  | 'servicePrincipal'
  | 'oauth2PermissionGrant'
  | 'appRoleAssignment';

export interface EntraFinding {
  id: string;
  ruleId: string;
  severity: RiskSeverity;
  title: string;
  appName: string;
  appId?: string;
  recordType: EntraRecordType;
  evidence: string;
  explanation: string;
  remediation: string;
}

export interface EntraAnalysisSummary {
  totalRecords: number;
  servicePrincipalsCount: number;
  oauth2PermissionGrantsCount: number;
  appRoleAssignmentsCount: number;
  countsBySeverity: Record<RiskSeverity, number>;
  totalFindings: number;
}

export interface EntraAnalysisResult {
  format: 'json' | 'csv';
  findings: EntraFinding[];
  summary: EntraAnalysisSummary;
  warnings: string[];
  error?: string;
}

export interface PasswordCredential {
  keyId?: string;
  displayName?: string | null;
  hint?: string | null;
  startDateTime?: string | null;
  endDateTime?: string | null;
}

export interface VerifiedPublisher {
  displayName?: string | null;
  verifiedPublisherId?: string | null;
  addedDateTime?: string | null;
}

export interface ServicePrincipalRecord {
  id?: string;
  appId?: string;
  displayName?: string;
  servicePrincipalType?: string;
  appOwnerOrganizationId?: string | null;
  publisherName?: string | null;
  verifiedPublisher?: VerifiedPublisher | string | null;
  passwordCredentials?: PasswordCredential[] | string | null;
  accountEnabled?: boolean;
}

export interface OAuth2PermissionGrantRecord {
  id?: string;
  clientId?: string;
  appId?: string;
  appDisplayName?: string;
  displayName?: string;
  consentType?: string;
  principalId?: string | null;
  resourceId?: string;
  resourceDisplayName?: string;
  scope?: string;
  scopes?: string | string[];
}

export interface AppRoleAssignmentRecord {
  id?: string;
  principalId?: string;
  principalDisplayName?: string;
  appDisplayName?: string;
  displayName?: string;
  appId?: string;
  resourceId?: string;
  resourceDisplayName?: string;
  appRoleId?: string;
  appRoleName?: string;
  permission?: string;
  scope?: string;
}

interface DangerousScopeRule {
  canonicalName: string;
  severity: RiskSeverity;
  explanation: string;
  remediation: string;
}

const SEVERITY_ORDER: Record<RiskSeverity, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
};

export const MICROSOFT_GRAPH_APP_ROLE_IDS: Record<string, string> = {
  '9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8': 'RoleManagement.ReadWrite.Directory',
  '19dbc75e-c2e2-444c-a770-ec69d8559fc7': 'Directory.ReadWrite.All',
  '06b708a9-e830-4db3-a914-8e69da51d44f': 'AppRoleAssignment.ReadWrite.All',
  '1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9': 'Application.ReadWrite.All',
  'e2a3a72e-5f79-4c64-b1b1-878b674786c9': 'Mail.ReadWrite',
  '810c84a8-4a9e-49e6-bf7d-12d183f40d01': 'Mail.Read',
  '75359482-378d-4052-8f01-80520e7db3cd': 'Files.ReadWrite.All',
  '741f803b-c850-494e-b5df-cde7c675a1ca': 'User.ReadWrite.All',
};

const DANGEROUS_SCOPES: Record<string, DangerousScopeRule> = {
  'rolemanagement.readwrite.directory': {
    canonicalName: 'RoleManagement.ReadWrite.Directory',
    severity: 'Critical',
    explanation:
      'Allows the application to read and modify Microsoft Entra directory role assignments, including promoting an account or service principal to Global Administrator.',
    remediation:
      'Revoke this permission immediately unless it belongs to a tightly controlled identity governance platform. Replace with least-privilege read-only scopes or Privileged Identity Management (PIM) workflows.',
  },
  'directory.readwrite.all': {
    canonicalName: 'Directory.ReadWrite.All',
    severity: 'Critical',
    explanation:
      'Grants broad read and write control over users, groups, devices, and directory configuration across the tenant, enabling privilege escalation and persistence.',
    remediation:
      'Remove Directory.ReadWrite.All and scope the integration down to minimal, task-specific permissions. Review Entra audit logs for recent directory changes made by this principal.',
  },
  'approleassignment.readwrite.all': {
    canonicalName: 'AppRoleAssignment.ReadWrite.All',
    severity: 'Critical',
    explanation:
      'Allows the application to grant itself or any other service principal arbitrary Microsoft Graph application permissions, creating a direct path to full tenant compromise.',
    remediation:
      'Revoke AppRoleAssignment.ReadWrite.All immediately and audit all application permissions assigned to or modified by this service principal.',
  },
  'application.readwrite.all': {
    canonicalName: 'Application.ReadWrite.All',
    severity: 'Critical',
    explanation:
      'Permits adding new client secrets or certificates to any application registration in the tenant, allowing impersonation of high-privilege enterprise applications.',
    remediation:
      'Replace with Application.ReadWrite.OwnedBy where possible, or remove the permission entirely. Inspect credentials on privileged apps for unauthorised additions.',
  },
  'mail.readwrite': {
    canonicalName: 'Mail.ReadWrite',
    severity: 'High',
    explanation:
      'Enables reading, creating, modifying, and deleting messages across mailboxes, creating risks of data exfiltration, inbox rule tampering, and business email compromise.',
    remediation:
      'Validate the business justification. For application permissions, restrict access using Exchange Online Application Access Policies or RBAC for Applications, or downgrade to least-privilege scopes.',
  },
  'mail.read': {
    canonicalName: 'Mail.Read',
    severity: 'High',
    explanation:
      'Allows reading email content, attachments, and password reset notifications, exposing confidential business communications and sensitive personal data.',
    remediation:
      'Confirm whether mailbox reading is strictly required. Limit scope to specific mailboxes with Exchange RBAC for Applications and revoke unused grants.',
  },
  'files.readwrite.all': {
    canonicalName: 'Files.ReadWrite.All',
    severity: 'High',
    explanation:
      'Allows reading, editing, and deleting files across accessible SharePoint sites and OneDrive libraries, raising the risk of bulk data theft or destructive modification.',
    remediation:
      'Replace with Sites.Selected so access is restricted to explicitly approved SharePoint sites, and review recent file activity by this application.',
  },
  'user.readwrite.all': {
    canonicalName: 'User.ReadWrite.All',
    severity: 'High',
    explanation:
      'Allows modifying user profiles, contact details, and directory attributes across the tenant, which can undermine identity integrity or enable account takeover chains.',
    remediation:
      'Downgrade to User.Read or User.ReadBasic.All where write capability is not strictly required, and verify that automated HR or lifecycle tooling uses narrowly scoped roles.',
  },
};

const ADDITIONAL_SENSITIVE_SCOPES = new Set<string>([
  'mail.send',
  'mailboxsettings.readwrite',
  'calendars.readwrite',
  'sites.readwrite.all',
  'sites.fullcontrol.all',
  'files.read.all',
  'group.readwrite.all',
  'user.read.all',
  'directory.read.all',
  'chat.readwrite',
  'chat.read.all',
  'channelmessage.read.all',
  'userauthenticationmethod.readwrite.all',
]);

const MS_PER_DAY = 24 * 60 * 60 * 1000;
const MAX_SECRET_LIFETIME_DAYS = 365;

function normaliseKey(key: string): string {
  return key.trim().toLowerCase().replace(/[^a-z0-9.]/g, '');
}

function asNonEmptyString(value: unknown): string | undefined {
  if (typeof value !== 'string') {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function tryParseJson(value: string): unknown {
  const trimmed = value.trim();
  if (
    (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']'))
  ) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return undefined;
    }
  }
  return undefined;
}

function parseScopesList(raw: unknown): string[] {
  if (Array.isArray(raw)) {
    return raw
      .map((item) => (typeof item === 'string' ? item.trim() : ''))
      .filter((item) => item.length > 0);
  }
  if (typeof raw === 'string') {
    return raw
      .split(/[\s,;]+/)
      .map((item) => item.trim())
      .filter((item) => item.length > 0);
  }
  return [];
}

function isSensitiveScope(scope: string): boolean {
  const lower = scope.toLowerCase();
  return lower in DANGEROUS_SCOPES || ADDITIONAL_SENSITIVE_SCOPES.has(lower);
}

/**
 * RFC 4180 compliant CSV parser supporting quoted fields, embedded commas,
 * escaped double quotes, and multiline values.
 */
export function parseCsvRecords(input: string): Record<string, string>[] {
  const cleaned = input.replace(/^\uFEFF/, '');
  const rows: string[][] = [];
  let currentRow: string[] = [];
  let currentField = '';
  let inQuotes = false;

  for (let i = 0; i < cleaned.length; i += 1) {
    const ch = cleaned[i];
    const next = cleaned[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        currentField += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        currentField += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      currentRow.push(currentField);
      currentField = '';
    } else if (ch === '\r' && next === '\n') {
      currentRow.push(currentField);
      rows.push(currentRow);
      currentRow = [];
      currentField = '';
      i += 1;
    } else if (ch === '\n' || ch === '\r') {
      currentRow.push(currentField);
      rows.push(currentRow);
      currentRow = [];
      currentField = '';
    } else {
      currentField += ch;
    }
  }

  if (currentField.length > 0 || currentRow.length > 0) {
    currentRow.push(currentField);
    rows.push(currentRow);
  }

  const nonEmptyRows = rows.filter((row) =>
    row.some((cell) => cell.trim().length > 0)
  );
  if (nonEmptyRows.length < 2) {
    return [];
  }

  const headers = nonEmptyRows[0].map((header) => header.trim());
  const records: Record<string, string>[] = [];

  for (let r = 1; r < nonEmptyRows.length; r += 1) {
    const row = nonEmptyRows[r];
    const obj: Record<string, string> = {};
    for (let c = 0; c < headers.length; c += 1) {
      const header = headers[c];
      if (!header) continue;
      obj[header] = (row[c] ?? '').trim();
    }
    records.push(obj);
  }

  return records;
}

interface NormalisedExport {
  servicePrincipals: ServicePrincipalRecord[];
  oauth2PermissionGrants: OAuth2PermissionGrantRecord[];
  appRoleAssignments: AppRoleAssignmentRecord[];
  warnings: string[];
}

function getField(
  record: Record<string, unknown>,
  candidates: string[]
): unknown {
  const keyMap = new Map<string, unknown>();
  for (const [k, v] of Object.entries(record)) {
    keyMap.set(normaliseKey(k), v);
  }
  for (const candidate of candidates) {
    const found = keyMap.get(normaliseKey(candidate));
    if (found !== undefined && found !== '') {
      return found;
    }
  }
  return undefined;
}

function normalisePasswordCredentials(
  record: Record<string, unknown>
): PasswordCredential[] {
  const rawCreds = getField(record, ['passwordCredentials', 'secrets']);
  if (Array.isArray(rawCreds)) {
    return rawCreds.filter(
      (item): item is PasswordCredential =>
        typeof item === 'object' && item !== null
    );
  }
  if (typeof rawCreds === 'string') {
    const parsed = tryParseJson(rawCreds);
    if (Array.isArray(parsed)) {
      return parsed.filter(
        (item): item is PasswordCredential =>
          typeof item === 'object' && item !== null
      );
    }
    if (parsed && typeof parsed === 'object') {
      return [parsed as PasswordCredential];
    }
  }

  // Support flattened CSV columns such as passwordCredentials.endDateTime or secretEndDateTime
  const flatEnd = asNonEmptyString(
    getField(record, [
      'passwordCredentials.endDateTime',
      'secretEndDateTime',
      'credentialEndDateTime',
      'endDateTime',
    ])
  );
  const flatStart = asNonEmptyString(
    getField(record, [
      'passwordCredentials.startDateTime',
      'secretStartDateTime',
      'credentialStartDateTime',
      'startDateTime',
    ])
  );
  const flatName = asNonEmptyString(
    getField(record, [
      'passwordCredentials.displayName',
      'secretDisplayName',
      'credentialDisplayName',
    ])
  );
  const flatKeyId = asNonEmptyString(
    getField(record, ['passwordCredentials.keyId', 'keyId'])
  );

  if (flatEnd || flatStart) {
    return [
      {
        keyId: flatKeyId,
        displayName: flatName ?? null,
        startDateTime: flatStart ?? null,
        endDateTime: flatEnd ?? null,
      },
    ];
  }

  return [];
}

function normaliseVerifiedPublisher(
  record: Record<string, unknown>
): VerifiedPublisher | null {
  const raw = getField(record, ['verifiedPublisher']);
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    const vp = raw as Record<string, unknown>;
    return {
      displayName: asNonEmptyString(vp.displayName) ?? null,
      verifiedPublisherId: asNonEmptyString(vp.verifiedPublisherId) ?? null,
      addedDateTime: asNonEmptyString(vp.addedDateTime) ?? null,
    };
  }
  if (typeof raw === 'string') {
    const parsed = tryParseJson(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const vp = parsed as Record<string, unknown>;
      return {
        displayName: asNonEmptyString(vp.displayName) ?? null,
        verifiedPublisherId: asNonEmptyString(vp.verifiedPublisherId) ?? null,
        addedDateTime: asNonEmptyString(vp.addedDateTime) ?? null,
      };
    }
    const lower = raw.trim().toLowerCase();
    if (lower === 'null' || lower === 'none' || lower === 'unverified') {
      return null;
    }
    return {
      displayName: raw.trim(),
      verifiedPublisherId: null,
    };
  }

  const flatName = asNonEmptyString(
    getField(record, [
      'verifiedPublisher.displayName',
      'verifiedPublisherDisplayName',
    ])
  );
  const flatId = asNonEmptyString(
    getField(record, [
      'verifiedPublisher.verifiedPublisherId',
      'verifiedPublisherId',
    ])
  );
  if (flatName || flatId) {
    return {
      displayName: flatName ?? null,
      verifiedPublisherId: flatId ?? null,
    };
  }

  return null;
}

function classifyAndCollectRecord(
  raw: Record<string, unknown>,
  bucket: NormalisedExport,
  forcedType?: EntraRecordType
): void {
  const odataType = asNonEmptyString(raw['@odata.type'])?.toLowerCase() ?? '';
  const hasConsentType = getField(raw, ['consentType']) !== undefined;
  const hasScope = getField(raw, ['scope', 'scopes']) !== undefined;
  const hasClientId = getField(raw, ['clientId']) !== undefined;
  const hasAppRoleId = getField(raw, ['appRoleId', 'appRoleName']) !== undefined;
  const hasServicePrincipalFields =
    getField(raw, [
      'servicePrincipalType',
      'verifiedPublisher',
      'verifiedPublisher.displayName',
      'verifiedPublisher.verifiedPublisherId',
      'verifiedPublisherId',
      'passwordCredentials',
      'passwordCredentials.endDateTime',
      'secretEndDateTime',
      'appOwnerOrganizationId',
      'publisherName',
    ]) !== undefined ||
    (getField(raw, ['appId']) !== undefined &&
      !hasConsentType &&
      !hasAppRoleId);

  const isOAuthGrant =
    forcedType === 'oauth2PermissionGrant' ||
    odataType.includes('oauth2permissiongrant') ||
    hasConsentType ||
    (hasClientId && hasScope);

  const isAppRoleAssignment =
    forcedType === 'appRoleAssignment' ||
    odataType.includes('approleassignment') ||
    hasAppRoleId;

  const isServicePrincipal =
    forcedType === 'servicePrincipal' ||
    odataType.includes('serviceprincipal') ||
    hasServicePrincipalFields;

  if (isServicePrincipal) {
    bucket.servicePrincipals.push({
      id: asNonEmptyString(getField(raw, ['id', 'objectId', 'servicePrincipalId'])),
      appId: asNonEmptyString(getField(raw, ['appId', 'applicationId'])),
      displayName: asNonEmptyString(
        getField(raw, ['displayName', 'appDisplayName', 'name'])
      ),
      servicePrincipalType: asNonEmptyString(
        getField(raw, ['servicePrincipalType'])
      ),
      appOwnerOrganizationId:
        asNonEmptyString(getField(raw, ['appOwnerOrganizationId'])) ?? null,
      publisherName: asNonEmptyString(getField(raw, ['publisherName'])) ?? null,
      verifiedPublisher: normaliseVerifiedPublisher(raw),
      passwordCredentials: normalisePasswordCredentials(raw),
    });
  }

  if (isOAuthGrant) {
    bucket.oauth2PermissionGrants.push({
      id: asNonEmptyString(getField(raw, ['id'])),
      clientId: asNonEmptyString(
        getField(raw, ['clientId', 'servicePrincipalId'])
      ),
      appId: asNonEmptyString(getField(raw, ['appId'])),
      appDisplayName: asNonEmptyString(
        getField(raw, ['appDisplayName', 'clientDisplayName', 'displayName'])
      ),
      consentType: asNonEmptyString(getField(raw, ['consentType'])),
      principalId: asNonEmptyString(getField(raw, ['principalId'])) ?? null,
      resourceId: asNonEmptyString(getField(raw, ['resourceId'])),
      resourceDisplayName: asNonEmptyString(
        getField(raw, ['resourceDisplayName'])
      ),
      scope:
        typeof getField(raw, ['scope']) === 'string'
          ? (getField(raw, ['scope']) as string)
          : undefined,
      scopes: getField(raw, ['scopes']) as string | string[] | undefined,
    });
  }

  if (isAppRoleAssignment) {
    bucket.appRoleAssignments.push({
      id: asNonEmptyString(getField(raw, ['id'])),
      principalId: asNonEmptyString(
        getField(raw, ['principalId', 'servicePrincipalId'])
      ),
      principalDisplayName: asNonEmptyString(
        getField(raw, ['principalDisplayName', 'appDisplayName', 'displayName'])
      ),
      appId: asNonEmptyString(getField(raw, ['appId'])),
      resourceId: asNonEmptyString(getField(raw, ['resourceId'])),
      resourceDisplayName: asNonEmptyString(
        getField(raw, ['resourceDisplayName'])
      ),
      appRoleId: asNonEmptyString(getField(raw, ['appRoleId'])),
      appRoleName: asNonEmptyString(
        getField(raw, ['appRoleName', 'roleName', 'permission'])
      ),
      scope: asNonEmptyString(getField(raw, ['scope'])),
    });
  }
}

function extractRecordsFromJson(parsed: unknown): NormalisedExport {
  const bucket: NormalisedExport = {
    servicePrincipals: [],
    oauth2PermissionGrants: [],
    appRoleAssignments: [],
    warnings: [],
  };

  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        classifyAndCollectRecord(item as Record<string, unknown>, bucket);
      }
    }
    return bucket;
  }

  if (parsed && typeof parsed === 'object') {
    const obj = parsed as Record<string, unknown>;

    if (Array.isArray(obj.value)) {
      const context = asNonEmptyString(obj['@odata.context'])?.toLowerCase() ?? '';
      let forcedType: EntraRecordType | undefined;
      if (context.includes('serviceprincipals')) {
        forcedType = 'servicePrincipal';
      } else if (context.includes('oauth2permissiongrants')) {
        forcedType = 'oauth2PermissionGrant';
      } else if (context.includes('approleassignments')) {
        forcedType = 'appRoleAssignment';
      }

      for (const item of obj.value) {
        if (item && typeof item === 'object' && !Array.isArray(item)) {
          classifyAndCollectRecord(
            item as Record<string, unknown>,
            bucket,
            forcedType
          );
        }
      }
      return bucket;
    }

    const hasCombinedSections =
      Array.isArray(obj.servicePrincipals) ||
      Array.isArray(obj.oauth2PermissionGrants) ||
      Array.isArray(obj.appRoleAssignments);

    if (hasCombinedSections) {
      if (Array.isArray(obj.servicePrincipals)) {
        for (const item of obj.servicePrincipals) {
          if (item && typeof item === 'object' && !Array.isArray(item)) {
            classifyAndCollectRecord(
              item as Record<string, unknown>,
              bucket,
              'servicePrincipal'
            );
          }
        }
      }
      if (Array.isArray(obj.oauth2PermissionGrants)) {
        for (const item of obj.oauth2PermissionGrants) {
          if (item && typeof item === 'object' && !Array.isArray(item)) {
            classifyAndCollectRecord(
              item as Record<string, unknown>,
              bucket,
              'oauth2PermissionGrant'
            );
          }
        }
      }
      if (Array.isArray(obj.appRoleAssignments)) {
        for (const item of obj.appRoleAssignments) {
          if (item && typeof item === 'object' && !Array.isArray(item)) {
            classifyAndCollectRecord(
              item as Record<string, unknown>,
              bucket,
              'appRoleAssignment'
            );
          }
        }
      }
      return bucket;
    }

    // Single object export
    classifyAndCollectRecord(obj, bucket);
  }

  return bucket;
}

function emptyResult(
  format: 'json' | 'csv',
  error?: string,
  warnings: string[] = []
): EntraAnalysisResult {
  return {
    format,
    findings: [],
    summary: {
      totalRecords: 0,
      servicePrincipalsCount: 0,
      oauth2PermissionGrantsCount: 0,
      appRoleAssignmentsCount: 0,
      countsBySeverity: {
        Critical: 0,
        High: 0,
        Medium: 0,
        Low: 0,
      },
      totalFindings: 0,
    },
    warnings,
    error,
  };
}

export interface EntraAnalysisOptions {
  referenceDate?: Date;
}

export function analyseEntraExport(
  rawInput: string,
  options: EntraAnalysisOptions = {}
): EntraAnalysisResult {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return emptyResult('json', 'Paste or upload a Microsoft Entra JSON or CSV export to analyse.');
  }

  const referenceDate = options.referenceDate ?? new Date();
  let format: 'json' | 'csv' = 'json';
  let normalised: NormalisedExport;

  const looksLikeJson = trimmed.startsWith('{') || trimmed.startsWith('[');
  if (looksLikeJson) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      normalised = extractRecordsFromJson(parsed);
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Invalid JSON syntax.';
      return emptyResult('json', `Unable to parse JSON export: ${message}`);
    }
  } else {
    format = 'csv';
    const csvRows = parseCsvRecords(trimmed);
    if (csvRows.length === 0) {
      return emptyResult(
        'csv',
        'Unable to parse CSV export. Ensure the file contains a header row and at least one data row.'
      );
    }
    normalised = {
      servicePrincipals: [],
      oauth2PermissionGrants: [],
      appRoleAssignments: [],
      warnings: [],
    };
    for (const row of csvRows) {
      classifyAndCollectRecord(row, normalised);
    }
  }

  const totalRecords =
    normalised.servicePrincipals.length +
    normalised.oauth2PermissionGrants.length +
    normalised.appRoleAssignments.length;

  if (totalRecords === 0) {
    return emptyResult(
      format,
      'No recognised Microsoft Entra servicePrincipals, oauth2PermissionGrants, or appRoleAssignments records were found in this export.'
    );
  }

  // Lookup map from servicePrincipal id/appId to displayName and appId
  const spById = new Map<string, ServicePrincipalRecord>();
  const spByAppId = new Map<string, ServicePrincipalRecord>();

  for (const sp of normalised.servicePrincipals) {
    if (sp.id) {
      spById.set(sp.id.toLowerCase(), sp);
    }
    if (sp.appId) {
      spByAppId.set(sp.appId.toLowerCase(), sp);
    }
  }

  const findings: EntraFinding[] = [];
  const seenFindingKeys = new Set<string>();

  const pushFinding = (finding: Omit<EntraFinding, 'id'>): void => {
    const dedupeKey = [
      finding.ruleId,
      finding.recordType,
      finding.appName.toLowerCase(),
      finding.appId?.toLowerCase() ?? '',
      finding.evidence.toLowerCase(),
    ].join('|');

    if (seenFindingKeys.has(dedupeKey)) {
      return;
    }
    seenFindingKeys.add(dedupeKey);
    findings.push({
      ...finding,
      id: `${finding.ruleId}-${findings.length + 1}`,
    });
  };

  // 1. Evaluate servicePrincipals: unverified publishers & client secrets
  for (let i = 0; i < normalised.servicePrincipals.length; i += 1) {
    const sp = normalised.servicePrincipals[i];
    const appName =
      sp.displayName ??
      sp.appId ??
      sp.id ??
      `Unnamed Service Principal #${i + 1}`;
    const appId = sp.appId ?? sp.id;
    const isManagedIdentity =
      sp.servicePrincipalType?.toLowerCase() === 'managedidentity';

    // Rule: Unverified publisher
    if (!isManagedIdentity) {
      const vp =
        sp.verifiedPublisher && typeof sp.verifiedPublisher === 'object'
          ? sp.verifiedPublisher
          : null;
      const hasVerifiedPublisher = Boolean(
        vp && (vp.verifiedPublisherId || vp.displayName)
      );

      if (!hasVerifiedPublisher) {
        pushFinding({
          ruleId: 'ENTRA-UNVERIFIED-PUBLISHER',
          severity: 'Medium',
          title: 'Unverified application publisher',
          appName,
          appId,
          recordType: 'servicePrincipal',
          evidence: 'verifiedPublisher is missing or null',
          explanation:
            'This enterprise application does not have a verified Microsoft Partner Network publisher. Attackers frequently use unverified multi-tenant applications in OAuth consent phishing campaigns.',
          remediation:
            'Confirm the vendor identity out of band, require publisher verification for third-party apps in Entra user consent settings, and remove the service principal if it is not formally approved.',
        });
      }
    }

    // Rule: Expired or >365-day client secrets
    const credentials = Array.isArray(sp.passwordCredentials)
      ? sp.passwordCredentials
      : [];
    for (let c = 0; c < credentials.length; c += 1) {
      const cred = credentials[c];
      const credLabel =
        asNonEmptyString(cred.displayName) ??
        asNonEmptyString(cred.keyId) ??
        `Secret #${c + 1}`;
      const endStr = asNonEmptyString(cred.endDateTime);
      if (!endStr) {
        continue;
      }
      const endDate = new Date(endStr);
      if (Number.isNaN(endDate.getTime())) {
        continue;
      }

      const startStr = asNonEmptyString(cred.startDateTime);
      const startDate = startStr ? new Date(startStr) : null;
      const hasValidStart =
        startDate !== null && !Number.isNaN(startDate.getTime());

      if (endDate.getTime() < referenceDate.getTime()) {
        const expiredDays = Math.max(
          1,
          Math.floor(
            (referenceDate.getTime() - endDate.getTime()) / MS_PER_DAY
          )
        );
        pushFinding({
          ruleId: 'ENTRA-EXPIRED-SECRET',
          severity: 'Low',
          title: 'Expired client secret present',
          appName,
          appId,
          recordType: 'servicePrincipal',
          evidence: `Secret "${credLabel}" expired on ${endDate.toISOString().slice(0, 10)} (${expiredDays} day${expiredDays === 1 ? '' : 's'} ago)`,
          explanation:
            'An expired client secret remains attached to this application. Stale credentials create operational clutter and make credential audits and incident investigations harder to verify.',
          remediation:
            'Delete the expired secret in Microsoft Entra ID and document an automated credential rotation schedule. Prefer federated identity credentials or managed identities over static secrets.',
        });
      } else {
        const lifetimeDays = hasValidStart
          ? Math.round(
              (endDate.getTime() - startDate.getTime()) / MS_PER_DAY
            )
          : Math.round(
              (endDate.getTime() - referenceDate.getTime()) / MS_PER_DAY
            );

        if (lifetimeDays > MAX_SECRET_LIFETIME_DAYS) {
          pushFinding({
            ruleId: 'ENTRA-LONG-LIVED-SECRET',
            severity: 'High',
            title: 'Client secret validity exceeds 365 days',
            appName,
            appId,
            recordType: 'servicePrincipal',
            evidence: `Secret "${credLabel}" validity is ${lifetimeDays} days (expires ${endDate.toISOString().slice(0, 10)})`,
            explanation:
              'Static client secrets valid for more than 365 days widen the window of exposure if leaked in source code, logs, or CI pipelines, and weaken secret rotation discipline.',
            remediation:
              'Rotate the credential to a shorter validity period (90 to 180 days maximum) or migrate to workload identity federation, managed identities, or certificate-based authentication.',
          });
        }
      }
    }
  }

  // 2. Evaluate oauth2PermissionGrants: dangerous scopes, offline_access + sensitive, AllPrincipals
  for (let i = 0; i < normalised.oauth2PermissionGrants.length; i += 1) {
    const grant = normalised.oauth2PermissionGrants[i];
    const linkedSp =
      (grant.clientId ? spById.get(grant.clientId.toLowerCase()) : undefined) ??
      (grant.appId ? spByAppId.get(grant.appId.toLowerCase()) : undefined);

    const appName =
      linkedSp?.displayName ??
      grant.appDisplayName ??
      grant.displayName ??
      grant.clientId ??
      grant.appId ??
      `OAuth Grant #${i + 1}`;
    const appId = linkedSp?.appId ?? grant.appId ?? grant.clientId;

    const scopes = parseScopesList(grant.scope ?? grant.scopes);
    const uniqueLowerScopes = new Map<string, string>();
    for (const scope of scopes) {
      const lower = scope.toLowerCase();
      if (!uniqueLowerScopes.has(lower)) {
        uniqueLowerScopes.set(lower, scope);
      }
    }

    const matchedSensitiveScopes: string[] = [];

    for (const [lowerScope, originalScope] of uniqueLowerScopes.entries()) {
      const dangerRule = DANGEROUS_SCOPES[lowerScope];
      if (dangerRule) {
        matchedSensitiveScopes.push(dangerRule.canonicalName);
        pushFinding({
          ruleId: `ENTRA-SCOPE-${dangerRule.canonicalName.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`,
          severity: dangerRule.severity,
          title: `Dangerous Graph scope granted: ${dangerRule.canonicalName}`,
          appName,
          appId,
          recordType: 'oauth2PermissionGrant',
          evidence: `Delegated scope "${dangerRule.canonicalName}" (consentType: ${grant.consentType ?? 'Unknown'})`,
          explanation: dangerRule.explanation,
          remediation: dangerRule.remediation,
        });
      } else if (isSensitiveScope(originalScope)) {
        matchedSensitiveScopes.push(originalScope);
      }
    }

    // Rule: offline_access paired with sensitive scopes
    if (
      uniqueLowerScopes.has('offline_access') &&
      matchedSensitiveScopes.length > 0
    ) {
      const sortedSensitive = [...matchedSensitiveScopes].sort();
      pushFinding({
        ruleId: 'ENTRA-OFFLINE-ACCESS-SENSITIVE',
        severity: 'High',
        title: 'Persistent offline_access paired with sensitive scopes',
        appName,
        appId,
        recordType: 'oauth2PermissionGrant',
        evidence: `offline_access granted alongside: ${sortedSensitive.join(', ')}`,
        explanation:
          'Combining offline_access with sensitive Microsoft Graph permissions allows the application to obtain refresh tokens and maintain silent, long-lived background access even when users are signed out.',
        remediation:
          'Remove offline_access if background synchronisation is unnecessary, enforce Conditional Access sign-in frequency policies, and revoke existing refresh tokens for affected accounts.',
      });
    }

    // Rule: Tenant-wide admin consent (AllPrincipals)
    if (grant.consentType?.toLowerCase() === 'allprincipals') {
      const hasSensitive = matchedSensitiveScopes.length > 0;
      const scopeSummary =
        scopes.length > 0 ? scopes.join(' ') : 'No scopes listed';
      pushFinding({
        ruleId: 'ENTRA-ALL-PRINCIPALS-CONSENT',
        severity: hasSensitive ? 'High' : 'Medium',
        title: hasSensitive
          ? 'Tenant-wide admin consent with sensitive permissions'
          : 'Tenant-wide admin consent granted (AllPrincipals)',
        appName,
        appId,
        recordType: 'oauth2PermissionGrant',
        evidence: `consentType: AllPrincipals | scopes: ${scopeSummary}`,
        explanation: hasSensitive
          ? 'Admin consent was granted tenant-wide (AllPrincipals) alongside high-impact Graph scopes. Every user in the organisation is exposed if this application is compromised.'
          : 'Admin consent was granted across all users in the tenant (AllPrincipals). Broad consent expands the blast radius even for lower-privilege scopes.',
        remediation:
          'Review whether every user truly needs this application. Enable "Assignment required?" on the Enterprise Application so only members of an approved security group can access it, and revoke unnecessary tenant-wide grants.',
      });
    }
  }

  // 3. Evaluate appRoleAssignments: application permissions (by GUID or explicit name)
  for (let i = 0; i < normalised.appRoleAssignments.length; i += 1) {
    const assignment = normalised.appRoleAssignments[i];
    const linkedSp =
      (assignment.principalId
        ? spById.get(assignment.principalId.toLowerCase())
        : undefined) ??
      (assignment.appId
        ? spByAppId.get(assignment.appId.toLowerCase())
        : undefined);

    const appName =
      linkedSp?.displayName ??
      assignment.principalDisplayName ??
      assignment.appDisplayName ??
      assignment.displayName ??
      assignment.principalId ??
      assignment.appId ??
      `App Role Assignment #${i + 1}`;
    const appId = linkedSp?.appId ?? assignment.appId ?? assignment.principalId;

    const resolvedNames = new Set<string>();

    if (assignment.appRoleId) {
      const mapped =
        MICROSOFT_GRAPH_APP_ROLE_IDS[assignment.appRoleId.toLowerCase()];
      if (mapped) {
        resolvedNames.add(mapped);
      } else {
        resolvedNames.add(assignment.appRoleId);
      }
    }

    for (const candidate of [
      assignment.appRoleName,
      assignment.permission,
      assignment.scope,
    ]) {
      for (const parsedScope of parseScopesList(candidate)) {
        resolvedNames.add(parsedScope);
      }
    }

    for (const permName of resolvedNames) {
      const dangerRule = DANGEROUS_SCOPES[permName.toLowerCase()];
      if (dangerRule) {
        const roleIdNote = assignment.appRoleId
          ? ` (appRoleId: ${assignment.appRoleId})`
          : '';
        pushFinding({
          ruleId: `ENTRA-APPROLE-${dangerRule.canonicalName.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`,
          severity: dangerRule.severity,
          title: `Dangerous application permission assigned: ${dangerRule.canonicalName}`,
          appName,
          appId,
          recordType: 'appRoleAssignment',
          evidence: `Application permission "${dangerRule.canonicalName}"${roleIdNote}`,
          explanation: `${dangerRule.explanation} Because this is an application permission (app-only), it operates without a signed-in user context across the tenant.`,
          remediation: dangerRule.remediation,
        });
      }
    }
  }

  // Deterministic sort: Severity -> App Name -> Rule ID -> Evidence
  findings.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    const appDiff = a.appName.localeCompare(b.appName, 'en-GB');
    if (appDiff !== 0) return appDiff;
    const ruleDiff = a.ruleId.localeCompare(b.ruleId, 'en-GB');
    if (ruleDiff !== 0) return ruleDiff;
    return a.evidence.localeCompare(b.evidence, 'en-GB');
  });

  // Re-index deterministic IDs after sorting
  const finalFindings = findings.map((finding, index) => ({
    ...finding,
    id: `${finding.ruleId}-${index + 1}`,
  }));

  const countsBySeverity: Record<RiskSeverity, number> = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
  };
  for (const finding of finalFindings) {
    countsBySeverity[finding.severity] += 1;
  }

  return {
    format,
    findings: finalFindings,
    summary: {
      totalRecords,
      servicePrincipalsCount: normalised.servicePrincipals.length,
      oauth2PermissionGrantsCount: normalised.oauth2PermissionGrants.length,
      appRoleAssignmentsCount: normalised.appRoleAssignments.length,
      countsBySeverity,
      totalFindings: finalFindings.length,
    },
    warnings: normalised.warnings,
  };
}

export function generateEntraMarkdownReport(
  result: EntraAnalysisResult,
  generatedAt: Date = new Date()
): string {
  const isoDate = generatedAt.toISOString().slice(0, 10);
  const { summary, findings } = result;
  const lines: string[] = [
    '# Microsoft Entra & OAuth Consent Risk Report',
    '',
    `- **Generated:** ${isoDate} (100% locally in browser)`,
    `- **Input Format:** ${result.format.toUpperCase()}`,
    `- **Records Analysed:** ${summary.totalRecords} (${summary.servicePrincipalsCount} service principals, ${summary.oauth2PermissionGrantsCount} OAuth permission grants, ${summary.appRoleAssignmentsCount} app role assignments)`,
    `- **Findings Summary:** ${summary.countsBySeverity.Critical} Critical | ${summary.countsBySeverity.High} High | ${summary.countsBySeverity.Medium} Medium | ${summary.countsBySeverity.Low} Low (${summary.totalFindings} total)`,
    '',
  ];

  if (findings.length === 0) {
    lines.push(
      '## Findings',
      '',
      'No high-risk Entra OAuth scopes, unverified publishers, tenant-wide grants, or client secret hygiene issues were detected in the supplied export.',
      ''
    );
    return lines.join('\n');
  }

  lines.push(
    '## Summary Table',
    '',
    '| Severity | Application | Finding | Evidence |',
    '| --- | --- | --- | --- |'
  );

  const escapeCell = (value: string): string =>
    value.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');

  for (const finding of findings) {
    lines.push(
      `| **${finding.severity}** | ${escapeCell(finding.appName)} | ${escapeCell(finding.title)} | ${escapeCell(finding.evidence)} |`
    );
  }

  lines.push('', '## Detailed Findings & Remediation', '');

  for (const finding of findings) {
    lines.push(
      `### [${finding.severity}] ${finding.title} (${finding.appName})`,
      '',
      `- **Rule ID:** \`${finding.ruleId}\``,
      `- **Record Type:** \`${finding.recordType}\``,
      ...(finding.appId ? [`- **Application / Principal ID:** \`${finding.appId}\``] : []),
      `- **Evidence:** ${finding.evidence}`,
      `- **Why It Matters:** ${finding.explanation}`,
      `- **Recommended Remediation:** ${finding.remediation}`,
      ''
    );
  }

  return lines.join('\n');
}
