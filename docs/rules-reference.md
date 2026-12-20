# Entra Risk Rules Reference

This document is the code-verified reference for every deterministic risk rule implemented in `src/rules/entraRules.ts` for Tab 1 (**Entra & OAuth Consent Export Checker**).

## Deterministic Evaluation Behaviour

- **Deduplication:** Findings are deduplicated using the key `ruleId | recordType | appName | appId | evidence` (case-insensitive for `appName`, `appId`, and `evidence`).
- **Sorting:** Findings are sorted deterministically by:
  1. Severity (`Critical`, then `High`, then `Medium`, then `Low`)
  2. Application name (`en-GB` collation)
  3. Rule ID (`en-GB` collation)
  4. Evidence string (`en-GB` collation)
- **Finding IDs:** After sorting, each finding receives a deterministic ID in the format `<ruleId>-<index>` (1-indexed).

---

## Summary of All Rules

| Rule ID | Record Type | Severity | Summary |
| --- | --- | --- | --- |
| `ENTRA-SCOPE-ROLEMANAGEMENT_READWRITE_DIRECTORY` | `oauth2PermissionGrant` | Critical | Delegated `RoleManagement.ReadWrite.Directory` scope |
| `ENTRA-SCOPE-DIRECTORY_READWRITE_ALL` | `oauth2PermissionGrant` | Critical | Delegated `Directory.ReadWrite.All` scope |
| `ENTRA-SCOPE-APPROLEASSIGNMENT_READWRITE_ALL` | `oauth2PermissionGrant` | Critical | Delegated `AppRoleAssignment.ReadWrite.All` scope |
| `ENTRA-SCOPE-APPLICATION_READWRITE_ALL` | `oauth2PermissionGrant` | Critical | Delegated `Application.ReadWrite.All` scope |
| `ENTRA-SCOPE-MAIL_READWRITE` | `oauth2PermissionGrant` | High | Delegated `Mail.ReadWrite` scope |
| `ENTRA-SCOPE-MAIL_READ` | `oauth2PermissionGrant` | High | Delegated `Mail.Read` scope |
| `ENTRA-SCOPE-FILES_READWRITE_ALL` | `oauth2PermissionGrant` | High | Delegated `Files.ReadWrite.All` scope |
| `ENTRA-SCOPE-USER_READWRITE_ALL` | `oauth2PermissionGrant` | High | Delegated `User.ReadWrite.All` scope |
| `ENTRA-APPROLE-ROLEMANAGEMENT_READWRITE_DIRECTORY` | `appRoleAssignment` | Critical | App-only `RoleManagement.ReadWrite.Directory` permission |
| `ENTRA-APPROLE-DIRECTORY_READWRITE_ALL` | `appRoleAssignment` | Critical | App-only `Directory.ReadWrite.All` permission |
| `ENTRA-APPROLE-APPROLEASSIGNMENT_READWRITE_ALL` | `appRoleAssignment` | Critical | App-only `AppRoleAssignment.ReadWrite.All` permission |
| `ENTRA-APPROLE-APPLICATION_READWRITE_ALL` | `appRoleAssignment` | Critical | App-only `Application.ReadWrite.All` permission |
| `ENTRA-APPROLE-MAIL_READWRITE` | `appRoleAssignment` | High | App-only `Mail.ReadWrite` permission |
| `ENTRA-APPROLE-MAIL_READ` | `appRoleAssignment` | High | App-only `Mail.Read` permission |
| `ENTRA-APPROLE-FILES_READWRITE_ALL` | `appRoleAssignment` | High | App-only `Files.ReadWrite.All` permission |
| `ENTRA-APPROLE-USER_READWRITE_ALL` | `appRoleAssignment` | High | App-only `User.ReadWrite.All` permission |
| `ENTRA-OFFLINE-ACCESS-SENSITIVE` | `oauth2PermissionGrant` | High | `offline_access` paired with sensitive scopes |
| `ENTRA-ALL-PRINCIPALS-CONSENT` | `oauth2PermissionGrant` | High or Medium | Tenant-wide admin consent (`AllPrincipals`) |
| `ENTRA-LONG-LIVED-SECRET` | `servicePrincipal` | High | Active client secret valid for more than 365 days |
| `ENTRA-UNVERIFIED-PUBLISHER` | `servicePrincipal` | Medium | `verifiedPublisher` missing or `null` (non-ManagedIdentity) |
| `ENTRA-EXPIRED-SECRET` | `servicePrincipal` | Low | Expired client secret still attached to the service principal |

---

## Mapped High-Risk Microsoft Graph `appRoleId` GUIDs

When evaluating `appRoleAssignments`, `resolveMicrosoftGraphAppRoleId()` trims whitespace, removes optional surrounding `{` and `}` braces, lowercases the GUID, and looks it up in `MICROSOFT_GRAPH_APP_ROLE_IDS`. Every mapped GUID in `src/rules/entraRules.ts` is listed below:

| Microsoft Graph `appRoleId` GUID | Canonical Permission Name | Severity | Generated Rule ID |
| --- | --- | --- | --- |
| `9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8` | `RoleManagement.ReadWrite.Directory` | Critical | `ENTRA-APPROLE-ROLEMANAGEMENT_READWRITE_DIRECTORY` |
| `19dbc75e-c2e2-444c-a770-ec69d8559fc7` | `Directory.ReadWrite.All` | Critical | `ENTRA-APPROLE-DIRECTORY_READWRITE_ALL` |
| `06b708a9-e830-4db3-a914-8e69da51d44f` | `AppRoleAssignment.ReadWrite.All` | Critical | `ENTRA-APPROLE-APPROLEASSIGNMENT_READWRITE_ALL` |
| `1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9` | `Application.ReadWrite.All` | Critical | `ENTRA-APPROLE-APPLICATION_READWRITE_ALL` |
| `e2a3a72e-5f79-4c64-b1b1-878b674786c9` | `Mail.ReadWrite` | High | `ENTRA-APPROLE-MAIL_READWRITE` |
| `810c84a8-4a9e-49e6-bf7d-12d183f40d01` | `Mail.Read` | High | `ENTRA-APPROLE-MAIL_READ` |
| `75359482-378d-4052-8f01-80520e7db3cd` | `Files.ReadWrite.All` | High | `ENTRA-APPROLE-FILES_READWRITE_ALL` |
| `741f803b-c850-494e-b5df-cde7c675a1ca` | `User.ReadWrite.All` | High | `ENTRA-APPROLE-USER_READWRITE_ALL` |

Unmapped GUIDs (including the default `00000000-0000-0000-0000-000000000000`) do not generate findings. In addition to `appRoleId`, explicit permission names supplied in `appRoleName`, `roleName`, `permission`, or `scope` on an `appRoleAssignment` are matched case-insensitively against the same 8 dangerous permissions.

---

## Detailed Rule Specifications

### 1. Dangerous Microsoft Graph Permissions (Delegated & Application)

The 8 dangerous Microsoft Graph permissions are evaluated on both `oauth2PermissionGrants` (producing `ENTRA-SCOPE-*`) and `appRoleAssignments` (producing `ENTRA-APPROLE-*`). On `appRoleAssignments`, the explanation explicitly notes that because it is an application (app-only) permission, it operates across the tenant without a signed-in user context.

#### `RoleManagement.ReadWrite.Directory`
- **Rule IDs:** `ENTRA-SCOPE-ROLEMANAGEMENT_READWRITE_DIRECTORY` / `ENTRA-APPROLE-ROLEMANAGEMENT_READWRITE_DIRECTORY`
- **Severity:** Critical
- **Trigger:** Delegated scope list or resolved application permission matches `rolemanagement.readwrite.directory` (case-insensitive).
- **Why it matters:** Allows the application to read and modify Microsoft Entra directory role assignments, including promoting an account or service principal to Global Administrator.
- **Remediation:** Revoke this permission immediately unless it belongs to a tightly controlled identity governance platform. Replace with least-privilege read-only scopes or Privileged Identity Management (PIM) workflows.

#### `Directory.ReadWrite.All`
- **Rule IDs:** `ENTRA-SCOPE-DIRECTORY_READWRITE_ALL` / `ENTRA-APPROLE-DIRECTORY_READWRITE_ALL`
- **Severity:** Critical
- **Trigger:** Delegated scope list or resolved application permission matches `directory.readwrite.all` (case-insensitive).
- **Why it matters:** Grants broad read and write control over users, groups, devices, and directory configuration across the tenant, enabling privilege escalation and persistence.
- **Remediation:** Remove `Directory.ReadWrite.All` and scope the integration down to minimal, task-specific permissions. Review Entra audit logs for recent directory changes made by this principal.

#### `AppRoleAssignment.ReadWrite.All`
- **Rule IDs:** `ENTRA-SCOPE-APPROLEASSIGNMENT_READWRITE_ALL` / `ENTRA-APPROLE-APPROLEASSIGNMENT_READWRITE_ALL`
- **Severity:** Critical
- **Trigger:** Delegated scope list or resolved application permission matches `approleassignment.readwrite.all` (case-insensitive).
- **Why it matters:** Allows the application to grant itself or any other service principal arbitrary Microsoft Graph application permissions, creating a direct path to full tenant compromise.
- **Remediation:** Revoke `AppRoleAssignment.ReadWrite.All` immediately and audit all application permissions assigned to or modified by this service principal.

#### `Application.ReadWrite.All`
- **Rule IDs:** `ENTRA-SCOPE-APPLICATION_READWRITE_ALL` / `ENTRA-APPROLE-APPLICATION_READWRITE_ALL`
- **Severity:** Critical
- **Trigger:** Delegated scope list or resolved application permission matches `application.readwrite.all` (case-insensitive).
- **Why it matters:** Permits adding new client secrets or certificates to any application registration in the tenant, allowing impersonation of high-privilege enterprise applications.
- **Remediation:** Replace with `Application.ReadWrite.OwnedBy` where possible, or remove the permission entirely. Inspect credentials on privileged apps for unauthorised additions.

#### `Mail.ReadWrite`
- **Rule IDs:** `ENTRA-SCOPE-MAIL_READWRITE` / `ENTRA-APPROLE-MAIL_READWRITE`
- **Severity:** High
- **Trigger:** Delegated scope list or resolved application permission matches `mail.readwrite` (case-insensitive).
- **Why it matters:** Enables reading, creating, modifying, and deleting messages across mailboxes, creating risks of data exfiltration, inbox rule tampering, and business email compromise.
- **Remediation:** Validate the business justification. For application permissions, restrict access using Exchange Online Application Access Policies or RBAC for Applications, or downgrade to least-privilege scopes.

#### `Mail.Read`
- **Rule IDs:** `ENTRA-SCOPE-MAIL_READ` / `ENTRA-APPROLE-MAIL_READ`
- **Severity:** High
- **Trigger:** Delegated scope list or resolved application permission matches `mail.read` (case-insensitive).
- **Why it matters:** Allows reading email content, attachments, and password reset notifications, exposing confidential business communications and sensitive personal data.
- **Remediation:** Confirm whether mailbox reading is strictly required. Limit scope to specific mailboxes with Exchange RBAC for Applications and revoke unused grants.

#### `Files.ReadWrite.All`
- **Rule IDs:** `ENTRA-SCOPE-FILES_READWRITE_ALL` / `ENTRA-APPROLE-FILES_READWRITE_ALL`
- **Severity:** High
- **Trigger:** Delegated scope list or resolved application permission matches `files.readwrite.all` (case-insensitive).
- **Why it matters:** Allows reading, editing, and deleting files across accessible SharePoint sites and OneDrive libraries, raising the risk of bulk data theft or destructive modification.
- **Remediation:** Replace with `Sites.Selected` so access is restricted to explicitly approved SharePoint sites, and review recent file activity by this application.

#### `User.ReadWrite.All`
- **Rule IDs:** `ENTRA-SCOPE-USER_READWRITE_ALL` / `ENTRA-APPROLE-USER_READWRITE_ALL`
- **Severity:** High
- **Trigger:** Delegated scope list or resolved application permission matches `user.readwrite.all` (case-insensitive).
- **Why it matters:** Allows modifying user profiles, contact details, and directory attributes across the tenant, which can undermine identity integrity or enable account takeover chains.
- **Remediation:** Downgrade to `User.Read` or `User.ReadBasic.All` where write capability is not strictly required, and verify that automated HR or lifecycle tooling uses narrowly scoped roles.

---

### 2. Persistent `offline_access` Paired with Sensitive Scopes

- **Rule ID:** `ENTRA-OFFLINE-ACCESS-SENSITIVE`
- **Record Type:** `oauth2PermissionGrant`
- **Severity:** High
- **Trigger:** The grant's delegated scope list contains `offline_access` (case-insensitive) AND at least one sensitive scope. Sensitive scopes consist of:
  - Any of the 8 dangerous scopes listed above, OR
  - Any of the 13 additional sensitive scopes in `ADDITIONAL_SENSITIVE_SCOPES`:
    - `Mail.Send` (`mail.send`)
    - `MailboxSettings.ReadWrite` (`mailboxsettings.readwrite`)
    - `Calendars.ReadWrite` (`calendars.readwrite`)
    - `Sites.ReadWrite.All` (`sites.readwrite.all`)
    - `Sites.FullControl.All` (`sites.fullcontrol.all`)
    - `Files.Read.All` (`files.read.all`)
    - `Group.ReadWrite.All` (`group.readwrite.all`)
    - `User.Read.All` (`user.read.all`)
    - `Directory.Read.All` (`directory.read.all`)
    - `Chat.ReadWrite` (`chat.readwrite`)
    - `Chat.Read.All` (`chat.read.all`)
    - `ChannelMessage.Read.All` (`channelmessage.read.all`)
    - `UserAuthenticationMethod.ReadWrite.All` (`userauthenticationmethod.readwrite.all`)
- **Non-trigger example:** `openid profile User.Read offline_access` does not trigger this rule because none of those scopes are classified as sensitive.
- **Why it matters:** Combining `offline_access` with sensitive Microsoft Graph permissions allows the application to obtain refresh tokens and maintain silent, long-lived background access even when users are signed out.
- **Remediation:** Remove `offline_access` if background synchronisation is unnecessary, enforce Conditional Access sign-in frequency policies, and revoke existing refresh tokens for affected accounts.

---

### 3. Tenant-Wide Admin Consent (`AllPrincipals`)

- **Rule ID:** `ENTRA-ALL-PRINCIPALS-CONSENT`
- **Record Type:** `oauth2PermissionGrant`
- **Severity:**
  - **High** when the grant includes at least one sensitive scope (from the 8 dangerous scopes or 13 additional sensitive scopes above).
  - **Medium** when the grant covers baseline scopes only (for example, `openid profile User.Read`).
- **Trigger:** `consentType` equals `allprincipals` (case-insensitive).
- **Why it matters:**
  - **High:** Admin consent was granted tenant-wide (`AllPrincipals`) alongside high-impact Graph scopes. Every user in the organisation is exposed if this application is compromised.
  - **Medium:** Admin consent was granted across all users in the tenant (`AllPrincipals`). Broad consent expands the blast radius even for lower-privilege scopes.
- **Remediation:** Review whether every user truly needs this application. Enable "Assignment required?" on the Enterprise Application so only members of an approved security group can access it, and revoke unnecessary tenant-wide grants.

---

### 4. Unverified Application Publisher

- **Rule ID:** `ENTRA-UNVERIFIED-PUBLISHER`
- **Record Type:** `servicePrincipal`
- **Severity:** Medium
- **Trigger:** `servicePrincipalType` is not `ManagedIdentity` (case-insensitive) AND `verifiedPublisher` is missing, `null`, or has neither `verifiedPublisherId` nor `displayName` populated (string values `"null"`, `"none"`, and `"unverified"` are also treated as unverified).
- **Why it matters:** This enterprise application does not have a verified Microsoft Partner Network publisher. Attackers frequently use unverified multi-tenant applications in OAuth consent phishing campaigns.
- **Remediation:** Confirm the vendor identity out of band, require publisher verification for third-party apps in Entra user consent settings, and remove the service principal if it is not formally approved.

---

### 5. Client Secret Hygiene (`passwordCredentials`)

Each entry in `passwordCredentials` on a `servicePrincipal` with a valid, parseable `endDateTime` is evaluated against the analysis reference date (current browser time, or `options.referenceDate` in unit tests). Entries without a valid `endDateTime` are skipped.

#### Client Secret Validity Exceeds 365 Days
- **Rule ID:** `ENTRA-LONG-LIVED-SECRET`
- **Record Type:** `servicePrincipal`
- **Severity:** High
- **Trigger:** The secret is not yet expired (`endDateTime >= referenceDate`) AND its rounded lifetime in days exceeds `365`.
  - When a valid `startDateTime` is present: `Math.round((endDateTime - startDateTime) / 86_400_000) > 365`.
  - When `startDateTime` is absent or invalid: `Math.round((endDateTime - referenceDate) / 86_400_000) > 365`.
- **Why it matters:** Static client secrets valid for more than 365 days widen the window of exposure if leaked in source code, logs, or CI pipelines, and weaken secret rotation discipline.
- **Remediation:** Rotate the credential to a shorter validity period (90 to 180 days maximum) or migrate to workload identity federation, managed identities, or certificate-based authentication.

#### Expired Client Secret Present
- **Rule ID:** `ENTRA-EXPIRED-SECRET`
- **Record Type:** `servicePrincipal`
- **Severity:** Low
- **Trigger:** `endDateTime < referenceDate`.
- **Why it matters:** An expired client secret remains attached to this application. Stale credentials create operational clutter and make credential audits and incident investigations harder to verify.
- **Remediation:** Delete the expired secret in Microsoft Entra ID and document an automated credential rotation schedule. Prefer federated identity credentials or managed identities over static secrets.
