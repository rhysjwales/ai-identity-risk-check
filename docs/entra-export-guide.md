# Microsoft Entra Export Guide

This guide explains how to export read-only data from Microsoft Entra ID for Tab 1 (**Entra & OAuth Consent Export Checker**), which file structures and column names the parser accepts, and how to resolve common formatting issues.

All exports are analysed 100% locally in your browser memory. Nothing is transmitted to any server.

## Supported Input Formats

Tab 1 (`src/rules/entraRules.ts`) automatically detects whether pasted or uploaded content is **JSON** (starts with `{` or `[`) or **CSV** (any other text) and supports three Microsoft Entra record types:

- `servicePrincipals`
- `oauth2PermissionGrants`
- `appRoleAssignments`

### Supported JSON Structures

1. **Combined JSON object (recommended):** A single JSON object containing any combination of `servicePrincipals`, `oauth2PermissionGrants`, and `appRoleAssignments`. Each section may be a plain JSON array `[...]` or a nested Microsoft Graph OData wrapper `{ "value": [...] }`.
   - Including `servicePrincipals` alongside grants and role assignments allows the analyser to cross-reference `clientId` / `principalId` (matched against `servicePrincipal.id`) and `appId` (matched against `servicePrincipal.appId`) so findings display human-readable application names automatically.
2. **Microsoft Graph OData wrapper:** A raw Graph REST response of the form `{ "@odata.context": "...", "value": [...] }` or `{ "value": [...] }`.
   - When `@odata.context` is present, the parser uses it to classify records, checking `appRoleAssignments` and `oauth2PermissionGrants` before `servicePrincipals` so sub-collection URLs such as `$metadata#servicePrincipals('...')/appRoleAssignments` are classified accurately.
3. **Raw JSON array:** `[ { ... }, { ... } ]` containing one or more records. Each object is classified automatically from its fields or `@odata.type`.
4. **Single JSON object:** A single Entra record `{ ... }`.

### Supported CSV Structure

The CSV parser is RFC 4180 compliant and handles:

- UTF-8 BOM prefixes (`\uFEFF`)
- Double-quoted fields containing embedded commas, escaped double quotes (`""`), and multiline values
- Windows (`CRLF`) and Unix (`LF`) line endings
- Case- and punctuation-insensitive header matching (for example, `DisplayName`, `displayName`, and `display_name` all resolve to the same field, while dotted paths such as `verifiedPublisher.displayName` are preserved)
- Scope lists delimited by spaces, semicolons, or commas (for example, `Mail.Read Files.ReadWrite.All offline_access` or `Directory.ReadWrite.All;User.ReadWrite.All;offline_access`)

## Option 1: Combined JSON via Microsoft Graph PowerShell (Recommended)

Using the `Microsoft.Graph` PowerShell module, connect with read-only permissions:

```powershell
Connect-MgGraph -Scopes "Application.Read.All", "Directory.Read.All", "DelegatedPermissionGrant.Read.All"
```

Export all three collections into a single JSON file so application display names can be cross-referenced across all findings:

```powershell
$servicePrincipals = Get-MgServicePrincipal -All |
  Select-Object Id, AppId, DisplayName, ServicePrincipalType, VerifiedPublisher, PasswordCredentials

$oauth2Grants = Get-MgOauth2PermissionGrant -All |
  Select-Object Id, ClientId, ConsentType, PrincipalId, ResourceId, Scope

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

Upload `entra-export.json` via the drop zone in Tab 1 or paste its contents into the input box.

> Note: `-Depth 6` ensures nested properties such as `VerifiedPublisher` and `PasswordCredentials` are serialised completely instead of being truncated by PowerShell's default JSON depth limit.

## Option 2: Individual CSV Exports via PowerShell

If you prefer reviewing one dataset at a time in CSV format, export individual tables with `Export-Csv`.

### Delegated OAuth2 Permission Grants CSV

```powershell
Get-MgOauth2PermissionGrant -All |
  Select-Object Id, ClientId, ConsentType, PrincipalId, ResourceId, Scope |
  Export-Csv -Path "oauth2-grants.csv" -NoTypeInformation -Encoding utf8
```

### Application Role Assignments CSV

```powershell
$servicePrincipals = Get-MgServicePrincipal -All | Select-Object Id
$assignments = foreach ($sp in $servicePrincipals) {
  Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -All |
    Select-Object Id, PrincipalId, PrincipalDisplayName, ResourceId, ResourceDisplayName, AppRoleId
}

$assignments | Export-Csv -Path "app-role-assignments.csv" -NoTypeInformation -Encoding utf8
```

### Service Principals CSV (Flattened Columns)

Because `VerifiedPublisher` and `PasswordCredentials` are nested objects in Microsoft Graph, flatten them into columns when exporting to CSV (Tab 1 recognises both dotted headers like `verifiedPublisher.displayName` and flattened names like `secretStartDateTime` / `secretEndDateTime`):

```powershell
Get-MgServicePrincipal -All | ForEach-Object {
  $sp = $_
  $creds = @($sp.PasswordCredentials)
  if ($creds.Count -eq 0) {
    [PSCustomObject]@{
      id                                    = $sp.Id
      appId                                 = $sp.AppId
      displayName                           = $sp.DisplayName
      servicePrincipalType                  = $sp.ServicePrincipalType
      'verifiedPublisher.displayName'       = $sp.VerifiedPublisher.DisplayName
      'verifiedPublisher.verifiedPublisherId' = $sp.VerifiedPublisher.VerifiedPublisherId
      secretDisplayName                     = ''
      secretStartDateTime                   = ''
      secretEndDateTime                     = ''
    }
  } else {
    foreach ($cred in $creds) {
      [PSCustomObject]@{
        id                                    = $sp.Id
        appId                                 = $sp.AppId
        displayName                           = $sp.DisplayName
        servicePrincipalType                  = $sp.ServicePrincipalType
        'verifiedPublisher.displayName'       = $sp.VerifiedPublisher.DisplayName
        'verifiedPublisher.verifiedPublisherId' = $sp.VerifiedPublisher.VerifiedPublisherId
        secretDisplayName                     = $cred.DisplayName
        secretStartDateTime                   = $cred.StartDateTime
        secretEndDateTime                     = $cred.EndDateTime
      }
    }
  }
} | Export-Csv -Path "service-principals.csv" -NoTypeInformation -Encoding utf8
```

Example minimal CSV combining OAuth consent and service principal columns on a single row (fictional data):

```csv
displayName,consentType,scope,verifiedPublisher,secretStartDateTime,secretEndDateTime
"Cymru Cloud Connector",AllPrincipals,"Mail.ReadWrite offline_access",null,2025-01-15T09:00:00Z,2029-01-15T09:00:00Z
```

A single CSV row containing both service principal columns and OAuth grant columns is evaluated against both rule sets automatically.

## Option 3: Microsoft Graph Explorer REST Queries

You can run read-only `GET` requests in Microsoft Graph Explorer and paste the raw `{ "value": [...] }` JSON response directly into Tab 1:

- **Service principals:**
  ```text
  GET https://graph.microsoft.com/v1.0/servicePrincipals?$select=id,appId,displayName,servicePrincipalType,verifiedPublisher,passwordCredentials&$top=999
  ```
- **Delegated OAuth2 permission grants:**
  ```text
  GET https://graph.microsoft.com/v1.0/oauth2PermissionGrants?$top=999
  ```
- **Application role assignments for a specific service principal:**
  ```text
  GET https://graph.microsoft.com/v1.0/servicePrincipals/{servicePrincipalId}/appRoleAssignments
  ```

If your tenant has more than 999 objects, follow `@odata.nextLink` in Graph Explorer or use the PowerShell script with `-All` so no records are missed.

## Exact Fields and Column Aliases Recognised by Tab 1

Header and property matching is case-insensitive and ignores underscores, hyphens, and spaces (dots are preserved for nested CSV paths).

### `servicePrincipals`

| Logical Field | Accepted Property / Column Names | Notes |
| --- | --- | --- |
| Object ID | `id`, `objectId`, `servicePrincipalId` | Used to cross-reference grants and app role assignments. |
| Application ID | `appId`, `applicationId` | Shown on findings and used as secondary lookup key. |
| Display Name | `displayName`, `appDisplayName`, `name` | Preferred human-readable application name. |
| Principal Type | `servicePrincipalType` | Records with `ManagedIdentity` skip the unverified publisher check. |
| Verified Publisher | `verifiedPublisher` (object, JSON string, or plain string), `verifiedPublisher.displayName`, `verifiedPublisherDisplayName`, `verifiedPublisher.verifiedPublisherId`, `verifiedPublisherId` | Strings `"null"`, `"none"`, or `"unverified"` are treated as unverified (`null`). |
| Client Secrets | `passwordCredentials`, `secrets` (array or JSON string), or flattened: `passwordCredentials.endDateTime`, `secretEndDateTime`, `credentialEndDateTime`, `endDateTime`, `passwordCredentials.startDateTime`, `secretStartDateTime`, `credentialStartDateTime`, `startDateTime`, `passwordCredentials.displayName`, `secretDisplayName`, `credentialDisplayName`, `passwordCredentials.keyId`, `keyId` | Requires a valid ISO 8601 `endDateTime` to evaluate expiry and lifetime. |
| Auxiliary Classification Fields | `appOwnerOrganizationId`, `publisherName` | Help identify a record as a `servicePrincipal` during heuristic classification. |

### `oauth2PermissionGrants`

| Logical Field | Accepted Property / Column Names | Notes |
| --- | --- | --- |
| Grant ID | `id` | Optional identifier. |
| Client Principal ID | `clientId`, `servicePrincipalId` | Matched against `servicePrincipals[].id` for display name resolution. |
| Application ID | `appId` | Matched against `servicePrincipals[].appId` if present. |
| Application Name | `appDisplayName`, `clientDisplayName`, `displayName` | Used if no matching service principal is included. |
| Consent Type | `consentType` | `AllPrincipals` triggers the tenant-wide consent rule; `Principal` is single-user consent. |
| User Principal ID | `principalId` | Present for `Principal` grants, `null` for `AllPrincipals`. |
| Resource | `resourceId`, `resourceDisplayName` | Contextual metadata. |
| Delegated Scopes | `scope` (string), `scopes` (string or string array) | Split on whitespace, commas, or semicolons (`[\s,;]+`). |

### `appRoleAssignments`

| Logical Field | Accepted Property / Column Names | Notes |
| --- | --- | --- |
| Assignment ID | `id` | Optional identifier. |
| Principal ID | `principalId`, `servicePrincipalId` | Matched against `servicePrincipals[].id` for display name resolution. |
| Principal Name | `principalDisplayName`, `appDisplayName`, `displayName` | Used if no matching service principal is included. |
| Application ID | `appId` | Matched against `servicePrincipals[].appId` if present. |
| Resource | `resourceId`, `resourceDisplayName` | Contextual metadata. |
| App Role GUID | `appRoleId` | Resolved automatically against the built-in Microsoft Graph high-risk GUID map (case-insensitive, optional `{...}` braces supported). |
| Explicit Permission Name | `appRoleName`, `roleName`, `permission`, `scope` | Optional human-readable permission names (split on whitespace, commas, or semicolons). |

## Troubleshooting Common Errors

### Malformed JSON

- **`Unable to parse JSON export: ...`**: Check for trailing commas, truncated output from a copy-paste, or PowerShell console wrapping. Re-export using `Out-File -Encoding utf8` and upload the file directly instead of copying from a terminal window.
- **`Malformed Microsoft Graph OData wrapper: expected the "value" property to be an array.`**: Ensure the pasted JSON came from a list endpoint (such as `/servicePrincipals` or `/oauth2PermissionGrants`) rather than an error payload.
- **`The Microsoft Graph OData wrapper contains an empty "value" array with no records to analyse.`**: Your query returned zero items. Verify you are signed into the expected tenant and have granted read-only scopes (`Application.Read.All`, `Directory.Read.All`, `DelegatedPermissionGrant.Read.All`).

### Malformed CSV

- **`Malformed CSV export: unclosed double quote detected.`**: A quoted field is missing its closing `"` or was truncated mid-file.
- **`Malformed CSV export: unexpected characters appeared immediately after a closing double quote.`**: Check for stray text outside quotes (such as `"App Name"Extra,Mail.Read`). Internal quotes inside a quoted field must be doubled as `""`.
- **`Malformed CSV export: unexpected double quote inside an unquoted field.`**: Wrap any field containing `"` in double quotes and escape internal quotes as `""`.
- **`Unable to parse CSV export. Ensure the file contains a header row and at least one data row.`**: Check that the CSV is not empty or header-only.

### No Recognised Records

- **`No recognised Microsoft Entra servicePrincipals, oauth2PermissionGrants, or appRoleAssignments records were found in this export.`**: Verify your JSON keys or CSV column headers match the recognised field names above. For example, exporting Microsoft Entra `applications` (app registrations) without `servicePrincipalType`, `verifiedPublisher`, `passwordCredentials`, `consentType`, `scope`, or `appRoleId` may not contain recognised fields unless `appId` or `passwordCredentials` is present.

### Missing Application Display Names

Microsoft Graph's `/oauth2PermissionGrants` endpoint returns `clientId` (the service principal's object ID) rather than `displayName`. When an `oauth2PermissionGrants` export is uploaded on its own, Tab 1 falls back through `appDisplayName` -> `displayName` -> `clientId` -> `appId` -> `OAuth Grant #N`.

To see human-readable application names on every finding, use **Option 1 (Combined JSON)** so `servicePrincipals` are loaded alongside `oauth2PermissionGrants` and `appRoleAssignments`.

### GUID-Only `appRoleAssignments`

Raw Microsoft Graph `/appRoleAssignments` responses contain only an `appRoleId` GUID (for example, `9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8`) and no permission name string. Tab 1 resolves all 8 mapped high-risk Microsoft Graph `appRoleId` GUIDs automatically, including uppercase GUIDs and GUIDs wrapped in `{...}` braces.

Default/user-access assignments with `appRoleId` `00000000-0000-0000-0000-000000000000` and unmapped benign GUIDs are ignored without error. See [docs/rules-reference.md](./rules-reference.md) for the exact table of mapped GUIDs.
