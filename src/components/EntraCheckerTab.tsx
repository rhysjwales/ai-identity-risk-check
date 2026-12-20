import { useMemo, useRef, useState } from 'react';
import type { ChangeEvent, DragEvent } from 'react';
import {
  analyseEntraExport,
  generateEntraMarkdownReport,
  type EntraFinding,
  type RiskSeverity,
} from '../rules/entraRules';
import { SAMPLE_ENTRA_TENANT_EXPORT } from '../data/samples';

const SEVERITIES: readonly RiskSeverity[] = [
  'Critical',
  'High',
  'Medium',
  'Low',
];

const SEVERITY_FILTER_OPTIONS: readonly (RiskSeverity | 'All')[] = [
  'All',
  'Critical',
  'High',
  'Medium',
  'Low',
];

function filterPillClasses(
  option: RiskSeverity | 'All',
  isSelected: boolean
): string {
  if (!isSelected) {
    return 'border-slate-300 bg-white text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800';
  }
  switch (option) {
    case 'All':
      return 'border-indigo-600 bg-indigo-600 text-white dark:border-indigo-500 dark:bg-indigo-500';
    case 'Critical':
      return 'border-red-600 bg-red-600 text-white dark:border-red-500 dark:bg-red-500';
    case 'High':
      return 'border-orange-500 bg-orange-500 text-white dark:border-orange-500 dark:bg-orange-500';
    case 'Medium':
      return 'border-amber-500 bg-amber-500 text-slate-950 dark:border-amber-400 dark:bg-amber-400 dark:text-slate-950';
    case 'Low':
      return 'border-sky-600 bg-sky-600 text-white dark:border-sky-500 dark:bg-sky-500';
  }
}

function severityBadgeClasses(severity: RiskSeverity): string {
  switch (severity) {
    case 'Critical':
      return 'bg-red-100 text-red-800 border-red-200 dark:bg-red-950/60 dark:text-red-300 dark:border-red-800/70';
    case 'High':
      return 'bg-orange-100 text-orange-800 border-orange-200 dark:bg-orange-950/60 dark:text-orange-300 dark:border-orange-800/70';
    case 'Medium':
      return 'bg-amber-100 text-amber-900 border-amber-200 dark:bg-amber-950/60 dark:text-amber-300 dark:border-amber-800/70';
    case 'Low':
      return 'bg-sky-100 text-sky-800 border-sky-200 dark:bg-sky-950/60 dark:text-sky-300 dark:border-sky-800/70';
  }
}

function severityCardAccent(severity: RiskSeverity): string {
  switch (severity) {
    case 'Critical':
      return 'border-l-red-600 dark:border-l-red-500';
    case 'High':
      return 'border-l-orange-500 dark:border-l-orange-400';
    case 'Medium':
      return 'border-l-amber-500 dark:border-l-amber-400';
    case 'Low':
      return 'border-l-sky-500 dark:border-l-sky-400';
  }
}

function formatRecordType(recordType: EntraFinding['recordType']): string {
  switch (recordType) {
    case 'servicePrincipal':
      return 'servicePrincipals';
    case 'oauth2PermissionGrant':
      return 'oauth2PermissionGrants';
    case 'appRoleAssignment':
      return 'appRoleAssignments';
  }
}

export function EntraCheckerTab() {
  const [rawInput, setRawInput] = useState<string>('');
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<RiskSeverity | 'All'>(
    'All'
  );
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const [copyStatus, setCopyStatus] = useState<'idle' | 'copied' | 'error'>(
    'idle'
  );
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const analysis = useMemo(() => {
    if (!rawInput.trim()) {
      return null;
    }
    return analyseEntraExport(rawInput);
  }, [rawInput]);

  const filteredFindings = useMemo(() => {
    if (!analysis) return [];
    const trimmedQuery = searchQuery.trim().toLowerCase();
    return analysis.findings.filter((finding) => {
      if (severityFilter !== 'All' && finding.severity !== severityFilter) {
        return false;
      }
      if (!trimmedQuery) {
        return true;
      }
      const haystack = [
        finding.title,
        finding.appName,
        finding.appId ?? '',
        finding.evidence,
        finding.ruleId,
        formatRecordType(finding.recordType),
        finding.explanation,
        finding.remediation,
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(trimmedQuery);
    });
  }, [analysis, severityFilter, searchQuery]);

  const handleLoadSample = () => {
    setRawInput(SAMPLE_ENTRA_TENANT_EXPORT);
    setUploadedFileName('sample-cymru-tenant-export.json');
    setSeverityFilter('All');
    setSearchQuery('');
    setCopyStatus('idle');
  };

  const handleClear = () => {
    setRawInput('');
    setUploadedFileName(null);
    setSeverityFilter('All');
    setSearchQuery('');
    setCopyStatus('idle');
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const readFileLocally = async (file: File) => {
    const text = await file.text();
    setRawInput(text);
    setUploadedFileName(file.name);
    setSeverityFilter('All');
    setSearchQuery('');
    setCopyStatus('idle');
  };

  const handleFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (file) {
      void readFileLocally(file);
    }
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setIsDragging(false);
    const file = event.dataTransfer.files?.[0];
    if (file) {
      void readFileLocally(file);
    }
  };

  const handleCopyMarkdown = async () => {
    if (!analysis || analysis.error) return;
    const markdown = generateEntraMarkdownReport(analysis);
    try {
      await navigator.clipboard.writeText(markdown);
      setCopyStatus('copied');
      window.setTimeout(() => setCopyStatus('idle'), 2500);
    } catch {
      setCopyStatus('error');
      window.setTimeout(() => setCopyStatus('idle'), 3000);
    }
  };

  const handleDownloadMarkdown = () => {
    if (!analysis || analysis.error) return;
    const now = new Date();
    const markdown = generateEntraMarkdownReport(analysis, now);
    const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `entra-risk-report-${now.toISOString().slice(0, 10)}.md`;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
  };

  return (
    <section aria-label="Entra and OAuth Consent Export Checker" className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
              Entra &amp; OAuth Consent Export Checker
            </h2>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              Upload or paste JSON or CSV exports of Microsoft Entra{' '}
              <code className="rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                servicePrincipals
              </code>
              ,{' '}
              <code className="rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                oauth2PermissionGrants
              </code>
              , or{' '}
              <code className="rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-800 dark:bg-slate-800 dark:text-slate-200">
                appRoleAssignments
              </code>{' '}
              to flag risky Graph permissions, tenant-wide grants, unverified
              publishers, and client secret hygiene issues locally.
            </p>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleLoadSample}
              className="inline-flex items-center justify-center rounded-lg bg-indigo-600 px-3.5 py-2 text-sm font-medium text-white shadow-xs transition hover:bg-indigo-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600 dark:bg-indigo-500 dark:hover:bg-indigo-400"
            >
              Load Sample Tenant Export
            </button>
            {rawInput && (
              <button
                type="button"
                onClick={handleClear}
                className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm font-medium text-slate-700 transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                Clear
              </button>
            )}
          </div>
        </div>

        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
          className={`mt-4 rounded-lg border-2 border-dashed p-4 transition ${
            isDragging
              ? 'border-indigo-500 bg-indigo-50/60 dark:border-indigo-400 dark:bg-indigo-950/30'
              : 'border-slate-300 bg-slate-50/70 dark:border-slate-700 dark:bg-slate-950/40'
          }`}
        >
          <div className="flex flex-col items-start justify-between gap-3 sm:flex-row sm:items-center">
            <div className="text-sm text-slate-600 dark:text-slate-300">
              <span className="font-medium text-slate-800 dark:text-slate-100">
                Drop a JSON or CSV export file here
              </span>{' '}
              or select a file from disk. Everything is parsed directly in your
              browser memory.
              {uploadedFileName && (
                <span className="ml-2 inline-flex items-center rounded-md bg-emerald-100 px-2 py-0.5 text-xs font-medium text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300">
                  Loaded: {uploadedFileName}
                </span>
              )}
            </div>
            <label className="inline-flex cursor-pointer items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 shadow-xs transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700">
              Upload JSON / CSV
              <input
                ref={fileInputRef}
                type="file"
                accept=".json,.csv,application/json,text/csv,text/plain"
                onChange={handleFileChange}
                className="sr-only"
              />
            </label>
          </div>
        </div>

        <div className="mt-4">
          <label
            htmlFor="entra-export-input"
            className="mb-1.5 block text-xs font-medium tracking-wide text-slate-600 uppercase dark:text-slate-400"
          >
            Or paste JSON / CSV export directly
          </label>
          <textarea
            id="entra-export-input"
            rows={8}
            value={rawInput}
            onChange={(e) => {
              setRawInput(e.target.value);
              setUploadedFileName(null);
            }}
            spellCheck={false}
            placeholder='Paste Microsoft Graph JSON (array, { "value": [...] }, or combined export) or CSV rows here...'
            className="font-mono w-full rounded-lg border border-slate-300 bg-white p-3 text-xs leading-relaxed text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500"
          />
        </div>
      </div>

      {analysis?.error && (
        <div
          role="alert"
          className="rounded-xl border border-red-200 bg-red-50 p-4 text-sm text-red-800 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-300"
        >
          <strong className="font-semibold">Unable to analyse export:</strong>{' '}
          {analysis.error}
        </div>
      )}

      {analysis && !analysis.error && (
        <div className="space-y-5">
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Analysis Summary
                </h3>
                <p className="mt-0.5 text-sm text-slate-600 dark:text-slate-400">
                  Analysed {analysis.summary.totalRecords} record
                  {analysis.summary.totalRecords === 1 ? '' : 's'} (
                  {analysis.summary.servicePrincipalsCount} service principals,{' '}
                  {analysis.summary.oauth2PermissionGrantsCount} OAuth grants,{' '}
                  {analysis.summary.appRoleAssignmentsCount} app role
                  assignments) from {analysis.format.toUpperCase()}.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleCopyMarkdown()}
                  className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-800 shadow-xs transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
                >
                  {copyStatus === 'copied'
                    ? 'Copied Markdown Report'
                    : copyStatus === 'error'
                      ? 'Clipboard Unavailable'
                      : 'Copy Markdown Report'}
                </button>
                <button
                  type="button"
                  onClick={handleDownloadMarkdown}
                  className="inline-flex items-center justify-center rounded-lg bg-slate-900 px-3.5 py-2 text-sm font-medium text-white shadow-xs transition hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200"
                >
                  Download Markdown Report
                </button>
              </div>
            </div>

            <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-5">
              <button
                type="button"
                onClick={() => setSeverityFilter('All')}
                className={`rounded-lg border p-3 text-left transition ${
                  severityFilter === 'All'
                    ? 'border-indigo-500 bg-indigo-50/70 ring-1 ring-indigo-500 dark:border-indigo-400 dark:bg-indigo-950/40'
                    : 'border-slate-200 bg-slate-50 hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-950/60 dark:hover:bg-slate-800/70'
                }`}
              >
                <div className="text-xs font-medium text-slate-600 dark:text-slate-400">
                  Total Findings
                </div>
                <div className="mt-1 text-2xl font-bold text-slate-900 dark:text-slate-100">
                  {analysis.summary.totalFindings}
                </div>
              </button>

              {SEVERITIES.map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  className={`rounded-lg border p-3 text-left transition ${
                    severityFilter === sev
                      ? 'border-indigo-500 bg-indigo-50/70 ring-1 ring-indigo-500 dark:border-indigo-400 dark:bg-indigo-950/40'
                      : 'border-slate-200 bg-slate-50 hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-950/60 dark:hover:bg-slate-800/70'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
                      {sev}
                    </span>
                    <span
                      className={`inline-block h-2 w-2 rounded-full ${
                        sev === 'Critical'
                          ? 'bg-red-600'
                          : sev === 'High'
                            ? 'bg-orange-500'
                            : sev === 'Medium'
                              ? 'bg-amber-500'
                              : 'bg-sky-500'
                      }`}
                    />
                  </div>
                  <div className="mt-1 text-2xl font-bold text-slate-900 dark:text-slate-100">
                    {analysis.summary.countsBySeverity[sev]}
                  </div>
                </button>
              ))}
            </div>
          </div>

          {analysis.summary.totalFindings > 0 && (
            <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs dark:border-slate-800 dark:bg-slate-900">
              <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
                <div
                  role="group"
                  aria-label="Filter findings by severity"
                  className="flex flex-wrap items-center gap-2"
                >
                  {SEVERITY_FILTER_OPTIONS.map((option) => {
                    const count =
                      option === 'All'
                        ? analysis.summary.totalFindings
                        : analysis.summary.countsBySeverity[option];
                    const isSelected = severityFilter === option;
                    return (
                      <button
                        key={option}
                        type="button"
                        aria-pressed={isSelected}
                        onClick={() => setSeverityFilter(option)}
                        className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold transition ${filterPillClasses(option, isSelected)}`}
                      >
                        <span>{option}</span>
                        <span
                          className={`rounded-full px-1.5 py-0.25 text-[11px] ${
                            isSelected
                              ? 'bg-black/15 text-current'
                              : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
                          }`}
                        >
                          {count}
                        </span>
                      </button>
                    );
                  })}
                </div>

                <div className="flex flex-1 items-center gap-2 lg:max-w-sm">
                  <label htmlFor="entra-findings-search" className="sr-only">
                    Search findings
                  </label>
                  <div className="relative flex-1">
                    <input
                      id="entra-findings-search"
                      type="search"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="Filter by app, scope, GUID, or rule..."
                      className="w-full rounded-lg border border-slate-300 bg-white py-1.5 pr-8 pl-3 text-sm text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500"
                    />
                    {searchQuery && (
                      <button
                        type="button"
                        onClick={() => setSearchQuery('')}
                        aria-label="Clear search filter"
                        className="absolute top-1/2 right-2 -translate-y-1/2 rounded px-1 text-xs font-medium text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
                      >
                        Clear
                      </button>
                    )}
                  </div>
                </div>
              </div>

              {(severityFilter !== 'All' || searchQuery.trim().length > 0) && (
                <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-2.5 text-xs text-slate-600 dark:border-slate-800 dark:text-slate-400">
                  <span>
                    Showing {filteredFindings.length} of{' '}
                    {analysis.summary.totalFindings} finding
                    {analysis.summary.totalFindings === 1 ? '' : 's'}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      setSeverityFilter('All');
                      setSearchQuery('');
                    }}
                    className="font-medium text-indigo-600 hover:underline dark:text-indigo-400"
                  >
                    Reset filters
                  </button>
                </div>
              )}
            </div>
          )}

          {filteredFindings.length === 0 ? (
            <div className="rounded-xl border border-emerald-200 bg-emerald-50/80 p-6 text-center text-sm text-emerald-900 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200">
              {analysis.summary.totalFindings === 0
                ? 'No risky Graph scopes, tenant-wide grants, unverified publishers, or client secret hygiene issues were detected in this export.'
                : 'No findings match the active severity filter and search query.'}
            </div>
          ) : (
            <div className="space-y-3">
              {filteredFindings.map((finding) => (
                <article
                  key={finding.id}
                  className={`rounded-xl border border-l-4 border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900 ${severityCardAccent(finding.severity)}`}
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`inline-flex items-center rounded-md border px-2.5 py-0.5 text-xs font-semibold ${severityBadgeClasses(finding.severity)}`}
                    >
                      {finding.severity}
                    </span>
                    <h4 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                      {finding.title}
                    </h4>
                    <span className="ml-auto rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                      {formatRecordType(finding.recordType)}
                    </span>
                  </div>

                  <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-slate-700 dark:text-slate-300">
                    <span>
                      <strong className="font-medium text-slate-900 dark:text-slate-100">
                        Application:
                      </strong>{' '}
                      {finding.appName}
                    </span>
                    {finding.appId && (
                      <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                        ID: {finding.appId}
                      </span>
                    )}
                  </div>

                  <div className="mt-3 rounded-lg bg-slate-50 px-3 py-2 font-mono text-xs text-slate-800 dark:bg-slate-950 dark:text-slate-200">
                    {finding.evidence}
                  </div>

                  <div className="mt-3 grid gap-3 sm:grid-cols-2">
                    <div>
                      <div className="text-xs font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">
                        Why It Matters
                      </div>
                      <p className="mt-1 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                        {finding.explanation}
                      </p>
                    </div>
                    <div>
                      <div className="text-xs font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">
                        Recommended Remediation
                      </div>
                      <p className="mt-1 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                        {finding.remediation}
                      </p>
                    </div>
                  </div>
                </article>
              ))}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
