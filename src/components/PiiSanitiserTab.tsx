import { useMemo, useState } from 'react';
import {
  ALL_PII_CATEGORY_IDS,
  restorePiiTokens,
  sanitiseUkPii,
  type PiiCategoryId,
} from '../rules/piiRules';
import { SAMPLE_UK_SME_PROMPT } from '../data/samples';

export function PiiSanitiserTab() {
  const [promptInput, setPromptInput] = useState<string>('');
  // Selected categories and restore input live strictly in React memory (zero browser storage)
  const [enabledCategories, setEnabledCategories] = useState<
    Set<PiiCategoryId>
  >(() => new Set<PiiCategoryId>(ALL_PII_CATEGORY_IDS));
  const [aiReplyInput, setAiReplyInput] = useState<string>('');
  const [copyStatus, setCopyStatus] = useState<'idle' | 'copied' | 'error'>(
    'idle'
  );
  const [restoreCopyStatus, setRestoreCopyStatus] = useState<
    'idle' | 'copied' | 'error'
  >('idle');

  const result = useMemo(
    () => sanitiseUkPii(promptInput, { enabledCategories }),
    [promptInput, enabledCategories]
  );

  const restoreResult = useMemo(
    () => restorePiiTokens(aiReplyInput, result.tokenMap),
    [aiReplyInput, result.tokenMap]
  );

  const allSelected = enabledCategories.size === ALL_PII_CATEGORY_IDS.length;
  const noneSelected = enabledCategories.size === 0;
  const activeTokenCount = Object.keys(result.tokenMap).length;

  const handleToggleCategory = (categoryId: PiiCategoryId) => {
    setEnabledCategories((prev) => {
      const next = new Set(prev);
      if (next.has(categoryId)) {
        next.delete(categoryId);
      } else {
        next.add(categoryId);
      }
      return next;
    });
    setCopyStatus('idle');
  };

  const handleSelectAllCategories = () => {
    setEnabledCategories(new Set<PiiCategoryId>(ALL_PII_CATEGORY_IDS));
    setCopyStatus('idle');
  };

  const handleClearAllCategories = () => {
    setEnabledCategories(new Set<PiiCategoryId>());
    setCopyStatus('idle');
  };

  const handleLoadSample = () => {
    setPromptInput(SAMPLE_UK_SME_PROMPT);
    setCopyStatus('idle');
  };

  const handleClear = () => {
    setPromptInput('');
    setAiReplyInput('');
    setCopyStatus('idle');
    setRestoreCopyStatus('idle');
  };

  const handleCopySanitised = async () => {
    if (!result.sanitisedText) return;
    try {
      await navigator.clipboard.writeText(result.sanitisedText);
      setCopyStatus('copied');
      window.setTimeout(() => setCopyStatus('idle'), 2500);
    } catch {
      setCopyStatus('error');
      window.setTimeout(() => setCopyStatus('idle'), 3000);
    }
  };

  const handleCopyRestored = async () => {
    if (!restoreResult.restoredText) return;
    try {
      await navigator.clipboard.writeText(restoreResult.restoredText);
      setRestoreCopyStatus('copied');
      window.setTimeout(() => setRestoreCopyStatus('idle'), 2500);
    } catch {
      setRestoreCopyStatus('error');
      window.setTimeout(() => setRestoreCopyStatus('idle'), 3000);
    }
  };

  return (
    <section
      aria-label="UK PII and AI Prompt Sanitiser"
      className="wrap-anywhere min-w-0 space-y-6"
    >
      <div className="rounded-xl border border-slate-200 border-t-2 border-t-sky-600 bg-white p-5 shadow-xs sm:p-6 dark:border-[#1e293b] dark:border-t-sky-400 dark:bg-[#111827] dark:shadow-lg dark:shadow-slate-950/40">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
          <div className="space-y-1.5">
            <div className="text-[11px] font-bold tracking-wider text-sky-700 uppercase dark:text-sky-400">
              In-Memory Prompt Redaction
            </div>
            <h2 className="text-lg font-bold tracking-tight text-slate-900 sm:text-xl dark:text-slate-50">
              UK PII &amp; AI Prompt Sanitiser
            </h2>
            <p className="max-w-3xl text-sm text-slate-600 dark:text-slate-300">
              Redact UK National Insurance numbers, postcodes, sort codes,
              8-digit bank account numbers, phone numbers, email addresses, IPv4
              addresses, Azure/Entra GUIDs, and common API tokens into stable,
              deterministic placeholders before pasting into an AI tool.
            </p>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={handleLoadSample}
              className="inline-flex items-center justify-center gap-2 rounded-lg border border-sky-700 bg-sky-600 px-4 py-2.5 text-sm font-bold text-white shadow-sm transition hover:bg-sky-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-500 dark:border-sky-300/60 dark:bg-sky-400 dark:text-slate-950 dark:hover:bg-sky-300"
            >
              <svg
                aria-hidden="true"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2.2"
                className="h-4 w-4"
              >
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  d="M14.752 11.168l-6.518-3.76A1 1 0 007 8.273v7.454a1 1 0 001.234.965l6.518-3.76a1 1 0 000-1.764z"
                />
              </svg>
              Load Sample UK SME Prompt
            </button>
            {(promptInput || aiReplyInput) && (
              <button
                type="button"
                onClick={handleClear}
                className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm font-semibold text-slate-700 transition hover:bg-slate-100 dark:border-[#334155] dark:bg-[#0b1120] dark:text-slate-200 dark:hover:border-slate-500 dark:hover:bg-slate-800"
              >
                Clear
              </button>
            )}
          </div>
        </div>

        <div className="mt-5 grid gap-5 lg:grid-cols-2">
          <div className="flex flex-col">
            <div className="mb-1.5 flex items-center justify-between">
              <label
                htmlFor="pii-raw-input"
                className="text-xs font-semibold tracking-wider text-slate-600 uppercase dark:text-slate-400"
              >
                Original Prompt / Text (Stays Local)
              </label>
              <span className="text-xs tabular-nums text-slate-500 dark:text-slate-400">
                {promptInput.length.toLocaleString('en-GB')} chars
              </span>
            </div>
            <textarea
              id="pii-raw-input"
              rows={15}
              value={promptInput}
              onChange={(e) => {
                setPromptInput(e.target.value);
                setCopyStatus('idle');
              }}
              placeholder="Paste text, support tickets, logs, or draft AI prompts here to redact UK PII and secrets locally..."
              className="wrap-anywhere font-mono w-full min-w-0 flex-1 rounded-lg border border-slate-300 bg-white p-3 text-xs leading-relaxed text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 focus:outline-none dark:border-[#1e293b] dark:bg-[#060b16] dark:text-slate-100 dark:placeholder:text-slate-500 dark:focus:border-sky-400"
            />
          </div>

          <div className="flex flex-col">
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <label
                htmlFor="pii-sanitised-output"
                className="text-xs font-semibold tracking-wider text-slate-600 uppercase dark:text-slate-400"
              >
                Sanitised Output
              </label>
              <button
                type="button"
                disabled={!result.sanitisedText}
                onClick={() => void handleCopySanitised()}
                className="inline-flex items-center justify-center rounded-md border border-emerald-700 bg-emerald-600 px-3 py-1 text-xs font-bold text-white shadow-xs transition hover:bg-emerald-700 disabled:cursor-not-allowed disabled:opacity-45 dark:border-emerald-400/50 dark:bg-emerald-500 dark:text-slate-950 dark:hover:bg-emerald-400"
              >
                {copyStatus === 'copied'
                  ? 'Copied Sanitised Text'
                  : copyStatus === 'error'
                    ? 'Clipboard Unavailable'
                    : 'Copy Sanitised Text'}
              </button>
            </div>
            <textarea
              id="pii-sanitised-output"
              rows={15}
              readOnly
              value={result.sanitisedText}
              placeholder="Sanitised output with deterministic tokens such as [UK_NINO_1], [EMAIL_1], and [AZURE_GUID_1] will appear here automatically..."
              className="wrap-anywhere font-mono w-full min-w-0 flex-1 rounded-lg border border-slate-300 bg-slate-50 p-3 text-xs leading-relaxed text-slate-900 placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none dark:border-[#1e293b] dark:bg-[#060b16] dark:text-emerald-300 dark:placeholder:text-slate-500"
            />
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs sm:p-6 dark:border-[#1e293b] dark:bg-[#111827]">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h3 className="text-base font-bold tracking-tight text-slate-900 dark:text-slate-100">
              Redaction Categories &amp; Breakdown
            </h3>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Tick or untick individual categories to control what gets
              redacted. Identical values reuse the same numbered token to
              preserve context.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={allSelected}
              onClick={handleSelectAllCategories}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-45 dark:border-[#334155] dark:bg-[#0b1120] dark:text-slate-200 dark:hover:border-sky-400/60"
            >
              Select All
            </button>
            <button
              type="button"
              disabled={noneSelected}
              onClick={handleClearAllCategories}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-45 dark:border-[#334155] dark:bg-[#0b1120] dark:text-slate-200 dark:hover:border-sky-400/60"
            >
              Deselect All
            </button>
            <span className="inline-flex items-center rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-bold tabular-nums text-slate-900 dark:border-[#334155] dark:bg-[#0b1120] dark:text-slate-100">
              {result.totalRedactions} redaction
              {result.totalRedactions === 1 ? '' : 's'}
            </span>
            <span className="inline-flex items-center rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium tabular-nums text-slate-600 dark:border-[#334155] dark:bg-[#0b1120] dark:text-slate-300">
              {result.uniqueValuesRedacted} unique
            </span>
          </div>
        </div>

        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {result.categories.map((cat) => {
            const isEnabled = enabledCategories.has(cat.id);
            const active = isEnabled && cat.count > 0;
            return (
              <label
                key={cat.id}
                className={`block cursor-pointer rounded-lg border p-3.5 transition select-none ${
                  !isEnabled
                    ? 'border-slate-200 bg-slate-100/70 opacity-65 dark:border-[#1e293b] dark:bg-[#0b1120]/50'
                    : active
                      ? 'border-sky-300 bg-sky-50/60 dark:border-sky-400/45 dark:bg-sky-500/10'
                      : 'border-slate-200 bg-slate-50/70 hover:border-slate-300 dark:border-[#1e293b] dark:bg-[#0b1120] dark:hover:border-[#334155]'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="flex items-start gap-2 text-xs font-semibold text-slate-700 dark:text-slate-200">
                    <input
                      type="checkbox"
                      checked={isEnabled}
                      onChange={() => handleToggleCategory(cat.id)}
                      className="mt-0.5 h-3.5 w-3.5 rounded border-slate-300 text-sky-600 focus:ring-sky-500 dark:border-slate-600 dark:bg-[#060b16]"
                    />
                    <span className="wrap-anywhere min-w-0">{cat.label}</span>
                  </span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-xs font-bold tabular-nums ${
                      active
                        ? 'bg-sky-600 text-white dark:bg-sky-400 dark:text-slate-950'
                        : 'bg-slate-200 text-slate-600 dark:bg-[#1e293b] dark:text-slate-400'
                    }`}
                  >
                    {cat.count}
                  </span>
                </div>
                <div className="mt-2 flex items-center justify-between gap-2 pl-5.5">
                  <code className="truncate text-[11px] text-slate-500 dark:text-slate-400">
                    {cat.tokenExample}
                  </code>
                  {!isEnabled ? (
                    <span className="shrink-0 text-[11px] text-slate-500 dark:text-slate-400">
                      Off
                    </span>
                  ) : (
                    active && (
                      <span className="shrink-0 text-[11px] font-medium text-sky-700 dark:text-sky-300">
                        {cat.uniqueCount} unique
                      </span>
                    )
                  )}
                </div>
              </label>
            );
          })}
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs sm:p-6 dark:border-[#1e293b] dark:bg-[#111827]">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-base font-bold tracking-tight text-slate-900 dark:text-slate-100">
                Restore Tokens
              </h3>
              <span className="inline-flex items-center rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-800 dark:border-emerald-500/35 dark:bg-emerald-500/12 dark:text-emerald-300">
                In-Memory Only · Zero Browser Storage
              </span>
            </div>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              Paste an AI tool&apos;s redacted reply containing placeholders
              such as{' '}
              <code className="rounded bg-slate-100 px-1 py-0.5 text-xs text-slate-800 dark:bg-[#0b1120] dark:text-sky-300">
                [EMAIL_1]
              </code>{' '}
              or{' '}
              <code className="rounded bg-slate-100 px-1 py-0.5 text-xs text-slate-800 dark:bg-[#0b1120] dark:text-sky-300">
                [UK_NINO_1]
              </code>{' '}
              to swap them back to the original values from your current
              session. Refreshing the page or clicking Clear wipes all mappings
              from memory.
            </p>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <span className="inline-flex items-center rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-semibold tabular-nums text-slate-700 dark:border-[#334155] dark:bg-[#0b1120] dark:text-slate-300">
              {activeTokenCount} session token
              {activeTokenCount === 1 ? '' : 's'} in memory
            </span>
            {aiReplyInput && (
              <button
                type="button"
                onClick={() => {
                  setAiReplyInput('');
                  setRestoreCopyStatus('idle');
                }}
                className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 dark:border-[#334155] dark:bg-[#0b1120] dark:text-slate-200 dark:hover:border-slate-500"
              >
                Clear Reply
              </button>
            )}
          </div>
        </div>

        <div className="mt-4 grid gap-5 lg:grid-cols-2">
          <div className="flex flex-col">
            <div className="mb-1.5 flex items-center justify-between">
              <label
                htmlFor="pii-restore-input"
                className="text-xs font-semibold tracking-wider text-slate-600 uppercase dark:text-slate-400"
              >
                AI Reply with Tokens
              </label>
              {aiReplyInput && (
                <span className="text-xs tabular-nums text-slate-500 dark:text-slate-400">
                  {restoreResult.restoredCount} token
                  {restoreResult.restoredCount === 1 ? '' : 's'} restored
                </span>
              )}
            </div>
            <textarea
              id="pii-restore-input"
              rows={8}
              value={aiReplyInput}
              onChange={(e) => {
                setAiReplyInput(e.target.value);
                setRestoreCopyStatus('idle');
              }}
              placeholder="Paste the AI's response here (e.g. 'Please contact [EMAIL_1] regarding [UK_NINO_1] at [UK_POSTCODE_1].')..."
              className="wrap-anywhere font-mono w-full min-w-0 flex-1 rounded-lg border border-slate-300 bg-white p-3 text-xs leading-relaxed text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 focus:outline-none dark:border-[#1e293b] dark:bg-[#060b16] dark:text-slate-100 dark:placeholder:text-slate-500 dark:focus:border-sky-400"
            />
          </div>

          <div className="flex flex-col">
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <label
                htmlFor="pii-restored-output"
                className="text-xs font-semibold tracking-wider text-slate-600 uppercase dark:text-slate-400"
              >
                Restored Local Output
              </label>
              <button
                type="button"
                disabled={!restoreResult.restoredText}
                onClick={() => void handleCopyRestored()}
                className="inline-flex items-center justify-center rounded-md border border-slate-800 bg-slate-900 px-3 py-1 text-xs font-bold text-white shadow-xs transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-45 dark:border-sky-400/50 dark:bg-sky-500/15 dark:text-sky-300 dark:hover:bg-sky-500/25"
              >
                {restoreCopyStatus === 'copied'
                  ? 'Copied Restored Text'
                  : restoreCopyStatus === 'error'
                    ? 'Clipboard Unavailable'
                    : 'Copy Restored Text'}
              </button>
            </div>
            <textarea
              id="pii-restored-output"
              rows={8}
              readOnly
              value={restoreResult.restoredText}
              placeholder="Restored text with original local values swapped back in will appear here..."
              className="wrap-anywhere font-mono w-full min-w-0 flex-1 rounded-lg border border-slate-300 bg-slate-50 p-3 text-xs leading-relaxed text-slate-900 placeholder:text-slate-400 focus:border-sky-500 focus:outline-none dark:border-[#1e293b] dark:bg-[#060b16] dark:text-slate-100 dark:placeholder:text-slate-500"
            />
          </div>
        </div>

        {restoreResult.unmatchedTokens.length > 0 && (
          <div
            role="status"
            className="wrap-anywhere mt-3 rounded-lg border border-amber-200 bg-amber-50/80 px-3.5 py-2.5 text-xs text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/12 dark:text-amber-200"
          >
            <strong className="font-semibold">Unmatched tokens:</strong>{' '}
            {restoreResult.unmatchedTokens.join(', ')} (not present in the
            current sanitised prompt).
          </div>
        )}
      </div>
    </section>
  );
}
