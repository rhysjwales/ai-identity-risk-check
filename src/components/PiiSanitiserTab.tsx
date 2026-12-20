import { useMemo, useState } from 'react';
import { sanitiseUkPii } from '../rules/piiRules';
import { SAMPLE_UK_SME_PROMPT } from '../data/samples';

export function PiiSanitiserTab() {
  const [promptInput, setPromptInput] = useState<string>('');
  const [copyStatus, setCopyStatus] = useState<'idle' | 'copied' | 'error'>(
    'idle'
  );

  const result = useMemo(() => sanitiseUkPii(promptInput), [promptInput]);

  const handleLoadSample = () => {
    setPromptInput(SAMPLE_UK_SME_PROMPT);
    setCopyStatus('idle');
  };

  const handleClear = () => {
    setPromptInput('');
    setCopyStatus('idle');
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

  return (
    <section
      aria-label="UK PII and AI Prompt Sanitiser"
      className="space-y-6"
    >
      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
              UK PII &amp; AI Prompt Sanitiser
            </h2>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              Redact UK National Insurance numbers, postcodes, sort codes,
              8-digit bank account numbers, phone numbers, email addresses, IPv4
              addresses, Azure/Entra GUIDs, and common API tokens into stable,
              deterministic placeholders before pasting into an AI tool.
            </p>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleLoadSample}
              className="inline-flex items-center justify-center rounded-lg bg-indigo-600 px-3.5 py-2 text-sm font-medium text-white shadow-xs transition hover:bg-indigo-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600 dark:bg-indigo-500 dark:hover:bg-indigo-400"
            >
              Load Sample UK SME Prompt
            </button>
            {promptInput && (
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

        <div className="mt-5 grid gap-5 lg:grid-cols-2">
          <div className="flex flex-col">
            <div className="mb-1.5 flex items-center justify-between">
              <label
                htmlFor="pii-raw-input"
                className="text-xs font-semibold tracking-wide text-slate-600 uppercase dark:text-slate-400"
              >
                Original Prompt / Text (Stays Local)
              </label>
              <span className="text-xs text-slate-500 dark:text-slate-400">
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
              className="font-mono w-full flex-1 rounded-lg border border-slate-300 bg-white p-3 text-xs leading-relaxed text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500"
            />
          </div>

          <div className="flex flex-col">
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <label
                htmlFor="pii-sanitised-output"
                className="text-xs font-semibold tracking-wide text-slate-600 uppercase dark:text-slate-400"
              >
                Sanitised Output
              </label>
              <button
                type="button"
                disabled={!result.sanitisedText}
                onClick={() => void handleCopySanitised()}
                className="inline-flex items-center justify-center rounded-md bg-emerald-600 px-3 py-1 text-xs font-semibold text-white shadow-xs transition hover:bg-emerald-700 disabled:cursor-not-allowed disabled:opacity-45 dark:bg-emerald-500 dark:text-slate-950 dark:hover:bg-emerald-400"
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
              className="font-mono w-full flex-1 rounded-lg border border-slate-300 bg-slate-50 p-3 text-xs leading-relaxed text-slate-900 placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950/80 dark:text-emerald-200 dark:placeholder:text-slate-500"
            />
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Redaction Breakdown
            </h3>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Identical values reuse the same numbered token so your prompt
              keeps full context without exposing sensitive data.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <span className="inline-flex items-center rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-sm font-semibold text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100">
              {result.totalRedactions} redaction
              {result.totalRedactions === 1 ? '' : 's'}
            </span>
            <span className="inline-flex items-center rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-sm text-slate-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300">
              {result.uniqueValuesRedacted} unique
            </span>
          </div>
        </div>

        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {result.categories.map((cat) => {
            const active = cat.count > 0;
            return (
              <div
                key={cat.id}
                className={`rounded-lg border p-3.5 transition ${
                  active
                    ? 'border-indigo-200 bg-indigo-50/50 dark:border-indigo-900/70 dark:bg-indigo-950/30'
                    : 'border-slate-200 bg-slate-50/70 dark:border-slate-800 dark:bg-slate-950/40'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    {cat.label}
                  </span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-xs font-bold ${
                      active
                        ? 'bg-indigo-600 text-white dark:bg-indigo-500'
                        : 'bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-400'
                    }`}
                  >
                    {cat.count}
                  </span>
                </div>
                <div className="mt-2 flex items-center justify-between gap-2">
                  <code className="truncate text-[11px] text-slate-500 dark:text-slate-400">
                    {cat.tokenExample}
                  </code>
                  {active && (
                    <span className="shrink-0 text-[11px] text-indigo-700 dark:text-indigo-300">
                      {cat.uniqueCount} unique
                    </span>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}
