import { useState } from 'react';
import { EntraCheckerTab } from './components/EntraCheckerTab';
import { PiiSanitiserTab } from './components/PiiSanitiserTab';

type ActiveTab = 'entra' | 'pii';

export function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('entra');
  // Theme is held strictly in React state (zero localStorage, sessionStorage, or cookies)
  const [isDarkMode, setIsDarkMode] = useState<boolean>(false);

  return (
    <div className={isDarkMode ? 'dark' : ''}>
      <div className="flex min-h-screen flex-col bg-slate-50 text-slate-900 transition-colors dark:bg-slate-950 dark:text-slate-100">
        <header className="border-b border-slate-200 bg-white/90 backdrop-blur-xs dark:border-slate-800 dark:bg-slate-900/90">
          <div className="mx-auto flex max-w-6xl flex-col gap-4 px-4 py-4 sm:px-6 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex flex-col gap-1">
              <div className="flex flex-wrap items-center gap-2.5">
                <span
                  aria-hidden="true"
                  className="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-600 text-white shadow-xs dark:bg-indigo-500"
                >
                  <svg
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="2"
                    className="h-4 w-4"
                  >
                    <path
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      d="M12 3l7 4v5c0 4.97-3.05 9.16-7 10-3.95-.84-7-5.03-7-10V7l7-4z"
                    />
                    <path
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      d="M9.5 12.25l1.75 1.75 3.75-4"
                    />
                  </svg>
                </span>
                <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
                  AI &amp; Identity Risk Check
                </h1>
              </div>
              <p className="text-sm text-slate-600 dark:text-slate-400">
                Offline Microsoft Entra OAuth export analyser and UK PII prompt
                sanitiser.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <div
                className="inline-flex items-center gap-2 rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-xs font-semibold text-emerald-800 dark:border-emerald-800/70 dark:bg-emerald-950/60 dark:text-emerald-300"
                title="All processing runs strictly in browser memory with a strict Content Security Policy (connect-src 'none')."
              >
                <span
                  aria-hidden="true"
                  className="inline-block h-2 w-2 rounded-full bg-emerald-500"
                />
                100% Local · Offline-Safe · Zero Data Sent
              </div>

              <button
                type="button"
                onClick={() => setIsDarkMode((prev) => !prev)}
                aria-pressed={isDarkMode}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 shadow-xs transition hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                {isDarkMode ? (
                  <>
                    <svg
                      aria-hidden="true"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="2"
                      className="h-3.5 w-3.5"
                    >
                      <circle cx="12" cy="12" r="4" />
                      <path
                        strokeLinecap="round"
                        d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32l1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32l1.41-1.41"
                      />
                    </svg>
                    Light Mode
                  </>
                ) : (
                  <>
                    <svg
                      aria-hidden="true"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="2"
                      className="h-3.5 w-3.5"
                    >
                      <path
                        strokeLinecap="round"
                        strokeLinejoin="round"
                        d="M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z"
                      />
                    </svg>
                    Dark Mode
                  </>
                )}
              </button>
            </div>
          </div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6">
          <nav
            aria-label="Tool Sections"
            className="mb-6 flex flex-wrap gap-2 border-b border-slate-200 pb-3 dark:border-slate-800"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'entra'}
              onClick={() => setActiveTab('entra')}
              className={`rounded-lg px-4 py-2 text-sm font-semibold transition ${
                activeTab === 'entra'
                  ? 'bg-indigo-600 text-white shadow-xs dark:bg-indigo-500'
                  : 'text-slate-600 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-slate-100'
              }`}
            >
              1. Entra &amp; OAuth Consent Checker
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'pii'}
              onClick={() => setActiveTab('pii')}
              className={`rounded-lg px-4 py-2 text-sm font-semibold transition ${
                activeTab === 'pii'
                  ? 'bg-indigo-600 text-white shadow-xs dark:bg-indigo-500'
                  : 'text-slate-600 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-slate-100'
              }`}
            >
              2. UK PII &amp; AI Prompt Sanitiser
            </button>
          </nav>

          {activeTab === 'entra' ? <EntraCheckerTab /> : <PiiSanitiserTab />}
        </main>

        <footer className="mt-8 border-t border-slate-200 bg-white/70 py-5 text-xs text-slate-500 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-400">
          <div className="mx-auto flex max-w-6xl flex-col items-center justify-between gap-2 px-4 sm:flex-row sm:px-6">
            <p>
              Runs 100% locally in your browser. No network requests, analytics,
              cookies, or browser storage.
            </p>
            <div className="flex items-center gap-4">
              <a
                href="https://github.com/rhysjwales"
                target="_blank"
                rel="noopener noreferrer"
                className="font-medium text-slate-600 underline-offset-4 transition hover:text-indigo-600 hover:underline dark:text-slate-300 dark:hover:text-indigo-400"
              >
                github.com/rhysjwales
              </a>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                |
              </span>
              <a
                href="https://rhysj.wales"
                target="_blank"
                rel="noopener noreferrer"
                className="font-medium text-slate-600 underline-offset-4 transition hover:text-indigo-600 hover:underline dark:text-slate-300 dark:hover:text-indigo-400"
              >
                rhysj.wales
              </a>
            </div>
          </div>
        </footer>
      </div>
    </div>
  );
}
