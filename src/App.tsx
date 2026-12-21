import { useEffect, useState } from 'react';
import { EntraCheckerTab } from './components/EntraCheckerTab';
import { PiiSanitiserTab } from './components/PiiSanitiserTab';
import {
  getInitialOnlineState,
  getOfflineStatusInfo,
} from './utils/offlineStatus';

type ActiveTab = 'entra' | 'pii';

export function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('entra');
  // Theme is held strictly in React state (zero localStorage, sessionStorage, or cookies).
  // Defaults to dark-slate security-console mode on initial load.
  const [isDarkMode, setIsDarkMode] = useState<boolean>(true);
  const [isOnline, setIsOnline] = useState<boolean>(getInitialOnlineState);

  useEffect(() => {
    const handleOnline = () => setIsOnline(true);
    const handleOffline = () => setIsOnline(false);

    window.addEventListener('online', handleOnline);
    window.addEventListener('offline', handleOffline);
    return () => {
      window.removeEventListener('online', handleOnline);
      window.removeEventListener('offline', handleOffline);
    };
  }, []);

  useEffect(() => {
    const bg = isDarkMode ? '#0b1120' : '#f8fafc';
    const fg = isDarkMode ? '#f1f5f9' : '#0f172a';
    document.documentElement.style.backgroundColor = bg;
    document.documentElement.style.color = fg;
    document.body.style.backgroundColor = bg;
    document.body.style.color = fg;
  }, [isDarkMode]);

  const offlineStatus = getOfflineStatusInfo(isOnline);

  return (
    <div className={isDarkMode ? 'dark' : ''}>
      <div
        className={`flex min-h-screen flex-col text-slate-900 transition-colors dark:text-slate-100 ${
          isDarkMode ? 'console-shell-dark' : 'console-shell-light'
        }`}
      >
        <header className="border-b border-slate-200 bg-white/90 backdrop-blur-xs dark:border-[#1e293b] dark:bg-[#0b1120]/90">
          <div className="border-b border-slate-200/80 dark:border-[#1e293b]">
            <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-2 px-4 py-2.5 sm:px-6">
              <a
                href="/work/"
                className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-600 transition hover:text-sky-700 dark:text-slate-300 dark:hover:text-sky-400"
              >
                ← Back to rhysj.wales
              </a>

              <div className="flex flex-wrap items-center gap-2.5">
                <div
                  className="inline-flex items-center gap-2 rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1 text-xs font-semibold text-emerald-800 dark:border-emerald-500/35 dark:bg-emerald-500/10 dark:text-emerald-300"
                  title="All processing runs strictly in browser memory with a strict Content Security Policy (connect-src 'none')."
                >
                  <span
                    aria-hidden="true"
                    className="inline-block h-2 w-2 rounded-full bg-emerald-500 dark:bg-emerald-400"
                  />
                  100% Local · Offline-Safe · Zero Data Sent
                </div>

                <button
                  type="button"
                  onClick={() => setIsDarkMode((prev) => !prev)}
                  aria-pressed={isDarkMode}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-700 shadow-xs transition hover:border-slate-400 hover:bg-slate-100 dark:border-[#334155] dark:bg-[#111827] dark:text-slate-200 dark:hover:border-sky-400/60 dark:hover:text-sky-300"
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
          </div>

          <div className="mx-auto flex max-w-6xl flex-col gap-4 px-4 py-4 sm:px-6 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex flex-col gap-1">
              <div className="flex flex-wrap items-center gap-2.5">
                <span
                  aria-hidden="true"
                  className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-sky-600/20 bg-sky-600 text-white shadow-xs dark:border-sky-400/40 dark:bg-sky-500/15 dark:text-sky-400"
                >
                  <svg
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="2"
                    className="h-4.5 w-4.5"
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
                <h1 className="text-xl font-bold tracking-tight text-slate-900 sm:text-2xl dark:text-slate-50">
                  AI &amp; Identity Risk Check
                </h1>
              </div>
              <p className="text-sm text-slate-600 dark:text-slate-400">
                Offline Microsoft Entra OAuth consent analyser and UK PII prompt
                sanitiser.
              </p>
            </div>

            <div className="flex flex-col items-start gap-1.5 lg:items-end">
              <div
                role="status"
                aria-live="polite"
                className={`inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-semibold ${
                  offlineStatus.tone === 'emerald'
                    ? 'border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-500/40 dark:bg-emerald-500/12 dark:text-emerald-300'
                    : 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/12 dark:text-amber-300'
                }`}
              >
                <span
                  aria-hidden="true"
                  className={`inline-block h-2 w-2 shrink-0 rounded-full ${
                    offlineStatus.tone === 'emerald'
                      ? 'bg-emerald-500 dark:bg-emerald-400'
                      : 'bg-amber-500 dark:bg-amber-400'
                  }`}
                />
                <span className="uppercase tracking-wider text-[10px] opacity-80">
                  Offline Check
                </span>
                <span aria-hidden="true" className="opacity-40">
                  |
                </span>
                <span>{offlineStatus.label}</span>
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Strict Content Security Policy (
                <code className="rounded bg-slate-100 px-1 py-0.5 text-[11px] text-slate-800 dark:bg-[#111827] dark:text-sky-300">
                  connect-src &apos;none&apos;
                </code>
                ) blocks all network requests from this page.
              </p>
            </div>
          </div>
        </header>

        <main className="wrap-anywhere mx-auto w-full min-w-0 max-w-6xl flex-1 px-4 py-6 sm:px-6">
          <nav
            aria-label="Tool Sections"
            role="tablist"
            className="mb-6 flex flex-wrap gap-2 border-b border-slate-200 pb-3.5 dark:border-[#1e293b]"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'entra'}
              onClick={() => setActiveTab('entra')}
              className={`rounded-lg border px-4 py-2 text-sm font-semibold transition ${
                activeTab === 'entra'
                  ? 'border-sky-600 bg-sky-600 text-white shadow-xs dark:border-sky-400/70 dark:bg-sky-500 dark:text-slate-950'
                  : 'border-transparent text-slate-600 hover:border-slate-300 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:border-[#334155] dark:hover:bg-[#111827] dark:hover:text-slate-100'
              }`}
            >
              1. Entra &amp; OAuth Consent Checker
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'pii'}
              onClick={() => setActiveTab('pii')}
              className={`rounded-lg border px-4 py-2 text-sm font-semibold transition ${
                activeTab === 'pii'
                  ? 'border-sky-600 bg-sky-600 text-white shadow-xs dark:border-sky-400/70 dark:bg-sky-500 dark:text-slate-950'
                  : 'border-transparent text-slate-600 hover:border-slate-300 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:border-[#334155] dark:hover:bg-[#111827] dark:hover:text-slate-100'
              }`}
            >
              2. UK PII &amp; AI Prompt Sanitiser
            </button>
          </nav>

          {activeTab === 'entra' ? <EntraCheckerTab /> : <PiiSanitiserTab />}

          <aside
            aria-label="Related security tool"
            className="mt-8 rounded-xl border border-slate-200 border-l-4 border-l-sky-600 bg-white p-4 shadow-xs transition hover:border-sky-300 sm:p-5 dark:border-[#1e293b] dark:border-l-sky-400 dark:bg-[#111827] dark:hover:border-sky-400/50"
          >
            <a
              href="../entra-auditor/"
              className="group flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="space-y-1">
                <div className="text-[11px] font-bold tracking-wider text-sky-700 uppercase dark:text-sky-400">
                  Companion Offline Tool
                </div>
                <p className="text-sm font-semibold text-slate-900 transition group-hover:text-sky-700 dark:text-slate-100 dark:group-hover:text-sky-300">
                  Need full AI agent attack-path graphs, Reset Guard or
                  PowerShell fixes? Explore the Entra AI Identity Threat Auditor
                  Demo &amp; Offline CLI -&gt;
                </p>
              </div>
              <span className="inline-flex shrink-0 items-center justify-center rounded-lg border border-sky-200 bg-sky-50 px-3.5 py-2 text-xs font-bold text-sky-800 transition group-hover:bg-sky-100 dark:border-sky-400/35 dark:bg-sky-500/12 dark:text-sky-300 dark:group-hover:bg-sky-500/20">
                Open Auditor Demo -&gt;
              </span>
            </a>
          </aside>
        </main>

        <footer className="mt-8 border-t border-slate-200 bg-white/80 py-5 text-xs text-slate-500 dark:border-[#1e293b] dark:bg-[#0b1120]/90 dark:text-slate-400">
          <div className="mx-auto flex max-w-6xl flex-col items-center justify-between gap-2 px-4 sm:flex-row sm:px-6">
            <p>
              Runs 100% locally in your browser. No network requests, analytics,
              cookies, or browser storage.
            </p>
            <div className="flex items-center gap-4">
              <a
                href="https://rhysj.wales"
                target="_blank"
                rel="noopener noreferrer"
                className="font-medium text-slate-600 underline-offset-4 transition hover:text-sky-700 hover:underline dark:text-slate-300 dark:hover:text-sky-400"
              >
                rhysj.wales
              </a>
              <span
                aria-hidden="true"
                className="text-slate-300 dark:text-slate-700"
              >
                |
              </span>
              <a
                href="https://github.com/rhysjwales"
                target="_blank"
                rel="noopener noreferrer"
                className="font-medium text-slate-600 underline-offset-4 transition hover:text-sky-700 hover:underline dark:text-slate-300 dark:hover:text-sky-400"
              >
                github.com/rhysjwales
              </a>
            </div>
          </div>
        </footer>
      </div>
    </div>
  );
}
