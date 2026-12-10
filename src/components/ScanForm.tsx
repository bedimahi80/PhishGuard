"use client";

import { useEffect, useState } from "react";
import { LoaderCircle, Search, Trash2 } from "lucide-react";
import ContentReport from "./ContentReport";
import SecurityReport from "./SecurityReport";
import type { SecurityScan, Verdict } from "@/lib/types";

interface RecentScan {
  id: string;
  canonicalUrl: string;
  verdict: Verdict;
  riskScore: number;
  createdAt: string;
}

interface ScanResponse {
  ok: true;
  scan: SecurityScan;
  source: "database" | "fresh" | "redis";
  originalScanTime?: string;
  saved: boolean;
}

interface FullScanResponse {
  ok: true;
  scan: SecurityScan & {
    id: string;
    createdAt: string;
  };
}

const verdictBadges: Record<Verdict, string> = {
  HARMLESS: "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300",
  SUSPICIOUS: "bg-amber-100 text-amber-900 dark:bg-amber-950 dark:text-amber-300",
  MALICIOUS: "bg-rose-100 text-rose-800 dark:bg-rose-950 dark:text-rose-300",
  INVALID: "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300",
  UNDETECTED: "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300",
};

async function requestRecentScans(): Promise<RecentScan[]> {
  const response = await fetch("/api/scans");
  const result = (await response.json()) as
    | { ok: true; scans: RecentScan[] }
    | { ok: false; error: string };

  if (!response.ok || !result.ok) {
    throw new Error(
      result.ok ? "Scan history is not available right now." : result.error,
    );
  }

  return result.scans;
}

const examples = [
  "https://github.com",
  "http://paypal-secure-login.xyz/verify",
  "http://192.168.1.5@bit.ly/login",
];

export default function ScanForm() {
  const [url, setUrl] = useState("");
  const [deep, setDeep] = useState(false);
  const [scan, setScan] = useState<SecurityScan | null>(null);
  const [source, setSource] = useState<
    "database" | "fresh" | "redis" | null
  >(null);
  const [originalScanTime, setOriginalScanTime] = useState<string | null>(null);
  const [saved, setSaved] = useState<boolean | undefined>(undefined);
  const [recentScans, setRecentScans] = useState<RecentScan[]>([]);
  const [historyError, setHistoryError] = useState("");
  const [historyLoading, setHistoryLoading] = useState(true);
  const [selectedScanId, setSelectedScanId] = useState("");
  const [confirmClear, setConfirmClear] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function loadHistory() {
    try {
      setRecentScans(await requestRecentScans());
      setHistoryError("");
    } catch (error) {
      setRecentScans([]);
      setHistoryError(
        error instanceof Error
          ? error.message
          : "Scan history is not available right now.",
      );
    } finally {
      setHistoryLoading(false);
    }
  }

  useEffect(() => {
    let active = true;

    requestRecentScans()
      .then((scans) => {
        if (active) setRecentScans(scans);
      })
      .catch(() => {
        if (active) {
          setRecentScans([]);
          setHistoryError("Scan history is not available right now.");
        }
      })
      .finally(() => {
        if (active) setHistoryLoading(false);
      });

    return () => {
      active = false;
    };
  }, []);

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setScan(null);
    setSource(null);
    setOriginalScanTime(null);
    setSaved(undefined);
    setSelectedScanId("");
    setLoading(true);

    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, deep }),
      });
      const result = (await response.json()) as
        | ScanResponse
        | { ok: false; error: string };

      if (response.status === 429) {
        const retryAfter = response.headers.get("Retry-After") ?? "60";
        setError(
          `Too many scans. Please try again in ${retryAfter} seconds.`,
        );
        return;
      }

      if (!response.ok || !result.ok) {
        setError(result.ok ? "The scan could not be completed." : result.error);
        return;
      }

      setScan(result.scan);
      setSource(result.source);
      setOriginalScanTime(result.originalScanTime ?? null);
      setSaved(result.saved);
      setHistoryLoading(true);
      await loadHistory();
    } catch {
      setError("We could not reach PhishGuard. Check your connection and try again.");
    } finally {
      setLoading(false);
    }
  }

  async function showHistoryScan(id: string) {
    setHistoryError("");
    setSelectedScanId(id);

    try {
      const response = await fetch(`/api/scans/${encodeURIComponent(id)}`);
      const result = (await response.json()) as
        | FullScanResponse
        | { ok: false; error: string };

      if (!response.ok || !result.ok) {
        setHistoryError(
          result.ok ? "This saved scan could not be opened." : result.error,
        );
        return;
      }

      setScan(result.scan);
      setSource("database");
      setOriginalScanTime(result.scan.createdAt);
      setSaved(true);
    } catch {
      setHistoryError("This saved scan could not be opened.");
    }
  }

  async function clearHistory() {
    setClearing(true);
    setHistoryError("");

    try {
      const response = await fetch("/api/scans", { method: "DELETE" });
      const result = (await response.json()) as
        | { ok: true; deleted: number }
        | { ok: false; error: string };

      if (!response.ok || !result.ok) {
        setHistoryError(
          result.ok ? "Scan history could not be cleared." : result.error,
        );
        return;
      }

      setRecentScans([]);
      setConfirmClear(false);
      setSelectedScanId("");
    } catch {
      setHistoryError("Scan history could not be cleared.");
    } finally {
      setClearing(false);
    }
  }

  return (
    <div>
      <form onSubmit={handleSubmit} className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-800 dark:bg-slate-900 sm:p-6">
        <label
          htmlFor="website-url"
          className="mb-2 block text-sm font-semibold text-slate-800 dark:text-slate-100"
        >
          Website URL
        </label>
        <div className="flex flex-col gap-3 sm:flex-row">
          <input
            autoComplete="url"
            className="min-w-0 flex-1 rounded-xl border border-slate-300 bg-white px-4 py-3 text-slate-950 outline-none transition placeholder:text-slate-400 focus:border-blue-500 focus:ring-2 focus:ring-blue-500/20 dark:border-slate-700 dark:bg-slate-950 dark:text-white dark:placeholder:text-slate-500"
            id="website-url"
            maxLength={2048}
            onChange={(event) => setUrl(event.target.value)}
            placeholder="Paste or type a website address"
            type="text"
            value={url}
          />
          <div className="flex flex-col gap-2">
            <button
              className="inline-flex min-h-12 items-center justify-center gap-2 rounded-xl bg-blue-700 px-5 font-semibold text-white transition hover:bg-blue-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 disabled:cursor-not-allowed disabled:opacity-60 dark:bg-blue-600 dark:hover:bg-blue-500"
              disabled={loading}
              type="submit"
            >
              {loading ? (
                <>
                  <LoaderCircle aria-hidden="true" className="animate-spin" size={18} />
                  Analyzing…
                </>
              ) : (
                <>
                  <Search aria-hidden="true" size={18} />
                  Analyze
                </>
              )}
            </button>
            <div className="min-w-52">
              <label
                className="flex items-center gap-2 text-sm font-medium text-slate-700 dark:text-slate-200"
                htmlFor="deep-scan"
              >
                <input
                  checked={deep}
                  className="size-4 rounded border-slate-300 text-blue-700 focus:ring-blue-600 dark:border-slate-600"
                  disabled={loading}
                  id="deep-scan"
                  onChange={(event) => setDeep(event.target.checked)}
                  type="checkbox"
                />
                Deep scan (safely visits the page)
              </label>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Our server downloads the page without running its scripts.
              </p>
            </div>
          </div>
        </div>
        <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
          To check threat lists, the URL is sent to Google Safe Browsing,
          URLhaus and VirusTotal.
        </p>
        {error && (
          <p className="mt-3 rounded-lg bg-rose-50 px-3 py-2 text-sm text-rose-800 dark:bg-rose-950/60 dark:text-rose-200" role="alert">
            {error}
          </p>
        )}
        <div className="mt-5">
          <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
            Try an example
          </p>
          <div className="flex flex-wrap gap-2">
            {examples.map((example) => (
              <button
                className="max-w-full break-all rounded-lg border border-slate-200 px-3 py-2 text-left text-xs text-slate-700 hover:border-blue-400 hover:text-blue-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 dark:border-slate-700 dark:text-slate-300 dark:hover:text-blue-300"
                key={example}
                onClick={() => {
                  setUrl(example);
                  setError("");
                }}
                type="button"
              >
                {example}
              </button>
            ))}
          </div>
        </div>
      </form>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <SecurityReport
          originalScanTime={originalScanTime}
          saved={saved}
          scan={scan}
          source={source}
        />
        <ContentReport content={scan?.content ?? null} />
      </div>

      <section
        aria-labelledby="recent-scans-heading"
        className="mt-6 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900 sm:p-6"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2
            id="recent-scans-heading"
            className="font-semibold text-slate-950 dark:text-white"
          >
            Your recent scans
          </h2>
          {recentScans.length > 0 && !confirmClear && (
            <button
              className="inline-flex min-h-10 items-center gap-2 rounded-lg border border-slate-300 px-3 text-sm font-medium text-slate-700 hover:border-rose-400 hover:text-rose-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 dark:border-slate-700 dark:text-slate-300 dark:hover:text-rose-300"
              onClick={() => setConfirmClear(true)}
              type="button"
            >
              <Trash2 aria-hidden="true" size={16} />
              Clear my history
            </button>
          )}
        </div>

        {confirmClear && (
          <div
            aria-labelledby="clear-history-confirmation"
            className="mt-4 rounded-xl border border-amber-300 bg-amber-50 p-4 dark:border-amber-900 dark:bg-amber-950/40"
            role="group"
          >
            <p
              className="text-sm font-medium text-amber-950 dark:text-amber-100"
              id="clear-history-confirmation"
            >
              Clear all of your saved scans?
            </p>
            <div className="mt-3 flex flex-wrap gap-2">
              <button
                className="min-h-10 rounded-lg bg-rose-700 px-3 text-sm font-semibold text-white hover:bg-rose-800 disabled:opacity-60"
                disabled={clearing}
                onClick={() => void clearHistory()}
                type="button"
              >
                {clearing ? "Clearing…" : "Yes, clear history"}
              </button>
              <button
                className="min-h-10 rounded-lg border border-slate-300 px-3 text-sm font-medium text-slate-700 dark:border-slate-700 dark:text-slate-200"
                disabled={clearing}
                onClick={() => setConfirmClear(false)}
                type="button"
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {historyError && (
          <p
            className="mt-4 rounded-lg bg-amber-50 px-3 py-2 text-sm text-amber-900 dark:bg-amber-950/50 dark:text-amber-200"
            role="status"
          >
            {historyError}
          </p>
        )}

        {historyLoading ? (
          <p className="mt-4 text-sm text-slate-500 dark:text-slate-400">
            Loading your scans…
          </p>
        ) : recentScans.length === 0 ? (
          <p className="mt-4 text-sm text-slate-500 dark:text-slate-400">
            No saved scans yet.
          </p>
        ) : (
          <ul className="mt-4 divide-y divide-slate-200 dark:divide-slate-800">
            {recentScans.map((recentScan) => (
              <li key={recentScan.id}>
                <button
                  aria-current={selectedScanId === recentScan.id ? "true" : undefined}
                  className="flex w-full flex-col items-start gap-2 py-4 text-left sm:flex-row sm:items-center sm:justify-between"
                  onClick={() => void showHistoryScan(recentScan.id)}
                  type="button"
                >
                  <span className="min-w-0 break-all text-sm font-medium text-slate-800 hover:text-blue-700 dark:text-slate-200 dark:hover:text-blue-300">
                    {recentScan.canonicalUrl}
                  </span>
                  <span className="flex shrink-0 items-center gap-2">
                    <span
                      className={`rounded-full px-2.5 py-1 text-xs font-bold ${verdictBadges[recentScan.verdict]}`}
                    >
                      {recentScan.verdict}
                    </span>
                    <span className="text-xs text-slate-600 dark:text-slate-300">
                      {recentScan.riskScore}/100
                    </span>
                    <time
                      className="text-xs text-slate-500 dark:text-slate-400"
                      dateTime={recentScan.createdAt}
                    >
                      {new Date(recentScan.createdAt).toLocaleString()}
                    </time>
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
