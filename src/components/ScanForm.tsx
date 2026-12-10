"use client";

import { useState } from "react";
import { LoaderCircle, Search } from "lucide-react";
import SecurityReport from "./SecurityReport";
import type { SecurityScan } from "@/lib/types";

const examples = [
  "https://github.com",
  "http://paypal-secure-login.xyz/verify",
  "http://192.168.1.5@bit.ly/login",
];

export default function ScanForm() {
  const [url, setUrl] = useState("");
  const [scan, setScan] = useState<SecurityScan | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setScan(null);
    setLoading(true);

    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });
      const result = (await response.json()) as
        | { ok: true; scan: SecurityScan }
        | { ok: false; error: string };

      if (!response.ok || !result.ok) {
        setError(result.ok ? "The scan could not be completed." : result.error);
        return;
      }

      setScan(result.scan);
    } catch {
      setError("We could not reach PhishGuard. Check your connection and try again.");
    } finally {
      setLoading(false);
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
        </div>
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

      <div className="mt-6">
        <SecurityReport scan={scan} />
      </div>
    </div>
  );
}
