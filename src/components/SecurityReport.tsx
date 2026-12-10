import { CheckCircle2, ShieldAlert } from "lucide-react";
import type { SecurityScan } from "@/lib/types";

interface SecurityReportProps {
  scan: SecurityScan | null;
  source?: "database" | "fresh" | "redis" | null;
  originalScanTime?: string | null;
  saved?: boolean;
}

const verdictStyles = {
  HARMLESS: {
    badge: "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300",
    bar: "bg-emerald-500",
    icon: CheckCircle2,
  },
  SUSPICIOUS: {
    badge: "bg-amber-100 text-amber-900 dark:bg-amber-950 dark:text-amber-300",
    bar: "bg-amber-500",
    icon: ShieldAlert,
  },
  MALICIOUS: {
    badge: "bg-rose-100 text-rose-800 dark:bg-rose-950 dark:text-rose-300",
    bar: "bg-rose-500",
    icon: ShieldAlert,
  },
};

export default function SecurityReport({
  scan,
  source = null,
  originalScanTime = null,
  saved,
}: SecurityReportProps) {
  if (!scan) {
    return (
      <section
        aria-labelledby="security-heading"
        className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900"
      >
        <h2 id="security-heading" className="font-semibold text-slate-950 dark:text-white">
          Website Security Analysis
        </h2>
        <p className="mt-4 text-sm text-slate-600 dark:text-slate-300">
          Your URL risk score, evidence, and safety recommendations will appear here.
        </p>
      </section>
    );
  }

  const style = verdictStyles[scan.verdict];
  const VerdictIcon = style.icon;

  return (
    <section
      aria-labelledby="security-heading"
      className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="security-heading" className="font-semibold text-slate-950 dark:text-white">
            Website Security Analysis
          </h2>
          <p className="mt-1 break-all text-sm text-slate-500 dark:text-slate-400">
            {scan.canonicalUrl}
          </p>
        </div>
        <span className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-bold ${style.badge}`}>
          <VerdictIcon aria-hidden="true" size={15} />
          {scan.verdict}
        </span>
      </div>

      {source && (
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <span className="rounded-full bg-blue-50 px-3 py-1 text-xs font-semibold text-blue-800 dark:bg-blue-950 dark:text-blue-200">
            {source === "fresh"
              ? "Fresh scan"
              : source === "redis"
                ? "Fast cache"
                : `Saved result from ${originalScanTime ? new Date(originalScanTime).toLocaleString() : "history"}`}
          </span>
          {saved === false && (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              History is off because the database is not connected.
            </p>
          )}
        </div>
      )}

      <div className="mt-6">
        <div className="mb-2 flex items-center justify-between">
          <span className="text-sm font-medium text-slate-700 dark:text-slate-200">
            Risk score
          </span>
          <span className="text-sm font-semibold text-slate-950 dark:text-white">
            {scan.score} / 100
          </span>
        </div>
        <div
          aria-label={`Risk score: ${scan.score} out of 100`}
          aria-valuemax={100}
          aria-valuemin={0}
          aria-valuenow={scan.score}
          className="h-2.5 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800"
          role="progressbar"
        >
          <div className={`h-full rounded-full transition-all ${style.bar}`} style={{ width: `${scan.score}%` }} />
        </div>
        <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
          Confidence: {scan.confidence}
        </p>
      </div>

      <div className="mt-6">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          Evidence
        </h3>
        {scan.evidence.length > 0 ? (
          <ul className="mt-3 space-y-3">
            {scan.evidence.map((rule) => (
              <li key={rule.id} className="border-l-2 border-amber-400 pl-3">
                <p className="text-sm font-medium text-slate-800 dark:text-slate-100">
                  {rule.title} <span className="text-slate-500">(+{rule.points})</span>
                </p>
                <p className="mt-0.5 text-sm text-slate-600 dark:text-slate-300">
                  {rule.explanation}
                </p>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">
            No URL warning signs were found by these rules.
          </p>
        )}
      </div>

      <div className="mt-6 rounded-xl bg-slate-50 p-4 dark:bg-slate-800/70">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          Recommendation
        </h3>
        <p className="mt-1 text-sm leading-6 text-slate-600 dark:text-slate-300">
          {scan.recommendations}
        </p>
      </div>
    </section>
  );
}
