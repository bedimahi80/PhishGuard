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

const providerNames = {
  "google-safe-browsing": "Google Safe Browsing",
  urlhaus: "URLhaus",
  openphish: "OpenPhish",
  virustotal: "VirusTotal",
};

const intelStatusLabels = {
  listed: "Listed",
  not_listed: "Not listed",
  no_data: "No data",
  unavailable: "Unavailable",
  not_configured: "Not set up",
};

const intelStatusStyles = {
  listed: "bg-rose-100 text-rose-800 dark:bg-rose-950 dark:text-rose-300",
  not_listed:
    "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300",
  no_data: "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300",
  unavailable:
    "bg-amber-100 text-amber-900 dark:bg-amber-950 dark:text-amber-300",
  not_configured:
    "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300",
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
        <p className="mt-4 text-xs leading-5 text-slate-500 dark:text-slate-400">
          No match does not mean a site is safe. These checks are not perfect
          and can have false positives and false negatives.
        </p>
      </section>
    );
  }

  const style = verdictStyles[scan.verdict];
  const VerdictIcon = style.icon;
  const ruleEvidence = scan.evidence.filter(
    (item) => !item.id.startsWith("intel-") && item.source !== "page",
  );
  const intelEvidence = scan.evidence.filter((item) =>
    item.id.startsWith("intel-"),
  );
  const googleListed = scan.intel.some(
    (item) =>
      item.provider === "google-safe-browsing" && item.status === "listed",
  );
  const anyListed = scan.intel.some((item) => item.status === "listed");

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

      <div className="mt-6 rounded-xl border border-slate-200 p-4 dark:border-slate-700">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          Threat intelligence
        </h3>
        {anyListed && (
          <p className="mt-2 text-sm text-rose-800 dark:text-rose-200">
            One or more providers list this URL as a suspected threat. It may
            pose a risk; review the provider details below.
          </p>
        )}
        {scan.intel.length > 0 ? (
          <ul className="mt-3 space-y-3">
            {scan.intel.map((result) => (
              <li
                className="flex flex-col gap-1 border-b border-slate-100 pb-3 last:border-0 last:pb-0 dark:border-slate-800 sm:flex-row sm:items-start sm:justify-between sm:gap-4"
                key={result.provider}
              >
                <div>
                  <p className="text-sm font-medium text-slate-800 dark:text-slate-100">
                    {providerNames[result.provider]}
                  </p>
                  <p className="mt-0.5 text-sm text-slate-600 dark:text-slate-300">
                    {result.status === "listed"
                      ? `${providerNames[result.provider]} reports a suspected threat; this URL may pose a risk. ${result.detail}`
                      : result.detail}
                  </p>
                </div>
                <span
                  className={`w-fit shrink-0 rounded-full px-2.5 py-1 text-xs font-bold ${intelStatusStyles[result.status]}`}
                >
                  {intelStatusLabels[result.status]}
                </span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">
            No threat intelligence data was saved for this scan.
          </p>
        )}
        {googleListed && (
          <p className="mt-3 text-sm text-slate-600 dark:text-slate-300">
            <a
              className="font-medium text-blue-700 underline dark:text-blue-300"
              href="https://developers.google.com/safe-browsing/v4/advisory.md.txt"
              rel="noreferrer"
              target="_blank"
            >
              Advisory provided by Google
            </a>
          </p>
        )}
        <p className="mt-3 text-xs leading-5 text-slate-500 dark:text-slate-400">
          No match does not mean a site is safe. These checks are not perfect
          and can have false positives and false negatives.
        </p>
      </div>

      {scan.page && (
        <div className="mt-6 rounded-xl border border-slate-200 p-4 dark:border-slate-700">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Page inspection
          </h3>
          {scan.page.status === "unavailable" ? (
            <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">
              Deep scan unavailable.
            </p>
          ) : (
            <>
              {scan.page.status === "not_html" && (
                <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">
                  The response was not HTML, so page text was not analyzed.
                </p>
              )}
              {scan.page.finalUrl && (
                <p className="mt-3 break-all text-sm text-slate-700 dark:text-slate-200">
                  <span className="font-medium">Final URL: </span>
                  {scan.page.finalUrl}
                </p>
              )}
              <dl className="mt-3 grid gap-2 text-sm text-slate-700 dark:text-slate-200 sm:grid-cols-2">
                <div>
                  <dt className="inline font-medium">Redirect hops: </dt>
                  <dd className="inline">
                    {scan.page.redirects.length}
                    {scan.page.redirects.length > 0
                      ? ` (HTTP ${scan.page.redirects.join(" → ")})`
                      : ""}
                    {scan.page.statusCode ? `; final HTTP ${scan.page.statusCode}` : ""}
                  </dd>
                </div>
                <div>
                  <dt className="inline font-medium">Password field: </dt>
                  <dd className="inline">
                    {scan.page.hasPasswordField ? "Yes" : "No"}
                  </dd>
                </div>
                <div>
                  <dt className="inline font-medium">Forms: </dt>
                  <dd className="inline">{scan.page.formCount}</dd>
                </div>
                <div>
                  <dt className="inline font-medium">External scripts: </dt>
                  <dd className="inline">{scan.page.externalScriptCount}</dd>
                </div>
              </dl>
              {scan.page.title && (
                <p className="mt-3 break-words text-sm text-slate-700 dark:text-slate-200">
                  <span className="font-medium">Page title: </span>
                  {scan.page.title}
                </p>
              )}
              {scan.page.evidence.length > 0 ? (
                <ul className="mt-4 space-y-3">
                  {scan.page.evidence.map((item) => (
                    <li
                      className="border-l-2 border-amber-400 pl-3"
                      key={item.id}
                    >
                      <p className="text-sm font-medium text-slate-800 dark:text-slate-100">
                        {item.title}{" "}
                        <span className="text-slate-500">(+{item.points})</span>
                      </p>
                      <p className="mt-0.5 text-sm text-slate-600 dark:text-slate-300">
                        {item.explanation}
                      </p>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-3 text-sm text-slate-600 dark:text-slate-300">
                  No page inspection warning signs were found.
                </p>
              )}
            </>
          )}
        </div>
      )}

      <div className="mt-6">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          Rule evidence
        </h3>
        {ruleEvidence.length > 0 ? (
          <ul className="mt-3 space-y-3">
            {ruleEvidence.map((rule) => (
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

      {intelEvidence.length > 0 && (
        <div className="mt-6">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Threat intelligence evidence
          </h3>
          <ul className="mt-3 space-y-3">
            {intelEvidence.map((item) => (
              <li key={item.id} className="border-l-2 border-rose-400 pl-3">
                <p className="text-sm font-medium text-slate-800 dark:text-slate-100">
                  {item.title}
                </p>
                <p className="mt-0.5 text-sm text-slate-600 dark:text-slate-300">
                  {item.explanation}
                </p>
              </li>
            ))}
          </ul>
        </div>
      )}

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
