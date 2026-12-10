import { FileSearch } from "lucide-react";

export default function ContentPlaceholder() {
  return (
    <section
      aria-labelledby="content-heading"
      className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-800 dark:bg-slate-900"
    >
      <div className="mb-4 flex items-center gap-3">
        <span className="rounded-xl bg-violet-100 p-2.5 text-violet-700 dark:bg-violet-950 dark:text-violet-300">
          <FileSearch aria-hidden="true" size={21} />
        </span>
        <div>
          <h2 id="content-heading" className="font-semibold text-slate-950 dark:text-white">
            Website Content Classification
          </h2>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            A separate analysis, coming soon
          </p>
        </div>
      </div>
      <p className="rounded-xl border border-dashed border-slate-300 px-4 py-8 text-center text-sm text-slate-600 dark:border-slate-700 dark:text-slate-300">
        Coming in a later stage
      </p>
    </section>
  );
}
