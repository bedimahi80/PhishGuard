import { FileSearch } from "lucide-react";
import type {
  ContentClassification,
  ContentCategoryResult,
} from "@/lib/types";

const categoryLabels: Record<ContentCategoryResult["category"], string> = {
  adult: "Adult",
  violence: "Violence",
  hate: "Hate",
  harassment_offensive: "Harassment / offensive",
  gambling: "Gambling",
  drugs: "Drugs",
  other_sensitive: "Other sensitive",
};

const resultLabels: Record<ContentCategoryResult["result"], string> = {
  clear: "Clear",
  possible: "Possible",
  likely: "Likely",
  not_checked: "Not checked",
};

const resultStyles: Record<ContentCategoryResult["result"], string> = {
  clear: "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300",
  possible: "bg-amber-100 text-amber-900 dark:bg-amber-950 dark:text-amber-300",
  likely: "bg-rose-100 text-rose-800 dark:bg-rose-950 dark:text-rose-300",
  not_checked: "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300",
};

export default function ContentReport({
  content,
}: {
  content: ContentClassification | null;
}) {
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
            A separate view of page content
          </p>
        </div>
      </div>

      {!content || !content.analyzed ? (
        <p className="rounded-xl border border-dashed border-slate-300 px-4 py-8 text-center text-sm text-slate-600 dark:border-slate-700 dark:text-slate-300">
          Turn on Deep scan to classify page content.
        </p>
      ) : (
        <ul className="divide-y divide-slate-200 dark:divide-slate-800">
          {content.categories.map((item) => (
            <li
              className="flex flex-col gap-2 py-3 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between"
              key={item.category}
            >
              <div>
                <p className="text-sm font-medium text-slate-800 dark:text-slate-100">
                  {categoryLabels[item.category]}
                </p>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  Confidence: {item.confidence}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`rounded-full px-2.5 py-1 text-xs font-bold ${resultStyles[item.result]}`}
                >
                  {resultLabels[item.result]}
                </span>
                {item.evidenceSource.map((source) => (
                  <span
                    className="rounded-full bg-slate-100 px-2.5 py-1 text-xs text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                    key={source}
                  >
                    {source === "local-lexicon"
                      ? "Local lexicon"
                      : "OpenAI moderation"}
                  </span>
                ))}
              </div>
            </li>
          ))}
        </ul>
      )}

      {content?.engines.openai === "used" && (
        <p className="mt-4 text-xs leading-5 text-slate-600 dark:text-slate-300">
          Page text was sent to OpenAI for moderation.
        </p>
      )}

      <p className="mt-4 text-xs leading-5 text-slate-500 dark:text-slate-400">
        Automated results can be wrong. &quot;Possible&quot; is a weak signal,
        and news, education or health sites may trigger it.
      </p>
    </section>
  );
}
