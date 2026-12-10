import type {
  ContentCategoryResult,
  ContentClassification,
  PageInspection,
} from "@/lib/types";
import { classifyWithLocalLexicon } from "./local";
import { classifyWithOpenAi } from "./openai";

const rank = { clear: 1, possible: 2, likely: 3, not_checked: 0 };

export async function classifyWebsiteContent(
  deep: boolean,
  page: PageInspection | null,
  visibleText = "",
): Promise<ContentClassification> {
  if (!deep) {
    return {
      analyzed: false,
      reason: "deep_scan_off",
      engines: { local: true, openai: "not_configured" },
      categories: [],
    };
  }
  if (!page || page.status === "unavailable") {
    return {
      analyzed: false,
      reason: "fetch_failed",
      engines: { local: true, openai: "not_configured" },
      categories: [],
    };
  }
  if (page.status === "not_html") {
    return {
      analyzed: false,
      reason: "not_html",
      engines: { local: true, openai: "not_configured" },
      categories: [],
    };
  }

  const inputText = visibleText.slice(0, 4000);
  const localCategories = classifyWithLocalLexicon(
    `${page.title}\n\n${inputText}`,
  );

  if (!process.env.OPENAI_API_KEY) {
    return {
      analyzed: true,
      engines: { local: true, openai: "not_configured" },
      categories: localCategories,
    };
  }

  const openAi = await classifyWithOpenAi(page.title, inputText);
  if (openAi.status === "unavailable") {
    return {
      analyzed: true,
      engines: { local: true, openai: "unavailable" },
      categories: localCategories,
    };
  }

  const categories = localCategories.map((local): ContentCategoryResult => {
    const remote = openAi.categories.find(
      (item) => item.category === local.category,
    );
    if (!remote) return local;

    const result =
      rank[remote.result] >= rank[local.result] ? remote : local;
    const evidenceSource = [
      ...new Set([
        ...(local.evidenceSource),
        ...(remote.evidenceSource),
      ]),
    ];

    if (result === local && rank[local.result] >= rank[remote.result]) {
      return {
        ...local,
        evidenceSource:
          evidenceSource.length > 0 ? evidenceSource : local.evidenceSource,
      };
    }
    return { ...result, evidenceSource };
  });

  return {
    analyzed: true,
    engines: { local: true, openai: "used" },
    categories,
  };
}
