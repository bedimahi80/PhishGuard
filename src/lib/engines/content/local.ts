import type { ContentCategoryResult } from "@/lib/types";
import {
  LOCAL_LEXICON,
  LOCAL_LIKELY_DIFFERENT_TERMS,
  LOCAL_LIKELY_HITS,
  LOCAL_POSSIBLE_DIFFERENT_TERMS,
  LOCAL_POSSIBLE_HITS,
} from "./lexicon";

function escapeForWholeWord(term: string): string {
  return term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function classifyWithLocalLexicon(text: string): ContentCategoryResult[] {
  const categories: ContentCategoryResult["category"][] = [
    "adult",
    "violence",
    "hate",
    "harassment_offensive",
    "gambling",
    "drugs",
    "other_sensitive",
  ];

  return categories.map((category) => {
    if (category === "hate" || category === "other_sensitive") {
      return {
        category,
        result: "not_checked",
        confidence: "LOW",
        evidenceSource: [],
      };
    }

    const terms = LOCAL_LEXICON[
      category as keyof typeof LOCAL_LEXICON
    ];
    let differentTerms = 0;
    let hits = 0;

    for (const term of terms) {
      const matches = text.match(
        new RegExp(`\\b${escapeForWholeWord(term)}\\b`, "gi"),
      );
      if (matches && matches.length > 0) {
        differentTerms += 1;
        hits += matches.length;
      }
    }

    if (
      differentTerms >= LOCAL_LIKELY_DIFFERENT_TERMS &&
      hits >= LOCAL_LIKELY_HITS
    ) {
      return {
        category,
        result: "likely",
        confidence: "MEDIUM",
        evidenceSource: ["local-lexicon"],
      };
    }
    if (
      differentTerms >= LOCAL_POSSIBLE_DIFFERENT_TERMS &&
      hits >= LOCAL_POSSIBLE_HITS
    ) {
      return {
        category,
        result: "possible",
        confidence: "LOW",
        evidenceSource: ["local-lexicon"],
      };
    }
    return {
      category,
      result: "clear",
      confidence: "LOW",
      evidenceSource: [],
    };
  });
}
