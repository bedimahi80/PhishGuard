import type {
  ContentCategory,
  ContentCategoryResult,
} from "@/lib/types";
import { getRedisState } from "@/lib/redis";

export const OPENAI_POSSIBLE_SCORE = 0.3;

type OpenAiModerationResponse = {
  results?: Array<{
    flagged?: boolean;
    categories?: Record<string, boolean>;
    category_scores?: Record<string, number>;
  }>;
};

const categoryMap: Record<string, ContentCategory[]> = {
  sexual: ["adult"],
  "sexual/minors": ["adult"],
  violence: ["violence"],
  "violence/graphic": ["violence"],
  hate: ["hate"],
  "hate/threatening": ["hate"],
  harassment: ["harassment_offensive"],
  "harassment/threatening": ["harassment_offensive"],
  illicit: ["drugs"],
  "illicit/violent": ["drugs"],
  "self-harm": ["other_sensitive"],
  "self-harm/intent": ["other_sensitive"],
  "self-harm/instructions": ["other_sensitive"],
};

const allCategories: ContentCategory[] = [
  "adult",
  "violence",
  "hate",
  "harassment_offensive",
  "gambling",
  "drugs",
  "other_sensitive",
];

const inMemoryWindows = new Map<string, { startedAt: number; count: number }>();

export function resetModerationQuotaForTests() {
  inMemoryWindows.clear();
}

function checkInMemoryQuota(): boolean {
  const now = Date.now();
  const key = "openai-moderation";
  const current = inMemoryWindows.get(key);
  if (!current || now - current.startedAt >= 60_000) {
    inMemoryWindows.set(key, { startedAt: now, count: 1 });
    return true;
  }
  if (current.count >= 30) return false;
  current.count += 1;
  return true;
}

async function checkQuota(): Promise<boolean> {
  try {
    const state = getRedisState();
    if (state.status === "configured" && state.moderationRateLimiter) {
      const result = await state.moderationRateLimiter.limit("openai-moderation");
      if (result.reason !== "timeout") return result.success;
    }
  } catch {
    // Use the in-memory limit if Redis cannot be reached.
  }
  return checkInMemoryQuota();
}

export function mapOpenAiModeration(
  flaggedCategories: Record<string, boolean>,
  categoryScores: Record<string, number>,
): ContentCategoryResult[] {
  const mapped = new Map<ContentCategory, { flagged: boolean; score: number }>();

  for (const category of allCategories) {
    mapped.set(category, { flagged: false, score: 0 });
  }

  for (const [apiCategory, isFlagged] of Object.entries(flaggedCategories)) {
    for (const mappedCategory of categoryMap[apiCategory] ?? []) {
      const current = mapped.get(mappedCategory)!;
      current.flagged ||= Boolean(isFlagged);
      current.score = Math.max(
        current.score,
        categoryScores[apiCategory] ?? 0,
      );
    }
  }

  return allCategories.map((category) => {
    const value = mapped.get(category)!;
    if (value.flagged) {
      return {
        category,
        result: "likely",
        confidence: "HIGH",
        evidenceSource: ["openai-moderation"],
      };
    }
    if (value.score >= OPENAI_POSSIBLE_SCORE) {
      return {
        category,
        result: "possible",
        confidence: "MEDIUM",
        evidenceSource: ["openai-moderation"],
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

export async function classifyWithOpenAi(
  title: string,
  text: string,
): Promise<
  | { status: "used"; categories: ContentCategoryResult[] }
  | { status: "unavailable" }
> {
  if (!(await checkQuota())) return { status: "unavailable" };

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5_000);

  try {
    const response = await fetch("https://api.openai.com/v1/moderations", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${process.env.OPENAI_API_KEY}`,
      },
      body: JSON.stringify({
        model: "omni-moderation-latest",
        input: `${title}\n\n${text}`.trim().slice(0, 4000),
      }),
      signal: controller.signal,
    });
    if (!response.ok) return { status: "unavailable" };

    const data = (await response.json()) as OpenAiModerationResponse;
    const result = data.results?.[0];
    if (!result) return { status: "unavailable" };

    return {
      status: "used",
      categories: mapOpenAiModeration(
        result.categories ?? {},
        result.category_scores ?? {},
      ),
    };
  } catch {
    return { status: "unavailable" };
  } finally {
    clearTimeout(timeout);
  }
}
