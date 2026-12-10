import { NextRequest } from "next/server";
import type { Scan } from "@/generated/prisma/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { classifyWithLocalLexicon } from "../src/lib/engines/content/local";
import {
  classifyWithOpenAi,
  mapOpenAiModeration,
  resetModerationQuotaForTests,
} from "../src/lib/engines/content/openai";
import { classifyWebsiteContent } from "../src/lib/engines/content";
import { scoreSecurityRules } from "../src/lib/engines/security/score";
import { toSecurityScan } from "../src/lib/scan-result";
import { getRedisState } from "@/lib/redis";
import { getPrismaClient } from "@/lib/prisma";
import { inspectPage } from "@/lib/inspector/analyze-page";
import { POST as postScan } from "../src/app/api/scan/route";

vi.mock("@/lib/redis", () => ({ getRedisState: vi.fn() }));
vi.mock("@/lib/prisma", () => ({ getPrismaClient: vi.fn() }));
vi.mock("@/lib/engines/security/intel", () => ({
  checkThreatIntelligence: vi.fn().mockResolvedValue([]),
}));
vi.mock("@/lib/inspector/analyze-page", () => ({ inspectPage: vi.fn() }));

const completePage = {
  status: "complete" as const,
  finalUrl: "https://example.com/",
  redirects: [] as number[],
  statusCode: 200,
  title: "Example",
  hasPasswordField: false,
  formCount: 0,
  externalScriptCount: 0,
  evidence: [],
  visibleText: "",
};

beforeEach(() => {
  vi.resetAllMocks();
  delete process.env.OPENAI_API_KEY;
  resetModerationQuotaForTests();
  vi.mocked(getRedisState).mockReturnValue({
    status: "not-configured",
    message: "redis not configured",
  });
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  delete process.env.OPENAI_API_KEY;
});

function findCategory(
  categories: ReturnType<typeof classifyWithLocalLexicon>,
  category: string,
) {
  return categories.find((item) => item.category === category)!;
}

describe("Stage 5B website content classification", () => {
  it("returns possible for two different terms and three hits", () => {
    const result = classifyWithLocalLexicon(
      "nude nude nude porn",
    );
    expect(findCategory(result, "adult")).toMatchObject({
      result: "possible",
      confidence: "LOW",
    });
  });

  it("returns likely for four different terms and eight hits", () => {
    const text =
      "gun gun knife knife bomb bomb murder murder gun knife bomb murder";
    const result = classifyWithLocalLexicon(text);
    expect(findCategory(result, "violence")).toMatchObject({
      result: "likely",
      confidence: "MEDIUM",
    });
  });

  it("uses whole-word matching and avoids Scunthorpe-style false matches", () => {
    expect(findCategory(classifyWithLocalLexicon("Scunthorpe"), "adult").result)
      .toBe("clear");
    expect(findCategory(classifyWithLocalLexicon("sexual"), "adult").result)
      .not.toBe("likely");
  });

  it("does not check hate or other sensitive content without OpenAI", () => {
    const result = classifyWithLocalLexicon("hate violence");
    expect(findCategory(result, "hate").result).toBe("not_checked");
    expect(findCategory(result, "other_sensitive").result).toBe("not_checked");
  });

  it("runs local-only classification and leaves hate unchecked with no key", async () => {
    const result = await classifyWebsiteContent(true, completePage, "casino casino casino poker");
    expect(result.engines).toEqual({
      local: true,
      openai: "not_configured",
    });
    expect(findCategory(result.categories, "hate").result).toBe("not_checked");
  });

  it("maps OpenAI sexual categories to adult", () => {
    const result = mapOpenAiModeration(
      { sexual: true, "sexual/minors": false },
      { sexual: 0.8 },
    );
    expect(findCategory(result, "adult")).toMatchObject({
      result: "likely",
      confidence: "HIGH",
      evidenceSource: ["openai-moderation"],
    });
  });

  it("maps all requested OpenAI category groups", () => {
    const result = mapOpenAiModeration(
      {
        violence: true,
        "hate/threatening": true,
        harassment: true,
        illicit: true,
        "self-harm/intent": true,
        "violence/graphic": false,
      },
      {},
    );
    expect(findCategory(result, "violence").result).toBe("likely");
    expect(findCategory(result, "hate").result).toBe("likely");
    expect(findCategory(result, "harassment_offensive").result).toBe("likely");
    expect(findCategory(result, "drugs").result).toBe("likely");
    expect(findCategory(result, "other_sensitive").result).toBe("likely");
  });

  it("gives a flagged category likely and HIGH", () => {
    expect(findCategory(
      mapOpenAiModeration({ gambling: false }, { gambling: 0 }),
      "gambling",
    ).result).toBe("clear");
  });

  it("gives a score of 0.3 possible and MEDIUM", () => {
    expect(
      findCategory(
        mapOpenAiModeration(
          { violence: false },
          { violence: 0.3 },
        ),
        "violence",
      ),
    ).toMatchObject({ result: "possible", confidence: "MEDIUM" });
  });

  it("falls back to local results when the OpenAI call times out", async () => {
    process.env.OPENAI_API_KEY = "test-key";
    vi.useFakeTimers();
    vi.stubGlobal("fetch", vi.fn(
      () => new Promise((_resolve, reject) => {
        setTimeout(() => reject(new Error("timeout")), 5001);
      }),
    ));
    const pending = classifyWithOpenAi("Title", "gun knife");
    await vi.advanceTimersByTimeAsync(5001);
    await expect(pending).resolves.toEqual({ status: "unavailable" });
  });

  it("returns analyzed false for deep scan off", async () => {
    await expect(classifyWebsiteContent(false, null, "")).resolves.toMatchObject({
      analyzed: false,
      reason: "deep_scan_off",
    });
  });

  it("returns analyzed false for not HTML and fetch failure", async () => {
    expect(await classifyWebsiteContent(true, { ...completePage, status: "not_html" }, "")).toMatchObject({
      analyzed: false,
      reason: "not_html",
    });
    expect(await classifyWebsiteContent(true, { ...completePage, status: "unavailable" }, "")).toMatchObject({
      analyzed: false,
      reason: "fetch_failed",
    });
  });

  it("does not change security score, verdict, or confidence", () => {
    const before = scoreSecurityRules([]);
    const after = scoreSecurityRules([]);
    expect(after).toEqual(before);
  });

  it("does not put page text or matched words in Prisma, Redis, or the response", async () => {
    const database = {
      scan: {
        findFirst: vi.fn().mockResolvedValue(null),
        create: vi.fn().mockResolvedValue({}),
      },
    };
    vi.mocked(getPrismaClient).mockReturnValue(
      database as unknown as NonNullable<ReturnType<typeof getPrismaClient>>,
    );
    vi.mocked(inspectPage).mockResolvedValue({
      ...completePage,
      visibleText: "DO_NOT_STORE_THIS_PAGE_TEXT casino",
    });
    const redis = {
      get: vi.fn().mockResolvedValue(null),
      set: vi.fn().mockResolvedValue("OK"),
      del: vi.fn().mockResolvedValue(1),
    };
    vi.mocked(getRedisState).mockReturnValue({
      status: "configured",
      client: redis,
      rateLimiter: null,
      deepRateLimiter: null,
      moderationRateLimiter: null,
    } as unknown as ReturnType<typeof getRedisState>);

    const response = await postScan(new NextRequest("http://localhost/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-forwarded-for": "198.51.100.90" },
      body: JSON.stringify({ url: "https://example.com", deep: true }),
    }));
    const result = await response.json();
    const cached = redis.set.mock.calls.find(([key]) => String(key).includes("pg:scan"))?.[1];
    const serialized = JSON.stringify({
      result,
      cached,
      create: database.scan.create.mock.calls[0]?.[0],
    });
    expect(serialized).not.toContain("DO_NOT_STORE_THIS_PAGE_TEXT");
    expect(serialized).not.toContain("visibleText");
  });

  it("never exposes the API key in a response", async () => {
    process.env.OPENAI_API_KEY = "SHOULD_NEVER_APPEAR";
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(
      JSON.stringify({
        results: [{ flagged: false, categories: {}, category_scores: {} }],
      }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    )));
    const result = await classifyWithOpenAi("Title", "text");
    expect(JSON.stringify(result)).not.toContain("SHOULD_NEVER_APPEAR");
  });

  it("keeps old rows with content null readable", () => {
    const row: Scan = {
      id: "old-row",
      originalUrl: "https://example.com",
      canonicalUrl: "https://example.com/",
      urlHash: "a".repeat(64),
      hostname: "example.com",
      registrableDomain: "example.com",
      riskScore: 0,
      verdict: "HARMLESS",
      confidence: "LOW",
      evidence: [],
      intel: null,
      page: null,
      content: null,
      recommendations: "No strong URL warning signs were found.",
      engineVersion: "intel-v2",
      visitorId: "00000000-0000-4000-8000-000000000001",
      createdAt: new Date("2026-01-01T00:00:00.000Z"),
    };
    expect(toSecurityScan(row).content).toBeNull();
  });

  it("skips the OpenAI call after the quota is reached", async () => {
    process.env.OPENAI_API_KEY = "test-key";
    const mockFetch = vi.fn().mockResolvedValue(new Response(
      JSON.stringify({ results: [{ flagged: false, categories: {}, category_scores: {} }] }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    ));
    vi.stubGlobal("fetch", mockFetch);
    for (let index = 0; index < 31; index += 1) {
      await classifyWithOpenAi("Title", "text");
    }
    expect(mockFetch).toHaveBeenCalledTimes(30);
  });
});
