import { NextRequest } from "next/server";
import type { Scan } from "@/generated/prisma/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Prisma } from "@/generated/prisma/client";
import { POST as postScan } from "../src/app/api/scan/route";
import { inspectPage } from "@/lib/inspector/analyze-page";
import { getPrismaClient } from "@/lib/prisma";
import { getRedisState } from "@/lib/redis";
import { getScanCacheKey } from "@/lib/scan-cache";
import { toSecurityScan } from "@/lib/scan-result";

vi.mock("@/lib/prisma", () => ({
  getPrismaClient: vi.fn(),
}));

vi.mock("@/lib/redis", () => ({
  getRedisState: vi.fn(),
}));

vi.mock("@/lib/engines/security/intel", () => ({
  checkThreatIntelligence: vi.fn().mockResolvedValue([]),
}));

vi.mock("@/lib/inspector/analyze-page", () => ({
  inspectPage: vi.fn(),
}));

const visitorId = "32000000-0000-4000-8000-000000000001";
const database = {
  scan: {
    findFirst: vi.fn(),
    create: vi.fn(),
  },
};

function makeRequest(
  url: string,
  deep = true,
  ip = "198.51.100.70",
) {
  return new NextRequest("http://localhost/api/scan", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Cookie: `pg_visitor=${visitorId}`,
      "x-forwarded-for": ip,
    },
    body: JSON.stringify({ url, deep }),
  });
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(getPrismaClient).mockReturnValue(
    database as unknown as NonNullable<ReturnType<typeof getPrismaClient>>,
  );
  vi.mocked(getRedisState).mockReturnValue({
    status: "not-configured",
    message: "redis not configured",
  });
  database.scan.findFirst.mockResolvedValue(null);
  database.scan.create.mockResolvedValue({});
});

afterEach(() => {
  vi.useRealTimers();
});

describe("Stage 5A deep scan", () => {
  it("uses a separate cache key for each scan mode", () => {
    expect(getScanCacheKey("a".repeat(64), "quick")).not.toBe(
      getScanCacheKey("a".repeat(64), "deep"),
    );
    expect(getScanCacheKey("a".repeat(64), "deep")).toContain(
      "pg:scan:deep-v2:deep:",
    );
  });

  it("keeps a scan working when page inspection fails", async () => {
    vi.mocked(inspectPage).mockRejectedValue(new Error("Page is unavailable."));

    const response = await postScan(
      makeRequest("https://deep-failure.example/", true, "198.51.100.71"),
    );
    const result = await response.json();

    expect(response.status).toBe(200);
    expect(result.ok).toBe(true);
    expect(result.scan.page.status).toBe("unavailable");
    expect(result.scan.visibleText).toBeUndefined();
  });

  it("does not deep-scan the same URL again during its cooldown", async () => {
    vi.mocked(inspectPage).mockResolvedValue({
      status: "complete",
      finalUrl: "https://cooldown-example.example/",
      redirects: [],
      statusCode: 200,
      title: "Example",
      hasPasswordField: false,
      formCount: 0,
      externalScriptCount: 0,
      evidence: [],
      visibleText: "This text stays on the server.",
    });

    const url = "https://cooldown-example.example/";
    const first = await postScan(makeRequest(url, true, "198.51.100.72"));
    const second = await postScan(makeRequest(url, true, "198.51.100.72"));

    expect(first.status).toBe(200);
    expect(second.status).toBe(429);
    expect(Number(second.headers.get("Retry-After"))).toBe(600);
    expect(inspectPage).toHaveBeenCalledOnce();
    expect(JSON.stringify(await first.json())).not.toContain(
      "This text stays on the server.",
    );
  });

  it("limits deep scans to five per minute per client without Redis", async () => {
    vi.mocked(inspectPage).mockResolvedValue({
      status: "complete",
      finalUrl: "https://limit-example.example/",
      redirects: [],
      statusCode: 200,
      title: "",
      hasPasswordField: false,
      formCount: 0,
      externalScriptCount: 0,
      evidence: [],
      visibleText: "",
    });

    const responses = [];
    for (let index = 0; index < 6; index += 1) {
      responses.push(
        await postScan(
          makeRequest(
            `https://limit-${index}.example/`,
            true,
            "198.51.100.74",
          ),
        ),
      );
    }

    expect(responses.slice(0, 5).every((response) => response.status === 200)).toBe(
      true,
    );
    expect(responses[5].status).toBe(429);
    expect(Number(responses[5].headers.get("Retry-After"))).toBeGreaterThan(0);
    expect(inspectPage).toHaveBeenCalledTimes(5);
  });

  it("never sends visible page text in the response or stores it in Redis or PostgreSQL", async () => {
    const redis = {
      get: vi.fn().mockResolvedValue(null),
      set: vi.fn().mockResolvedValue("OK"),
      del: vi.fn().mockResolvedValue(1),
    };
    const limiter = {
      limit: vi.fn().mockResolvedValue({
        success: true,
        reset: Date.now() + 60_000,
      }),
    };
    vi.mocked(getRedisState).mockReturnValue({
      status: "configured",
      client: redis,
      rateLimiter: limiter,
      deepRateLimiter: limiter,
    } as unknown as ReturnType<typeof getRedisState>);
    vi.mocked(inspectPage).mockResolvedValue({
      status: "complete",
      finalUrl: "https://private-text.example/",
      redirects: [],
      statusCode: 200,
      title: "Short title",
      hasPasswordField: false,
      formCount: 0,
      externalScriptCount: 0,
      evidence: [],
      visibleText: "DO_NOT_STORE_THIS_PAGE_TEXT",
    });

    const response = await postScan(
      makeRequest(
        "https://private-text.example/",
        true,
        "198.51.100.75",
      ),
    );
    const result = await response.json();
    const cachedValue = redis.set.mock.calls.find(([key]) =>
      String(key).startsWith("pg:scan:"),
    )?.[1];
    const serialized = JSON.stringify({
      result,
      database: database.scan.create.mock.calls[0][0].data,
      cachedValue,
    });

    expect(serialized).not.toContain("DO_NOT_STORE_THIS_PAGE_TEXT");
    expect(serialized).not.toContain("visibleText");
  });

  it("queries only deep rows when deep mode is requested", async () => {
    vi.mocked(inspectPage).mockResolvedValue({
      status: "complete",
      finalUrl: "https://deep-row.example/",
      redirects: [],
      statusCode: 200,
      title: "",
      hasPasswordField: false,
      formCount: 0,
      externalScriptCount: 0,
      evidence: [],
      visibleText: "",
    });

    await postScan(
      makeRequest("https://deep-row.example/", true, "198.51.100.73"),
    );

    expect(database.scan.findFirst).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          page: { not: Prisma.DbNull },
        }),
      }),
    );
  });

  it("continues to read older scan rows whose page field is null", () => {
    const olderRow: Scan = {
      id: "older-scan",
      originalUrl: "https://older.example/",
      canonicalUrl: "https://older.example/",
      urlHash: "b".repeat(64),
      hostname: "older.example",
      registrableDomain: "older.example",
      riskScore: 0,
      verdict: "HARMLESS",
      confidence: "LOW",
      evidence: [],
      intel: null,
      page: null,
      content: null,
      recommendations: "Use care with unfamiliar sites.",
      engineVersion: "intel-v2",
      visitorId,
      createdAt: new Date("2026-01-01T00:00:00.000Z"),
    };

    expect(toSecurityScan(olderRow).page).toBeNull();
  });
});
