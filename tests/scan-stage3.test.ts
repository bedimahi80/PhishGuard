import { createHash } from "node:crypto";
import { NextRequest } from "next/server";
import type { Scan } from "@/generated/prisma/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { POST as postScan } from "../src/app/api/scan/route";
import { getPrismaClient } from "@/lib/prisma";
import { getRedisState } from "@/lib/redis";
import {
  CACHE_TTL_HOURS,
  ENGINE_VERSION,
  getScanCacheKey,
  type RedisScan,
} from "@/lib/scan-cache";
import { validateAndNormalizeUrl } from "@/lib/url/validate";

vi.mock("@/lib/prisma", () => ({
  getPrismaClient: vi.fn(),
}));

vi.mock("@/lib/redis", () => ({
  getRedisState: vi.fn(),
}));

vi.mock("@/lib/engines/security/intel", () => ({
  checkThreatIntelligence: vi.fn().mockResolvedValue([]),
}));

const visitorId = "22000000-0000-4000-8000-000000000001";
const requestIp = "198.51.100.24";
const normalized = validateAndNormalizeUrl("https://example.com");

if (!normalized.ok) {
  throw new Error("The scan URL test fixture must be valid.");
}

const scannedAt = new Date(Date.now() - 60_000).toISOString();
const cacheValue: RedisScan = {
  canonicalUrl: normalized.value.canonicalUrl,
  urlHash: normalized.value.hash,
  hostname: normalized.value.hostname,
  registrableDomain: normalized.value.registrableDomain,
  riskScore: 0,
  verdict: "HARMLESS",
  confidence: "LOW",
  evidence: [],
  intel: [],
  page: null,
  content: null,
  recommendations: "No strong URL warning signs were found.",
  engineVersion: ENGINE_VERSION,
  scannedAt,
};

const databaseRow: Scan = {
  id: "scan-stage3",
  originalUrl: "https://example.com",
  canonicalUrl: normalized.value.canonicalUrl,
  urlHash: normalized.value.hash,
  hostname: normalized.value.hostname,
  registrableDomain: normalized.value.registrableDomain,
  riskScore: 0,
  verdict: "HARMLESS",
  confidence: "LOW",
  evidence: [],
  intel: [],
  page: null,
  content: null,
  recommendations: "No strong URL warning signs were found.",
  engineVersion: ENGINE_VERSION,
  visitorId,
  createdAt: new Date(scannedAt),
};

const redis = {
  get: vi.fn(),
  set: vi.fn(),
  del: vi.fn(),
};

const rateLimiter = {
  limit: vi.fn(),
};

const database = {
  scan: {
    findFirst: vi.fn(),
    create: vi.fn(),
  },
};

function useDatabase() {
  vi.mocked(getPrismaClient).mockReturnValue(
    database as unknown as NonNullable<ReturnType<typeof getPrismaClient>>,
  );
}

function useConfiguredRedis() {
  vi.mocked(getRedisState).mockReturnValue({
    status: "configured",
    client: redis,
    rateLimiter,
  } as unknown as ReturnType<typeof getRedisState>);
}

function useUnconfiguredRedis() {
  vi.mocked(getRedisState).mockReturnValue({
    status: "not-configured",
    message: "redis not configured",
  });
}

function makeRequest(
  ip = requestIp,
  cookie = visitorId,
) {
  return new NextRequest("http://localhost/api/scan", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-forwarded-for": `${ip}, 10.0.0.1`,
      ...(cookie ? { Cookie: `pg_visitor=${cookie}` } : {}),
    },
    body: JSON.stringify({ url: "https://example.com" }),
  });
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.stubEnv("RATE_LIMIT_SALT", "stage-three-test-salt");
  useDatabase();
  useConfiguredRedis();
  redis.get.mockResolvedValue(null);
  redis.set.mockResolvedValue("OK");
  redis.del.mockResolvedValue(1);
  rateLimiter.limit.mockResolvedValue({
    success: true,
    limit: 20,
    remaining: 19,
    reset: Date.now() + 60_000,
    pending: Promise.resolve(),
  });
  database.scan.findFirst.mockResolvedValue(null);
  database.scan.create.mockResolvedValue(databaseRow);
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
});

describe("Stage 3 Redis cache and shared rate limit", () => {
  it("uses a new cache version so older results are ignored", () => {
    expect(ENGINE_VERSION).toBe("deep-v2");
    expect(getScanCacheKey(normalized.value.hash, "quick")).toContain(
      "pg:scan:deep-v2:quick:",
    );
  });

  it("uses a Redis hit without querying PostgreSQL", async () => {
    redis.get.mockResolvedValue(cacheValue);

    const response = await postScan(makeRequest());
    const result = await response.json();

    expect(result.source).toBe("redis");
    expect(result.scan.score).toBe(cacheValue.riskScore);
    expect(database.scan.findFirst).not.toHaveBeenCalled();
    expect(database.scan.create).toHaveBeenCalledOnce();
  });

  it("uses PostgreSQL after a Redis miss and fills the Redis cache", async () => {
    database.scan.findFirst.mockResolvedValue(databaseRow);

    const response = await postScan(makeRequest());
    const result = await response.json();

    expect(result.source).toBe("database");
    expect(redis.set).toHaveBeenCalledWith(
      getScanCacheKey(normalized.value.hash, "quick"),
      { ...cacheValue, scannedAt: databaseRow.createdAt.toISOString() },
      { ex: CACHE_TTL_HOURS * 60 * 60 },
    );
    expect(database.scan.create).toHaveBeenCalledOnce();
  });

  it("deletes an invalid Redis value and continues to PostgreSQL", async () => {
    redis.get.mockResolvedValue({ ...cacheValue, visitorId });

    const response = await postScan(makeRequest());
    const result = await response.json();

    expect(result.source).toBe("fresh");
    expect(redis.del).toHaveBeenCalledWith(
      getScanCacheKey(normalized.value.hash, "quick"),
    );
    expect(database.scan.findFirst).toHaveBeenCalledOnce();
  });

  it("still returns a scan when Redis cache operations fail", async () => {
    redis.get.mockRejectedValue(new Error("Redis is unavailable"));
    redis.set.mockRejectedValue(new Error("Redis is unavailable"));

    const response = await postScan(makeRequest());
    const result = await response.json();

    expect(response.status).toBe(200);
    expect(result.ok).toBe(true);
    expect(result.source).toBe("fresh");
    expect(result.error).toBeUndefined();
  });

  it("caches only scan fields and never stores a visitor ID or raw IP", async () => {
    await postScan(makeRequest());

    const [key, cachedValue] = redis.set.mock.calls[0];
    const cachedText = JSON.stringify(cachedValue);

    expect(key).toBe(getScanCacheKey(normalized.value.hash, "quick"));
    expect(Object.keys(cachedValue)).toEqual([
      "canonicalUrl",
      "urlHash",
      "hostname",
      "registrableDomain",
      "riskScore",
      "verdict",
      "confidence",
      "evidence",
      "intel",
      "page",
      "content",
      "recommendations",
      "engineVersion",
      "scannedAt",
    ]);
    expect(cachedText).not.toContain("visitorId");
    expect(cachedText).not.toContain(requestIp);
    expect(rateLimiter.limit).toHaveBeenCalledWith(
      createHash("sha256")
        .update(`${requestIp}:stage-three-test-salt`)
        .digest("hex"),
    );
    expect(rateLimiter.limit).not.toHaveBeenCalledWith(requestIp);
  });

  it("returns 429 with Retry-After on the 21st shared request", async () => {
    let requestCount = 0;
    rateLimiter.limit.mockImplementation(async () => {
      requestCount += 1;
      return {
        success: requestCount <= 20,
        limit: 20,
        remaining: Math.max(0, 20 - requestCount),
        reset: Date.now() + 30_000,
        pending: Promise.resolve(),
      };
    });

    let lastResponse: Response | undefined;
    for (let index = 0; index < 21; index += 1) {
      lastResponse = await postScan(makeRequest("198.51.100.50"));
    }

    expect(lastResponse?.status).toBe(429);
    expect(Number(lastResponse?.headers.get("Retry-After"))).toBeGreaterThan(0);
    expect((await lastResponse?.json()).error).toMatch(/Too many scans/);
    expect(database.scan.findFirst).toHaveBeenCalledTimes(20);
  });

  it("uses the in-memory limiter when Redis is not configured", async () => {
    useUnconfiguredRedis();

    let lastResponse: Response | undefined;
    for (let index = 0; index < 21; index += 1) {
      lastResponse = await postScan(makeRequest("198.51.100.51"));
    }

    expect(lastResponse?.status).toBe(429);
    expect(Number(lastResponse?.headers.get("Retry-After"))).toBeGreaterThan(0);
    expect(redis.get).not.toHaveBeenCalled();
    expect(rateLimiter.limit).not.toHaveBeenCalled();
  });

  it("uses the in-memory limiter when the shared limiter fails", async () => {
    rateLimiter.limit.mockRejectedValue(new Error("Redis is unavailable"));

    let response: Response | undefined;
    for (let index = 0; index < 21; index += 1) {
      response = await postScan(makeRequest("198.51.100.52"));
    }

    expect(response?.status).toBe(429);
    expect(Number(response?.headers.get("Retry-After"))).toBeGreaterThan(0);
  });
});
