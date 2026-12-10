import { createHash } from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import { Prisma } from "@/generated/prisma/client";
import type { Redis } from "@upstash/redis";
import { z } from "zod";
import { checkThreatIntelligence } from "@/lib/engines/security/intel";
import { classifyWebsiteContent } from "@/lib/engines/content";
import { runSecurityRules } from "@/lib/engines/security/rules";
import { scoreSecurityRules } from "@/lib/engines/security/score";
import { inspectPage } from "@/lib/inspector/analyze-page";
import type { PageInspection, SecurityScan } from "@/lib/types";
import { getPrismaClient } from "@/lib/prisma";
import { getRedisState } from "@/lib/redis";
import {
  CACHE_TTL_HOURS,
  ENGINE_VERSION,
  fromRedisScan,
  getScanCacheKey,
  redisScanSchema,
  toRedisScan,
} from "@/lib/scan-cache";
import { addVisitorCookie, getVisitor } from "@/lib/visitor";
import { toSecurityScan } from "@/lib/scan-result";
import { validateAndNormalizeUrl } from "@/lib/url/validate";

const requestSchema = z.object({
  url: z.string().trim().min(1).max(2048),
  deep: z.boolean().default(false),
});

const windowMs = 60_000;
const deepCooldownMs = 10 * 60_000;
const rateLimits = new Map<string, { startedAt: number; count: number }>();
const deepRateLimits = new Map<string, { startedAt: number; count: number }>();
const deepCooldowns = new Map<string, number>();

function getClientIdentifier(request: NextRequest): string {
  // This header can be faked unless the app runs behind a trusted proxy.
  const ip = request.headers.get("x-forwarded-for")?.split(",")[0].trim() || "unknown";
  const salt = process.env.RATE_LIMIT_SALT ?? "";
  return createHash("sha256").update(`${ip}:${salt}`).digest("hex");
}

function checkMemoryRateLimit(
  identifier: string,
  limit: number,
  windows: Map<string, { startedAt: number; count: number }>,
) {
  const now = Date.now();

  for (const [key, window] of windows) {
    if (now - window.startedAt >= windowMs) windows.delete(key);
  }

  const current = windows.get(identifier);
  if (!current || now - current.startedAt >= windowMs) {
    windows.set(identifier, { startedAt: now, count: 1 });
    return { allowed: true, retryAfterSeconds: 0 };
  }
  if (current.count >= limit) {
    const resetAt = current.startedAt + windowMs;
    return {
      allowed: false,
      retryAfterSeconds: Math.max(1, Math.ceil((resetAt - now) / 1000)),
    };
  }

  current.count += 1;
  return { allowed: true, retryAfterSeconds: 0 };
}

async function checkScanRateLimit(request: NextRequest) {
  const identifier = getClientIdentifier(request);

  try {
    const state = getRedisState();
    if (state.status === "configured" && state.rateLimiter) {
      const result = await state.rateLimiter.limit(identifier);

      if (result.reason !== "timeout") {
        return {
          allowed: result.success,
          retryAfterSeconds: Math.max(
            1,
            Math.ceil((result.reset - Date.now()) / 1000),
          ),
        };
      }
    }
  } catch {
    // Use the local limiter if Redis is not working.
  }

  return checkMemoryRateLimit(identifier, 20, rateLimits);
}

async function checkDeepRateLimit(request: NextRequest) {
  const identifier = getClientIdentifier(request);

  try {
    const state = getRedisState();
    if (state.status === "configured" && state.deepRateLimiter) {
      const result = await state.deepRateLimiter.limit(identifier);

      if (result.reason !== "timeout") {
        return {
          allowed: result.success,
          retryAfterSeconds: Math.max(
            1,
            Math.ceil((result.reset - Date.now()) / 1000),
          ),
        };
      }
    }
  } catch {
    // Use the local limiter if Redis is not working.
  }

  return checkMemoryRateLimit(identifier, 5, deepRateLimits);
}

function rateLimitedResponse(retryAfterSeconds: number) {
  return NextResponse.json(
    { ok: false, error: "Too many scans. Please try again shortly." },
    {
      status: 429,
      headers: { "Retry-After": String(retryAfterSeconds) },
    },
  );
}

async function saveHistory(
  scan: SecurityScan,
  originalUrl: string,
  visitorId: string,
) {
  try {
    const database = getPrismaClient();
    if (!database) return false;

    await database.scan.create({
      data: {
        originalUrl,
        canonicalUrl: scan.canonicalUrl,
        urlHash: scan.hash,
        hostname: scan.hostname,
        registrableDomain: scan.registrableDomain,
        riskScore: scan.score,
        verdict: scan.verdict,
        confidence: scan.confidence,
        evidence: scan.evidence.map((rule) => ({
          id: rule.id,
          title: rule.title,
          points: rule.points,
          explanation: rule.explanation,
          ...(rule.source ? { source: rule.source } : {}),
        })),
        intel: scan.intel,
        page: scan.page
          ? {
              ...scan.page,
              evidence: scan.page.evidence.map((rule) => ({ ...rule })),
            }
          : Prisma.DbNull,
        content: scan.content
          ? {
              analyzed: scan.content.analyzed,
              ...(scan.content.reason
                ? { reason: scan.content.reason }
                : {}),
              engines: {
                local: true,
                openai: scan.content.engines.openai,
              },
              categories: scan.content.categories.map((item) => ({
                category: item.category,
                result: item.result,
                confidence: item.confidence,
                evidenceSource: item.evidenceSource.map((source) => source),
              })),
            }
          : Prisma.DbNull,
        recommendations: scan.recommendations,
        engineVersion: ENGINE_VERSION,
        visitorId,
      },
    });
    return true;
  } catch {
    // A database problem must not stop the URL scan.
    return false;
  }
}

async function cacheScan(
  client: Redis | null,
  scan: SecurityScan,
  scannedAt: string,
  mode: "quick" | "deep",
) {
  if (!client) return;

  try {
    await client.set(
      getScanCacheKey(scan.hash, mode),
      toRedisScan(scan, scannedAt),
      { ex: CACHE_TTL_HOURS * 60 * 60 },
    );
  } catch {
    // A Redis problem must not stop the URL scan.
  }
}

async function claimDeepCooldown(
  client: Redis | null,
  urlHash: string,
): Promise<boolean> {
  const key = `pg:deep-cooldown:${urlHash}`;
  if (client) {
    try {
      const result = await client.set(key, "1", {
        ex: Math.ceil(deepCooldownMs / 1000),
        nx: true,
      });
      return result === "OK";
    } catch {
      // Use this server's memory if Redis is not working.
    }
  }

  const now = Date.now();
  for (const [savedHash, expiresAt] of deepCooldowns) {
    if (expiresAt <= now) deepCooldowns.delete(savedHash);
  }
  const expiresAt = deepCooldowns.get(urlHash);
  if (expiresAt && expiresAt > now) return false;

  deepCooldowns.set(urlHash, now + deepCooldownMs);
  return true;
}

function unavailablePage(): PageInspection {
  return {
    status: "unavailable",
    finalUrl: null,
    redirects: [],
    statusCode: null,
    title: "",
    hasPasswordField: false,
    formCount: 0,
    externalScriptCount: 0,
    evidence: [],
  };
}

export async function POST(request: NextRequest) {
  const rateLimit = await checkScanRateLimit(request);
  if (!rateLimit.allowed) return rateLimitedResponse(rateLimit.retryAfterSeconds);

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { ok: false, error: "Send a valid JSON request body." },
      { status: 400 },
    );
  }

  const parsedBody = requestSchema.safeParse(body);
  if (!parsedBody.success) {
    return NextResponse.json(
      { ok: false, error: "Provide a URL that is 2048 characters or fewer." },
      { status: 400 },
    );
  }

  const normalized = validateAndNormalizeUrl(parsedBody.data.url);
  if (!normalized.ok) {
    return NextResponse.json(
      { ok: false, error: normalized.error },
      { status: 400 },
    );
  }

  const visitor = getVisitor(request);
  const mode = parsedBody.data.deep ? "deep" : "quick";
  if (mode === "deep") {
    const deepRateLimit = await checkDeepRateLimit(request);
    if (!deepRateLimit.allowed) {
      return addVisitorCookie(
        rateLimitedResponse(deepRateLimit.retryAfterSeconds),
        visitor.visitorId,
        visitor.isNew,
      );
    }
  }

  const makeFreshScan = async (): Promise<SecurityScan> => {
    const evidence = runSecurityRules(normalized.value);
    const intel = await checkThreatIntelligence(normalized.value.canonicalUrl);
    let page: PageInspection | null = null;
    let visibleText = "";

    if (mode === "deep") {
      try {
        const analyzed = await inspectPage(
          normalized.value.canonicalUrl,
          normalized.value.registrableDomain,
        );
        visibleText = analyzed.visibleText;
        page = {
          status: analyzed.status,
          finalUrl: analyzed.finalUrl,
          redirects: analyzed.redirects,
          statusCode: analyzed.statusCode,
          title: analyzed.title,
          hasPasswordField: analyzed.hasPasswordField,
          formCount: analyzed.formCount,
          externalScriptCount: analyzed.externalScriptCount,
          evidence: analyzed.evidence,
        };
      } catch {
        page = unavailablePage();
      }
    }

    const result = scoreSecurityRules(evidence, intel, page?.evidence ?? []);
    const content = await classifyWebsiteContent(
      mode === "deep",
      page,
      visibleText,
    );
    return { ...normalized.value, ...result, intel, page, content };
  };

  const cacheKey = getScanCacheKey(normalized.value.hash, mode);
  let redisClient: Redis | null = null;

  try {
    const state = getRedisState();
    if (state.status === "configured") {
      redisClient = state.client;

      const cachedValue = await state.client.get<unknown>(cacheKey);
      if (cachedValue !== null && cachedValue !== undefined) {
        const parsedCache = redisScanSchema.safeParse(cachedValue);
        const isCurrentCache =
          parsedCache.success &&
          (mode === "deep"
            ? parsedCache.data.page !== null
            : parsedCache.data.page === null) &&
          parsedCache.data.urlHash === normalized.value.hash &&
          parsedCache.data.canonicalUrl === normalized.value.canonicalUrl &&
          Date.now() - new Date(parsedCache.data.scannedAt).getTime() <
            CACHE_TTL_HOURS * 60 * 60 * 1000;

        if (isCurrentCache && parsedCache.success) {
          const scan = fromRedisScan(parsedCache.data);
          const saved = await saveHistory(
            scan,
            parsedBody.data.url,
            visitor.visitorId,
          );

          return addVisitorCookie(
            NextResponse.json({ ok: true, scan, source: "redis", saved }),
            visitor.visitorId,
            visitor.isNew,
          );
        }

        try {
          await state.client.del(cacheKey);
        } catch {
          // Ignore a failed cache cleanup and continue to PostgreSQL.
        }
      }
    }
  } catch {
    // Keep going if Redis is missing or unavailable.
  }

  try {
    const database = getPrismaClient();
    if (database) {
      const recentScan = await database.scan.findFirst({
        where: {
          urlHash: normalized.value.hash,
          engineVersion: ENGINE_VERSION,
          createdAt: {
            gte: new Date(Date.now() - CACHE_TTL_HOURS * 60 * 60 * 1000),
          },
          page:
            mode === "deep"
              ? { not: Prisma.DbNull }
              : { equals: Prisma.DbNull },
        },
        orderBy: { createdAt: "desc" },
      });

      if (recentScan) {
        const scan = toSecurityScan(recentScan);
        await cacheScan(
          redisClient,
          scan,
          recentScan.createdAt.toISOString(),
          mode,
        );
        const saved = await saveHistory(
          scan,
          parsedBody.data.url,
          visitor.visitorId,
        );

        return addVisitorCookie(
          NextResponse.json({
            ok: true,
            scan,
            source: "database",
            originalScanTime: recentScan.createdAt.toISOString(),
            saved,
          }),
          visitor.visitorId,
          visitor.isNew,
        );
      }
    }
  } catch {
    // Keep scanning when PostgreSQL is unavailable.
  }

  if (mode === "deep" && !(await claimDeepCooldown(redisClient, normalized.value.hash))) {
    return addVisitorCookie(
      rateLimitedResponse(Math.ceil(deepCooldownMs / 1000)),
      visitor.visitorId,
      visitor.isNew,
    );
  }

  const scan = await makeFreshScan();
  const scannedAt = new Date().toISOString();
  const saved = await saveHistory(scan, parsedBody.data.url, visitor.visitorId);
  await cacheScan(redisClient, scan, scannedAt, mode);

  return addVisitorCookie(
    NextResponse.json({
      ok: true,
      scan,
      source: "fresh",
      saved,
    }),
    visitor.visitorId,
    visitor.isNew,
  );
}
