import { createHash } from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import type { Redis } from "@upstash/redis";
import { z } from "zod";
import { checkThreatIntelligence } from "@/lib/engines/security/intel";
import { runSecurityRules } from "@/lib/engines/security/rules";
import { scoreSecurityRules } from "@/lib/engines/security/score";
import type { SecurityScan } from "@/lib/types";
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
});

const windowMs = 60_000;
const rateLimits = new Map<string, { startedAt: number; count: number }>();

function checkMemoryRateLimit(identifier: string) {
  const now = Date.now();

  for (const [key, window] of rateLimits) {
    if (now - window.startedAt >= windowMs) rateLimits.delete(key);
  }

  const current = rateLimits.get(identifier);
  if (!current || now - current.startedAt >= windowMs) {
    rateLimits.set(identifier, { startedAt: now, count: 1 });
    return { allowed: true, retryAfterSeconds: 0 };
  }
  if (current.count >= 20) {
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
  // This header can be faked unless the app runs behind a trusted proxy.
  const ip = request.headers.get("x-forwarded-for")?.split(",")[0].trim() || "unknown";
  const salt = process.env.RATE_LIMIT_SALT ?? "";
  const identifier = createHash("sha256").update(`${ip}:${salt}`).digest("hex");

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

  return checkMemoryRateLimit(identifier);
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
        })),
        intel: scan.intel,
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
) {
  if (!client) return;

  try {
    await client.set(
      getScanCacheKey(scan.hash),
      toRedisScan(scan, scannedAt),
      { ex: CACHE_TTL_HOURS * 60 * 60 },
    );
  } catch {
    // A Redis problem must not stop the URL scan.
  }
}

export async function POST(request: NextRequest) {
  const rateLimit = await checkScanRateLimit(request);
  if (!rateLimit.allowed) {
    return NextResponse.json(
      { ok: false, error: "Too many scans. Please try again shortly." },
      {
        status: 429,
        headers: { "Retry-After": String(rateLimit.retryAfterSeconds) },
      },
    );
  }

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
  const makeFreshScan = async (): Promise<SecurityScan> => {
    const evidence = runSecurityRules(normalized.value);
    const intel = await checkThreatIntelligence(normalized.value.canonicalUrl);
    const result = scoreSecurityRules(evidence, intel);
    return { ...normalized.value, ...result, intel };
  };

  const cacheKey = getScanCacheKey(normalized.value.hash);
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
        },
        orderBy: { createdAt: "desc" },
      });

      if (recentScan) {
        const scan = toSecurityScan(recentScan);
        await cacheScan(
          redisClient,
          scan,
          recentScan.createdAt.toISOString(),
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

  const scan = await makeFreshScan();
  const scannedAt = new Date().toISOString();
  const saved = await saveHistory(scan, parsedBody.data.url, visitor.visitorId);
  await cacheScan(redisClient, scan, scannedAt);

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
