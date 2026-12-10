import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { runSecurityRules } from "@/lib/engines/security/rules";
import { scoreSecurityRules } from "@/lib/engines/security/score";
import type { SecurityScan } from "@/lib/types";
import { getPrismaClient } from "@/lib/prisma";
import { addVisitorCookie, getVisitor } from "@/lib/visitor";
import { toSecurityScan } from "@/lib/scan-result";
import { validateAndNormalizeUrl } from "@/lib/url/validate";

const requestSchema = z.object({
  url: z.string().trim().min(1).max(2048),
});

const requestsPerMinute = 20;
const windowMs = 60_000;
const CACHE_TTL_HOURS = 24;
const engineVersion = "rules-v1";
const rateLimits = new Map<string, { startedAt: number; count: number }>();

function isRateLimited(ip: string): boolean {
  const now = Date.now();

  for (const [address, window] of rateLimits) {
    if (now - window.startedAt >= windowMs) rateLimits.delete(address);
  }

  const current = rateLimits.get(ip);
  if (!current || now - current.startedAt >= windowMs) {
    rateLimits.set(ip, { startedAt: now, count: 1 });
    return false;
  }
  if (current.count >= requestsPerMinute) return true;

  current.count += 1;
  return false;
}

export async function POST(request: NextRequest) {
  const forwardedIp = request.headers.get("x-forwarded-for")?.split(",")[0].trim();
  const ip = forwardedIp || request.headers.get("x-real-ip") || "unknown";

  // This in-memory limit is for the MVP; it will move to Redis later.
  if (isRateLimited(ip)) {
    return NextResponse.json(
      { ok: false, error: "Too many requests. Please wait a minute and try again." },
      { status: 429 },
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
  const makeFreshScan = (): SecurityScan => {
    const evidence = runSecurityRules(normalized.value);
    const result = scoreSecurityRules(evidence);
    return { ...normalized.value, ...result, evidence };
  };

  const createSavedScan = async (
    scan: SecurityScan,
    originalUrl: string,
  ) => {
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
        recommendations: scan.recommendations,
        engineVersion,
        visitorId: visitor.visitorId,
      },
    });
    return true;
  };

  try {
    const database = getPrismaClient();
    if (database) {
      const recentScan = await database.scan.findFirst({
        where: {
          urlHash: normalized.value.hash,
          createdAt: {
            gte: new Date(Date.now() - CACHE_TTL_HOURS * 60 * 60 * 1000),
          },
        },
        orderBy: { createdAt: "desc" },
      });

      if (recentScan) {
        const scan = toSecurityScan(recentScan);
        let saved = false;
        try {
          saved = await createSavedScan(scan, parsedBody.data.url);
        } catch {
          // A database write must not stop the URL scan.
        }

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

      const scan = makeFreshScan();
      let saved = false;
      try {
        saved = await createSavedScan(scan, parsedBody.data.url);
      } catch {
        // A database write must not stop the URL scan.
      }

      return addVisitorCookie(
        NextResponse.json({ ok: true, scan, source: "fresh", saved }),
        visitor.visitorId,
        visitor.isNew,
      );
    }
  } catch {
    // Keep scanning when the database is unavailable.
  }

  return addVisitorCookie(
    NextResponse.json({
      ok: true,
      scan: makeFreshScan(),
      source: "fresh",
      saved: false,
    }),
    visitor.visitorId,
    visitor.isNew,
  );
}
