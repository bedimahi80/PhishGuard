import { isIP } from "node:net";
import { z } from "zod";
import {
  threatIntelResultSchema,
  type SecurityScan,
} from "@/lib/types";

export const CACHE_TTL_HOURS = 24;
export const ENGINE_VERSION = "intel-v2";

export const redisScanSchema = z
  .object({
    canonicalUrl: z.string().url(),
    urlHash: z.string().regex(/^[a-f0-9]{64}$/i),
    hostname: z.string().min(1),
    registrableDomain: z.string().min(1),
    riskScore: z.number().int().min(0).max(100),
    verdict: z.enum(["HARMLESS", "SUSPICIOUS", "MALICIOUS"]),
    confidence: z.enum(["LOW", "MEDIUM", "HIGH"]),
    evidence: z.array(
      z.object({
        id: z.string(),
        title: z.string(),
        points: z.number(),
        explanation: z.string(),
      }),
    ),
    intel: z.array(threatIntelResultSchema),
    recommendations: z.string(),
    engineVersion: z.literal(ENGINE_VERSION),
    scannedAt: z.string().datetime(),
  })
  .strict();

export type RedisScan = z.infer<typeof redisScanSchema>;

export function getScanCacheKey(urlHash: string): string {
  return `pg:scan:${ENGINE_VERSION}:${urlHash}`;
}

export function toRedisScan(scan: SecurityScan, scannedAt: string): RedisScan {
  return {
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
    scannedAt,
  };
}

export function fromRedisScan(scan: RedisScan): SecurityScan {
  const protocol = z.enum(["http:", "https:"]).parse(
    new URL(scan.canonicalUrl).protocol,
  );

  return {
    canonicalUrl: scan.canonicalUrl,
    hostname: scan.hostname,
    registrableDomain: scan.registrableDomain,
    hash: scan.urlHash,
    protocol,
    isIp: isIP(scan.hostname.replace(/^\[|\]$/g, "")) !== 0,
    score: scan.riskScore,
    verdict: scan.verdict,
    confidence: scan.confidence,
    evidence: scan.evidence,
    intel: scan.intel,
    recommendations: scan.recommendations,
  };
}
