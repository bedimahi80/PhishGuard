import { isIP } from "node:net";
import { z } from "zod";
import type { Scan } from "@/generated/prisma/client";
import {
  contentClassificationSchema,
  pageInspectionSchema,
  threatIntelResultSchema,
  type SecurityScan,
} from "@/lib/types";

const storedResultSchema = z.object({
  verdict: z.enum(["HARMLESS", "SUSPICIOUS", "MALICIOUS"]),
  confidence: z.enum(["LOW", "MEDIUM", "HIGH"]),
  evidence: z.array(
    z.object({
      id: z.string(),
      title: z.string(),
      points: z.number(),
      explanation: z.string(),
      source: z.literal("page").optional(),
    }),
  ),
  intel: z.array(threatIntelResultSchema).nullable(),
  page: pageInspectionSchema.nullable(),
  content: contentClassificationSchema.nullable().optional(),
  recommendations: z.string(),
});

export function toSecurityScan(row: Scan): SecurityScan {
  const result = storedResultSchema.parse(row);
  const protocol = z.enum(["http:", "https:"]).parse(
    new URL(row.canonicalUrl).protocol,
  );

  return {
    canonicalUrl: row.canonicalUrl,
    hostname: row.hostname,
    registrableDomain: row.registrableDomain,
    hash: row.urlHash,
    protocol,
    isIp: isIP(row.hostname.replace(/^\[|\]$/g, "")) !== 0,
    score: row.riskScore,
    verdict: result.verdict,
    confidence: result.confidence,
    evidence: result.evidence,
    intel: result.intel ?? [],
    page: result.page,
    content: result.content ?? null,
    recommendations: result.recommendations,
  };
}
