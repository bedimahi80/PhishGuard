import { z } from "zod";

export type Verdict =
  | "HARMLESS"
  | "SUSPICIOUS"
  | "MALICIOUS"
  | "INVALID"
  | "UNDETECTED";

export type Confidence = "LOW" | "MEDIUM" | "HIGH";

export type ContentCategory =
  | "adult"
  | "violence"
  | "hate"
  | "harassment_offensive"
  | "gambling"
  | "drugs"
  | "other_sensitive";

export type ContentResultStatus = "clear" | "possible" | "likely" | "not_checked";
export type ContentEvidenceSource =
  | "local-lexicon"
  | "openai-moderation";

export interface ContentCategoryResult {
  [key: string]: unknown;
  category: ContentCategory;
  result: ContentResultStatus;
  confidence: Confidence;
  evidenceSource: ContentEvidenceSource[];
}

export interface ContentClassification {
  [key: string]: unknown;
  analyzed: boolean;
  reason?: "deep_scan_off" | "not_html" | "fetch_failed";
  engines: {
    [key: string]: unknown;
    local: true;
    openai: "used" | "not_configured" | "unavailable";
  };
  categories: ContentCategoryResult[];
}

export const threatIntelResultSchema = z
  .object({
    provider: z.enum([
      "google-safe-browsing",
      "urlhaus",
      "openphish",
      "virustotal",
    ]),
    status: z.enum([
      "listed",
      "not_listed",
      "no_data",
      "unavailable",
      "not_configured",
    ]),
    detail: z.string(),
  })
  .strict();

export type ThreatIntelResult = z.infer<typeof threatIntelResultSchema>;

export interface SecurityRule {
  id: string;
  title: string;
  points: number;
  explanation: string;
  source?: "page";
}

export interface PageInspection {
  status: "complete" | "not_html" | "unavailable";
  finalUrl: string | null;
  redirects: number[];
  statusCode: number | null;
  title: string;
  hasPasswordField: boolean;
  formCount: number;
  externalScriptCount: number;
  evidence: Array<SecurityRule & { source: "page" }>;
}

export const contentCategoryResultSchema = z
  .object({
    category: z.enum([
      "adult",
      "violence",
      "hate",
      "harassment_offensive",
      "gambling",
      "drugs",
      "other_sensitive",
    ]),
    result: z.enum(["clear", "possible", "likely", "not_checked"]),
    confidence: z.enum(["LOW", "MEDIUM", "HIGH"]),
    evidenceSource: z.array(
      z.enum(["local-lexicon", "openai-moderation"]),
    ),
  })
  .strict();

export const contentClassificationSchema = z
  .object({
    analyzed: z.boolean(),
    reason: z
      .enum(["deep_scan_off", "not_html", "fetch_failed"])
      .optional(),
    engines: z
      .object({
        local: z.literal(true),
        openai: z.enum(["used", "not_configured", "unavailable"]),
      })
      .strict(),
    categories: z.array(contentCategoryResultSchema),
  })
  .strict();

export interface NormalizedUrl {
  canonicalUrl: string;
  hostname: string;
  registrableDomain: string;
  hash: string;
  protocol: "http:" | "https:";
  isIp: boolean;
}

export interface SecurityScan extends NormalizedUrl {
  score: number;
  verdict: Exclude<Verdict, "INVALID" | "UNDETECTED">;
  confidence: Confidence;
  evidence: SecurityRule[];
  intel: ThreatIntelResult[];
  page: PageInspection | null;
  content: ContentClassification | null;
  recommendations: string;
}

export const pageRuleSchema = z
  .object({
    id: z.string(),
    title: z.string(),
    points: z.number(),
    explanation: z.string(),
    source: z.literal("page"),
  })
  .strict();

export const pageInspectionSchema = z
  .object({
    status: z.enum(["complete", "not_html", "unavailable"]),
    finalUrl: z.string().url().max(2048).nullable(),
    redirects: z.array(z.number().int().min(300).max(399)).max(5),
    statusCode: z.number().int().min(100).max(599).nullable(),
    title: z.string().max(120),
    hasPasswordField: z.boolean(),
    formCount: z.number().int().nonnegative(),
    externalScriptCount: z.number().int().nonnegative(),
    evidence: z.array(pageRuleSchema),
  })
  .strict();
