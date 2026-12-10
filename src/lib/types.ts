import { z } from "zod";

export type Verdict =
  | "HARMLESS"
  | "SUSPICIOUS"
  | "MALICIOUS"
  | "INVALID"
  | "UNDETECTED";

export type Confidence = "LOW" | "MEDIUM" | "HIGH";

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
