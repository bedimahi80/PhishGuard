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
  recommendations: string;
}
