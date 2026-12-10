export type Verdict =
  | "HARMLESS"
  | "SUSPICIOUS"
  | "MALICIOUS"
  | "INVALID"
  | "UNDETECTED";

export type Confidence = "LOW" | "MEDIUM" | "HIGH";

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
  confidence: Exclude<Confidence, "HIGH">;
  evidence: SecurityRule[];
  recommendations: string;
}
