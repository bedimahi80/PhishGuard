import type {
  Confidence,
  PageInspection,
  SecurityRule,
  ThreatIntelResult,
  Verdict,
} from "@/lib/types";

export interface ScoreResult {
  score: number;
  verdict: Exclude<Verdict, "INVALID" | "UNDETECTED">;
  confidence: Confidence;
  recommendations: string;
  evidence: SecurityRule[];
}

function getIntelMinimum(result: ThreatIntelResult): number {
  if (result.status !== "listed") return 0;

  if (
    result.provider === "google-safe-browsing" ||
    result.provider === "openphish"
  ) {
    return 90;
  }
  if (result.provider === "urlhaus") {
    return result.detail === "online" ? 90 : result.detail === "offline" ? 75 : 0;
  }
  if (result.provider === "virustotal") {
    const { malicious, suspicious } = getVirusTotalCounts(result.detail);
    if (malicious >= 3) return 85;
    if (malicious >= 1 || suspicious >= 3) return 50;
  }

  return 0;
}

function getVirusTotalCounts(detail: string) {
  const malicious = Number(detail.match(/(\d+) malicious/)?.[1] ?? 0);
  const suspicious = Number(detail.match(/(\d+) suspicious/)?.[1] ?? 0);
  return { malicious, suspicious };
}

function isHighConfidenceMatch(result: ThreatIntelResult): boolean {
  if (result.status !== "listed") return false;
  if (result.provider !== "virustotal") return true;

  return getVirusTotalCounts(result.detail).malicious >= 3;
}

function isWeakVirusTotalMatch(result: ThreatIntelResult): boolean {
  if (result.provider !== "virustotal" || result.status !== "listed") {
    return false;
  }

  const { malicious, suspicious } = getVirusTotalCounts(result.detail);
  return malicious > 0 || suspicious > 0;
}

function makeIntelEvidence(result: ThreatIntelResult): SecurityRule {
  const providerName = {
    "google-safe-browsing": "Google Safe Browsing",
    urlhaus: "URLhaus",
    openphish: "OpenPhish",
    virustotal: "VirusTotal",
  }[result.provider];

  return {
    id: `intel-${result.provider}`,
    title: `${providerName} listed this URL`,
    points: 0,
    explanation: `${providerName} reported a suspected threat; this URL may pose a risk. ${result.detail}`,
  };
}

export function scoreSecurityRules(
  rules: SecurityRule[],
  intel: ThreatIntelResult[] = [],
  pageEvidence: PageInspection["evidence"] = [],
): ScoreResult {
  const rulesScore = Math.min(
    100,
    [...rules, ...pageEvidence].reduce((total, rule) => total + rule.points, 0),
  );
  const intelMinimum = Math.max(0, ...intel.map(getIntelMinimum));
  const score = Math.max(rulesScore, intelMinimum);
  const verdict =
    score < 25 ? "HARMLESS" : score < 60 ? "SUSPICIOUS" : "MALICIOUS";

  const hasHighConfidenceMatch = intel.some(isHighConfidenceMatch);
  const hasWeakVirusTotalMatch = intel.some(isWeakVirusTotalMatch);
  let confidence: Confidence = rules.length < 2 ? "LOW" : "MEDIUM";
  if (hasWeakVirusTotalMatch) confidence = "MEDIUM";
  if (hasHighConfidenceMatch) confidence = "HIGH";
  const recommendations = {
    HARMLESS: "No strong URL warning signs were found. Still check that you trust the website.",
    SUSPICIOUS: "Do not enter personal information until you confirm the website through an official source.",
    MALICIOUS: "Avoid opening this link or sharing information. Visit the service using its official website instead.",
  }[verdict];

  const intelEvidence = intel
    .filter((result) => result.status === "listed")
    .map(makeIntelEvidence);

  return {
    score,
    verdict,
    confidence,
    recommendations,
    evidence: [...rules, ...pageEvidence, ...intelEvidence],
  };
}
