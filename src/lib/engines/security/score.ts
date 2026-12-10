import type { SecurityRule, Verdict } from "@/lib/types";

export interface ScoreResult {
  score: number;
  verdict: Exclude<Verdict, "INVALID" | "UNDETECTED">;
  confidence: "LOW" | "MEDIUM";
  recommendations: string;
}

export function scoreSecurityRules(rules: SecurityRule[]): ScoreResult {
  const score = Math.min(
    100,
    rules.reduce((total, rule) => total + rule.points, 0),
  );
  const verdict =
    score < 25 ? "HARMLESS" : score < 60 ? "SUSPICIOUS" : "MALICIOUS";

  // This stage only reads URL text, so its confidence never reaches HIGH.
  const confidence = rules.length < 2 ? "LOW" : "MEDIUM";
  const recommendations = {
    HARMLESS: "No strong URL warning signs were found. Still check that you trust the website.",
    SUSPICIOUS: "Do not enter personal information until you confirm the website through an official source.",
    MALICIOUS: "Avoid opening this link or sharing information. Visit the service using its official website instead.",
  }[verdict];

  return { score, verdict, confidence, recommendations };
}
