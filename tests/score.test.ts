import { describe, expect, it } from "vitest";
import { runSecurityRules } from "../src/lib/engines/security/rules";
import { scoreSecurityRules } from "../src/lib/engines/security/score";
import { validateAndNormalizeUrl } from "../src/lib/url/validate";
import type { NormalizedUrl, ThreatIntelResult } from "../src/lib/types";

function analyze(address: string) {
  const result = validateAndNormalizeUrl(address);
  if (!result.ok) throw new Error(result.error);
  const evidence = runSecurityRules(result.value);
  return { evidence, score: scoreSecurityRules(evidence) };
}

function fixture(overrides: Partial<NormalizedUrl>): NormalizedUrl {
  return {
    canonicalUrl: "https://example.com",
    hostname: "example.com",
    registrableDomain: "example.com",
    hash: "test",
    protocol: "https:",
    isIp: false,
    ...overrides,
  };
}

describe("security rules and score", () => {
  it("flags a hostname that is an IP address", () => {
    expect(analyze("http://8.8.8.8").evidence.map((rule) => rule.id)).toEqual(
      expect.arrayContaining(["ip-address", "insecure-protocol"]),
    );
  });

  it("flags an @ symbol", () => {
    expect(
      analyze("http://paypal.com@evil.example").evidence.map((rule) => rule.id),
    ).toContain("at-symbol");
  });

  it("flags punycode hostnames", () => {
    expect(
      runSecurityRules(
        fixture({
          canonicalUrl: "https://xn--e1afmkfd.example",
          hostname: "xn--e1afmkfd.example",
          registrableDomain: "xn--e1afmkfd.example",
        }),
      ).map((rule) => rule.id),
    ).toContain("punycode");
  });

  it("flags the paypa1.com brand lookalike", () => {
    expect(analyze("https://paypa1.com").evidence.map((rule) => rule.id)).toContain(
      "brand-lookalike",
    );
  });

  it("does not flag an official Google subdomain", () => {
    expect(
      analyze("https://accounts.google.com").evidence.map((rule) => rule.id),
    ).not.toContain("brand-lookalike");
  });

  it("flags a known URL shortener", () => {
    expect(analyze("https://bit.ly/abc").evidence.map((rule) => rule.id)).toContain(
      "url-shortener",
    );
  });

  it("gives a safe HTTPS website a low score", () => {
    const result = analyze("https://github.com");
    expect(result.score.score).toBeLessThan(25);
    expect(result.score.verdict).toBe("HARMLESS");
  });

  it("caps the risk score at 100", () => {
    const manyRules = Array.from({ length: 10 }, (_, index) => ({
      id: `rule-${index}`,
      title: "Test warning",
      points: 20,
      explanation: "Test evidence.",
    }));

    expect(scoreSecurityRules(manyRules).score).toBe(100);
    expect(scoreSecurityRules(manyRules).verdict).toBe("MALICIOUS");
  });

  it("adds page evidence points to the rules score and keeps the 100-point cap", () => {
    const result = scoreSecurityRules(
      [{ id: "rule", title: "Rule", points: 90, explanation: "Rule evidence." }],
      [],
      [
        {
          id: "page-rule",
          title: "Page warning",
          points: 25,
          explanation: "Page evidence.",
          source: "page",
        },
      ],
    );

    expect(result.score).toBe(100);
    expect(result.verdict).toBe("MALICIOUS");
    expect(result.evidence[1].source).toBe("page");
  });

  it("never reports high confidence", () => {
    expect(scoreSecurityRules([]).confidence).toBe("LOW");
    expect(
      scoreSecurityRules([], [
        {
          provider: "openphish",
          status: "not_listed",
          detail: "No exact URL match was found.",
        },
      ]).confidence,
    ).toBe("LOW");
    expect(
      scoreSecurityRules([
        { id: "a", title: "A", points: 1, explanation: "A" },
        { id: "b", title: "B", points: 1, explanation: "B" },
      ]).confidence,
    ).toBe("MEDIUM");
  });

  it.each([
    ["google-safe-browsing", "Threat match found."],
    ["urlhaus", "online"],
    ["openphish", "Exact URL match."],
  ] as const)(
    "reports high confidence for a confirmed %s match",
    (provider, detail) => {
      const result: ThreatIntelResult = {
        provider,
        status: "listed",
        detail,
      };

      expect(scoreSecurityRules([], [result]).confidence).toBe("HIGH");
    },
  );

  it("reports high confidence for at least three VirusTotal malicious engines", () => {
    const result: ThreatIntelResult = {
      provider: "virustotal",
      status: "listed",
      detail: "3 malicious; 0 suspicious",
    };

    expect(scoreSecurityRules([], [result]).confidence).toBe("HIGH");
  });

  it.each([
    { malicious: 1, suspicious: 0 },
    { malicious: 2, suspicious: 0 },
    { malicious: 0, suspicious: 1 },
    { malicious: 0, suspicious: 3 },
  ])(
    "caps weak VirusTotal signals at medium confidence ($malicious malicious, $suspicious suspicious)",
    ({ malicious, suspicious }) => {
      const result: ThreatIntelResult = {
        provider: "virustotal",
        status: "listed",
        detail: `${malicious} malicious; ${suspicious} suspicious`,
      };

      expect(scoreSecurityRules([], [result]).confidence).toBe("MEDIUM");
    },
  );

  it("adds points for redirect query parameters", () => {
    expect(
      analyze("https://example.com/?next=https://other.example").evidence.map(
        (rule) => rule.id,
      ),
    ).toContain("redirect-parameter");
  });
});
