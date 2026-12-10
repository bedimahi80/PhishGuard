import { NextRequest } from "next/server";
import type { Scan } from "@/generated/prisma/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { scoreSecurityRules } from "../src/lib/engines/security/score";
import { toSecurityScan } from "../src/lib/scan-result";
import { toRedisScan } from "../src/lib/scan-cache";

vi.mock("@/lib/redis", () => ({
  getRedisState: vi.fn(() => ({
    status: "not-configured",
    message: "redis not configured",
  })),
}));

vi.mock("@/lib/prisma", () => ({
  getPrismaClient: vi.fn(() => null),
}));

let googleBody: unknown;
let urlhausBody: unknown;
let virusTotalBody: {
  data: {
    attributes: {
      last_analysis_stats: { malicious: number; suspicious: number };
    };
  };
};
let openPhishFeed: string;
let hangGoogleRequest: boolean;
let fetchMock: ReturnType<typeof vi.fn>;

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function configureFetchMock() {
  fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const endpoint = new URL(
      input instanceof URL ? input.toString() : String(input),
    );

    if (endpoint.hostname === "safebrowsing.googleapis.com") {
      if (hangGoogleRequest) return new Promise<Response>(() => {});
      return jsonResponse(googleBody);
    }
    if (endpoint.hostname === "urlhaus-api.abuse.ch") {
      return jsonResponse(urlhausBody);
    }
    if (endpoint.hostname === "www.virustotal.com") {
      return jsonResponse(virusTotalBody);
    }
    if (endpoint.hostname === "raw.githubusercontent.com") {
      return new Response(openPhishFeed);
    }

    throw new Error("Unexpected test endpoint.");
  });
  vi.stubGlobal("fetch", fetchMock);
}

async function getIntel(url = "https://example.com/") {
  const { checkThreatIntelligence } = await import(
    "../src/lib/engines/security/intel"
  );
  return checkThreatIntelligence(url);
}

function findProvider(
  results: Awaited<ReturnType<typeof getIntel>>,
  provider: string,
) {
  const result = results.find((item) => item.provider === provider);
  if (!result) throw new Error("Expected provider result was not returned.");
  return result;
}

beforeEach(() => {
  vi.resetModules();
  vi.stubEnv("GOOGLE_SAFE_BROWSING_API_KEY", "fake_google_key_for_tests");
  vi.stubEnv("ABUSECH_AUTH_KEY", "fake_urlhaus_key_for_tests");
  vi.stubEnv("VIRUSTOTAL_API_KEY", "fake_virustotal_key_for_tests");
  vi.stubEnv("RATE_LIMIT_SALT", "stage-four-test-salt");
  googleBody = {};
  urlhausBody = { query_status: "no_results" };
  virusTotalBody = {
    data: {
      attributes: {
        last_analysis_stats: { malicious: 0, suspicious: 0 },
      },
    },
  };
  openPhishFeed = "";
  hangGoogleRequest = false;
  configureFetchMock();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe("Stage 4 threat intelligence", () => {
  it("raises the score to at least 90 for a Google Safe Browsing match", async () => {
    googleBody = { matches: [{ threatType: "SOCIAL_ENGINEERING" }] };

    const result = findProvider(await getIntel(), "google-safe-browsing");

    expect(result.status).toBe("listed");
    expect(scoreSecurityRules([], [result]).score).toBeGreaterThanOrEqual(90);
  });

  it("scores an online URLhaus listing at 90 or higher", async () => {
    urlhausBody = {
      query_status: "ok",
      urls: [{ url_status: "online" }],
    };

    const result = findProvider(await getIntel(), "urlhaus");

    expect(result.status).toBe("listed");
    expect(scoreSecurityRules([], [result]).score).toBeGreaterThanOrEqual(90);
  });

  it("scores an offline URLhaus listing at 75", async () => {
    urlhausBody = {
      query_status: "ok",
      urls: [{ url_status: "offline" }],
    };

    const result = findProvider(await getIntel(), "urlhaus");

    expect(result.status).toBe("listed");
    expect(scoreSecurityRules([], [result]).score).toBe(75);
  });

  it("scores three or more VirusTotal malicious detections at 85 or higher", async () => {
    virusTotalBody.data.attributes.last_analysis_stats = {
      malicious: 3,
      suspicious: 0,
    };

    const result = findProvider(await getIntel(), "virustotal");

    expect(result.status).toBe("listed");
    expect(scoreSecurityRules([], [result]).score).toBeGreaterThanOrEqual(85);
  });

  it("scores one or two malicious or at least three suspicious detections at 50", async () => {
    virusTotalBody.data.attributes.last_analysis_stats = {
      malicious: 2,
      suspicious: 0,
    };

    const maliciousResult = findProvider(await getIntel(), "virustotal");
    expect(scoreSecurityRules([], [maliciousResult]).score).toBe(50);

    vi.resetModules();
    configureFetchMock();
    virusTotalBody.data.attributes.last_analysis_stats = {
      malicious: 0,
      suspicious: 3,
    };
    const suspiciousResult = findProvider(await getIntel(), "virustotal");
    expect(scoreSecurityRules([], [suspiciousResult]).score).toBe(50);
  });

  it("matches an exact URL in the OpenPhish community feed", async () => {
    openPhishFeed = "https://example.com/\nhttps://other.example/path\n";

    const result = findProvider(await getIntel(), "openphish");

    expect(result.status).toBe("listed");
    expect(scoreSecurityRules([], [result]).score).toBeGreaterThanOrEqual(90);
  });

  it(
    "returns an unavailable provider result when one check times out and still completes the scan",
    async () => {
      hangGoogleRequest = true;
      vi.stubEnv("ABUSECH_AUTH_KEY", "");
      vi.stubEnv("VIRUSTOTAL_API_KEY", "");

      const { POST } = await import("../src/app/api/scan/route");
      const response = await POST(
        new NextRequest("http://localhost/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: "https://example.com" }),
        }),
      );
      const result = await response.json();

      expect(response.status).toBe(200);
      expect(result.ok).toBe(true);
      expect(
        result.scan.intel.find(
          (item: { provider: string }) =>
            item.provider === "google-safe-browsing",
        ).status,
      ).toBe("unavailable");
    },
    10_000,
  );

  it("marks a provider not configured when its key is missing", async () => {
    vi.stubEnv("GOOGLE_SAFE_BROWSING_API_KEY", "");

    const result = findProvider(await getIntel(), "google-safe-browsing");

    expect(result.status).toBe("not_configured");
    expect(
      fetchMock.mock.calls.some(
        ([input]) =>
          new URL(String(input)).hostname === "safebrowsing.googleapis.com",
      ),
    ).toBe(false);
  });

  it("removes URL credentials and fragments before contacting providers", async () => {
    const cleanedUrl = "https://example.com/path";
    openPhishFeed = `${cleanedUrl}\n`;

    const result = await getIntel("https://user:password@example.com/path#secret");
    const googleCall = fetchMock.mock.calls.find(
      ([input]) =>
        new URL(String(input)).hostname === "safebrowsing.googleapis.com",
    );
    const urlhausCall = fetchMock.mock.calls.find(
      ([input]) =>
        new URL(String(input)).hostname === "urlhaus-api.abuse.ch",
    );
    const virusTotalCall = fetchMock.mock.calls.find(
      ([input]) => new URL(String(input)).hostname === "www.virustotal.com",
    );

    expect(
      JSON.parse(String(googleCall?.[1]?.body)).threatInfo.threatEntries[0].url,
    ).toBe(cleanedUrl);
    expect(
      new URLSearchParams(String(urlhausCall?.[1]?.body)).get("url"),
    ).toBe(cleanedUrl);
    const virusTotalId = new URL(String(virusTotalCall?.[0])).pathname.split("/").pop();
    expect(Buffer.from(virusTotalId ?? "", "base64url").toString("utf8")).toBe(
      cleanedUrl,
    );
    expect(findProvider(result, "openphish").status).toBe("listed");
    const calledHosts = fetchMock.mock.calls.map(
      ([input]) => new URL(String(input)).hostname,
    );
    expect(calledHosts).not.toContain("example.com");
    expect(calledHosts).toEqual(
      expect.arrayContaining([
        "safebrowsing.googleapis.com",
        "urlhaus-api.abuse.ch",
        "www.virustotal.com",
        "raw.githubusercontent.com",
      ]),
    );
  });

  it("stops VirusTotal requests after the in-memory quota is reached", async () => {
    const { checkVirusTotal } = await import(
      "../src/lib/engines/security/intel/virustotal"
    );
    const signal = new AbortController().signal;
    const results = [];

    for (let index = 0; index < 5; index += 1) {
      results.push(await checkVirusTotal("https://example.com/", signal));
    }

    expect(results[4]).toMatchObject({
      status: "unavailable",
      detail: "quota reached",
    });
    expect(
      fetchMock.mock.calls.filter(
        ([input]) => new URL(String(input)).hostname === "www.virustotal.com",
      ),
    ).toHaveLength(4);
  });

  it("does not return API keys in the response or Redis scan value", async () => {
    const { POST } = await import("../src/app/api/scan/route");
    const response = await POST(
      new NextRequest("http://localhost/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: "https://example.com" }),
      }),
    );
    const result = await response.json();
    const cacheValue = toRedisScan(result.scan, new Date().toISOString());
    const serialized = JSON.stringify({ result, cacheValue });

    expect(serialized).not.toContain("fake_google_key_for_tests");
    expect(serialized).not.toContain("fake_urlhaus_key_for_tests");
    expect(serialized).not.toContain("fake_virustotal_key_for_tests");
    expect(cacheValue.intel).toEqual(result.scan.intel);
  });

  it("reads legacy database rows that have no saved intelligence results", () => {
    const oldRow: Scan = {
      id: "legacy-scan",
      originalUrl: "https://example.com",
      canonicalUrl: "https://example.com/",
      urlHash: "a".repeat(64),
      hostname: "example.com",
      registrableDomain: "example.com",
      riskScore: 0,
      verdict: "HARMLESS",
      confidence: "LOW",
      evidence: [],
      intel: null,
      page: null,
      content: null,
      recommendations: "Use care with unfamiliar sites.",
      engineVersion: "rules-v1",
      visitorId: "visitor",
      createdAt: new Date("2026-01-01T00:00:00.000Z"),
    };

    expect(toSecurityScan(oldRow).intel).toEqual([]);
  });
});
