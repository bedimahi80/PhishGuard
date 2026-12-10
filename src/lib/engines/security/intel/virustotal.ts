import { Ratelimit } from "@upstash/ratelimit";
import type { Redis } from "@upstash/redis";
import { Buffer } from "node:buffer";
import { z } from "zod";
import { getRedisState } from "@/lib/redis";
import type { ThreatIntelResult } from "@/lib/types";
import { fetchIntelEndpoint } from "./request";

const responseSchema = z.object({
  data: z.object({
    attributes: z.object({
      last_analysis_stats: z.object({
        malicious: z.number().int().nonnegative(),
        suspicious: z.number().int().nonnegative(),
      }),
    }),
  }),
});

type QuotaStatus = "allowed" | "reached" | "unavailable";
type QuotaGlobals = typeof globalThis & {
  __phishGuardVirusTotalQuota?: {
    client: Redis;
    perMinute: Ratelimit;
    perDay: Ratelimit;
  };
};

const globalForQuota = globalThis as QuotaGlobals;
const memoryCalls: number[] = [];

function checkMemoryQuota(): boolean {
  // Without Redis, allow only four calls per minute in this server process.
  const now = Date.now();
  while (memoryCalls.length && now - memoryCalls[0] >= 60_000) {
    memoryCalls.shift();
  }
  if (memoryCalls.length >= 4) return false;
  memoryCalls.push(now);
  return true;
}

function getLimiters(client: Redis) {
  if (globalForQuota.__phishGuardVirusTotalQuota?.client === client) {
    return globalForQuota.__phishGuardVirusTotalQuota;
  }

  const limiters = {
    client,
    perMinute: new Ratelimit({
      redis: client,
      limiter: Ratelimit.slidingWindow(4, "1 m"),
      prefix: "pg:virustotal:minute",
      analytics: false,
    }),
    perDay: new Ratelimit({
      redis: client,
      limiter: Ratelimit.slidingWindow(450, "1 d"),
      prefix: "pg:virustotal:day",
      analytics: false,
    }),
  };
  globalForQuota.__phishGuardVirusTotalQuota = limiters;
  return limiters;
}

async function reserveQuota(signal: AbortSignal): Promise<QuotaStatus> {
  if (signal.aborted) return "unavailable";

  const state = getRedisState();
  if (state.status !== "configured") {
    return checkMemoryQuota() ? "allowed" : "reached";
  }

  const { perMinute, perDay } = getLimiters(state.client);
  const [minute, day] = await Promise.all([
    perMinute.limit("global"),
    perDay.limit("global"),
  ]);
  if (signal.aborted) return "unavailable";
  return minute.success && day.success ? "allowed" : "reached";
}

export async function checkVirusTotal(
  url: string,
  signal: AbortSignal,
): Promise<ThreatIntelResult> {
  const apiKey = process.env.VIRUSTOTAL_API_KEY;
  if (!apiKey) {
    return {
      provider: "virustotal",
      status: "not_configured",
      detail: "API key is not configured.",
    };
  }

  const quota = await reserveQuota(signal);
  if (quota !== "allowed") {
    return {
      provider: "virustotal",
      status: "unavailable",
      detail: quota === "reached" ? "quota reached" : "Provider is temporarily unavailable.",
    };
  }

  const id = Buffer.from(url, "utf8").toString("base64url");
  const response = await fetchIntelEndpoint(
    `https://www.virustotal.com/api/v3/urls/${id}`,
    { headers: { "x-apikey": apiKey }, signal },
  );

  if (response.status === 404) {
    return {
      provider: "virustotal",
      status: "no_data",
      detail: "No report is available for this URL.",
    };
  }
  if (!response.ok) {
    return {
      provider: "virustotal",
      status: "unavailable",
      detail: "Provider is temporarily unavailable.",
    };
  }

  const parsed = responseSchema.safeParse(await response.json());
  if (!parsed.success) {
    return {
      provider: "virustotal",
      status: "unavailable",
      detail: "Provider returned an unreadable response.",
    };
  }

  const { malicious, suspicious } =
    parsed.data.data.attributes.last_analysis_stats;
  const status = malicious || suspicious ? "listed" : "not_listed";
  return {
    provider: "virustotal",
    status,
    detail: `${malicious} malicious; ${suspicious} suspicious`,
  };
}
