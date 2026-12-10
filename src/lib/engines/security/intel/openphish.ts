import type { ThreatIntelResult } from "@/lib/types";
import { fetchIntelEndpoint } from "./request";

const FEED_URL =
  "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt";
const FEED_TTL_MS = 12 * 60 * 60 * 1000;
const RETRY_DELAY_MS = 10 * 60 * 1000;

let cachedFeed: Set<string> | null = null;
let lastSuccessAt = 0;
let lastAttemptAt: number | null = null;
let pendingFeed: Promise<Set<string> | null> | null = null;

async function loadFeed(signal: AbortSignal): Promise<Set<string> | null> {
  const now = Date.now();
  // Reuse the downloaded list instead of fetching it for each scan.
  if (cachedFeed && now - lastSuccessAt < FEED_TTL_MS) return cachedFeed;
  if (pendingFeed) return pendingFeed;
  if (lastAttemptAt !== null && now - lastAttemptAt < RETRY_DELAY_MS) {
    return null;
  }

  lastAttemptAt = now;
  pendingFeed = (async () => {
    try {
      const response = await fetchIntelEndpoint(FEED_URL, { signal });
      if (!response.ok) return null;

      const text = await response.text();
      const feed = new Set(
        text
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter((line) => /^https?:\/\//i.test(line)),
      );
      cachedFeed = feed;
      lastSuccessAt = Date.now();
      return feed;
    } catch {
      return null;
    } finally {
      pendingFeed = null;
    }
  })();

  return pendingFeed;
}

export async function checkOpenPhish(
  url: string,
  signal: AbortSignal,
): Promise<ThreatIntelResult> {
  const feed = await loadFeed(signal);
  if (!feed) {
    return {
      provider: "openphish",
      status: "unavailable",
      detail: "Feed is temporarily unavailable.",
    };
  }

  return feed.has(url)
    ? {
        provider: "openphish",
        status: "listed",
        detail: "Exact URL match in the OpenPhish community feed.",
      }
    : {
        provider: "openphish",
        status: "not_listed",
        detail: "No exact URL match was found.",
      };
}
