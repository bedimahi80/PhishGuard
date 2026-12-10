import { z } from "zod";
import type { ThreatIntelResult } from "@/lib/types";
import { fetchIntelEndpoint } from "./request";

const responseSchema = z
  .object({ matches: z.array(z.unknown()).optional() })
  .passthrough();

export async function checkGoogleSafeBrowsing(
  url: string,
  signal: AbortSignal,
): Promise<ThreatIntelResult> {
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  if (!apiKey) {
    return {
      provider: "google-safe-browsing",
      status: "not_configured",
      detail: "API key is not configured.",
    };
  }

  const endpoint = new URL(
    "https://safebrowsing.googleapis.com/v4/threatMatches:find",
  );
  endpoint.searchParams.set("key", apiKey);

  const response = await fetchIntelEndpoint(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    signal,
    body: JSON.stringify({
      client: { clientId: "phishguard", clientVersion: "1.0" },
      threatInfo: {
        threatTypes: [
          "MALWARE",
          "SOCIAL_ENGINEERING",
          "UNWANTED_SOFTWARE",
          "POTENTIALLY_HARMFUL_APPLICATION",
        ],
        platformTypes: ["ANY_PLATFORM"],
        threatEntryTypes: ["URL"],
        threatEntries: [{ url }],
      },
    }),
  });

  if (!response.ok) {
    return {
      provider: "google-safe-browsing",
      status: "unavailable",
      detail: "Provider is temporarily unavailable.",
    };
  }

  const parsed = responseSchema.safeParse(await response.json());
  if (!parsed.success) {
    return {
      provider: "google-safe-browsing",
      status: "unavailable",
      detail: "Provider returned an unreadable response.",
    };
  }

  return parsed.data.matches?.length
    ? {
        provider: "google-safe-browsing",
        status: "listed",
        detail: "Threat match found.",
      }
    : {
        provider: "google-safe-browsing",
        status: "not_listed",
        detail: "No matching threat was found.",
      };
}
