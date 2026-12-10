import { z } from "zod";
import type { ThreatIntelResult } from "@/lib/types";
import { fetchIntelEndpoint } from "./request";

const responseSchema = z
  .object({
    query_status: z.string(),
    urls: z
      .array(
        z.object({
          url_status: z.enum(["online", "offline", "unknown"]),
        }),
      )
      .optional(),
  })
  .passthrough();

export async function checkUrlhaus(
  url: string,
  signal: AbortSignal,
): Promise<ThreatIntelResult> {
  const apiKey = process.env.ABUSECH_AUTH_KEY;
  if (!apiKey) {
    return {
      provider: "urlhaus",
      status: "not_configured",
      detail: "API key is not configured.",
    };
  }

  const response = await fetchIntelEndpoint(
    "https://urlhaus-api.abuse.ch/v1/url/",
    {
      method: "POST",
      headers: {
        "Auth-Key": apiKey,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({ url }),
      signal,
    },
  );

  if (!response.ok) {
    return {
      provider: "urlhaus",
      status: "unavailable",
      detail: "Provider is temporarily unavailable.",
    };
  }

  const parsed = responseSchema.safeParse(await response.json());
  if (!parsed.success) {
    return {
      provider: "urlhaus",
      status: "unavailable",
      detail: "Provider returned an unreadable response.",
    };
  }
  if (parsed.data.query_status === "no_results") {
    return {
      provider: "urlhaus",
      status: "not_listed",
      detail: "No matching threat was found.",
    };
  }

  const urlStatus = parsed.data.urls?.[0]?.url_status;
  if (parsed.data.query_status !== "ok" || !urlStatus) {
    return {
      provider: "urlhaus",
      status: "unavailable",
      detail: "Provider returned an unreadable response.",
    };
  }

  return {
    provider: "urlhaus",
    status: "listed",
    detail: urlStatus,
  };
}
