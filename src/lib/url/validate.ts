import { createHash } from "node:crypto";
import { isIP } from "node:net";
import { z } from "zod";
import type { NormalizedUrl } from "@/lib/types";

const inputSchema = z
  .string()
  .trim()
  .min(1, "Enter a URL to analyze.")
  .max(2048, "The URL must be 2048 characters or fewer.");

export type UrlValidationResult =
  | { ok: true; value: NormalizedUrl }
  | { ok: false; error: string };

function isBlockedAddress(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  const ipVersion = isIP(host);

  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (host.endsWith(".local") || host.endsWith(".internal")) return true;

  if (ipVersion === 4) {
    const [first, second] = host.split(".").map(Number);
    return (
      first === 0 ||
      first === 10 ||
      first === 127 ||
      (first === 172 && second >= 16 && second <= 31) ||
      (first === 192 && second === 168) ||
      (first === 169 && second === 254)
    );
  }

  return ipVersion === 6 && host === "::1";
}

export function getRegistrableDomain(hostname: string): string {
  const host = hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
  if (isIP(host) !== 0) return host;
  return host.split(".").slice(-2).join(".");
}

export function validateAndNormalizeUrl(input: unknown): UrlValidationResult {
  const parsedInput = inputSchema.safeParse(input);
  if (!parsedInput.success) {
    return { ok: false, error: parsedInput.error.issues[0].message };
  }

  const text = parsedInput.data;
  const hasScheme = /^[a-z][a-z\d+.-]*:\/\//i.test(text);
  const address = hasScheme ? text : `https://${text}`;
  let url: URL;

  try {
    url = new URL(address);
  } catch {
    return { ok: false, error: "Enter a valid website URL." };
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { ok: false, error: "Only http and https URLs are supported." };
  }
  if (!url.hostname) {
    return { ok: false, error: "Enter a valid website URL." };
  }

  url.hostname = url.hostname.toLowerCase().replace(/\.$/, "");
  url.hash = "";

  if (isBlockedAddress(url.hostname)) {
    return {
      ok: false,
      error: "Local and private network addresses are not allowed.",
    };
  }

  // This uses the last two labels for now; a Public Suffix List will be used later.
  const registrableDomain = getRegistrableDomain(url.hostname);
  const canonicalUrl = url.toString();
  const hash = createHash("sha256").update(canonicalUrl).digest("hex");

  return {
    ok: true,
    value: {
      canonicalUrl,
      hostname: url.hostname,
      registrableDomain,
      hash,
      protocol: url.protocol,
      isIp: isIP(url.hostname.replace(/^\[|\]$/g, "")) !== 0,
    },
  };
}
