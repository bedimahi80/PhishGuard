import type { ThreatIntelResult } from "@/lib/types";
import { checkGoogleSafeBrowsing } from "./google-safe-browsing";
import { checkOpenPhish } from "./openphish";
import { checkUrlhaus } from "./urlhaus";
import { checkVirusTotal } from "./virustotal";

const PROVIDER_TIMEOUT_MS = 3_000;

type ProviderCheck = (
  url: string,
  signal: AbortSignal,
) => Promise<ThreatIntelResult>;

const providers: Array<[ThreatIntelResult["provider"], ProviderCheck]> = [
  ["google-safe-browsing", checkGoogleSafeBrowsing],
  ["urlhaus", checkUrlhaus],
  ["openphish", checkOpenPhish],
  ["virustotal", checkVirusTotal],
];

function unavailable(
  provider: ThreatIntelResult["provider"],
  detail: string,
): ThreatIntelResult {
  return { provider, status: "unavailable", detail };
}

function removeUrlCredentialsAndFragment(value: string): string {
  // Keep passwords and page fragments private when sharing a URL.
  const url = new URL(value);
  url.username = "";
  url.password = "";
  url.hash = "";
  return url.toString();
}

async function runWithTimeout(
  provider: ThreatIntelResult["provider"],
  check: ProviderCheck,
  url: string,
): Promise<ThreatIntelResult> {
  const controller = new AbortController();
  let timeout: ReturnType<typeof setTimeout> | undefined;
  const work = Promise.resolve()
    .then(() => check(url, controller.signal))
    .catch(() => unavailable(provider, "Provider is temporarily unavailable."));
  const timedOut = new Promise<ThreatIntelResult>((resolve) => {
    // A slow provider must not hold up the whole scan.
    timeout = setTimeout(() => {
      controller.abort();
      resolve(unavailable(provider, "Provider check timed out."));
    }, PROVIDER_TIMEOUT_MS);
  });

  try {
    return await Promise.race([work, timedOut]);
  } finally {
    if (timeout) clearTimeout(timeout);
  }
}

export async function checkThreatIntelligence(
  canonicalUrl: string,
): Promise<ThreatIntelResult[]> {
  const safeUrl = removeUrlCredentialsAndFragment(canonicalUrl);
  const settled = await Promise.allSettled(
    providers.map(([provider, check]) =>
      runWithTimeout(provider, check, safeUrl),
    ),
  );

  return settled.map((result, index) =>
    result.status === "fulfilled"
      ? result.value
      : unavailable(providers[index][0], "Provider is temporarily unavailable."),
  );
}
