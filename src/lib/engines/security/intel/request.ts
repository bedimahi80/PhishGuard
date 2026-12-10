export const INTEL_ALLOWED_HOSTS = new Set([
  "safebrowsing.googleapis.com",
  "urlhaus-api.abuse.ch",
  "www.virustotal.com",
  "raw.githubusercontent.com",
]);

export async function fetchIntelEndpoint(
  endpoint: string | URL,
  options: RequestInit,
): Promise<Response> {
  const url = new URL(endpoint);
  if (!INTEL_ALLOWED_HOSTS.has(url.hostname)) {
    throw new Error("Threat intelligence host is not allowed.");
  }

  return fetch(url, { ...options, cache: "no-store" });
}
