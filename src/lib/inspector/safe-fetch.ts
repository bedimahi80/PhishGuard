import { lookup as dnsLookup } from "node:dns/promises";
import type { LookupAddress } from "node:dns";
import { isIP, type LookupFunction } from "node:net";
import ipaddr from "ipaddr.js";
import { Agent } from "undici";

const MAX_REDIRECTS = 5;
const MAX_BODY_BYTES = 1024 * 1024;
const TOTAL_TIMEOUT_MS = 8_000;

// These ranges are private, local, reserved, or otherwise unsafe to contact.
const blockedIpv4Cidrs = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.0.2.0/24",
  "192.88.99.0/24",
  "192.168.0.0/16",
  "198.18.0.0/15",
  "198.51.100.0/24",
  "203.0.113.0/24",
  "224.0.0.0/4",
  "240.0.0.0/4",
].map((range) => ipaddr.parseCIDR(range));

const blockedIpv6Cidrs = [
  "::/128",
  "::1/128",
  "fe80::/10",
  "fc00::/7",
  "::ffff:0:0/96",
  "ff00::/8",
  "2001:db8::/32",
  "64:ff9b::/96",
  "64:ff9b:1::/48",
].map((range) => ipaddr.parseCIDR(range));

export interface SafeFetchPage {
  status: "html" | "not_html";
  finalUrl: string;
  redirects: number[];
  statusCode: number;
  html: string;
}

function isBlockedIp(addressText: string): boolean {
  const address = ipaddr.parse(addressText);

  if (address.kind() === "ipv4") {
    return (
      address.range() !== "unicast" ||
      blockedIpv4Cidrs.some(([network, prefix]) =>
        address.match(network, prefix),
      )
    );
  }

  if (address instanceof ipaddr.IPv6 && address.isIPv4MappedAddress()) {
    const innerAddress = address.toIPv4Address();
    return (
      isBlockedIp(innerAddress.toString()) ||
      blockedIpv6Cidrs.some(([network, prefix]) =>
        address.match(network, prefix),
      )
    );
  }

  if (address instanceof ipaddr.IPv6) {
    return (
      address.range() !== "unicast" ||
      blockedIpv6Cidrs.some(([network, prefix]) =>
        address.match(network, prefix),
      )
    );
  }
  return true;
}

function getHost(url: URL): string {
  return url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
}

function normalizeUrl(input: string): URL {
  if (input.length > 2048) {
    throw new Error("Page URL is too long.");
  }

  const url = new URL(input);
  url.username = "";
  url.password = "";
  url.hash = "";

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("Unsupported page protocol.");
  }

  const port = url.port
    ? Number(url.port)
    : url.protocol === "https:"
      ? 443
      : 80;
  if (port !== 80 && port !== 443) {
    throw new Error("Unsupported page port.");
  }

  const hostname = getHost(url);
  if (
    !hostname ||
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal")
  ) {
    throw new Error("Blocked page hostname.");
  }
  if (url.toString().length > 2048) {
    throw new Error("Page URL is too long.");
  }

  return url;
}

async function resolveAndCheck(hostname: string): Promise<LookupAddress[]> {
  const cleanHostname = hostname.replace(/^\[|\]$/g, "");
  const addresses =
    isIP(cleanHostname) !== 0
      ? [{ address: cleanHostname, family: isIP(cleanHostname) }]
      : await dnsLookup(cleanHostname, { all: true, verbatim: true });

  if (
    addresses.length === 0 ||
    addresses.some(({ address }) => isBlockedIp(address))
  ) {
    throw new Error("Blocked page address.");
  }

  return addresses;
}

function waitWithSignal<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) {
    return Promise.reject(signal.reason ?? new DOMException("Aborted", "AbortError"));
  }

  return new Promise((resolve, reject) => {
    const onAbort = () => {
      signal.removeEventListener("abort", onAbort);
      reject(signal.reason ?? new DOMException("Aborted", "AbortError"));
    };

    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

// The connector repeats DNS checks at the moment it opens a socket.
export function createSafeLookup(): LookupFunction {
  return (hostname, options, callback) => {
    void resolveAndCheck(hostname)
      .then((addresses) => {
        const matchingAddresses =
          options.family && options.family !== 0
            ? addresses.filter((address) => address.family === options.family)
            : addresses;
        if (matchingAddresses.length === 0) {
          callback(
            Object.assign(new Error("Address family not found."), {
              code: "EAI_ADDRFAMILY",
            }),
            "",
            0,
          );
          return;
        }

        if (options.all) {
          callback(null, matchingAddresses);
          return;
        }

        const address = matchingAddresses[0];
        callback(null, address.address, address.family);
      })
      .catch(() => {
        callback(
          Object.assign(new Error("Page address is not allowed."), {
            code: "EAI_AGAIN",
          }),
          "",
          0,
        );
      });
  };
}

async function readLimitedBody(response: Response): Promise<string> {
  if (!response.body) return "";

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (totalBytes < MAX_BODY_BYTES) {
      const { done, value } = await reader.read();
      if (done) break;

      const remaining = MAX_BODY_BYTES - totalBytes;
      const chunk = value.subarray(0, remaining);
      chunks.push(chunk);
      totalBytes += chunk.byteLength;

      if (value.byteLength >= remaining) {
        await reader.cancel();
        break;
      }
    }
  } finally {
    reader.releaseLock();
  }

  const body = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(body);
}

export async function safeFetchPage(input: string): Promise<SafeFetchPage> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), TOTAL_TIMEOUT_MS);
  const agent = new Agent({ connect: { lookup: createSafeLookup() } });
  const redirects: number[] = [];

  try {
    let currentUrl = normalizeUrl(input);

    for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
      await waitWithSignal(
        resolveAndCheck(getHost(currentUrl)),
        controller.signal,
      );

      const response = await fetch(currentUrl, {
        method: "GET",
        headers: { "User-Agent": "PhishGuardBot/1.0 (educational project)" },
        credentials: "omit",
        redirect: "manual",
        signal: controller.signal,
        dispatcher: agent,
      } as RequestInit & { dispatcher: Agent });

      if ([301, 302, 303, 307, 308].includes(response.status)) {
        const location = response.headers.get("location");
        await response.body?.cancel();
        if (!location || redirects.length >= MAX_REDIRECTS) {
          throw new Error("Too many or invalid page redirects.");
        }

        redirects.push(response.status);
        currentUrl = normalizeUrl(new URL(location, currentUrl).toString());
        continue;
      }

      const contentType =
        response.headers
          .get("content-type")
          ?.split(";", 1)[0]
          .trim()
          .toLowerCase() ?? "";
      if (
        contentType !== "text/html" &&
        contentType !== "application/xhtml+xml"
      ) {
        await response.body?.cancel();
        return {
          status: "not_html",
          finalUrl: currentUrl.toString(),
          redirects,
          statusCode: response.status,
          html: "",
        };
      }

      return {
        status: "html",
        finalUrl: currentUrl.toString(),
        redirects,
        statusCode: response.status,
        html: await readLimitedBody(response),
      };
    }

    throw new Error("Too many page redirects.");
  } finally {
    clearTimeout(timeout);
    await agent.destroy();
  }
}
