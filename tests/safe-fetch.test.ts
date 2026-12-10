import { beforeEach, afterEach, describe, expect, it, vi } from "vitest";
import type { LookupFunction } from "node:net";

const { dnsLookup } = vi.hoisted(() => ({ dnsLookup: vi.fn() }));
vi.mock("node:dns/promises", () => ({ lookup: dnsLookup }));

import {
  createSafeLookup,
  safeFetchPage,
} from "../src/lib/inspector/safe-fetch";

const publicAddress = [{ address: "93.184.216.34", family: 4 }];
const fetchMock = vi.fn<typeof fetch>();

function htmlResponse(html = "<html><body>ok</body></html>") {
  return new Response(html, {
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}

function lookupOnce(lookup: LookupFunction, hostname: string) {
  return new Promise<string>((resolve, reject) => {
    lookup(hostname, { all: false, family: 0 }, (error, address) => {
      if (error) reject(error);
      else resolve(typeof address === "string" ? address : address[0].address);
    });
  });
}

beforeEach(() => {
  dnsLookup.mockReset().mockResolvedValue(publicAddress);
  fetchMock.mockReset().mockResolvedValue(htmlResponse());
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("safe page fetch", () => {
  it.each([
    "http://0.1.2.3/",
    "http://10.1.2.3/",
    "http://100.64.0.1/",
    "http://127.0.0.1/",
    "http://169.254.1.2/",
    "http://172.16.0.1/",
    "http://192.0.0.1/",
    "http://192.0.2.1/",
    "http://192.168.1.1/",
    "http://198.18.0.1/",
    "http://198.51.100.1/",
    "http://203.0.113.1/",
    "http://224.0.0.1/",
    "http://240.0.0.1/",
    "http://[::1]/",
    "http://[fe80::1]/",
    "http://[fc00::1]/",
    "http://[::ffff:10.0.0.1]/",
    "http://[2001:db8::1]/",
    "http://[64:ff9b::a00:1]/",
  ])("blocks private or special address %s", async (url) => {
    await expect(safeFetchPage(url)).rejects.toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("removes URL credentials and fragments before fetching", async () => {
    await safeFetchPage("https://user:secret@example.com/path#private");

    expect(String(fetchMock.mock.calls[0][0])).toBe(
      "https://example.com/path",
    );
    expect(fetchMock.mock.calls[0][1]).toMatchObject({
      credentials: "omit",
      redirect: "manual",
      headers: { "User-Agent": "PhishGuardBot/1.0 (educational project)" },
    });
  });

  it.each([
    "https://example.com:8443/",
    "ftp://example.com/file",
    "http://localhost/",
    "http://service.internal/",
  ])("rejects unsupported destination %s", async (url) => {
    await expect(safeFetchPage(url)).rejects.toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("blocks a redirect to a private address", async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(null, {
        status: 302,
        headers: { location: "http://127.0.0.1/admin" },
      }),
    );

    await expect(safeFetchPage("https://example.com/")).rejects.toThrow();
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it("checks DNS again when the socket connector resolves the host", async () => {
    dnsLookup
      .mockResolvedValueOnce(publicAddress)
      .mockResolvedValueOnce([{ address: "127.0.0.1", family: 4 }]);
    const lookup = createSafeLookup();

    await expect(lookupOnce(lookup, "example.com")).resolves.toBe(
      "93.184.216.34",
    );
    await expect(lookupOnce(lookup, "example.com")).rejects.toThrow(
      "Page address is not allowed.",
    );
  });

  it("allows no more than five redirects", async () => {
    fetchMock.mockImplementation(async (input) => {
      const current = new URL(String(input));
      return new Response(null, {
        status: 302,
        headers: { location: `${current.pathname}next` },
      });
    });

    await expect(safeFetchPage("https://example.com/")).rejects.toThrow(
      "Too many or invalid page redirects.",
    );
    expect(fetchMock).toHaveBeenCalledTimes(6);
  });

  it("stops reading the response body at 1 MB", async () => {
    let cancelled = false;
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("a".repeat(700_000)));
        controller.enqueue(new TextEncoder().encode("b".repeat(500_000)));
      },
      cancel() {
        cancelled = true;
      },
    });
    fetchMock.mockResolvedValueOnce(
      new Response(body, { headers: { "content-type": "text/html" } }),
    );

    const result = await safeFetchPage("https://example.com/");

    expect(new TextEncoder().encode(result.html)).toHaveLength(1024 * 1024);
    expect(cancelled).toBe(true);
  });

  it("does not parse non-HTML responses", async () => {
    fetchMock.mockResolvedValueOnce(
      new Response("not html", {
        headers: { "content-type": "application/json" },
      }),
    );

    await expect(safeFetchPage("https://example.com/")).resolves.toMatchObject({
      status: "not_html",
      html: "",
    });
  });

  it("stops the request after the total timeout", async () => {
    vi.useFakeTimers();
    fetchMock.mockImplementation(
      (_input, init) =>
        new Promise<Response>((_, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(new DOMException("Aborted", "AbortError"));
          });
        }),
    );

    const pending = safeFetchPage("https://example.com/");
    const rejection = expect(pending).rejects.toThrow();
    await vi.advanceTimersByTimeAsync(8_000);

    await rejection;
  });

  it("applies the total timeout while resolving DNS", async () => {
    vi.useFakeTimers();
    dnsLookup.mockImplementation(() => new Promise(() => {}));

    const pending = safeFetchPage("https://example.com/");
    const rejection = expect(pending).rejects.toThrow();
    await vi.advanceTimersByTimeAsync(8_000);

    await rejection;
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
