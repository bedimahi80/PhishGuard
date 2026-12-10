import { describe, expect, it } from "vitest";
import { validateAndNormalizeUrl } from "../src/lib/url/validate";

describe("validateAndNormalizeUrl", () => {
  it("rejects schemes other than HTTP and HTTPS", () => {
    expect(validateAndNormalizeUrl("ftp://example.com")).toMatchObject({
      ok: false,
      error: "Only http and https URLs are supported.",
    });
  });

  it("blocks localhost", () => {
    expect(validateAndNormalizeUrl("http://localhost")).toMatchObject({
      ok: false,
      error: "Local and private network addresses are not allowed.",
    });
  });

  it("blocks private IP addresses", () => {
    expect(validateAndNormalizeUrl("http://192.168.1.5")).toMatchObject({
      ok: false,
      error: "Local and private network addresses are not allowed.",
    });
  });

  it("adds HTTPS, normalizes host and default port, and removes fragments", () => {
    const result = validateAndNormalizeUrl("  ExAmPle.COM:443/path#section  ");

    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.canonicalUrl).toBe("https://example.com/path");
      expect(result.value.hostname).toBe("example.com");
      expect(result.value.registrableDomain).toBe("example.com");
      expect(result.value.hash).toMatch(/^[a-f0-9]{64}$/);
    }
  });

  it("rejects an invalid URL", () => {
    expect(validateAndNormalizeUrl("https://")).toMatchObject({ ok: false });
  });

  it("limits the input length", () => {
    expect(
      validateAndNormalizeUrl(`https://example.com/${"a".repeat(2048)}`),
    ).toMatchObject({ ok: false });
  });

  it("blocks local hostnames", () => {
    expect(validateAndNormalizeUrl("http://printer.local")).toMatchObject({
      ok: false,
    });
    expect(validateAndNormalizeUrl("http://service.internal")).toMatchObject({
      ok: false,
    });
  });
});
