import { describe, expect, it } from "vitest";
import { analyzePage } from "../src/lib/inspector/analyze-page";
import type { SafeFetchPage } from "../src/lib/inspector/safe-fetch";

function analyze(html: string, overrides: Partial<SafeFetchPage> = {}) {
  return analyzePage(
    {
      status: "html",
      finalUrl: "https://example.com/",
      redirects: [],
      statusCode: 200,
      html,
      ...overrides,
    },
    "example.com",
  );
}

describe("page analysis", () => {
  it("flags a password form that sends to another registered domain", () => {
    const result = analyze(
      '<form action="https://login.evil.test"><input type="password"></form>',
    );

    expect(result.evidence.map((rule) => rule.id)).toEqual(
      expect.arrayContaining([
        "page-password-field",
        "page-cross-domain-password-form",
        "page-little-text-form",
      ]),
    );
    expect(result.evidence.every((rule) => rule.source === "page")).toBe(true);
  });

  it("flags a hidden iframe", () => {
    const result = analyze(
      '<p>Visible content on this page.</p><iframe style="display:none"></iframe>',
    );

    expect(result.evidence.map((rule) => rule.id)).toContain("page-hidden-iframe");
  });

  it("flags a brand name used on a different domain", () => {
    const result = analyze("<title>PayPal account</title><p>Sign in</p>");

    expect(result.evidence.map((rule) => rule.id)).toContain("page-brand-mismatch");
  });

  it("flags a page with a form and almost no visible text", () => {
    const result = analyze("<form><input type=password></form>");

    expect(result.visibleText).toBe("");
    expect(result.evidence.map((rule) => rule.id)).toContain("page-little-text-form");
  });

  it("keeps the page title plain text and truncates it at 120 characters", () => {
    const result = analyze(`<title>${"x".repeat(140)}</title><p>Content</p>`);

    expect(result.title).toHaveLength(120);
    expect(result.visibleText).not.toContain("<p>");
  });

  it("adds the page redirect warning for a changed domain or more than two hops", () => {
    const changedDomain = analyze("<p>Some content</p>", {
      finalUrl: "https://other.example/",
    });
    const longChain = analyze("<p>Some content</p>", {
      redirects: [301, 302, 307],
    });

    expect(changedDomain.evidence.map((rule) => rule.id)).toContain("page-redirect");
    expect(longChain.evidence.map((rule) => rule.id)).toContain("page-redirect");
  });

  it("does not count scripts or hidden text as visible text", () => {
    const result = analyze(
      '<script>var message = "private";</script><div hidden>Hidden words</div><p>Visible words</p>',
    );

    expect(result.visibleText).toBe("Visible words");
  });
});
