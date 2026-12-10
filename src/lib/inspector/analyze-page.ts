import { load } from "cheerio";
import { brands } from "@/lib/engines/security/brands";
import { getRegistrableDomain } from "@/lib/url/validate";
import type { PageInspection, SecurityRule } from "@/lib/types";
import type { SafeFetchPage } from "./safe-fetch";
import { safeFetchPage } from "./safe-fetch";

export interface AnalyzedPage extends PageInspection {
  visibleText: string;
}

function makePageRule(
  id: string,
  title: string,
  points: number,
  explanation: string,
): SecurityRule & { source: "page" } {
  return { id, title, points, explanation, source: "page" };
}

function cleanVisibleText($: ReturnType<typeof load>): string {
  $("script, style, noscript, template, [hidden], [aria-hidden='true']").remove();
  $("[style]").each((_, element) => {
    const style = $(element).attr("style")?.toLowerCase() ?? "";
    if (
      /display\s*:\s*none/.test(style) ||
      /visibility\s*:\s*hidden/.test(style)
    ) {
      $(element).remove();
    }
  });
  return $("body").text().replace(/\s+/g, " ").trim();
}

function isExternalUrl(
  value: string,
  baseUrl: string,
  pageDomain: string,
): boolean {
  try {
    const url = new URL(value, baseUrl);
    return (
      (url.protocol === "http:" || url.protocol === "https:") &&
      getRegistrableDomain(url.hostname) !== pageDomain
    );
  } catch {
    return false;
  }
}

export function analyzePage(
  fetched: SafeFetchPage,
  submittedDomain: string,
): AnalyzedPage {
  const $ = load(fetched.html);
  const visiblePage = load(fetched.html);
  const visibleText = cleanVisibleText(visiblePage);
  const title = $("title").first().text().replace(/\s+/g, " ").trim().slice(0, 120);
  const finalDomain = getRegistrableDomain(new URL(fetched.finalUrl).hostname);
  const evidence: AnalyzedPage["evidence"] = [];
  const passwordFields = $("input[type='password']");
  const hasPasswordField = passwordFields.length > 0;
  const formCount = $("form").length;
  const pageDomain = finalDomain;

  if (fetched.redirects.length > 2 || finalDomain !== submittedDomain) {
    evidence.push(
      makePageRule(
        "page-redirect",
        "The page changed location",
        10,
        "The page used several redirects or finished on a different registered domain.",
      ),
    );
  }

  if (hasPasswordField) {
    evidence.push(
      makePageRule(
        "page-password-field",
        "The page asks for a password",
        5,
        "The downloaded HTML contains a password input field.",
      ),
    );

    const hasCrossDomainPasswordForm = $("form").toArray().some((form) => {
      const formElement = $(form);
      if (formElement.find("input[type='password']").length === 0) return false;
      const action = formElement.attr("action")?.trim() ?? fetched.finalUrl;
      return isExternalUrl(action, fetched.finalUrl, pageDomain);
    });
    if (hasCrossDomainPasswordForm) {
      evidence.push(
        makePageRule(
          "page-cross-domain-password-form",
          "A password form sends data to another domain",
          30,
          "At least one password form points to a different registered domain.",
        ),
      );
    }

    const hasInsecurePasswordForm = $("form").toArray().some((form) => {
      const formElement = $(form);
      if (formElement.find("input[type='password']").length === 0) return false;
      return (formElement.attr("action") ?? "").trim().toLowerCase().startsWith("http://");
    });
    if (hasInsecurePasswordForm) {
      evidence.push(
        makePageRule(
          "page-insecure-password-form",
          "A password form uses unencrypted HTTP",
          15,
          "At least one password form sends its data over HTTP.",
        ),
      );
    }
  }

  const hasHiddenIframe = $("iframe").toArray().some((iframe) => {
    const element = $(iframe);
    const style = element.attr("style")?.toLowerCase() ?? "";
    const width = Number(element.attr("width") ?? style.match(/width\s*:\s*(\d+)/)?.[1]);
    const height = Number(element.attr("height") ?? style.match(/height\s*:\s*(\d+)/)?.[1]);
    return (
      element.attr("hidden") !== undefined ||
      /display\s*:\s*none|visibility\s*:\s*hidden/.test(style) ||
      (Number.isFinite(width) && width <= 1) ||
      (Number.isFinite(height) && height <= 1)
    );
  });
  if (hasHiddenIframe) {
    evidence.push(
      makePageRule(
        "page-hidden-iframe",
        "The page has a hidden or tiny iframe",
        15,
        "An iframe is hidden or has a width or height of one pixel or less.",
      ),
    );
  }

  if ($("meta[http-equiv]").toArray().some((meta) =>
    ($(meta).attr("http-equiv") ?? "").toLowerCase() === "refresh"
  )) {
    evidence.push(
      makePageRule(
        "page-meta-refresh",
        "The page uses a timed redirect",
        10,
        "A meta refresh element can redirect visitors automatically.",
      ),
    );
  }

  const searchText = `${title} ${visibleText}`.toLowerCase();
  const mismatchedBrand = brands.find(
    (brand) =>
      searchText.includes(brand.name.toLowerCase()) &&
      pageDomain !== brand.officialDomain,
  );
  if (mismatchedBrand) {
    evidence.push(
      makePageRule(
        "page-brand-mismatch",
        "A brand name appears on a different domain",
        25,
        `The page mentions ${mismatchedBrand.name}, but its registered domain is not the brand's official domain.`,
      ),
    );
  }

  const inlineScripts = $("script:not([src])")
    .map((_, script) => $(script).text())
    .get()
    .join("\n");
  if (
    /\b(?:eval|atob|unescape)\s*\(|\bString\s*\.\s*fromCharCode\s*\(/i.test(
      inlineScripts,
    ) ||
    /[A-Za-z0-9+/_=-]{200,}/.test(inlineScripts)
  ) {
    evidence.push(
      makePageRule(
        "page-obfuscated-script",
        "The page has signs of script obfuscation",
        10,
        "An inline script uses common decoding or obfuscation patterns.",
      ),
    );
  }

  if (
    $("[oncontextmenu]")
      .toArray()
      .some((element) => /return\s+false/i.test($(element).attr("oncontextmenu") ?? ""))
  ) {
    evidence.push(
      makePageRule(
        "page-disabled-context-menu",
        "The page disables the right-click menu",
        5,
        "An element cancels the browser's context menu.",
      ),
    );
  }

  const links = $("a[href]")
    .toArray()
    .map((anchor) => $(anchor).attr("href") ?? "")
    .filter((href) => {
      try {
        return ["http:", "https:"].includes(new URL(href, fetched.finalUrl).protocol);
      } catch {
        return false;
      }
    });
  const externalLinks = links.filter((href) =>
    isExternalUrl(href, fetched.finalUrl, pageDomain),
  ).length;
  if (links.length > 0 && externalLinks / links.length >= 0.6) {
    evidence.push(
      makePageRule(
        "page-most-links-external",
        "Most page links lead to other domains",
        10,
        "At least 60 percent of the page's web links point to other registered domains.",
      ),
    );
  }

  const urgentWords = visibleText.match(
    /\b(?:verify|suspended|urgent|locked|expires|confirm your account)\b/gi,
  );
  if (urgentWords && urgentWords.length >= 3) {
    evidence.push(
      makePageRule(
        "page-urgent-language",
        "The page uses urgent pressure words",
        10,
        "The visible text repeats words that can pressure visitors to act quickly.",
      ),
    );
  }

  if (visibleText.length < 50 && formCount > 0) {
    evidence.push(
      makePageRule(
        "page-little-text-form",
        "A form appears on a page with very little text",
        10,
        "The page has a form but fewer than 50 visible text characters.",
      ),
    );
  }

  return {
    status: fetched.status === "html" ? "complete" : "not_html",
    finalUrl: fetched.finalUrl,
    redirects: fetched.redirects,
    statusCode: fetched.statusCode,
    title,
    hasPasswordField,
    formCount,
    externalScriptCount: $("script[src]")
      .toArray()
      .filter((script) =>
        isExternalUrl(
          $(script).attr("src") ?? "",
          fetched.finalUrl,
          pageDomain,
        ),
      ).length,
    evidence,
    visibleText: visibleText.slice(0, 20_000),
  };
}

export async function inspectPage(
  url: string,
  submittedDomain: string,
): Promise<AnalyzedPage> {
  return analyzePage(await safeFetchPage(url), submittedDomain);
}
