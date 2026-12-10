import type { NormalizedUrl, SecurityRule } from "@/lib/types";
import { brands } from "./brands";

const suspiciousWords = [
  "login",
  "verify",
  "secure",
  "update",
  "account",
  "bank",
  "wallet",
  "password",
  "confirm",
  "signin",
  "free",
  "gift",
];
const riskyTlds = new Set([
  "zip",
  "mov",
  "xyz",
  "top",
  "tk",
  "ml",
  "ga",
  "cf",
  "gq",
  "click",
  "work",
]);
const shorteners = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "is.gd",
  "cutt.ly",
  "rb.gy",
]);

function levenshteinDistance(left: string, right: string): number {
  const previous = Array.from({ length: right.length + 1 }, (_, index) => index);

  for (let row = 1; row <= left.length; row += 1) {
    let diagonal = previous[0];
    previous[0] = row;
    for (let column = 1; column <= right.length; column += 1) {
      const above = previous[column];
      previous[column] = Math.min(
        previous[column] + 1,
        previous[column - 1] + 1,
        diagonal + (left[row - 1] === right[column - 1] ? 0 : 1),
      );
      diagonal = above;
    }
  }

  return previous[right.length];
}

function isOfficialBrandDomain(hostname: string, registrableDomain: string) {
  return brands.some(
    ({ officialDomain }) =>
      registrableDomain === officialDomain ||
      hostname === officialDomain ||
      hostname.endsWith(`.${officialDomain}`),
  );
}

function looksLikeBrand(hostname: string, registrableDomain: string): boolean {
  if (isOfficialBrandDomain(hostname, registrableDomain)) return false;

  const domainLabels = hostname.split(".");
  return brands.some(({ name }) =>
    domainLabels.some(
      (label) =>
        label.includes(name) || levenshteinDistance(label, name) <= 2,
    ),
  );
}

export function runSecurityRules(url: NormalizedUrl): SecurityRule[] {
  const evidence: SecurityRule[] = [];
  const add = (rule: SecurityRule) => evidence.push(rule);
  const lowerUrl = url.canonicalUrl.toLowerCase();
  const domainHyphens = (url.registrableDomain.match(/-/g) ?? []).length;

  if (url.protocol === "http:") {
    add({
      id: "insecure-protocol",
      title: "Website uses HTTP",
      points: 15,
      explanation: "This website does not use HTTPS to protect data in transit.",
    });
  }
  if (url.isIp) {
    add({
      id: "ip-address",
      title: "Website uses an IP address",
      points: 25,
      explanation: "A raw IP address is less typical for a public website.",
    });
  }
  if (url.canonicalUrl.includes("@")) {
    add({
      id: "at-symbol",
      title: "URL contains an @ symbol",
      points: 20,
      explanation: "An @ symbol can make the true website address harder to spot.",
    });
  }
  if (url.canonicalUrl.length > 75) {
    add({
      id: "long-url",
      title: "Unusually long URL",
      points: 10,
      explanation: "Long URLs can hide confusing or misleading address details.",
    });
  }
  if ((url.hostname.match(/\./g) ?? []).length >= 3) {
    add({
      id: "many-subdomains",
      title: "Many subdomains",
      points: 10,
      explanation: "The hostname has three or more dots, which can disguise its main domain.",
    });
  }
  if (url.hostname.includes("xn--")) {
    add({
      id: "punycode",
      title: "Punycode hostname",
      points: 20,
      explanation: "The hostname uses encoded characters that may resemble other letters.",
    });
  }
  if (domainHyphens >= 3) {
    add({
      id: "many-hyphens",
      title: "Several hyphens in the domain",
      points: 10,
      explanation: "The domain has three or more hyphens, a pattern sometimes used in lookalike links.",
    });
  }

  const matchedWords = suspiciousWords.filter((word) => lowerUrl.includes(word));
  if (matchedWords.length > 0) {
    add({
      id: "suspicious-words",
      title: "Words often used in deceptive links",
      points: Math.min(matchedWords.length * 5, 20),
      explanation: `The URL includes: ${matchedWords.join(", ")}.`,
    });
  }

  const tld = url.hostname.split(".").pop() ?? "";
  if (riskyTlds.has(tld)) {
    add({
      id: "risky-tld",
      title: "Risky top-level domain",
      points: 15,
      explanation: `The .${tld} top-level domain is often associated with higher-risk links.`,
    });
  }
  if (
    [...shorteners].some(
      (domain) => url.hostname === domain || url.hostname.endsWith(`.${domain}`),
    )
  ) {
    add({
      id: "url-shortener",
      title: "Known URL shortener",
      points: 15,
      explanation: "Shortened links hide the final website address.",
    });
  }
  if (looksLikeBrand(url.hostname, url.registrableDomain)) {
    add({
      id: "brand-lookalike",
      title: "Possible brand lookalike",
      points: 35,
      explanation: "The domain contains or closely resembles a known brand name without using its official domain.",
    });
  }

  const domainDigits = (url.registrableDomain.match(/\d/g) ?? []).length;
  if (domainDigits >= 5) {
    add({
      id: "many-digits",
      title: "Many digits in the domain",
      points: 5,
      explanation: "The domain contains five or more digits.",
    });
  }

  const hasRedirectParameter = [...new URL(url.canonicalUrl).searchParams.entries()].some(
    ([key, value]) => {
      const name = key.toLowerCase();
      const target = value.toLowerCase();
      return name === "redirect" || ((name === "url" || name === "next") && target.startsWith("http"));
    },
  );
  if (hasRedirectParameter) {
    add({
      id: "redirect-parameter",
      title: "Redirect parameter in query",
      points: 10,
      explanation: "A query parameter may send visitors to another website.",
    });
  }

  return evidence;
}
