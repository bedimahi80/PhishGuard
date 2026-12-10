import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { runSecurityRules } from "@/lib/engines/security/rules";
import { scoreSecurityRules } from "@/lib/engines/security/score";
import type { SecurityScan } from "@/lib/types";
import { validateAndNormalizeUrl } from "@/lib/url/validate";

const requestSchema = z.object({
  url: z.string().trim().min(1).max(2048),
});

const requestsPerMinute = 20;
const windowMs = 60_000;
const rateLimits = new Map<string, { startedAt: number; count: number }>();

function isRateLimited(ip: string): boolean {
  const now = Date.now();

  for (const [address, window] of rateLimits) {
    if (now - window.startedAt >= windowMs) rateLimits.delete(address);
  }

  const current = rateLimits.get(ip);
  if (!current || now - current.startedAt >= windowMs) {
    rateLimits.set(ip, { startedAt: now, count: 1 });
    return false;
  }
  if (current.count >= requestsPerMinute) return true;

  current.count += 1;
  return false;
}

export async function POST(request: NextRequest) {
  const forwardedIp = request.headers.get("x-forwarded-for")?.split(",")[0].trim();
  const ip = forwardedIp || request.headers.get("x-real-ip") || "unknown";

  // This in-memory limit is for the MVP; it will move to Redis later.
  if (isRateLimited(ip)) {
    return NextResponse.json(
      { ok: false, error: "Too many requests. Please wait a minute and try again." },
      { status: 429 },
    );
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { ok: false, error: "Send a valid JSON request body." },
      { status: 400 },
    );
  }

  const parsedBody = requestSchema.safeParse(body);
  if (!parsedBody.success) {
    return NextResponse.json(
      { ok: false, error: "Provide a URL that is 2048 characters or fewer." },
      { status: 400 },
    );
  }

  const normalized = validateAndNormalizeUrl(parsedBody.data.url);
  if (!normalized.ok) {
    return NextResponse.json(
      { ok: false, error: normalized.error },
      { status: 400 },
    );
  }

  const evidence = runSecurityRules(normalized.value);
  const result = scoreSecurityRules(evidence);
  const scan: SecurityScan = { ...normalized.value, ...result, evidence };

  return NextResponse.json({ ok: true, scan });
}
