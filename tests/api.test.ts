import { NextRequest } from "next/server";
import type { Scan } from "@/generated/prisma/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { GET as getScan } from "../src/app/api/scans/[id]/route";
import {
  DELETE as deleteScans,
} from "../src/app/api/scans/route";
import { POST as postScan } from "../src/app/api/scan/route";
import { getPrismaClient } from "@/lib/prisma";
import { getRedisState } from "@/lib/redis";

vi.mock("@/lib/prisma", () => ({
  getPrismaClient: vi.fn(),
}));

vi.mock("@/lib/redis", () => ({
  getRedisState: vi.fn(),
}));

vi.mock("@/lib/engines/security/intel", () => ({
  checkThreatIntelligence: vi.fn().mockResolvedValue([]),
}));

const visitorId = "12000000-0000-4000-8000-000000000001";
const otherVisitorId = "12000000-0000-4000-8000-000000000002";
const fixedTime = new Date("2026-12-10T00:00:00.000Z");
const row: Scan = {
  id: "scan-1",
  originalUrl: "https://example.com",
  canonicalUrl: "https://example.com/",
  urlHash: "abc123",
  hostname: "example.com",
  registrableDomain: "example.com",
  riskScore: 0,
  verdict: "HARMLESS",
  confidence: "LOW",
  evidence: [],
  intel: null,
  page: null,
  content: null,
  recommendations: "No strong URL warning signs were found.",
  engineVersion: "intel-v2",
  visitorId,
  createdAt: fixedTime,
};

const database = {
  scan: {
    findFirst: vi.fn(),
    create: vi.fn(),
    findMany: vi.fn(),
    deleteMany: vi.fn(),
  },
};

function useDatabase() {
  vi.mocked(getPrismaClient).mockReturnValue(
    database as unknown as NonNullable<ReturnType<typeof getPrismaClient>>,
  );
}

function scanRequest(cookie = visitorId) {
  return new NextRequest("http://localhost/api/scan", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(cookie ? { Cookie: `pg_visitor=${cookie}` } : {}),
    },
    body: JSON.stringify({ url: "https://example.com" }),
  });
}

function historyRequest(path: string, cookie = visitorId) {
  return new NextRequest(`http://localhost${path}`, {
    headers: cookie ? { Cookie: `pg_visitor=${cookie}` } : {},
  });
}

beforeEach(() => {
  vi.resetAllMocks();
  useDatabase();
  vi.mocked(getRedisState).mockReturnValue({
    status: "not-configured",
    message: "redis not configured",
  });
  database.scan.findFirst.mockResolvedValue(null);
  database.scan.create.mockResolvedValue(row);
  database.scan.findMany.mockResolvedValue([]);
  database.scan.deleteMany.mockResolvedValue({ count: 0 });
});

afterEach(() => {
  vi.useRealTimers();
});

describe("scan history API", () => {
  it("reuses a matching scan created within the last 24 hours", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(fixedTime);
    const recent = { ...row, createdAt: new Date(fixedTime.getTime() - 23 * 60 * 60 * 1000) };
    database.scan.findFirst.mockImplementation(
      async (args: { where: { createdAt: { gte: Date } } }) =>
        recent.createdAt >= args.where.createdAt.gte ? recent : null,
    );

    const response = await postScan(scanRequest());
    const result = await response.json();

    expect(result.source).toBe("database");
    expect(result.originalScanTime).toBe(recent.createdAt.toISOString());
    expect(result.saved).toBe(true);
    expect(database.scan.create).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({ visitorId, canonicalUrl: row.canonicalUrl }),
      }),
    );
  });

  it("runs a fresh scan when the matching saved result is older than 24 hours", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(fixedTime);
    const expired = { ...row, createdAt: new Date(fixedTime.getTime() - 25 * 60 * 60 * 1000) };
    database.scan.findFirst.mockImplementation(
      async (args: { where: { createdAt: { gte: Date } } }) =>
        expired.createdAt >= args.where.createdAt.gte ? expired : null,
    );

    const response = await postScan(scanRequest());
    const result = await response.json();

    expect(result.source).toBe("fresh");
    expect(result.saved).toBe(true);
    expect(database.scan.create).toHaveBeenCalledOnce();
    expect(database.scan.findFirst.mock.calls[0][0].where.createdAt.gte).toEqual(
      new Date(fixedTime.getTime() - 24 * 60 * 60 * 1000),
    );
  });

  it("does not return a scan that belongs to a different visitor", async () => {
    const anotherVisitorsRow = { ...row, visitorId: otherVisitorId };
    database.scan.findFirst.mockImplementation(
      async (args: { where: { id: string; visitorId: string } }) =>
        anotherVisitorsRow.visitorId === args.where.visitorId
          ? anotherVisitorsRow
          : null,
    );

    const response = await getScan(historyRequest("/api/scans/scan-1"), {
      params: Promise.resolve({ id: "scan-1" }),
    });

    expect(response.status).toBe(404);
    expect(database.scan.findFirst).toHaveBeenCalledWith({
      where: { id: "scan-1", visitorId },
    });
  });

  it("replaces an invalid visitor cookie with a new UUID", async () => {
    const response = await postScan(scanRequest("not-a-uuid"));
    const cookie = response.cookies.get("pg_visitor");
    const result = await response.json();

    expect(result.ok).toBe(true);
    expect(cookie?.value).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    );
    expect(cookie?.httpOnly).toBe(true);
    expect(database.scan.create.mock.calls[0][0].data.visitorId).toBe(
      cookie?.value,
    );
  });

  it("returns a fresh result without saving when the database fails", async () => {
    database.scan.findFirst.mockRejectedValue(new Error("database unavailable"));
    database.scan.create.mockRejectedValue(new Error("database unavailable"));

    const response = await postScan(scanRequest());
    const result = await response.json();

    expect(response.status).toBe(200);
    expect(result.ok).toBe(true);
    expect(result.source).toBe("fresh");
    expect(result.saved).toBe(false);
    expect(result.error).toBeUndefined();
  });

  it("deletes only the current visitor's scans", async () => {
    database.scan.deleteMany.mockResolvedValue({ count: 2 });

    const response = await deleteScans(
      new NextRequest("http://localhost/api/scans", {
        method: "DELETE",
        headers: { Cookie: `pg_visitor=${visitorId}` },
      }),
    );

    expect(response.status).toBe(200);
    expect(database.scan.deleteMany).toHaveBeenCalledWith({
      where: { visitorId },
    });
  });
});
