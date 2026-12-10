import { NextRequest, NextResponse } from "next/server";
import { getPrismaClient } from "@/lib/prisma";
import { addVisitorCookie, getVisitor } from "@/lib/visitor";

export async function GET(request: NextRequest) {
  const visitor = getVisitor(request);
  const database = getPrismaClient();

  if (!database) {
    return addVisitorCookie(
      NextResponse.json(
        { ok: false, error: "Scan history is not available right now." },
        { status: 503 },
      ),
      visitor.visitorId,
      visitor.isNew,
    );
  }

  try {
    const scans = await database.scan.findMany({
      where: { visitorId: visitor.visitorId },
      orderBy: { createdAt: "desc" },
      take: 10,
      select: {
        id: true,
        canonicalUrl: true,
        verdict: true,
        riskScore: true,
        createdAt: true,
      },
    });

    return addVisitorCookie(
      NextResponse.json({
        ok: true,
        scans: scans.map((scan) => ({
          ...scan,
          createdAt: scan.createdAt.toISOString(),
        })),
      }),
      visitor.visitorId,
      visitor.isNew,
    );
  } catch {
    return addVisitorCookie(
      NextResponse.json(
        { ok: false, error: "Scan history is not available right now." },
        { status: 503 },
      ),
      visitor.visitorId,
      visitor.isNew,
    );
  }
}

export async function DELETE(request: NextRequest) {
  const visitor = getVisitor(request);
  const database = getPrismaClient();

  if (!database) {
    return addVisitorCookie(
      NextResponse.json(
        { ok: false, error: "Scan history is not available right now." },
        { status: 503 },
      ),
      visitor.visitorId,
      visitor.isNew,
    );
  }

  try {
    const result = await database.scan.deleteMany({
      where: { visitorId: visitor.visitorId },
    });

    return addVisitorCookie(
      NextResponse.json({ ok: true, deleted: result.count }),
      visitor.visitorId,
      visitor.isNew,
    );
  } catch {
    return addVisitorCookie(
      NextResponse.json(
        { ok: false, error: "Scan history could not be cleared." },
        { status: 503 },
      ),
      visitor.visitorId,
      visitor.isNew,
    );
  }
}
