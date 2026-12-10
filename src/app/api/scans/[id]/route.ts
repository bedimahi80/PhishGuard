import { NextRequest, NextResponse } from "next/server";
import { getPrismaClient } from "@/lib/prisma";
import { toSecurityScan } from "@/lib/scan-result";
import { addVisitorCookie, getVisitor } from "@/lib/visitor";

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const visitor = getVisitor(request);
  const { id } = await params;
  const database = getPrismaClient();

  if (!database) {
    return addVisitorCookie(
      NextResponse.json(
        { ok: false, error: "Scan was not found." },
        { status: 404 },
      ),
      visitor.visitorId,
      visitor.isNew,
    );
  }

  try {
    const row = await database.scan.findFirst({
      where: { id, visitorId: visitor.visitorId },
    });

    if (!row) {
      return addVisitorCookie(
        NextResponse.json(
          { ok: false, error: "Scan was not found." },
          { status: 404 },
        ),
        visitor.visitorId,
        visitor.isNew,
      );
    }

    return addVisitorCookie(
      NextResponse.json({
        ok: true,
        scan: {
          id: row.id,
          originalUrl: row.originalUrl,
          ...toSecurityScan(row),
          engineVersion: row.engineVersion,
          createdAt: row.createdAt.toISOString(),
        },
      }),
      visitor.visitorId,
      visitor.isNew,
    );
  } catch {
    return addVisitorCookie(
      NextResponse.json(
        { ok: false, error: "Scan was not found." },
        { status: 404 },
      ),
      visitor.visitorId,
      visitor.isNew,
    );
  }
}
