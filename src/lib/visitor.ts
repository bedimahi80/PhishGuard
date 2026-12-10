import { randomUUID } from "node:crypto";
import { z } from "zod";
import type { NextRequest, NextResponse } from "next/server";

const visitorIdSchema = z.string().uuid();

export function getVisitor(request: NextRequest) {
  const savedId = visitorIdSchema.safeParse(
    request.cookies.get("pg_visitor")?.value,
  );

  if (savedId.success) {
    return { visitorId: savedId.data, isNew: false };
  }

  return { visitorId: randomUUID(), isNew: true };
}

export function addVisitorCookie(
  response: NextResponse,
  visitorId: string,
  isNew: boolean,
) {
  if (isNew) {
    response.cookies.set("pg_visitor", visitorId, {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      maxAge: 60 * 60 * 24 * 365,
      path: "/",
    });
  }

  return response;
}
