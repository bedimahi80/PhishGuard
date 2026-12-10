-- CreateSchema
CREATE SCHEMA IF NOT EXISTS "public";

-- CreateEnum
CREATE TYPE "Verdict" AS ENUM ('HARMLESS', 'SUSPICIOUS', 'MALICIOUS', 'INVALID', 'UNDETECTED');

-- CreateEnum
CREATE TYPE "Confidence" AS ENUM ('LOW', 'MEDIUM', 'HIGH');

-- CreateTable
CREATE TABLE "Scan" (
    "id" TEXT NOT NULL,
    "originalUrl" TEXT NOT NULL,
    "canonicalUrl" TEXT NOT NULL,
    "urlHash" TEXT NOT NULL,
    "hostname" TEXT NOT NULL,
    "registrableDomain" TEXT NOT NULL,
    "riskScore" INTEGER NOT NULL,
    "verdict" "Verdict" NOT NULL,
    "confidence" "Confidence" NOT NULL,
    "evidence" JSONB NOT NULL,
    "recommendations" JSONB NOT NULL,
    "engineVersion" TEXT NOT NULL,
    "visitorId" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Scan_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "Scan_urlHash_idx" ON "Scan"("urlHash");

-- CreateIndex
CREATE INDEX "Scan_visitorId_idx" ON "Scan"("visitorId");
