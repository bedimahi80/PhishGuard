import { Ratelimit } from "@upstash/ratelimit";
import { Redis } from "@upstash/redis";

type RedisStatus =
  | {
      status: "configured";
      client: Redis;
      rateLimiter: Ratelimit | null;
      deepRateLimiter: Ratelimit | null;
      moderationRateLimiter: Ratelimit | null;
    }
  | {
      status: "not-configured";
      message: "redis not configured";
    };

type RedisGlobals = typeof globalThis & {
  __phishGuardRedis?: {
    url: string;
    token: string;
    client: Redis;
  };
  __phishGuardRateLimiter?: {
    client: Redis;
    salt: string;
    limiter: Ratelimit;
  };
  __phishGuardDeepRateLimiter?: {
    client: Redis;
    salt: string;
    limiter: Ratelimit;
  };
  __phishGuardModerationRateLimiter?: {
    client: Redis;
    limiter: Ratelimit;
  };
};

const globalForRedis = globalThis as RedisGlobals;

export function getRedisState(): RedisStatus {
  const url = process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.UPSTASH_REDIS_REST_TOKEN;

  if (!url || !token) {
    return { status: "not-configured", message: "redis not configured" };
  }

  if (
    !globalForRedis.__phishGuardRedis ||
    globalForRedis.__phishGuardRedis.url !== url ||
    globalForRedis.__phishGuardRedis.token !== token
  ) {
    globalForRedis.__phishGuardRedis = {
      url,
      token,
      client: new Redis({ url, token }),
    };
  }

  const client = globalForRedis.__phishGuardRedis.client;
  const salt = process.env.RATE_LIMIT_SALT;
  let rateLimiter: Ratelimit | null = null;
  let deepRateLimiter: Ratelimit | null = null;
  let moderationRateLimiter: Ratelimit | null = null;

  if (salt) {
    if (
      !globalForRedis.__phishGuardRateLimiter ||
      globalForRedis.__phishGuardRateLimiter.client !== client ||
      globalForRedis.__phishGuardRateLimiter.salt !== salt
    ) {
      globalForRedis.__phishGuardRateLimiter = {
        client,
        salt,
        limiter: new Ratelimit({
          redis: client,
          limiter: Ratelimit.slidingWindow(20, "1 m"),
          prefix: "pg:rate-limit",
          analytics: false,
        }),
      };
    }

    rateLimiter = globalForRedis.__phishGuardRateLimiter.limiter;

    if (
      !globalForRedis.__phishGuardDeepRateLimiter ||
      globalForRedis.__phishGuardDeepRateLimiter.client !== client ||
      globalForRedis.__phishGuardDeepRateLimiter.salt !== salt
    ) {
      globalForRedis.__phishGuardDeepRateLimiter = {
        client,
        salt,
        limiter: new Ratelimit({
          redis: client,
          limiter: Ratelimit.slidingWindow(5, "1 m"),
          prefix: "pg:deep-rate-limit",
          analytics: false,
        }),
      };
    }

    deepRateLimiter = globalForRedis.__phishGuardDeepRateLimiter.limiter;
  }

  if (
    !globalForRedis.__phishGuardModerationRateLimiter ||
    globalForRedis.__phishGuardModerationRateLimiter.client !== client
  ) {
    globalForRedis.__phishGuardModerationRateLimiter = {
      client,
      limiter: new Ratelimit({
        redis: client,
        limiter: Ratelimit.slidingWindow(30, "1 m"),
        prefix: "pg:openai-moderation",
        analytics: false,
      }),
    };
  }
  moderationRateLimiter =
    globalForRedis.__phishGuardModerationRateLimiter.limiter;

  return {
    status: "configured",
    client,
    rateLimiter,
    deepRateLimiter,
    moderationRateLimiter,
  };
}
