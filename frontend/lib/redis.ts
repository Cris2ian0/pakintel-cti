import { Redis } from "@upstash/redis";

/**
 * Upstash Redis REST client for PakIntel-CTI edge/server telemetry & 24h enrichment cache.
 * Reads UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN from environment variables.
 */
export const redis = new Redis({
  url: process.env.UPSTASH_REDIS_REST_URL || "",
  token: process.env.UPSTASH_REDIS_REST_TOKEN || "",
});

export async function getCachedJson<T>(key: string): Promise<T | null> {
  if (!process.env.UPSTASH_REDIS_REST_URL) return null;
  try {
    return (await redis.get<T>(key)) ?? null;
  } catch {
    return null;
  }
}

export async function setCachedJson<T>(key: string, value: T, ttlSeconds = 86400): Promise<void> {
  if (!process.env.UPSTASH_REDIS_REST_URL) return;
  try {
    await redis.set(key, value, { ex: ttlSeconds });
  } catch {
    // Non-fatal cache write failure
  }
}
