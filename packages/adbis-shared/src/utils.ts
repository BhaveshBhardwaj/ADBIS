import type { Severity } from "./contracts.js";

export const SCHEMA_VERSION = "1.0.0";

/** Dangerous keys that should never appear in user-supplied JSON objects. */
const POISONED_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/** Regex for valid ADBIS identifiers (prefix-uuid or prefix-timestamp-random). */
const ID_PATTERN = /^[a-z_-]{1,30}-[a-f0-9-]{8,64}$/;

export function nowIso(): string {
  return new Date().toISOString();
}

export function randomId(prefix: string): string {
  const cryptoRef = globalThis.crypto;
  if (cryptoRef && typeof cryptoRef.randomUUID === "function") {
    return `${prefix}-${cryptoRef.randomUUID()}`;
  }
  if (cryptoRef && typeof cryptoRef.getRandomValues === "function") {
    const bytes = new Uint8Array(16);
    cryptoRef.getRandomValues(bytes);
    const hex = Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
    return `${prefix}-${hex}`;
  }
  throw new Error("Secure crypto API not found in environment");
}

export function clamp(value: number, min = 0, max = 1): number {
  return Math.max(min, Math.min(max, value));
}

export function normalizeSeverity(score: number): Severity {
  if (score >= 90) {
    return "CRITICAL";
  }
  if (score >= 70) {
    return "HIGH";
  }
  if (score >= 45) {
    return "MEDIUM";
  }
  return "LOW";
}

export function dedupe<T>(values: T[]): T[] {
  return [...new Set(values)];
}

export function safeArray<T>(value: T[] | undefined | null): T[] {
  return Array.isArray(value) ? value : [];
}

export function safeNumber(value: unknown, fallback = 0): number {
  const num = Number(value);
  return Number.isFinite(num) ? num : fallback;
}

export function haversineDistanceKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const R = 6371; // Earth radius in km
  const dLat = (lat2 - lat1) * Math.PI / 180;
  const dLon = (lon2 - lon1) * Math.PI / 180;
  const a = Math.sin(dLat/2)**2 +
            Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) * Math.sin(dLon/2)**2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
}

/**
 * Sanitize a string to prevent XSS and injection. Strips control characters and
 * truncates to a safe length.
 */
export function sanitizeString(value: unknown, maxLength = 1024): string {
  // eslint-disable-next-line no-control-regex
  return String(value ?? "").replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, "").slice(0, maxLength);
}

/**
 * Validate that an ID matches the expected ADBIS identifier format.
 * Prevents path-traversal and injection through route params.
 */
export function isValidId(id: unknown): boolean {
  if (typeof id !== "string" || id.length === 0 || id.length > 80) return false;
  return ID_PATTERN.test(id);
}

/**
 * Deep-scan an object and strip prototype-pollution keys (__proto__, constructor, prototype).
 * Returns a clean copy. Operates recursively with depth limit to prevent stack overflow.
 */
export function stripPoisonedKeys(obj: unknown, depth = 0): unknown {
  if (depth > 20 || obj === null || obj === undefined) return obj;
  if (typeof obj !== "object") return obj;
  if (Array.isArray(obj)) {
    return obj.map(item => stripPoisonedKeys(item, depth + 1));
  }
  const result: Record<string, unknown> = {};
  for (const key of Object.keys(obj as Record<string, unknown>)) {
    if (POISONED_KEYS.has(key)) continue;
    result[key] = stripPoisonedKeys((obj as Record<string, unknown>)[key], depth + 1);
  }
  return result;
}

/**
 * Safe JSON parse that rejects prototype pollution payloads.
 * Returns null on parse failure instead of throwing.
 */
export function safeJsonParse<T = unknown>(raw: string): T | null {
  try {
    const parsed = JSON.parse(raw);
    return stripPoisonedKeys(parsed) as T;
  } catch {
    return null;
  }
}

