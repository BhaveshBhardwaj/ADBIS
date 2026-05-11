export const SCHEMA_VERSION = "1.0.0";
export function nowIso() {
    return new Date().toISOString();
}
export function randomId(prefix) {
    const cryptoRef = globalThis.crypto;
    if (cryptoRef && typeof cryptoRef.randomUUID === "function") {
        return `${prefix}-${cryptoRef.randomUUID()}`;
    }
    return `${prefix}-${Date.now()}-${Math.round(Math.random() * 1e9)}`;
}
export function clamp(value, min = 0, max = 1) {
    return Math.max(min, Math.min(max, value));
}
export function normalizeSeverity(score) {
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
export function dedupe(values) {
    return [...new Set(values)];
}
export function safeArray(value) {
    return Array.isArray(value) ? value : [];
}
export function safeNumber(value, fallback = 0) {
    const num = Number(value);
    return Number.isFinite(num) ? num : fallback;
}
//# sourceMappingURL=utils.js.map