import type { Severity } from "./contracts.js";
export declare const SCHEMA_VERSION = "1.0.0";
export declare function nowIso(): string;
export declare function randomId(prefix: string): string;
export declare function clamp(value: number, min?: number, max?: number): number;
export declare function normalizeSeverity(score: number): Severity;
export declare function dedupe<T>(values: T[]): T[];
export declare function safeArray<T>(value: T[] | undefined | null): T[];
export declare function safeNumber(value: unknown, fallback?: number): number;
//# sourceMappingURL=utils.d.ts.map