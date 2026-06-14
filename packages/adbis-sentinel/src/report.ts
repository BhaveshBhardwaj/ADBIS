import { nowIso } from "@bhaveshbhardwaj7/adbis-shared";

// ─── Types ───────────────────────────────────────────────────────────────────

export type OWASPCategory =
  | "A01:2021-Broken-Access-Control"
  | "A02:2021-Cryptographic-Failures"
  | "A03:2021-Injection"
  | "A04:2021-Insecure-Design"
  | "A05:2021-Security-Misconfiguration"
  | "A06:2021-Vulnerable-and-Outdated-Components"
  | "A07:2021-Identification-and-Authentication-Failures"
  | "A08:2021-Software-and-Data-Integrity-Failures"
  | "A09:2021-Security-Logging-and-Monitoring-Failures"
  | "A10:2021-Server-Side-Request-Forgery";

export interface ScanFinding {
  id: string;
  module: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  owasp: OWASPCategory;
  title: string;
  description: string;
  endpoint: string;
  payload: string;
  remediation: string;
  response?: string;
  timestamp: string;
}

export interface EndpointInfo {
  method: string;
  path: string;
  auth: boolean;
  description: string;
  statusCode?: number;
}

export interface AttackModule {
  name: string;
  description: string;
  run(baseUrl: string, apiKey?: string): Promise<ScanFinding[]>;
}

export interface ScanReport {
  id: string;
  target: string;
  startedAt: string;
  completedAt?: string;
  durationMs?: number;
  endpoints: EndpointInfo[];
  findings: ScanFinding[];
  summary: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    passed: number;
    modulesRun: number;
  };
}

export interface ScanOptions {
  target: string;
  apiKey?: string;
  modules?: string[];
  logger?: typeof console;
}

// ─── Report Builder ──────────────────────────────────────────────────────────

export function createReport(target: string): ScanReport {
  return {
    id: `scan-${Date.now()}`,
    target,
    startedAt: nowIso(),
    endpoints: [],
    findings: [],
    summary: {
      total: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
      passed: 0,
      modulesRun: 0,
    },
  };
}

export function addFinding(report: ScanReport, finding: ScanFinding): void {
  report.findings.push(finding);
  report.summary.total++;
  switch (finding.severity) {
    case "CRITICAL": report.summary.critical++; break;
    case "HIGH":     report.summary.high++; break;
    case "MEDIUM":   report.summary.medium++; break;
    case "LOW":      report.summary.low++; break;
    case "INFO":     report.summary.info++; break;
  }
}

export function finalizeReport(report: ScanReport): ScanReport {
  report.completedAt = nowIso();
  report.durationMs = new Date(report.completedAt).getTime() - new Date(report.startedAt).getTime();
  return report;
}

// ─── Report Formatter ────────────────────────────────────────────────────────

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: "\x1b[41m\x1b[37m",
  HIGH: "\x1b[43m\x1b[30m",
  MEDIUM: "\x1b[33m",
  LOW: "\x1b[36m",
  INFO: "\x1b[90m",
};
const RESET = "\x1b[0m";

export function formatReportConsole(report: ScanReport): string {
  const lines: string[] = [];

  lines.push("");
  lines.push("╔══════════════════════════════════════════════════════════════════════╗");
  lines.push("║              ADBIS SENTINEL — Security Scan Report                 ║");
  lines.push("╚══════════════════════════════════════════════════════════════════════╝");
  lines.push("");
  lines.push(`  Target:      ${report.target}`);
  lines.push(`  Scan ID:     ${report.id}`);
  lines.push(`  Started:     ${report.startedAt}`);
  lines.push(`  Completed:   ${report.completedAt ?? "in progress"}`);
  lines.push(`  Duration:    ${report.durationMs ? `${(report.durationMs / 1000).toFixed(1)}s` : "—"}`);
  lines.push(`  Endpoints:   ${report.endpoints.length} discovered`);
  lines.push("");

  // Summary bar
  lines.push("┌─────────────────────────────────────────────────────────────────────┐");
  lines.push(`│  🔴 CRITICAL: ${String(report.summary.critical).padEnd(4)} 🟠 HIGH: ${String(report.summary.high).padEnd(4)} 🟡 MEDIUM: ${String(report.summary.medium).padEnd(4)} 🔵 LOW: ${String(report.summary.low).padEnd(4)} ⚪ INFO: ${String(report.summary.info).padEnd(4)}│`);
  lines.push(`│  Total Findings: ${report.summary.total}                                                │`);
  lines.push("└─────────────────────────────────────────────────────────────────────┘");
  lines.push("");

  // Endpoints discovered
  if (report.endpoints.length > 0) {
    lines.push("  📡 DISCOVERED ENDPOINTS");
    lines.push("  ─────────────────────────────────────────────────────────");
    for (const ep of report.endpoints) {
      const auth = ep.auth ? "🔒" : "🌐";
      lines.push(`  ${auth} ${ep.method.padEnd(5)} ${ep.path.padEnd(40)} → ${ep.statusCode ?? "?"} ${ep.description}`);
    }
    lines.push("");
  }

  // Findings by severity
  if (report.findings.length > 0) {
    lines.push("  🔍 FINDINGS");
    lines.push("  ═════════════════════════════════════════════════════════");

    const sorted = [...report.findings].sort((a, b) => {
      const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
      return (order[a.severity] ?? 5) - (order[b.severity] ?? 5);
    });

    for (const f of sorted) {
      const color = SEVERITY_COLORS[f.severity] ?? "";
      lines.push("");
      lines.push(`  ${color}[${f.severity}]${RESET} ${f.title}`);
      lines.push(`  ├─ Module:      ${f.module}`);
      lines.push(`  ├─ OWASP:       ${f.owasp}`);
      lines.push(`  ├─ Endpoint:    ${f.endpoint}`);
      lines.push(`  ├─ Description: ${f.description}`);
      lines.push(`  ├─ Payload:     ${f.payload.slice(0, 120)}`);
      lines.push(`  ├─ Remediation: ${f.remediation}`);
      if (f.response) {
        lines.push(`  └─ Response:    ${f.response.slice(0, 120)}`);
      }
    }
    lines.push("");
  } else {
    lines.push("  ✅ No vulnerabilities found — all attack modules passed!");
    lines.push("");
  }

  // Final verdict
  lines.push("  ─────────────────────────────────────────────────────────");
  if (report.summary.critical > 0) {
    lines.push("  🚨 VERDICT: CRITICAL — Immediate remediation required!");
  } else if (report.summary.high > 0) {
    lines.push("  ⚠️  VERDICT: HIGH RISK — Important issues need attention.");
  } else if (report.summary.medium > 0) {
    lines.push("  🟡 VERDICT: MODERATE — Some improvements recommended.");
  } else {
    lines.push("  ✅ VERDICT: SECURE — No significant vulnerabilities found.");
  }
  lines.push("");

  return lines.join("\n");
}

export function formatReportJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}
