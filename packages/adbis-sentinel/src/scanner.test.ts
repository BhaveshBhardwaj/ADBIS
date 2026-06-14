import test from "node:test";
import assert from "node:assert/strict";
import { ADBISSentinel } from "./scanner.js";
import { createReport, addFinding, finalizeReport, formatReportConsole } from "./report.js";

test("ADBISSentinel.listModules returns all 17 modules", () => {
  const modules = ADBISSentinel.listModules();
  assert.equal(modules.length, 17);
  assert.ok(modules.includes("sql-injection"));
  assert.ok(modules.includes("auth-bypass"));
  assert.ok(modules.includes("prototype-pollution"));
  assert.ok(modules.includes("rate-limit-flood"));
  assert.ok(modules.includes("xss-injection"));
  assert.ok(modules.includes("ssrf-probe"));
  assert.ok(modules.includes("replay-attack"));
});

test("createReport initializes with correct structure", () => {
  const report = createReport("http://localhost:8000");
  assert.equal(report.target, "http://localhost:8000");
  assert.equal(report.findings.length, 0);
  assert.equal(report.summary.total, 0);
  assert.equal(report.summary.critical, 0);
  assert.ok(report.startedAt);
});

test("addFinding updates report summary counters", () => {
  const report = createReport("http://test");
  addFinding(report, {
    id: "f-1",
    module: "test",
    severity: "CRITICAL",
    owasp: "A03:2021-Injection",
    title: "Test finding",
    description: "Test desc",
    endpoint: "GET /test",
    payload: "test",
    remediation: "fix it",
    timestamp: new Date().toISOString(),
  });
  addFinding(report, {
    id: "f-2",
    module: "test",
    severity: "HIGH",
    owasp: "A01:2021-Broken-Access-Control",
    title: "Test finding 2",
    description: "Test desc 2",
    endpoint: "POST /test",
    payload: "test2",
    remediation: "fix it 2",
    timestamp: new Date().toISOString(),
  });
  assert.equal(report.summary.total, 2);
  assert.equal(report.summary.critical, 1);
  assert.equal(report.summary.high, 1);
});

test("finalizeReport sets completedAt and durationMs", () => {
  const report = createReport("http://test");
  const finalized = finalizeReport(report);
  assert.ok(finalized.completedAt);
  assert.ok(typeof finalized.durationMs === "number");
});

test("formatReportConsole produces readable output", () => {
  const report = createReport("http://test:8000");
  addFinding(report, {
    id: "f-1",
    module: "sql-injection",
    severity: "CRITICAL",
    owasp: "A03:2021-Injection",
    title: "SQL injection found",
    description: "Param is injectable",
    endpoint: "GET /evidence/:id",
    payload: "' OR 1=1 --",
    remediation: "Use parameterized queries",
    timestamp: new Date().toISOString(),
  });
  finalizeReport(report);
  const output = formatReportConsole(report);
  assert.ok(output.includes("ADBIS SENTINEL"));
  assert.ok(output.includes("SQL injection found"));
  assert.ok(output.includes("CRITICAL"));
  assert.ok(output.includes("A03:2021-Injection"));
});
