import test from "node:test";
import assert from "node:assert/strict";
import { createDefaultDetectionConfig, evaluateThreat, type TelemetryEvent } from "./index.js";

test("evaluateThreat escalates honey export access", () => {
  const event: TelemetryEvent = {
    id: "evt-1",
    timestamp: "2026-04-25T00:00:00.000Z",
    mode: "observed",
    type: "network.fetch",
    action: "export",
    source: "sdk",
    actor: {
      userId: "admin@example.com",
      sessionId: "sess-1",
      role: "admin",
    },
    network: {
      sourceIp: "198.51.100.25",
      forwardedFor: [],
    },
    client: {
      deviceFingerprint: "device-1",
      browserFingerprint: "browser-1",
    },
    metrics: {
      bytesTransferred: 3_000_000,
      rowCount: 15_000,
    },
    context: {
      siteKey: "site-1",
      tenantId: "tenant-1",
      route: "/admin/export",
      resourceKind: "export",
      sensitive: true,
      honey: true,
    },
  };

  const result = evaluateThreat(event, {
    siteKey: "site-1",
    tenantId: "tenant-1",
    actorId: "admin@example.com",
    lastSeenAt: event.timestamp,
    recentRoutes: [],
    recentSensitiveCount: 5,
    exportCount: 2,
    exportBytes: 1_000_000,
    lastIp: "198.51.100.25",
    failureCount: 0,
  }, createDefaultDetectionConfig());

  assert.equal(result.shouldAlert, true);
  assert.ok(result.alert);
  assert.equal(result.alert?.severity, "CRITICAL");
  assert.ok(result.alert?.reasons.includes("honeypot_access"));
});

