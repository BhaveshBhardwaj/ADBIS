import test from "node:test";
import assert from "node:assert/strict";
import { SCHEMA_VERSION, type TelemetryEnvelope } from "@bhaveshbhardwaj7/adbis-shared";
import { ADBISRuntime } from "./runtime.js";

test("runtime ingests telemetry and executes default IP containment", async () => {
  const runtime = new ADBISRuntime();
  const envelope: TelemetryEnvelope = {
    schemaVersion: SCHEMA_VERSION,
    sentAt: "2026-04-25T00:00:00.000Z",
    siteKey: "site-1",
    events: [
      {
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
          forwardedFor: [],
        },
        client: {
          deviceFingerprint: "dev-1",
          browserFingerprint: "browser-1",
        },
        metrics: {
          bytesTransferred: 4_000_000,
          rowCount: 20_000,
        },
        context: {
          siteKey: "site-1",
          tenantId: "tenant-1",
          route: "/admin/export",
          resourceKind: "export",
          sensitive: true,
          honey: true,
        },
      },
    ],
  };

  const snapshot = await runtime.processEnvelope(envelope, {
    sourceIp: "203.0.113.22",
    forwardedFor: ["203.0.113.22"],
  });

  assert.equal(snapshot.alerts.length, 1);
  assert.equal(snapshot.alerts[0]?.sourceIp, "203.0.113.22");
  assert.ok(snapshot.actions.some((action: { type: string }) => action.type === "block_ip"));
});
