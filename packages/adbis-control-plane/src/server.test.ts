import test from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { SCHEMA_VERSION } from "@bhaveshbhardwaj7/adbis-shared";
import type { RuntimeOptions } from "./runtime.js";
import { createServer } from "./server.js";

process.env.LOG_LEVEL = "silent";
const apiSecret = "test-secret";

async function withServer(options: RuntimeOptions, run: (app: Awaited<ReturnType<typeof createServer>>) => Promise<void>) {
  const app = await createServer(options);
  try {
    await run(app);
  } finally {
    await app.close();
  }
}

function envelope(signedWith?: string) {
  const sentAt = new Date().toISOString();
  const signature = signedWith && createHmac("sha256", signedWith).update(`site-1:${sentAt}`).digest("hex");
  const event = {
    id: "evt-1",
    timestamp: sentAt,
    mode: "observed",
    type: "network.fetch",
    action: "export",
    source: "sdk",
    actor: { userId: "user-1", sessionId: "sess-1", role: "admin" },
    network: { forwardedFor: [] },
    client: { deviceFingerprint: "dev-1", browserFingerprint: "browser-1" },
    metrics: { bytesTransferred: 4_000_000, rowCount: 20_000 },
    context: { siteKey: "site-1", tenantId: "tenant-1", route: "/admin/export", resourceKind: "export" },
  };
  return { schemaVersion: SCHEMA_VERSION, siteKey: "site-1", sentAt, events: [event], ...(signature && { signature }) };
}

test("everything except health needs the secret", async () => {
  await withServer({ apiSecret }, async (app) => {
    assert.equal((await app.inject("/health")).statusCode, 200);
    for (const url of ["/alerts", "/actions", "/dashboard", "/dashboard/snapshot"]) {
      assert.equal((await app.inject(url)).statusCode, 401, url);
      assert.equal((await app.inject({ url, headers: { "x-api-key": "wrong" } })).statusCode, 401, url);
      assert.equal((await app.inject({ url, headers: { "x-api-key": apiSecret } })).statusCode, 200, url);
      assert.equal((await app.inject({ url, headers: { authorization: `Bearer ${apiSecret}` } })).statusCode, 200, url);
    }
  });
});

test("a browser can log in to the dashboard", async () => {
  await withServer({ apiSecret }, async (app) => {
    const refused = await app.inject("/dashboard");
    assert.match(String(refused.headers["www-authenticate"]), /^Basic/);
    const authorization = `Basic ${Buffer.from(`admin:${apiSecret}`).toString("base64")}`;
    assert.equal((await app.inject({ url: "/dashboard/snapshot", headers: { authorization } })).statusCode, 200);
  });
});

test("telemetry needs the secret or a signature", async () => {
  await withServer({ apiSecret }, async (app) => {
    const send = (payload: object, headers = {}) =>
      app.inject({ method: "POST", url: "/telemetry/batch", payload, headers });
    assert.equal((await send(envelope())).statusCode, 401);
    assert.equal((await send(envelope("wrong"))).statusCode, 401);
    assert.equal((await send(envelope(apiSecret))).statusCode, 202);
    assert.equal((await send(envelope(), { "x-api-key": apiSecret })).statusCode, 202);
  });
});

test("clients can't choose their address unless a proxy is trusted", async () => {
  for (const trustProxy of [false, true]) {
    await withServer({ trustProxy }, async (app) => {
      const headers = { "cf-connecting-ip": "203.0.113.7" };
      await app.inject({ method: "POST", url: "/telemetry/batch", payload: envelope(), headers });
      const alerts = (await app.inject("/alerts")).body;
      assert.ok(alerts.includes("alertId"));
      assert.equal(alerts.includes("203.0.113.7"), trustProxy);
    });
  }
});
