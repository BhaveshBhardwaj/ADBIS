import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { randomId } from "@bhaveshbhardwaj7/adbis-shared";
import { ADBISAnalyzer } from "./sast.js";

test("SAST analyzer finds hardcoded API keys and insecure configs", async () => {
  const tempDir = path.join(process.cwd(), ".test-sast-" + randomId("dir"));
  await fs.mkdir(tempDir);
  
  try {
    // 1. Vulnerable TS file
    await fs.writeFile(path.join(tempDir, "vuln.ts"), `
      import { createClient } from "@bhaveshbhardwaj7/adbis-live-client";
      const client = createClient({
        siteKey: "test",
        apiBaseUrl: "http://example.com/adbis", // Insecure HTTP
        privacy: {
          allowPayloadCapture: true, // Insecure privacy
          metadataOnly: false
        }
      });
      const ADBIS_API_KEY = "sk_live_123456789"; // Hardcoded key
    `);

    // 2. Safe Env file (should ignore key)
    await fs.writeFile(path.join(tempDir, ".env"), `
      ADBIS_API_KEY="sk_live_123456789"
    `);

    const analyzer = new ADBISAnalyzer({
      dir: tempDir,
      logger: { log: () => {}, error: console.error, warn: () => {}, info: () => {} } as any
    });

    const report = await analyzer.scan();

    assert.equal(report.summary.total, 4); // 1 key + 1 insecure http + 1 allowPayloadCapture + 1 metadataOnly
    assert.equal(report.summary.critical, 1); // The key
    assert.equal(report.summary.high, 2); // http + payload capture
    assert.equal(report.summary.medium, 1); // metadata only

    const keyFinding = report.findings.find(f => f.id === "hardcoded-api-key" || f.title === "Hardcoded API Key");
    assert.ok(keyFinding);
    assert.ok(keyFinding.endpoint.includes("vuln.ts:11")); // Line 11 has the key

  } finally {
    await fs.rm(tempDir, { recursive: true, force: true });
  }
});
