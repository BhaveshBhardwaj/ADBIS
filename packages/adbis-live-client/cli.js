#!/usr/bin/env node

import {
  getTwoFactorChallengeStatus,
  getCorrelationSummary,
  health,
  requestTwoFactorChallenge,
  runAttackDemo,
  runRealtimeDemo,
  verifyTwoFactorChallenge,
} from "./index.js";

function parseArgs(argv) {
  const command = argv[2] || "help";
  const positional = [];
  const flags = {};

  for (let i = 3; i < argv.length; i += 1) {
    const token = argv[i];
    const next = argv[i + 1];
    if (!token.startsWith("--")) {
      positional.push(token);
      continue;
    }
    const keyValue = token.slice(2);
    const equalIndex = keyValue.indexOf("=");
    if (equalIndex > -1) {
      const key = keyValue.slice(0, equalIndex);
      const value = keyValue.slice(equalIndex + 1);
      flags[key] = value;
      continue;
    }
    const key = keyValue;
    if (!next || next.startsWith("--")) {
      flags[key] = true;
      continue;
    }
    flags[key] = next;
    i += 1;
  }

  return { command, positional, flags };
}

function help() {
  console.log(`adbis-live CLI

Commands:
  adbis-live status [--base-url URL]
  adbis-live run [--base-url URL] [--source github_events] [--max-events 25] [--watch] [--watch-attempts 20] [--watch-interval-ms 1000]
  adbis-live attack [--base-url URL] [--scenario lotl_powershell] [--entity-id user@site] [--max-events 8] [--watch-seconds 4] [--watch] [--watch-attempts 20] [--watch-interval-ms 1000]
  adbis-live summary <correlation-id> [--base-url URL]
  adbis-live telemetry [--base-url URL] [--event-type file_read] [--resource path] [--sensitivity high] [--access-count 120] [--watch] [--watch-attempts 20] [--watch-interval-ms 1000]
  adbis-live alerts [--base-url URL] [--token JWT] [--severity HIGH] [--limit 30] [--entity-id user@site]
  adbis-live replay <incident-id> [--base-url URL] [--token JWT]
  adbis-live policy-list [--base-url URL] [--token JWT]
  adbis-live policy-create [--base-url URL] [--token JWT] [--name policy-name] [--high-auto true] [--critical-auto true] [--exfil true] [--honeypot true]
  adbis-live policy-update <policy-id> [--base-url URL] [--token JWT] [--high-auto true] [--critical-auto true] [--exfil true] [--honeypot true]
  adbis-live honeypot-list [--base-url URL] [--token JWT]
  adbis-live honeypot-create [--base-url URL] [--token JWT] [--resource decoy/file.csv] [--trigger salary]
  adbis-live honeypot-engagements <lure-id> [--base-url URL] [--token JWT]
  adbis-live export [--base-url URL] [--token JWT] [--entity alerts] [--limit 50]
  adbis-live import-validate [--base-url URL] [--token JWT] [--entity alerts] [--records-json '[{"alert_id":"x"}]']
  adbis-live import-run [--base-url URL] [--token JWT] [--entity alerts] [--records-json '[{"alert_id":"x"}]']
  adbis-live import-status <migration-id> [--base-url URL] [--token JWT]
  adbis-live mfa-challenge [--base-url URL] [--token JWT] --entity-id user@site [--risk-score 80]
  adbis-live mfa-status <challenge-id> [--base-url URL] [--token JWT]
  adbis-live mfa-verify --challenge-id <id> --otp <code> [--base-url URL] [--cookie-hash HASH] [--browser-dna DNA] [--device-fingerprint FP]

Flags support both forms: --key value and --key=value
`);
}

async function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function asNumber(value, fallback) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function asBool(value, fallback = false) {
  if (value === undefined) {
    return fallback;
  }
  if (typeof value === "boolean") {
    return value;
  }
  return String(value).toLowerCase() === "true";
}

function baseUrl(flags) {
  return String(flags["base-url"] || "http://localhost:8000");
}

async function parseJsonResponse(response) {
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.detail || data.error || `Request failed with status ${response.status}`);
  }
  return data;
}

async function autoToken(base) {
  const response = await fetch(`${base}/demo/admin/token`, { method: "POST" });
  if (!response.ok) {
    return "";
  }
  const data = await response.json().catch(() => ({}));
  return data.access_token || "";
}

async function resolveToken(flags, base) {
  if (flags.token) {
    return String(flags.token);
  }
  if (flags["no-auto-token"]) {
    return "";
  }
  return autoToken(base);
}

async function callApi(base, path, options = {}, token = "") {
  const headers = {
    ...(options.body !== undefined ? { "Content-Type": "application/json" } : {}),
    ...(options.headers || {}),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const response = await fetch(`${base}${path}`, {
    ...options,
    headers,
  });
  return parseJsonResponse(response);
}

async function watchCorrelation(correlationId, baseUrl, flags = {}) {
  const attempts = Math.max(1, asNumber(flags["watch-attempts"], 20));
  const intervalMs = Math.max(100, asNumber(flags["watch-interval-ms"], 1000));
  for (let i = 0; i < attempts; i += 1) {
    const summary = await getCorrelationSummary(correlationId, baseUrl);
    const counts = summary.counts || {};
    if ((counts.audit_records || 0) > 0 || i === attempts - 1) {
      console.log(JSON.stringify(summary, null, 2));
      return;
    }
    await sleep(intervalMs);
  }
}

function parseRecordsJson(rawValue) {
  if (!rawValue) {
    return [];
  }
  try {
    const parsed = JSON.parse(String(rawValue));
    if (!Array.isArray(parsed)) {
      throw new Error("records-json must be a JSON array");
    }
    return parsed;
  } catch (error) {
    throw new Error(`Invalid --records-json payload: ${error.message || error}`);
  }
}

async function main() {
  const args = parseArgs(process.argv);
  const flags = args.flags;
  const base = baseUrl(flags);

  if (args.command === "help" || args.command === "--help" || args.command === "-h") {
    help();
    return;
  }

  if (args.command === "status") {
    const data = await health(base);
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (args.command === "run") {
    const result = await runRealtimeDemo({
      baseUrl: base,
      source: String(flags.source || "github_events"),
      maxEvents: asNumber(flags["max-events"], 25),
    });
    console.log(JSON.stringify(result, null, 2));
    if (flags.watch && result.correlation_id) {
      await watchCorrelation(result.correlation_id, base, flags);
    }
    return;
  }

  if (args.command === "attack") {
    const result = await runAttackDemo({
      baseUrl: base,
      scenario: String(flags.scenario || "lotl_powershell"),
      entityId: String(flags["entity-id"] || "red-team@corp.local"),
      maxEvents: asNumber(flags["max-events"], 8),
      watchSeconds: asNumber(flags["watch-seconds"], 4),
      autoResponsePolicy: true,
    });
    console.log(JSON.stringify(result, null, 2));
    if (flags.watch && result.correlation_id) {
      await watchCorrelation(result.correlation_id, base, flags);
    }
    return;
  }

  if (args.command === "summary") {
    const correlationId = String(args.positional[0] || flags["correlation-id"] || "");
    if (!correlationId) {
      throw new Error("Missing correlation id. Usage: adbis-live summary <correlation-id>");
    }
    const summary = await getCorrelationSummary(correlationId, base);
    console.log(JSON.stringify(summary, null, 2));
    return;
  }

  if (args.command === "telemetry") {
    const payload = {
      source: String(flags.source || "adbis-cli"),
      user_id: String(flags["user-id"] || flags["entity-id"] || "cli-operator@local"),
      ip: String(flags.ip || "127.0.0.1"),
      user_agent: "adbis-live-cli",
      event_type: String(flags["event-type"] || "file_read"),
      resource: String(flags.resource || "finance/payroll_2026_master.xlsx"),
      sensitivity: String(flags.sensitivity || "high"),
      access_count: asNumber(flags["access-count"], 120),
      timestamp: new Date().toISOString(),
      geo: String(flags.geo || "unknown"),
      device_fingerprint: String(flags["device-fingerprint"] || "cli-device"),
      session_cookie_hash: String(flags["cookie-hash"] || "cli-cookie"),
      browser_dna: String(flags["browser-dna"] || "cli-browser-dna"),
      behavior_velocity: asNumber(flags["behavior-velocity"], 3.8),
      behavior_anomaly_score: asNumber(flags["behavior-score"], 0.72),
      failed_2fa_attempts: asNumber(flags["failed-2fa"], 0),
    };
    const ingest = await callApi(base, "/telemetry/ingest", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    console.log(JSON.stringify(ingest, null, 2));
    if (flags.watch && ingest.correlation_id) {
      await watchCorrelation(ingest.correlation_id, base, flags);
    }
    return;
  }

  if (args.command === "alerts") {
    const token = await resolveToken(flags, base);
    const query = new URLSearchParams();
    query.set("limit", String(asNumber(flags.limit, 30)));
    if (flags.severity) {
      query.set("severity", String(flags.severity));
    }
    if (flags["entity-id"]) {
      query.set("entity_id", String(flags["entity-id"]));
    }
    const data = await callApi(base, `/alerts?${query.toString()}`, {}, token);
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (args.command === "replay") {
    const incidentId = String(args.positional[0] || flags["incident-id"] || "");
    if (!incidentId) {
      throw new Error("Missing incident id. Usage: adbis-live replay <incident-id>");
    }
    const token = await resolveToken(flags, base);
    const data = await callApi(base, `/replay/${encodeURIComponent(incidentId)}`, {}, token);
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (args.command === "policy-list") {
    const token = await resolveToken(flags, base);
    const data = await callApi(base, "/policies", {}, token);
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (args.command === "policy-create") {
    const token = await resolveToken(flags, base);
    const payload = {
      name: String(flags.name || "cli-strict-policy"),
      high_auto_response: asBool(flags["high-auto"], true),
      critical_auto_response: asBool(flags["critical-auto"], true),
      exfiltration_block_enabled: asBool(flags.exfil, true),
      honeypot_engagement_enabled: asBool(flags.honeypot, true),
      redact_export_payloads: asBool(flags.redact, true),
    };
    const data = await callApi(base, "/policies", { method: "POST", body: JSON.stringify(payload) }, token);
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (args.command === "policy-update") {
    const policyId = String(args.positional[0] || flags["policy-id"] || "");
    if (!policyId) {
      throw new Error("Missing policy id. Usage: adbis-live policy-update <policy-id>");
    }
    const token = await resolveToken(flags, base);
    const payload = {
      high_auto_response: asBool(flags["high-auto"], true),
      critical_auto_response: asBool(flags["critical-auto"], true),
      exfiltration_block_enabled: asBool(flags.exfil, true),
      honeypot_engagement_enabled: asBool(flags.honeypot, true),
      redact_export_payloads: asBool(flags.redact, true),
    };
    const data = await callApi(
      base,
      `/policies/${encodeURIComponent(policyId)}`,
      { method: "PUT", body: JSON.stringify(payload) },
      token,
    );
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (args.command === "honeypot-list") {
    const token = await resolveToken(flags, base);
    const data = await callApi(base, "/honeypots", {}, token);
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (args.command === "honeypot-create") {
    const token = await resolveToken(flags, base);
    const payload = {
      lure_type: "decoy_file_resource",
      resource_name: String(flags.resource || "finance/decoy_payroll_2026.csv"),
      trigger_contains: String(flags.trigger || "salary"),
      enabled: asBool(flags.enabled, true),
    };
    const data = await callApi(base, "/honeypots", { method: "POST", body: JSON.stringify(payload) }, token);
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (args.command === "honeypot-engagements") {
    const lureId = String(args.positional[0] || flags["lure-id"] || "");
    if (!lureId) {
      throw new Error("Missing lure id. Usage: adbis-live honeypot-engagements <lure-id>");
    }
    const token = await resolveToken(flags, base);
    const data = await callApi(base, `/honeypots/${encodeURIComponent(lureId)}/engagements`, {}, token);
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (args.command === "export") {
    const token = await resolveToken(flags, base);
    const payload = {
      entity_type: String(flags.entity || "alerts"),
      limit: asNumber(flags.limit, 50),
      severity: flags.severity ? String(flags.severity) : null,
      correlation_id: flags["correlation-id"] ? String(flags["correlation-id"]) : null,
    };
    const data = await callApi(base, "/data/export", { method: "POST", body: JSON.stringify(payload) }, token);
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (args.command === "import-validate" || args.command === "import-run") {
    const token = await resolveToken(flags, base);
    const records = parseRecordsJson(flags["records-json"]);
    const payload = {
      entity_type: String(flags.entity || "alerts"),
      records,
      validation_strict: asBool(flags.strict, true),
      skip_errors: asBool(flags["skip-errors"], false),
    };
    const path = args.command === "import-validate" ? "/data/import/validate" : "/data/import";
    const data = await callApi(base, path, { method: "POST", body: JSON.stringify(payload) }, token);
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (args.command === "import-status") {
    const migrationId = String(args.positional[0] || flags["migration-id"] || "");
    if (!migrationId) {
      throw new Error("Missing migration id. Usage: adbis-live import-status <migration-id>");
    }
    const token = await resolveToken(flags, base);
    const data = await callApi(base, `/data/import/status/${encodeURIComponent(migrationId)}`, {}, token);
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (args.command === "mfa-challenge") {
    const entityId = String(flags["entity-id"] || "").trim();
    if (!entityId) {
      throw new Error("Usage: adbis-live mfa-challenge --entity-id user@site [--risk-score 80]");
    }
    const token = await resolveToken(flags, base);
    const result = await requestTwoFactorChallenge({
      baseUrl: base,
      authToken: token,
      entityId,
      reason: String(flags.reason || "risk_based_authentication"),
      riskScore: asNumber(flags["risk-score"], 70),
      cookieHash: flags["cookie-hash"] ? String(flags["cookie-hash"]) : undefined,
      deviceFingerprint: flags["device-fingerprint"] ? String(flags["device-fingerprint"]) : undefined,
      browserDna: flags["browser-dna"] ? String(flags["browser-dna"]) : undefined,
      expiresInSeconds: asNumber(flags["expires-in"], 300),
    });
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (args.command === "mfa-status") {
    const challengeId = String(args.positional[0] || flags["challenge-id"] || "");
    if (!challengeId) {
      throw new Error("Missing challenge id. Usage: adbis-live mfa-status <challenge-id>");
    }
    const token = await resolveToken(flags, base);
    const result = await getTwoFactorChallengeStatus(challengeId, {
      baseUrl: base,
      authToken: token,
    });
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (args.command === "mfa-verify") {
    const challengeId = String(flags["challenge-id"] || args.positional[0] || "");
    const otpCode = String(flags.otp || "");
    if (!challengeId || !otpCode) {
      throw new Error("Usage: adbis-live mfa-verify --challenge-id <id> --otp <code>");
    }
    const result = await verifyTwoFactorChallenge({
      baseUrl: base,
      challengeId,
      otpCode,
      cookieHash: flags["cookie-hash"] ? String(flags["cookie-hash"]) : undefined,
      deviceFingerprint: flags["device-fingerprint"] ? String(flags["device-fingerprint"]) : undefined,
      browserDna: flags["browser-dna"] ? String(flags["browser-dna"]) : undefined,
    });
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  help();
}

main().catch((error) => {
  console.error(error.message || String(error));
  process.exitCode = 1;
});
