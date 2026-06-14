#!/usr/bin/env node

const args = process.argv.slice(2);
const command = args[0] || "help";
const baseUrl = process.env.ADBIS_BASE_URL || "http://localhost:8000";

function getFlag(name: string): string | undefined {
  const token = args.find((item) => item.startsWith(`--${name}=`));
  if (token) {
    return token.slice(name.length + 3);
  }
  const index = args.indexOf(`--${name}`);
  if (index >= 0 && args[index + 1]) {
    return args[index + 1];
  }
  return undefined;
}

/** Build common headers including api-key authentication if provided. */
function buildHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const apiKey = getFlag("api-key") || process.env.ADBIS_API_KEY;
  const headers: Record<string, string> = { ...extra };
  if (apiKey) {
    headers["x-api-key"] = apiKey;
  }
  return headers;
}

async function main() {
  if (command === "help") {
    console.log(`adbis-live commands:
  adbis-live health
  adbis-live alerts
  adbis-live actions
  adbis-live evidence --alert-id <id>
  adbis-live contain --reason "<text>" --user-id <user> [--source-ip 1.2.3.4]
  adbis-live rollback --action-id <id>

Options:
  --api-key <key>     API key for authenticated endpoints (or set ADBIS_API_KEY env var)`);
    return;
  }

  if (command === "health") {
    console.log(await (await fetch(`${baseUrl}/health`, { headers: buildHeaders() })).text());
    return;
  }

  if (command === "alerts") {
    console.log(await (await fetch(`${baseUrl}/alerts`, { headers: buildHeaders() })).text());
    return;
  }

  if (command === "actions") {
    console.log(await (await fetch(`${baseUrl}/actions`, { headers: buildHeaders() })).text());
    return;
  }

  if (command === "evidence") {
    const alertId = getFlag("alert-id");
    if (!alertId) {
      throw new Error("Missing --alert-id");
    }
    console.log(await (await fetch(`${baseUrl}/evidence/${encodeURIComponent(alertId)}`, { headers: buildHeaders() })).text());
    return;
  }

  if (command === "contain") {
    const reason = getFlag("reason");
    const userId = getFlag("user-id");
    if (!reason || !userId) {
      throw new Error("Missing --reason or --user-id");
    }
    const response = await fetch(`${baseUrl}/containment`, {
      method: "POST",
      headers: buildHeaders({
        "content-type": "application/json",
      }),
      body: JSON.stringify({
        reason,
        sourceIp: getFlag("source-ip"),
        actor: {
          userId,
          sessionId: getFlag("session-id"),
          role: getFlag("role"),
          email: getFlag("email"),
        },
      }),
    });
    console.log(await response.text());
    return;
  }

  if (command === "rollback") {
    const actionId = getFlag("action-id");
    if (!actionId) {
      throw new Error("Missing --action-id");
    }
    const response = await fetch(`${baseUrl}/actions/${encodeURIComponent(actionId)}/rollback`, {
      method: "POST",
      headers: buildHeaders(),
    });
    console.log(await response.text());
    return;
  }

  throw new Error(`Unknown command: ${command}`);
}

main().catch((error) => {
  console.error(error.message || String(error));
  process.exitCode = 1;
});
