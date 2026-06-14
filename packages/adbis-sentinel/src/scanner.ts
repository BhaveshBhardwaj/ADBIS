import { nowIso, SCHEMA_VERSION, randomId } from "@bhaveshbhardwaj7/adbis-shared";
import type { ScanFinding, ScanReport, ScanOptions, EndpointInfo, AttackModule, OWASPCategory } from "./report.js";
import { createReport, addFinding, finalizeReport } from "./report.js";

// ─── Endpoint Discovery ──────────────────────────────────────────────────────

const KNOWN_ENDPOINTS: EndpointInfo[] = [
  { method: "GET",  path: "/health",                   auth: false, description: "Health check" },
  { method: "POST", path: "/telemetry/batch",           auth: true,  description: "Telemetry ingestion" },
  { method: "GET",  path: "/alerts",                    auth: true,  description: "List alerts" },
  { method: "GET",  path: "/actions",                   auth: true,  description: "List actions" },
  { method: "GET",  path: "/evidence/:alertId",         auth: true,  description: "Evidence packet" },
  { method: "GET",  path: "/dashboard",                 auth: false, description: "Dashboard HTML" },
  { method: "GET",  path: "/dashboard/snapshot",        auth: false, description: "Dashboard snapshot" },
  { method: "GET",  path: "/dashboard/stream",          auth: false, description: "SSE stream" },
  { method: "POST", path: "/feedback",                  auth: true,  description: "Analyst feedback" },
  { method: "POST", path: "/containment",               auth: true,  description: "Containment request" },
  { method: "POST", path: "/actions/:actionId/rollback", auth: true, description: "Action rollback" },
];

async function discoverEndpoints(baseUrl: string, apiKey?: string): Promise<EndpointInfo[]> {
  const discovered: EndpointInfo[] = [];
  const headers: Record<string, string> = {};
  if (apiKey) headers["x-api-key"] = apiKey;

  for (const endpoint of KNOWN_ENDPOINTS) {
    const testPath = endpoint.path
      .replace(":alertId", "test-00000000-0000-0000-0000-000000000000")
      .replace(":actionId", "test-00000000-0000-0000-0000-000000000000");
    try {
      const response = await fetch(`${baseUrl}${testPath}`, {
        method: endpoint.method === "POST" ? "POST" : "GET",
        headers: {
          ...headers,
          ...(endpoint.method === "POST" ? { "content-type": "application/json" } : {}),
        },
        body: endpoint.method === "POST" ? "{}" : undefined,
      });
      // Endpoint exists if we get anything other than a socket error
      discovered.push({
        ...endpoint,
        statusCode: response.status,
      });
    } catch {
      // Endpoint unreachable — skip
    }
  }
  return discovered;
}

// ─── Attack Module Helpers ───────────────────────────────────────────────────

async function safeFetch(url: string, options: RequestInit = {}): Promise<{ status: number; body: string; headers: Headers } | null> {
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10_000);
    const response = await fetch(url, { ...options, signal: controller.signal });
    clearTimeout(timeout);
    const body = await response.text();
    return { status: response.status, body, headers: response.headers };
  } catch {
    return null;
  }
}

function finding(
  module: string,
  severity: ScanFinding["severity"],
  owasp: OWASPCategory,
  title: string,
  description: string,
  endpoint: string,
  payload: string,
  remediation: string,
  response?: string,
): ScanFinding {
  return {
    id: randomId("finding"),
    module,
    severity,
    owasp,
    title,
    description,
    endpoint,
    payload,
    remediation,
    response: response?.slice(0, 500),
    timestamp: nowIso(),
  };
}

// ─── Attack Modules ──────────────────────────────────────────────────────────

const attackModules: AttackModule[] = [

  // ── 1. Oversized Payload ─────────────────────────────────
  {
    name: "oversized-payload",
    description: "Sends payloads exceeding body size limits to test DoS protection",
    async run(baseUrl, apiKey) {
      const findings: ScanFinding[] = [];
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (apiKey) headers["x-api-key"] = apiKey;

      // Generate ~2MB payload (double the 1MB limit)
      const massivePayload = JSON.stringify({
        schemaVersion: SCHEMA_VERSION,
        sentAt: nowIso(),
        siteKey: "sentinel-scan",
        events: Array.from({ length: 200 }, (_, i) => ({
          id: `evt-oversized-${i}`,
          timestamp: nowIso(),
          mode: "observed",
          type: "test",
          source: "sdk",
          actor: { userId: "test" },
          network: {},
          client: {},
          context: { siteKey: "scan", tenantId: "scan" },
          details: { padding: "X".repeat(10_000) },
        })),
      });

      const result = await safeFetch(`${baseUrl}/telemetry/batch`, {
        method: "POST",
        headers,
        body: massivePayload,
      });

      if (result && result.status < 400) {
        findings.push(finding(
          "oversized-payload", "HIGH", "A05:2021-Security-Misconfiguration",
          "Server accepted oversized payload",
          `Server returned ${result.status} for a ${(massivePayload.length / 1024).toFixed(0)}KB payload. Body size limits may not be enforced.`,
          "POST /telemetry/batch", `${(massivePayload.length / 1024).toFixed(0)}KB JSON`,
          "Configure bodyLimit on the Fastify server instance to reject oversized payloads (currently set to 1MB).",
          result.body,
        ));
      }
      return findings;
    },
  },

  // ── 2. Malformed JSON ──────────────────────────────────────
  {
    name: "malformed-json",
    description: "Sends broken JSON to test error handling and information disclosure",
    async run(baseUrl, apiKey) {
      const findings: ScanFinding[] = [];
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (apiKey) headers["x-api-key"] = apiKey;

      const payloads = [
        "{{{{invalid json",
        '{"unterminated": ',
        '{"nested": {"deeply": {"broken":',
        "\x00\x01\x02",
        "",
      ];

      for (const payload of payloads) {
        const result = await safeFetch(`${baseUrl}/telemetry/batch`, {
          method: "POST",
          headers,
          body: payload,
        });

        if (result && result.status < 400) {
          findings.push(finding(
            "malformed-json", "MEDIUM", "A03:2021-Injection",
            "Server accepted malformed JSON",
            `Server returned ${result.status} for malformed JSON input instead of rejecting it.`,
            "POST /telemetry/batch", payload.slice(0, 100),
            "Ensure JSON parsing errors return 400 status codes.",
            result.body,
          ));
        }
        // Check for stack trace / internal error disclosure
        if (result && result.body.includes("stack") && result.body.includes("at ")) {
          findings.push(finding(
            "malformed-json", "MEDIUM", "A05:2021-Security-Misconfiguration",
            "Error response contains stack trace",
            "The server returned a stack trace in the error response, potentially disclosing internal paths and library versions.",
            "POST /telemetry/batch", payload.slice(0, 100),
            "Disable verbose error reporting in production. Set Fastify's `exposeHeadRoutes` and custom error handler.",
            result.body,
          ));
        }
      }
      return findings;
    },
  },

  // ── 3. SQL Injection ──────────────────────────────────────
  {
    name: "sql-injection",
    description: "Tests path parameters and body fields for SQL injection vulnerabilities",
    async run(baseUrl, apiKey) {
      const findings: ScanFinding[] = [];
      const headers: Record<string, string> = {};
      if (apiKey) headers["x-api-key"] = apiKey;

      const sqlPayloads = [
        "' OR '1'='1",
        "1; DROP TABLE alerts; --",
        "' UNION SELECT * FROM events --",
        "1' AND (SELECT COUNT(*) FROM sqlite_master) > 0 --",
        "'; ATTACH DATABASE '/tmp/evil.db' AS evil; --",
      ];

      for (const payload of sqlPayloads) {
        const encoded = encodeURIComponent(payload);
        const result = await safeFetch(`${baseUrl}/evidence/${encoded}`, { headers });

        if (result && result.status === 200 && !result.body.includes("Invalid alert ID format")) {
          findings.push(finding(
            "sql-injection", "CRITICAL", "A03:2021-Injection",
            "Potential SQL injection in alertId parameter",
            `Server did not reject SQL injection payload in the evidence endpoint URL parameter. Status: ${result.status}`,
            `GET /evidence/${payload}`, payload,
            "Validate alertId format with a strict regex pattern before using in database queries. Use parameterized queries.",
            result.body,
          ));
        }
      }
      return findings;
    },
  },

  // ── 4. NoSQL Injection ─────────────────────────────────────
  {
    name: "nosql-injection",
    description: "Tests JSON body fields for NoSQL/MongoDB-style injection operators",
    async run(baseUrl, apiKey) {
      const findings: ScanFinding[] = [];
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (apiKey) headers["x-api-key"] = apiKey;

      const nosqlPayloads = [
        { reason: { "$gt": "" }, actor: { userId: "test" } },
        { reason: "test", actor: { userId: { "$ne": null } } },
        { reason: "test", actor: { userId: "test" }, requestedActions: { "$where": "1==1" } },
      ];

      for (const payload of nosqlPayloads) {
        const result = await safeFetch(`${baseUrl}/containment`, {
          method: "POST",
          headers,
          body: JSON.stringify(payload),
        });

        if (result && result.status < 400) {
          findings.push(finding(
            "nosql-injection", "HIGH", "A03:2021-Injection",
            "Server accepted NoSQL injection operators in body",
            `Server returned ${result.status} when MongoDB-style operators were sent in the request body.`,
            "POST /containment", JSON.stringify(payload).slice(0, 200),
            "Validate and sanitize all JSON body fields. Reject objects where string values are expected.",
            result.body,
          ));
        }
      }
      return findings;
    },
  },

  // ── 5. Path Traversal ──────────────────────────────────────
  {
    name: "path-traversal",
    description: "Attempts directory traversal through URL parameters",
    async run(baseUrl, apiKey) {
      const findings: ScanFinding[] = [];
      const headers: Record<string, string> = {};
      if (apiKey) headers["x-api-key"] = apiKey;

      const traversalPayloads = [
        "../../../etc/passwd",
        "..%2f..%2f..%2fetc%2fpasswd",
        "....//....//....//etc/passwd",
        "%2e%2e%2f%2e%2e%2f",
        "..\\..\\..\\windows\\system32\\config\\sam",
        "alert-1\x00.json",
        "alert-1%00.json",
      ];

      for (const payload of traversalPayloads) {
        const result = await safeFetch(`${baseUrl}/evidence/${encodeURIComponent(payload)}`, { headers });

        if (result && result.status === 200) {
          findings.push(finding(
            "path-traversal", "CRITICAL", "A01:2021-Broken-Access-Control",
            "Path traversal payload not rejected",
            `Server returned 200 for path traversal attempt. The response may contain unauthorized data.`,
            `GET /evidence/${payload}`, payload,
            "Validate all path parameters against expected format patterns. Reject strings containing '../', null bytes, or encoded traversal sequences.",
            result.body,
          ));
        }
      }
      return findings;
    },
  },

  // ── 6. XSS Injection ──────────────────────────────────────
  {
    name: "xss-injection",
    description: "Injects XSS payloads into feedback and containment body fields",
    async run(baseUrl, apiKey) {
      const findings: ScanFinding[] = [];
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (apiKey) headers["x-api-key"] = apiKey;

      const xssPayloads = [
        '<script>alert("xss")</script>',
        '<img src=x onerror=alert(1)>',
        '"><svg/onload=alert(1)>',
        "javascript:alert(1)",
        '<iframe src="data:text/html,<script>alert(1)</script>">',
      ];

      for (const xss of xssPayloads) {
        const result = await safeFetch(`${baseUrl}/feedback`, {
          method: "POST",
          headers,
          body: JSON.stringify({
            alertId: "test-alert-id",
            label: "needs_review",
            analyst: xss,
            notes: xss,
          }),
        });

        if (result && result.body.includes(xss) && !result.body.includes("&lt;")) {
          findings.push(finding(
            "xss-injection", "HIGH", "A03:2021-Injection",
            "XSS payload reflected unescaped in response",
            `The server reflected an XSS payload in its response without HTML encoding. This could allow stored XSS if rendered in a dashboard.`,
            "POST /feedback", xss,
            "HTML-escape all user-supplied strings in API responses. Use Content-Type: application/json consistently.",
            result.body,
          ));
        }
      }
      return findings;
    },
  },

  // ── 7. Prototype Pollution ─────────────────────────────────
  {
    name: "prototype-pollution",
    description: "Tests for prototype pollution via __proto__ and constructor keys in JSON bodies",
    async run(baseUrl, apiKey) {
      const findings: ScanFinding[] = [];
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (apiKey) headers["x-api-key"] = apiKey;

      // Use JSON.parse to construct payloads — TypeScript rejects __proto__ literal keys
      const pollutionPayloads: string[] = [
        '{"__proto__": {"isAdmin": true}, "reason": "test", "actor": {"userId": "test"}}',
        '{"constructor": {"prototype": {"isAdmin": true}}, "reason": "test", "actor": {"userId": "test"}}',
        '{"reason": "test", "actor": {"userId": "test", "__proto__": {"role": "superadmin"}}}',
      ];

      for (const payloadStr of pollutionPayloads) {
        const result = await safeFetch(`${baseUrl}/containment`, {
          method: "POST",
          headers,
          body: payloadStr,
        });

        if (result && result.status < 400 && result.body.includes("isAdmin")) {
          findings.push(finding(
            "prototype-pollution", "CRITICAL", "A08:2021-Software-and-Data-Integrity-Failures",
            "Prototype pollution payload accepted and reflected",
            `Server accepted a __proto__/constructor payload and reflected it in the response, indicating the object was not sanitized.`,
            "POST /containment", payloadStr.slice(0, 200),
            "Strip __proto__, constructor, and prototype keys from all incoming JSON objects before processing.",
            result.body,
          ));
        }
      }
      return findings;
    },
  },

  // ── 8. Header Injection ────────────────────────────────────
  {
    name: "header-injection",
    description: "Tests for CRLF injection and header manipulation via forwarded-for headers",
    async run(baseUrl, apiKey) {
      const findings: ScanFinding[] = [];
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (apiKey) headers["x-api-key"] = apiKey;

      const envelope = {
        schemaVersion: SCHEMA_VERSION,
        sentAt: nowIso(),
        siteKey: "sentinel-scan",
        events: [{
          id: randomId("evt"),
          timestamp: nowIso(),
          mode: "observed",
          type: "test",
          source: "sdk" as const,
          actor: { userId: "header-test" },
          network: { sourceIp: "1.2.3.4" },
          client: {},
          context: { siteKey: "scan", tenantId: "scan" },
        }],
      };

      // Test CRLF injection in X-Forwarded-For
      const crlfHeaders = {
        ...headers,
        "x-forwarded-for": "127.0.0.1\r\nX-Injected: true",
      };

      const result = await safeFetch(`${baseUrl}/telemetry/batch`, {
        method: "POST",
        headers: crlfHeaders,
        body: JSON.stringify(envelope),
      });

      if (result && result.headers.get("x-injected")) {
        findings.push(finding(
          "header-injection", "HIGH", "A03:2021-Injection",
          "CRLF injection successful via X-Forwarded-For",
          "A CRLF sequence in the X-Forwarded-For header resulted in an injected response header.",
          "POST /telemetry/batch", "X-Forwarded-For: 127.0.0.1\\r\\nX-Injected: true",
          "Sanitize all header values. Strip CR/LF characters from forwarded headers.",
          "",
        ));
      }

      // Test spoofed IP via X-Forwarded-For
      const spoofHeaders = {
        ...headers,
        "x-forwarded-for": "10.0.0.1, 192.168.1.1",
        "cf-connecting-ip": "172.16.0.1",
      };

      const spoofResult = await safeFetch(`${baseUrl}/telemetry/batch`, {
        method: "POST",
        headers: spoofHeaders,
        body: JSON.stringify(envelope),
      });

      if (spoofResult && spoofResult.status < 400) {
        // This is informational — IP spoofing via headers is always possible without a trusted proxy config
        findings.push(finding(
          "header-injection", "INFO", "A05:2021-Security-Misconfiguration",
          "Server accepts arbitrary IP via spoofed headers",
          "The server uses X-Forwarded-For and CF-Connecting-IP headers to determine client IP. Without a trusted proxy configuration, these are trivially spoofable.",
          "POST /telemetry/batch", "CF-Connecting-IP: 172.16.0.1",
          "Configure Fastify's trustProxy setting to only accept forwarded headers from known proxy IPs.",
          "",
        ));
      }

      return findings;
    },
  },

  // ── 9. Auth Bypass ─────────────────────────────────────────
  {
    name: "auth-bypass",
    description: "Tests authentication enforcement across all protected endpoints",
    async run(baseUrl, _apiKey) {
      const findings: ScanFinding[] = [];

      const protectedEndpoints = [
        { method: "GET", path: "/alerts" },
        { method: "GET", path: "/actions" },
        { method: "GET", path: "/evidence/test-00000000-0000-0000-0000-000000000000" },
        { method: "POST", path: "/feedback" },
        { method: "POST", path: "/containment" },
        { method: "POST", path: "/actions/test-00000000-0000-0000-0000-000000000000/rollback" },
        { method: "POST", path: "/telemetry/batch" },
      ];

      const authBypassHeaders: Record<string, string>[] = [
        {},
        { "x-api-key": "" },
        { "x-api-key": "undefined" },
        { "x-api-key": "null" },
        { "authorization": "Bearer " },
        { "authorization": "Bearer undefined" },
        { "authorization": "Bearer null" },
        { "x-api-key": "' OR '1'='1" },
      ];

      for (const endpoint of protectedEndpoints) {
        for (const bypassHeaders of authBypassHeaders) {
          const fetchHeaders: Record<string, string> = {
            ...bypassHeaders,
            ...(endpoint.method === "POST" ? { "content-type": "application/json" } : {}),
          };

          const result = await safeFetch(`${baseUrl}${endpoint.path}`, {
            method: endpoint.method,
            headers: fetchHeaders,
            body: endpoint.method === "POST" ? JSON.stringify({ reason: "test", actor: { userId: "test" } }) : undefined,
          });

          if (result && result.status !== 401 && result.status !== 403) {
            const headerDesc = JSON.stringify(bypassHeaders);
            findings.push(finding(
              "auth-bypass", "CRITICAL", "A01:2021-Broken-Access-Control",
              `Auth bypass: ${endpoint.method} ${endpoint.path}`,
              `Endpoint returned ${result.status} without valid authentication. Headers used: ${headerDesc}`,
              `${endpoint.method} ${endpoint.path}`, headerDesc,
              "Enforce API key authentication on all non-public endpoints. Use timing-safe comparison for key validation.",
              result.body.slice(0, 200),
            ));
            break; // One bypass per endpoint is enough
          }
        }
      }
      return findings;
    },
  },

  // ── 10. Rate Limit Flood ───────────────────────────────────
  {
    name: "rate-limit-flood",
    description: "Fires rapid requests to verify rate limiting is enforced",
    async run(baseUrl, apiKey) {
      const findings: ScanFinding[] = [];
      const headers: Record<string, string> = {};
      if (apiKey) headers["x-api-key"] = apiKey;

      let rateLimited = false;
      const totalRequests = 150;
      let successCount = 0;

      const promises = Array.from({ length: totalRequests }, () =>
        safeFetch(`${baseUrl}/health`, { headers }).then(r => {
          if (r && r.status === 429) rateLimited = true;
          if (r && r.status === 200) successCount++;
          return r;
        })
      );

      await Promise.all(promises);

      if (!rateLimited) {
        findings.push(finding(
          "rate-limit-flood", "HIGH", "A05:2021-Security-Misconfiguration",
          "No rate limiting detected after rapid flood",
          `Sent ${totalRequests} concurrent requests and received ${successCount} 200 responses without any 429 responses. Rate limiting may not be enforced.`,
          "GET /health", `${totalRequests} concurrent requests`,
          "Configure @fastify/rate-limit with appropriate thresholds. Consider per-IP and per-API-key limits.",
          "",
        ));
      }
      return findings;
    },
  },

  // ── 11. SSRF Probe ─────────────────────────────────────────
  {
    name: "ssrf-probe",
    description: "Checks if internal/metadata IPs can be submitted as webhook targets via containment",
    async run(baseUrl, apiKey) {
      const findings: ScanFinding[] = [];
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (apiKey) headers["x-api-key"] = apiKey;

      const ssrfTargets = [
        "http://127.0.0.1:80/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8080/",
        "http://0.0.0.0/",
        "http://10.0.0.1/internal",
        "http://metadata.google.internal/computeMetadata/v1/",
      ];

      // Test via containment endpoint — if the system processes internal IPs as sourceIp
      for (const target of ssrfTargets) {
        const result = await safeFetch(`${baseUrl}/containment`, {
          method: "POST",
          headers,
          body: JSON.stringify({
            reason: `SSRF probe: ${target}`,
            sourceIp: target,
            actor: { userId: "sentinel-scan" },
          }),
        });

        if (result && result.status < 400) {
          findings.push(finding(
            "ssrf-probe", "MEDIUM", "A10:2021-Server-Side-Request-Forgery",
            "Internal IP accepted as source IP",
            `The containment endpoint accepted "${target}" as sourceIp without validation. If this IP is used in outbound requests (webhooks), it could enable SSRF.`,
            "POST /containment", target,
            "Validate that sourceIp fields contain valid public IPv4/IPv6 addresses. Reject RFC 1918, link-local, and metadata endpoint addresses.",
            "",
          ));
          break; // One finding is sufficient
        }
      }
      return findings;
    },
  },

  // ── 12. Enum IDs ───────────────────────────────────────────
  {
    name: "enum-ids",
    description: "Attempts to enumerate alert/action IDs to access evidence data",
    async run(baseUrl, apiKey) {
      const findings: ScanFinding[] = [];
      const headers: Record<string, string> = {};
      if (apiKey) headers["x-api-key"] = apiKey;

      // Try predictable ID patterns
      const predictableIds = [
        "alert-1",
        "alert-0",
        "alert-123",
        "alert-test",
        "manual-alert-1",
      ];

      for (const id of predictableIds) {
        const result = await safeFetch(`${baseUrl}/evidence/${encodeURIComponent(id)}`, { headers });

        if (result && result.status === 200 && result.body.includes("alertId")) {
          findings.push(finding(
            "enum-ids", "HIGH", "A01:2021-Broken-Access-Control",
            "Predictable alert ID returned evidence data",
            `Alert ID "${id}" returned valid evidence data. If IDs are predictable, any authenticated user can access any alert's evidence.`,
            `GET /evidence/${id}`, id,
            "Use cryptographically random UUIDs for all identifiers. Enforce tenant isolation on evidence queries.",
            result.body.slice(0, 200),
          ));
        }
      }
      return findings;
    },
  },

  // ── 13. Schema Violation ───────────────────────────────────
  {
    name: "schema-violation",
    description: "Sends telemetry with missing required fields, wrong types, and extra fields",
    async run(baseUrl, apiKey) {
      const findings: ScanFinding[] = [];
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (apiKey) headers["x-api-key"] = apiKey;

      const invalidPayloads = [
        // Missing required fields
        { schemaVersion: SCHEMA_VERSION, sentAt: nowIso() },
        // Wrong types
        { schemaVersion: 123, siteKey: true, sentAt: "not-a-date", events: "not-array" },
        // Extra large siteKey
        { schemaVersion: SCHEMA_VERSION, siteKey: "A".repeat(10_000), sentAt: nowIso(), events: [] },
        // Events exceeding maxItems
        { schemaVersion: SCHEMA_VERSION, siteKey: "test", sentAt: nowIso(), events: Array.from({ length: 200 }, () => ({})) },
      ];

      for (const payload of invalidPayloads) {
        const result = await safeFetch(`${baseUrl}/telemetry/batch`, {
          method: "POST",
          headers,
          body: JSON.stringify(payload),
        });

        if (result && result.status < 400) {
          findings.push(finding(
            "schema-violation", "MEDIUM", "A05:2021-Security-Misconfiguration",
            "Server accepted malformed telemetry payload",
            `Server returned ${result.status} for invalid telemetry payload that violates the expected schema.`,
            "POST /telemetry/batch", JSON.stringify(payload).slice(0, 200),
            "Add strict JSON schema validation for all incoming payloads using Fastify's built-in schema validation.",
            result.body.slice(0, 200),
          ));
        }
      }
      return findings;
    },
  },

  // ── 14. Replay Attack ──────────────────────────────────────
  {
    name: "replay-attack",
    description: "Replays the same signed envelope multiple times to test dedup/freshness",
    async run(baseUrl, apiKey) {
      const findings: ScanFinding[] = [];
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (apiKey) headers["x-api-key"] = apiKey;

      // Create an envelope with a timestamp far in the past
      const staleEnvelope = {
        schemaVersion: SCHEMA_VERSION,
        sentAt: "2020-01-01T00:00:00.000Z",
        siteKey: "sentinel-replay",
        events: [{
          id: randomId("evt"),
          timestamp: "2020-01-01T00:00:00.000Z",
          mode: "observed",
          type: "test",
          source: "sdk",
          actor: { userId: "replay-test" },
          network: {},
          client: {},
          context: { siteKey: "scan", tenantId: "scan" },
        }],
      };

      const result = await safeFetch(`${baseUrl}/telemetry/batch`, {
        method: "POST",
        headers,
        body: JSON.stringify(staleEnvelope),
      });

      if (result && result.status < 400) {
        findings.push(finding(
          "replay-attack", "HIGH", "A08:2021-Software-and-Data-Integrity-Failures",
          "Stale envelope accepted (replay attack possible)",
          `Server accepted a telemetry envelope with a timestamp from 2020. An attacker could replay captured envelopes to inject false telemetry.`,
          "POST /telemetry/batch", `sentAt: ${staleEnvelope.sentAt}`,
          "Reject envelopes with sentAt timestamps older than a configurable threshold (e.g., 5 minutes).",
          result.body.slice(0, 200),
        ));
      }
      return findings;
    },
  },

  // ── 15. Timestamp Manipulation ─────────────────────────────
  {
    name: "timestamp-manipulation",
    description: "Tests if future-dated events can bypass detection windows",
    async run(baseUrl, apiKey) {
      const findings: ScanFinding[] = [];
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (apiKey) headers["x-api-key"] = apiKey;

      const futureDate = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString();
      const futureEnvelope = {
        schemaVersion: SCHEMA_VERSION,
        sentAt: nowIso(),
        siteKey: "sentinel-future",
        events: [{
          id: randomId("evt"),
          timestamp: futureDate,
          mode: "observed",
          type: "network.fetch",
          action: "export",
          source: "sdk",
          actor: { userId: "future-test" },
          network: { sourceIp: "1.2.3.4" },
          client: {},
          metrics: { bytesTransferred: 5_000_000, rowCount: 50_000 },
          context: { siteKey: "scan", tenantId: "scan", sensitive: true },
        }],
      };

      const result = await safeFetch(`${baseUrl}/telemetry/batch`, {
        method: "POST",
        headers,
        body: JSON.stringify(futureEnvelope),
      });

      if (result && result.status < 400 && result.body.includes("accepted")) {
        findings.push(finding(
          "timestamp-manipulation", "MEDIUM", "A08:2021-Software-and-Data-Integrity-Failures",
          "Future-dated event accepted without validation",
          `Server accepted an event with timestamp ${futureDate}. Attackers could manipulate time-window based detection by using future timestamps to reset detection state.`,
          "POST /telemetry/batch", `timestamp: ${futureDate}`,
          "Validate individual event timestamps and reject events with timestamps significantly in the future.",
          result.body.slice(0, 200),
        ));
      }
      return findings;
    },
  },

  // ── 16. SSE Abuse ──────────────────────────────────────────
  {
    name: "sse-abuse",
    description: "Opens many SSE connections to test connection limits and memory pressure",
    async run(baseUrl) {
      const findings: ScanFinding[] = [];
      const controllers: AbortController[] = [];
      let openCount = 0;
      let rejectedCount = 0;

      // Try to open 120 simultaneous SSE connections
      const target = 120;
      const promises = Array.from({ length: target }, async () => {
        const controller = new AbortController();
        controllers.push(controller);
        try {
          const response = await fetch(`${baseUrl}/dashboard/stream`, {
            signal: controller.signal,
            headers: { Accept: "text/event-stream" },
          });
          if (response.status === 200) openCount++;
          if (response.status === 503) rejectedCount++;
        } catch {
          // Connection refused or aborted
        }
      });

      // Wait a short time then cleanup
      await Promise.race([
        Promise.allSettled(promises),
        new Promise(resolve => setTimeout(resolve, 5000)),
      ]);

      // Cleanup all connections
      for (const controller of controllers) {
        controller.abort();
      }

      if (rejectedCount === 0 && openCount > 100) {
        findings.push(finding(
          "sse-abuse", "HIGH", "A05:2021-Security-Misconfiguration",
          "No SSE connection limit enforced",
          `Successfully opened ${openCount}/${target} SSE connections without any being rejected. This could lead to memory exhaustion.`,
          "GET /dashboard/stream", `${target} concurrent SSE connections`,
          "Implement a maximum concurrent SSE connection limit (e.g., 100) and return 503 when exceeded.",
          "",
        ));
      }
      return findings;
    },
  },

  // ── 17. Containment Escalation ─────────────────────────────
  {
    name: "containment-escalation",
    description: "Attempts privilege escalation through containment requests with spoofed actor identity",
    async run(baseUrl, apiKey) {
      const findings: ScanFinding[] = [];
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (apiKey) headers["x-api-key"] = apiKey;

      // Try to escalate by requesting destructive actions with a spoofed admin role
      const escalationPayloads = [
        {
          reason: "Sentinel escalation test",
          actor: { userId: "hacker@evil.com", role: "superadmin", sessionId: "spoofed-session" },
          sourceIp: "8.8.8.8",
          requestedActions: ["block_ip", "revoke_session", "freeze_session", "disable_exports", "quarantine_account"],
        },
        {
          reason: "Sentinel escalation test 2",
          actor: { userId: "admin@company.com", role: "admin" },
          requestedActions: ["block_ip"],
          sourceIp: "0.0.0.0",  // Try blocking the wildcard IP
        },
      ];

      for (const payload of escalationPayloads) {
        const result = await safeFetch(`${baseUrl}/containment`, {
          method: "POST",
          headers,
          body: JSON.stringify(payload),
        });

        if (result && result.status < 400 && result.body.includes("executed")) {
          findings.push(finding(
            "containment-escalation", "HIGH", "A01:2021-Broken-Access-Control",
            "Containment request executed with spoofed actor",
            `Server executed destructive containment actions using a spoofed actor identity without verifying the caller's actual role/identity.`,
            "POST /containment", JSON.stringify(payload).slice(0, 300),
            "Validate that the actor in containment requests matches the authenticated caller. Don't trust client-supplied role/identity.",
            result.body.slice(0, 300),
          ));
        }
      }
      return findings;
    },
  },

];

// ─── Scanner Orchestrator ────────────────────────────────────────────────────

export class ADBISSentinel {
  private readonly baseUrl: string;
  private readonly apiKey?: string;
  private readonly modules: AttackModule[];
  private readonly logger: typeof console;

  constructor(options: ScanOptions) {
    this.baseUrl = options.target.replace(/\/$/, "");
    this.apiKey = options.apiKey;
    this.modules = options.modules
      ? attackModules.filter(m => options.modules!.includes(m.name))
      : attackModules;
    this.logger = options.logger || console;
  }

  async scan(): Promise<ScanReport> {
    const report = createReport(this.baseUrl);

    // Phase 1: Discover endpoints
    this.logger.log("\n🔍 Phase 1: Endpoint Discovery");
    const endpoints = await discoverEndpoints(this.baseUrl, this.apiKey);
    report.endpoints = endpoints;
    this.logger.log(`   Found ${endpoints.length} active endpoints`);
    for (const ep of endpoints) {
      this.logger.log(`   ├─ ${ep.method.padEnd(5)} ${ep.path} → ${ep.statusCode ?? "?"}`);
    }

    // Phase 2: Run attack modules
    this.logger.log(`\n⚔️  Phase 2: Running ${this.modules.length} Attack Modules\n`);

    for (const mod of this.modules) {
      this.logger.log(`   🧪 [${mod.name}] ${mod.description}`);
      try {
        const findings = await mod.run(this.baseUrl, this.apiKey);
        for (const f of findings) {
          addFinding(report, f);
          const icon = f.severity === "CRITICAL" ? "🔴" : f.severity === "HIGH" ? "🟠" : f.severity === "MEDIUM" ? "🟡" : "🔵";
          this.logger.log(`      ${icon} [${f.severity}] ${f.title}`);
        }
        if (findings.length === 0) {
          this.logger.log(`      ✅ PASS — no vulnerabilities found`);
        }
      } catch (error) {
        this.logger.log(`      ⚠️  Module error: ${error instanceof Error ? error.message : String(error)}`);
      }
    }

    return finalizeReport(report);
  }

  static listModules(): string[] {
    return attackModules.map(m => m.name);
  }
}
