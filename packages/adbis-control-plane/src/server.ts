import Fastify, { type FastifyRequest } from "fastify";
import cors from "@fastify/cors";
import { timingSafeEqual } from "node:crypto";
import { createDashboardDocument } from "@bhaveshbhardwaj7/adbis-dashboard";
import { nowIso, randomId, SCHEMA_VERSION, isValidId, stripPoisonedKeys, type AnalystFeedback, type ContainmentRequest, type TelemetryEnvelope } from "@bhaveshbhardwaj7/adbis-shared";
import { ADBISRuntime, resolveTrustedIp, type RuntimeOptions } from "./runtime.js";
import rateLimit from "@fastify/rate-limit";

/** Maximum number of concurrent SSE connections to prevent resource exhaustion. */
const MAX_SSE_CONNECTIONS = 100;
let activeSseConnections = 0;

/**
 * Timing-safe comparison for API keys. Returns false if either value is empty.
 */
function safeCompare(a: string, b: string): boolean {
  if (!a || !b) return false;
  try {
    const bufA = Buffer.from(a, "utf8");
    const bufB = Buffer.from(b, "utf8");
    if (bufA.length !== bufB.length) return false;
    return timingSafeEqual(bufA, bufB);
  } catch {
    return false;
  }
}

/** The secret from X-API-Key, a bearer token, or the password of HTTP basic authentication. */
function readSecret(request: FastifyRequest): string | undefined {
  const key = request.headers["x-api-key"];
  if (typeof key === "string") return key;
  const [scheme, value] = (request.headers.authorization ?? "").split(" ", 2);
  if (!value) return undefined;
  if (scheme.toLowerCase() === "bearer") return value;
  if (scheme.toLowerCase() === "basic") {
    const credentials = Buffer.from(value, "base64").toString("utf8");
    return credentials.slice(credentials.indexOf(":") + 1);
  }
  return undefined;
}

export async function createServer(options: RuntimeOptions = {}) {
  const app = Fastify({
    logger: {
      level: process.env.LOG_LEVEL || 'info'
    },
    trustProxy: options.trustProxy ?? false, // Also decides whose address the rate limit counts

    bodyLimit: 1048576, // 1MB limit to prevent memory exhaustion attacks
  });
  const runtime = new ADBISRuntime({ ...options, logger: app.log });

  await app.register(cors, {
    origin: options.apiSecret ? false : true, // Restrict to configured origins if secured
  });
  
  await app.register(rateLimit, {
    max: 1000,
    timeWindow: '1 minute'
  });

  // Security headers applied to all responses
  app.addHook('onSend', async (_request, reply) => {
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Frame-Options', 'DENY');
    reply.header('X-XSS-Protection', '1; mode=block');
    reply.header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    reply.header('Referrer-Policy', 'strict-origin-when-cross-origin');
    reply.header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  });

  const isAuthorized = (request: FastifyRequest) => {
    const secret = readSecret(request);
    return !options.apiSecret || (secret !== undefined && safeCompare(secret, options.apiSecret));
  };

  app.addHook('onRequest', async (request, reply) => {
    const url = request.routeOptions.url || request.url;
    // Browsers can't keep the secret, so telemetry can be signed instead. Its route checks that.
    if (url === '/health' || url === '/telemetry/batch' || isAuthorized(request)) {
      return;
    }
    if (url.startsWith('/dashboard')) {
      // Makes the browser ask for the secret, and send it for the snapshot and the stream too.
      reply.header('WWW-Authenticate', 'Basic realm="ADBIS", charset="UTF-8"');
    }
    reply.code(401);
    return reply.send({ error: "Unauthorized" });
  });

  app.get("/health", async () => ({
    schemaVersion: SCHEMA_VERSION,
    timestamp: nowIso(),
    ...await runtime.getHealthSnapshot(),
  }));

  app.post("/telemetry/batch", {
    schema: {
      body: {
        type: "object",
        required: ["schemaVersion", "siteKey", "events", "sentAt"],
        properties: {
          schemaVersion: { type: "string" },
          siteKey: { type: "string", maxLength: 100 },
          signature: { type: "string", maxLength: 256 },
          sentAt: { type: "string", format: "date-time" },
          events: { type: "array", maxItems: 100 }
        },
        additionalProperties: false,
      }
    }
  }, async (request, reply) => {
    const body = stripPoisonedKeys(request.body) as TelemetryEnvelope;
    
    if (options.apiSecret && !isAuthorized(request) && !runtime.verifySignature(body, options.apiSecret)) {
      reply.code(401);
      return { error: "Invalid signature" };
    }

    // Reject stale/replayed envelopes
    if (!runtime.isEnvelopeFresh(body)) {
      reply.code(400);
      return { error: "Envelope timestamp is stale or invalid" };
    }

    const network = resolveTrustedIp(request, options.trustProxy);
    const snapshot = await runtime.processEnvelope(body, {
      sourceIp: network.sourceIp,
      forwardedFor: network.forwardedFor,
      userAgent: typeof request.headers["user-agent"] === "string" ? request.headers["user-agent"] : undefined,
    });
    reply.code(202);
    return {
      accepted: body.events.length,
      snapshot,
    };
  });

  app.get("/alerts", async () => ({
    alerts: await runtime.listAlerts(),
  }));

  app.get("/actions", async () => ({
    actions: await runtime.listActions(),
  }));

  app.get<{ Params: { alertId: string } }>("/evidence/:alertId", async (request, reply) => {
    if (!isValidId(request.params.alertId)) {
      reply.code(400);
      return { error: "Invalid alert ID format" };
    }
    const packet = await runtime.getEvidence(request.params.alertId);
    if (!packet) {
      reply.code(404);
      return {
        error: "Alert not found",
      };
    }
    return packet;
  });

  app.get("/dashboard/snapshot", async () => await runtime.getDashboardSnapshot());

  app.get("/dashboard/stream", async (request, reply) => {
    // Limit concurrent SSE connections to prevent resource exhaustion
    if (activeSseConnections >= MAX_SSE_CONNECTIONS) {
      reply.code(503);
      return { error: "Too many SSE connections" };
    }
    activeSseConnections++;

    reply.raw.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    });

    // Send heartbeat every 30s to detect dead connections
    const heartbeat = setInterval(() => {
      try {
        reply.raw.write(": heartbeat\n\n");
      } catch {
        clearInterval(heartbeat);
      }
    }, 30_000);

    const unsubscribe = runtime.subscribe((snapshot) => {
      try {
        reply.raw.write(`event: snapshot\n`);
        reply.raw.write(`data: ${JSON.stringify(snapshot)}\n\n`);
      } catch {
        // Client disconnected
        unsubscribe();
        clearInterval(heartbeat);
      }
    });

    request.raw.on("close", () => {
      activeSseConnections--;
      unsubscribe();
      clearInterval(heartbeat);
      reply.raw.end();
    });
  });

  app.get("/dashboard", async (_request, reply) => {
    reply.type("text/html; charset=utf-8");
    return createDashboardDocument({
      title: "ADBIS Defense Console",
      snapshotUrl: "/dashboard/snapshot",
      streamUrl: "/dashboard/stream",
    });
  });

  app.post("/feedback", {
    schema: {
      body: {
        type: "object",
        required: ["alertId", "label", "analyst"],
        properties: {
          id: { type: "string", maxLength: 80 },
          alertId: { type: "string", maxLength: 80 },
          label: { type: "string", enum: ["true_positive", "false_positive", "needs_review"] },
          notes: { type: "string", maxLength: 2000 },
          createdAt: { type: "string" },
          analyst: { type: "string", maxLength: 200 },
        },
        additionalProperties: false,
      }
    }
  }, async (request) => {
    const body = stripPoisonedKeys(request.body) as Partial<AnalystFeedback>;
    return await runtime.addFeedback({
      ...(body as AnalystFeedback),
      id: body.id || randomId("feedback"),
      createdAt: body.createdAt || nowIso(),
    });
  });

  app.post("/containment", {
    schema: {
      body: {
        type: "object",
        required: ["reason", "actor"],
        properties: {
          alertId: { type: "string", maxLength: 80 },
          reason: { type: "string", maxLength: 2000 },
          sourceIp: { type: "string", maxLength: 45 },
          actor: {
            type: "object",
            required: ["userId"],
            properties: {
              userId: { type: "string", maxLength: 200 },
              sessionId: { type: "string", maxLength: 200 },
              role: { type: "string", maxLength: 100 },
              email: { type: "string", maxLength: 320 },
            },
            additionalProperties: false,
          },
          requestedActions: {
            type: "array",
            maxItems: 20,
            items: { type: "string", maxLength: 50 },
          },
        },
        additionalProperties: false,
      }
    }
  }, async (request) => {
    const body = stripPoisonedKeys(request.body) as ContainmentRequest;
    return await runtime.requestContainment(body);
  });

  app.post<{ Params: { actionId: string } }>("/actions/:actionId/rollback", async (request, reply) => {
    if (!isValidId(request.params.actionId)) {
      reply.code(400);
      return { error: "Invalid action ID format" };
    }
    const rollback = await runtime.rollbackAction(request.params.actionId);
    if (!rollback) {
      reply.code(404);
      return {
        error: "Action not found",
      };
    }
    return rollback;
  });

  return app;
}

