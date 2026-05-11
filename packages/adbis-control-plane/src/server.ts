import Fastify from "fastify";
import cors from "@fastify/cors";
import { createDashboardDocument } from "@bhaveshbhardwaj7/adbis-dashboard";
import { nowIso, randomId, SCHEMA_VERSION, type AnalystFeedback, type ContainmentRequest, type TelemetryEnvelope } from "@bhaveshbhardwaj7/adbis-shared";
import { ADBISRuntime, resolveTrustedIp, type RuntimeOptions } from "./runtime.js";
import rateLimit from "@fastify/rate-limit";

export async function createServer(options: RuntimeOptions = {}) {
  const app = Fastify({
    logger: {
      level: 'info'
    },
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

  app.addHook('onRequest', async (request, reply) => {
    const publicRoutes = ['/health', '/dashboard', '/dashboard/snapshot', '/dashboard/stream'];
    const url = request.routeOptions.url || request.url;
    
    if (publicRoutes.includes(url) || url.startsWith('/telemetry')) {
      return;
    }
    
    if (options.apiSecret) {
      const auth = request.headers['x-api-key'] || request.headers['authorization']?.replace('Bearer ', '');
      if (auth !== options.apiSecret) {
        reply.code(401);
        return reply.send({ error: "Unauthorized" });
      }
    }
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
        }
      }
    }
  }, async (request, reply) => {
    const body = request.body as TelemetryEnvelope;
    
    // Verify signature to prevent spoofing
    if (options.apiSecret) {
      if (!runtime.verifySignature(body, options.apiSecret)) {
        reply.code(401);
        return { error: "Invalid signature" };
      }
    }

    const network = resolveTrustedIp(request);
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
    reply.raw.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
    });
    const unsubscribe = runtime.subscribe((snapshot) => {
      reply.raw.write(`event: snapshot\n`);
      reply.raw.write(`data: ${JSON.stringify(snapshot)}\n\n`);
    });
    request.raw.on("close", () => {
      unsubscribe();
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

  app.post("/feedback", async (request) => {
    const body = request.body as Partial<AnalystFeedback>;
    return await runtime.addFeedback({
      ...(body as AnalystFeedback),
      id: body.id || randomId("feedback"),
      createdAt: body.createdAt || nowIso(),
    });
  });

  app.post("/containment", async (request) => await runtime.requestContainment(request.body as ContainmentRequest));

  app.post<{ Params: { actionId: string } }>("/actions/:actionId/rollback", async (request, reply) => {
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
