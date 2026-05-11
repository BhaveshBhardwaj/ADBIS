import Fastify from "fastify";
import cors from "@fastify/cors";
import { createDashboardDocument } from "@bhaveshbhardwaj7/adbis-dashboard";
import { nowIso, randomId, SCHEMA_VERSION } from "@bhaveshbhardwaj7/adbis-shared";
import { ADBISRuntime, resolveTrustedIp } from "./runtime.js";
export async function createServer(options = {}) {
    const app = Fastify({
        logger: false,
    });
    const runtime = new ADBISRuntime(options);
    await app.register(cors, {
        origin: true,
    });
    app.get("/health", async () => ({
        schemaVersion: SCHEMA_VERSION,
        timestamp: nowIso(),
        ...runtime.getHealthSnapshot(),
    }));
    app.post("/telemetry/batch", async (request, reply) => {
        const network = resolveTrustedIp(request);
        const snapshot = runtime.processEnvelope(request.body, {
            sourceIp: network.sourceIp,
            forwardedFor: network.forwardedFor,
            userAgent: typeof request.headers["user-agent"] === "string" ? request.headers["user-agent"] : undefined,
        });
        reply.code(202);
        return {
            accepted: request.body.events.length,
            snapshot,
        };
    });
    app.get("/alerts", async () => ({
        alerts: runtime.listAlerts(),
    }));
    app.get("/actions", async () => ({
        actions: runtime.listActions(),
    }));
    app.get("/evidence/:alertId", async (request, reply) => {
        const packet = runtime.getEvidence(request.params.alertId);
        if (!packet) {
            reply.code(404);
            return {
                error: "Alert not found",
            };
        }
        return packet;
    });
    app.get("/dashboard/snapshot", async () => runtime.getDashboardSnapshot());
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
    app.get("/dashboard", async () => {
        return new Response(createDashboardDocument({
            title: "ADBIS Defense Console",
            snapshotUrl: "/dashboard/snapshot",
            streamUrl: "/dashboard/stream",
            actionsUrl: "/actions",
        }), {
            headers: {
                "content-type": "text/html; charset=utf-8",
            },
        });
    });
    app.post("/feedback", async (request) => runtime.addFeedback({
        ...request.body,
        id: request.body.id || randomId("feedback"),
        createdAt: request.body.createdAt || nowIso(),
    }));
    app.post("/containment", async (request) => runtime.requestContainment(request.body));
    app.post("/actions/:actionId/rollback", async (request, reply) => {
        const rollback = runtime.rollbackAction(request.params.actionId);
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
//# sourceMappingURL=server.js.map