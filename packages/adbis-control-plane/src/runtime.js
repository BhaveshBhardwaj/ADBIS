import { buildContainmentActions, buildRequestedActions, createDefaultDetectionConfig, createDefaultResponsePolicy, createPolicyAction, evaluateThreat, nowIso, randomId, SCHEMA_VERSION, wrapActionResult, } from "@bhaveshbhardwaj7/adbis-shared";
function mergePolicy(input) {
    return {
        ...createDefaultResponsePolicy(),
        ...input,
        allowlistedIps: input?.allowlistedIps ?? [],
        trustedVpnIps: input?.trustedVpnIps ?? [],
        targets: input?.targets ?? [],
    };
}
function mergeDetections(input) {
    return {
        ...createDefaultDetectionConfig(),
        ...input,
    };
}
function createWindowState(event) {
    return {
        siteKey: event.context.siteKey,
        tenantId: event.context.tenantId,
        actorId: event.actor.userId,
        lastSeenAt: event.timestamp,
        recentRoutes: [],
        recentSensitiveCount: 0,
        exportCount: 0,
        exportBytes: 0,
        lastIp: event.network.sourceIp,
        lastRegion: event.network.region,
        lastDeviceFingerprint: event.client.deviceFingerprint,
        lastBrowserFingerprint: event.client.browserFingerprint,
        failureCount: 0,
    };
}
export function resolveTrustedIp(request) {
    const xff = request.headers["x-forwarded-for"];
    const cf = request.headers["cf-connecting-ip"];
    const realIp = request.headers["x-real-ip"];
    const forwardedFor = typeof xff === "string"
        ? xff.split(",").map((item) => item.trim()).filter(Boolean)
        : [];
    const sourceIp = typeof cf === "string"
        ? cf
        : typeof realIp === "string"
            ? realIp
            : forwardedFor[0] || request.ip;
    return {
        sourceIp,
        forwardedFor,
    };
}
export class ADBISRuntime {
    responsePolicy;
    detectionConfig;
    events = [];
    alerts = new Map();
    actions = new Map();
    feedback = new Map();
    windows = new Map();
    subscribers = new Set();
    actionDedup = new Map();
    lastEventAt;
    constructor(options = {}) {
        this.responsePolicy = mergePolicy(options.responsePolicy);
        this.detectionConfig = mergeDetections(options.detectionConfig);
    }
    processEnvelope(envelope, meta) {
        for (const rawEvent of envelope.events) {
            const event = this.hydrateEvent(rawEvent, envelope, meta);
            this.events.push(event);
            this.lastEventAt = event.timestamp;
            const windowKey = `${event.context.siteKey}:${event.actor.userId}:${event.actor.sessionId || "anon"}`;
            const window = this.windows.get(windowKey) || createWindowState(event);
            const detection = evaluateThreat(event, window, this.detectionConfig);
            this.windows.set(windowKey, window);
            if (detection.alert) {
                this.alerts.set(detection.alert.alertId, detection.alert);
                this.executePolicy(detection.alert);
            }
        }
        const snapshot = this.getDashboardSnapshot();
        this.publish(snapshot);
        return snapshot;
    }
    requestContainment(request) {
        const alert = {
            alertId: request.alertId || randomId("manual-alert"),
            correlationId: randomId("corr"),
            createdAt: nowIso(),
            updatedAt: nowIso(),
            siteKey: "manual",
            tenantId: "manual",
            severity: "HIGH",
            confidence: 0.9,
            riskScore: 90,
            sourceIp: request.sourceIp,
            actor: request.actor,
            reasons: ["manual_containment_request"],
            signals: [{
                    reason: "manual_containment_request",
                    score: 0.9,
                    evidence: [request.reason],
                }],
            evidence: [request.reason],
            eventIds: [],
            sessionState: {
                sessionId: request.actor.sessionId,
                currentIp: request.sourceIp,
                currentRoute: undefined,
                adminRole: request.actor.role,
                riskScore: 90,
                riskLevel: "HIGH",
                flags: ["manual_containment_request"],
                lastSeenAt: nowIso(),
            },
            responseState: "pending",
            containmentRequested: true,
        };
        this.alerts.set(alert.alertId, alert);
        const actions = buildContainmentActions(request, this.responsePolicy)
            .map((type) => this.executeAction(alert, type, request.reason));
        const result = wrapActionResult(actions);
        this.publish(this.getDashboardSnapshot());
        return result;
    }
    addFeedback(entry) {
        const existing = this.feedback.get(entry.alertId) || [];
        this.feedback.set(entry.alertId, [...existing, entry]);
        this.publish(this.getDashboardSnapshot());
        return entry;
    }
    rollbackAction(actionId) {
        const action = this.actions.get(actionId);
        if (!action) {
            return null;
        }
        const rollback = {
            actionId: randomId("rollback"),
            alertId: action.alertId,
            type: action.type === "block_ip" ? "unblock_ip" : "analyst_review",
            mode: "enforce",
            status: "rolled_back",
            target: action.target,
            targetType: action.targetType,
            createdAt: nowIso(),
            completedAt: nowIso(),
            reason: `Rollback for ${action.type}`,
            evidence: action.evidence,
            rollbackActionId: action.actionId,
        };
        this.actions.set(rollback.actionId, rollback);
        action.status = "rolled_back";
        action.completedAt = nowIso();
        this.publish(this.getDashboardSnapshot());
        return rollback;
    }
    listAlerts() {
        return [...this.alerts.values()].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    }
    listActions() {
        return [...this.actions.values()].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    }
    getEvidence(alertId) {
        const alert = this.alerts.get(alertId);
        if (!alert) {
            return null;
        }
        return {
            generatedAt: nowIso(),
            alert,
            actions: this.listActions().filter((item) => item.alertId === alertId),
            relatedEvents: this.events.filter((event) => alert.eventIds.includes(event.id)),
            feedback: this.feedback.get(alertId) || [],
        };
    }
    getHealthSnapshot() {
        return {
            status: "ok",
            streamLagMs: 0,
            alertsOpen: this.alerts.size,
            actionsExecuted: this.listActions().filter((action) => action.status === "executed").length,
            lastEventAt: this.lastEventAt,
        };
    }
    getDashboardSnapshot() {
        return {
            alerts: this.listAlerts(),
            actions: this.listActions(),
            health: this.getHealthSnapshot(),
        };
    }
    subscribe(listener) {
        this.subscribers.add(listener);
        listener(this.getDashboardSnapshot());
        return () => {
            this.subscribers.delete(listener);
        };
    }
    publish(snapshot) {
        for (const subscriber of this.subscribers) {
            subscriber(snapshot);
        }
    }
    hydrateEvent(rawEvent, envelope, meta) {
        return {
            ...rawEvent,
            id: rawEvent.id || randomId("evt"),
            timestamp: rawEvent.timestamp || nowIso(),
            mode: rawEvent.mode || "observed",
            network: {
                ...rawEvent.network,
                sourceIp: meta.sourceIp || rawEvent.network.sourceIp,
                forwardedFor: meta.forwardedFor.length > 0 ? meta.forwardedFor : rawEvent.network.forwardedFor,
            },
            client: {
                ...rawEvent.client,
                userAgent: rawEvent.client.userAgent || meta.userAgent,
            },
            context: {
                ...rawEvent.context,
                siteKey: envelope.siteKey || rawEvent.context.siteKey,
            },
        };
    }
    executePolicy(alert) {
        const actions = buildRequestedActions(alert, this.responsePolicy).map((type) => this.executeAction(alert, type, type));
        const result = wrapActionResult(actions);
        const primary = result.primaryAction;
        alert.responseState = primary?.mode === "dry-run"
            ? "dry-run"
            : primary?.mode === "notify-only"
                ? "notify-only"
                : actions.some((item) => item.status === "failed")
                    ? "failed"
                    : "executed";
        return result;
    }
    executeAction(alert, type, reason) {
        const sourceIp = alert.sourceIp;
        if (type === "block_ip" && (!sourceIp || this.responsePolicy.allowlistedIps.includes(sourceIp))) {
            const blocked = createPolicyAction(alert, type, this.responsePolicy.mode, "IP is missing or allowlisted", alert.evidence, {
                status: "blocked",
                completedAt: nowIso(),
                target: sourceIp,
                targetType: "ip",
            });
            this.actions.set(blocked.actionId, blocked);
            return blocked;
        }
        const dedupKey = `${alert.alertId}:${type}:${sourceIp || "na"}`;
        const previousAt = this.actionDedup.get(dedupKey);
        if (previousAt && (Date.now() - previousAt) < this.responsePolicy.cooldownMs) {
            const skipped = createPolicyAction(alert, type, this.responsePolicy.mode, "Cooldown active", alert.evidence, {
                status: "blocked",
                completedAt: nowIso(),
                target: sourceIp,
            });
            this.actions.set(skipped.actionId, skipped);
            return skipped;
        }
        this.actionDedup.set(dedupKey, Date.now());
        const action = createPolicyAction(alert, type, this.responsePolicy.mode, reason, alert.evidence, {
            target: sourceIp,
            targetType: type === "block_ip" || type === "unblock_ip" ? "ip" : "session",
            metadata: {
                targets: this.responsePolicy.targets.map((item) => item.name),
                schemaVersion: SCHEMA_VERSION,
            },
        });
        if (this.responsePolicy.mode === "dry-run") {
            action.status = "blocked";
            action.completedAt = nowIso();
            this.actions.set(action.actionId, action);
            return action;
        }
        action.status = "executed";
        action.completedAt = nowIso();
        this.actions.set(action.actionId, action);
        return action;
    }
}
//# sourceMappingURL=runtime.js.map