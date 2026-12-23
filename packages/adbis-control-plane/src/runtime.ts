import type { FastifyRequest } from "fastify";
import { createHmac, timingSafeEqual } from "node:crypto";
import {
  buildContainmentActions,
  buildRequestedActions,
  createDefaultDetectionConfig,
  createDefaultResponsePolicy,
  createPolicyAction,
  evaluateThreat,
  nowIso,
  randomId,
  SCHEMA_VERSION,
  wrapActionResult,
  type ActionExecutionResult,
  type AnalystFeedback,
  type ContainmentRequest,
  type DashboardSnapshot,
  type DetectionConfig,
  type DetectionWindowState,
  type EvidencePacket,
  type HealthSnapshot,
  type IntegrationTarget,
  type PolicyAction,
  type PolicyActionType,
  type ResponsePolicy,
  type TelemetryEnvelope,
  type TelemetryEvent,
  type ThreatAlert,
  type StorageAdapter,
  type EventBus
} from "@bhaveshbhardwaj7/adbis-shared";
import { InMemoryStorageAdapter } from "./storage/memory.js";
import { LocalEventBus } from "./bus.js";

export interface RuntimeOptions {
  responsePolicy?: Partial<ResponsePolicy>;
  detectionConfig?: Partial<DetectionConfig>;
  apiSecret?: string;
  /**
   * Read the client's address from CF-Connecting-IP, X-Real-IP or X-Forwarded-For. Only turn this on behind a
   * proxy that sets these headers itself. Otherwise attackers can choose their address, or get others blocked.
   */
  trustProxy?: boolean;
  maxMemoryEvents?: number;
  logger?: any; // To accept Fastify or Pino logger instance
  storage?: StorageAdapter;
  bus?: EventBus;
  /** Maximum age in ms for envelope timestamps. Older envelopes are rejected. Default: 5 minutes. */
  maxEnvelopeAgeMs?: number;
}

export interface IngestMeta {
  sourceIp?: string;
  forwardedFor: string[];
  userAgent?: string;
}

type Subscriber = (snapshot: DashboardSnapshot) => void;

function mergePolicy(input?: Partial<ResponsePolicy>): ResponsePolicy {
  return {
    ...createDefaultResponsePolicy(),
    ...input,
    allowlistedIps: input?.allowlistedIps ?? [],
    trustedVpnIps: input?.trustedVpnIps ?? [],
    targets: input?.targets ?? [],
  };
}

function mergeDetections(input?: Partial<DetectionConfig>): DetectionConfig {
  return {
    ...createDefaultDetectionConfig(),
    ...input,
  };
}

function createWindowState(event: TelemetryEvent): DetectionWindowState {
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
    lastLat: event.network.latitude,
    lastLon: event.network.longitude,
    lastDeviceFingerprint: event.client.deviceFingerprint,
    lastBrowserFingerprint: event.client.browserFingerprint,
    failureCount: 0,
  };
}

export function resolveTrustedIp(request: FastifyRequest, trustProxy = false): { sourceIp?: string; forwardedFor: string[] } {
  if (!trustProxy) {
    return { sourceIp: request.ip, forwardedFor: [] };
  }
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
  readonly responsePolicy: ResponsePolicy;
  readonly detectionConfig: DetectionConfig;
  readonly storage: StorageAdapter;
  readonly bus: EventBus;
  private readonly maxEvents: number;
  private readonly actionDedup = new Map<string, number>();
  private lastEventAt?: string;
  private readonly logger: any;

  private readonly maxEnvelopeAgeMs: number;
  /** Interval handle for periodic dedup map cleanup */
  private readonly dedupCleanupInterval: ReturnType<typeof setInterval>;

  constructor(options: RuntimeOptions = {}) {
    this.responsePolicy = mergePolicy(options.responsePolicy);
    this.detectionConfig = mergeDetections(options.detectionConfig);
    this.maxEvents = options.maxMemoryEvents || 10000;
    this.maxEnvelopeAgeMs = options.maxEnvelopeAgeMs ?? 5 * 60 * 1000;
    this.logger = options.logger || console;
    this.storage = options.storage || new InMemoryStorageAdapter();
    this.bus = options.bus || new LocalEventBus();

    // Periodically clean up expired entries from the dedup map to prevent memory leaks
    this.dedupCleanupInterval = setInterval(() => {
      const now = Date.now();
      for (const [key, timestamp] of this.actionDedup) {
        if (now - timestamp > this.responsePolicy.cooldownMs * 2) {
          this.actionDedup.delete(key);
        }
      }
    }, 60_000);
    // Allow the process to exit even if the interval is running
    if (this.dedupCleanupInterval.unref) {
      this.dedupCleanupInterval.unref();
    }
  }

  /** Clean up resources. Call when shutting down the runtime. */
  destroy(): void {
    clearInterval(this.dedupCleanupInterval);
  }

  verifySignature(envelope: TelemetryEnvelope, secret: string): boolean {
    if (!envelope.signature) return false;
    try {
      const hmac = createHmac("sha256", secret);
      hmac.update(`${envelope.siteKey}:${envelope.sentAt}`);
      const expectedSignature = hmac.digest("hex");
      // Use timing-safe comparison to prevent timing attacks
      const sigBuf = Buffer.from(envelope.signature, "utf8");
      const expBuf = Buffer.from(expectedSignature, "utf8");
      if (sigBuf.length !== expBuf.length) return false;
      return timingSafeEqual(sigBuf, expBuf);
    } catch {
      return false;
    }
  }

  /**
   * Validate that an envelope's timestamp is recent enough to prevent replay attacks.
   * Returns true if the envelope is within the acceptable time window.
   */
  isEnvelopeFresh(envelope: TelemetryEnvelope): boolean {
    const sentAt = new Date(envelope.sentAt).getTime();
    if (Number.isNaN(sentAt)) return false;
    const age = Math.abs(Date.now() - sentAt);
    return age <= this.maxEnvelopeAgeMs;
  }

  async processEnvelope(envelope: TelemetryEnvelope, meta: IngestMeta): Promise<DashboardSnapshot> {
    for (const rawEvent of envelope.events) {
      const event = this.hydrateEvent(rawEvent, envelope, meta);
      await this.storage.putEvent(event);
      this.lastEventAt = event.timestamp;
      
      const windowKey = `${event.context.siteKey}:${event.actor.userId}:${event.actor.sessionId || "anon"}`;
      const window = (await this.storage.getDetectionWindow(windowKey)) || createWindowState(event);
      const detection = evaluateThreat(event, window, this.detectionConfig);
      
      await this.storage.putDetectionWindow(windowKey, window);
      
      if (detection.alert) {
        await this.storage.putAlert(detection.alert);
        
        // Structured Logging on Alert creation
        if (this.logger.info) {
          this.logger.info({
             alertId: detection.alert.alertId,
             severity: detection.alert.severity,
             actorId: detection.alert.actor.userId,
             reasons: detection.alert.reasons
          }, "Threat Detected - Alert created");
        } else {
          this.logger.log(`[ALERT] [${detection.alert.severity}] - ID: ${detection.alert.alertId} from actor: ${detection.alert.actor.userId}`);
        }
        
        await this.executePolicy(detection.alert);
      }
    }
    const snapshot = await this.getDashboardSnapshot();
    this.publish(snapshot);
    return snapshot;
  }

  async requestContainment(request: ContainmentRequest): Promise<ActionExecutionResult> {
    const alert: ThreatAlert = {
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
    await this.storage.putAlert(alert);
    
    const actionTypes = buildContainmentActions(request, this.responsePolicy);
    const actions: PolicyAction[] = [];
    for (const type of actionTypes) {
      actions.push(await this.executeAction(alert, type, request.reason));
    }
    
    const result = wrapActionResult(actions);
    this.publish(await this.getDashboardSnapshot());
    return result;
  }

  async addFeedback(entry: AnalystFeedback): Promise<AnalystFeedback> {
    await this.storage.putFeedback(entry);
    this.publish(await this.getDashboardSnapshot());
    return entry;
  }

  async rollbackAction(actionId: string): Promise<PolicyAction | null> {
    const actions = await this.storage.listActions();
    const action = actions.find(a => a.actionId === actionId);
    if (!action) {
      return null;
    }
    const rollback: PolicyAction = {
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
    await this.storage.putAction(rollback);
    action.status = "rolled_back";
    action.completedAt = nowIso();
    await this.storage.putAction(action);
    this.publish(await this.getDashboardSnapshot());
    return rollback;
  }

  async listAlerts(): Promise<ThreatAlert[]> {
    return this.storage.listAlerts();
  }

  async listActions(): Promise<PolicyAction[]> {
    return this.storage.listActions();
  }

  async getEvidence(alertId: string): Promise<EvidencePacket | null> {
    const alert = await this.storage.getAlert(alertId);
    if (!alert) {
      return null;
    }
    const actions = await this.storage.listActions({ alertId });
    const relatedEvents = await this.storage.getEventsByIds(alert.eventIds);
    const feedback = await this.storage.getFeedback(alertId);
    return {
      generatedAt: nowIso(),
      alert,
      actions,
      relatedEvents,
      feedback,
    };
  }

  async getHealthSnapshot(): Promise<HealthSnapshot> {
    const alerts = await this.storage.listAlerts();
    const actions = await this.storage.listActions();
    return {
      status: "ok",
      streamLagMs: 0,
      alertsOpen: alerts.length,
      actionsExecuted: actions.filter((action) => action.status === "executed").length,
      lastEventAt: this.lastEventAt,
    };
  }

  async getDashboardSnapshot(): Promise<DashboardSnapshot> {
    return {
      alerts: await this.listAlerts(),
      actions: await this.listActions(),
      health: await this.getHealthSnapshot(),
    };
  }

  subscribe(listener: Subscriber): () => void {
    // We get initial async, but subscribe is sync, so we just run the promise
    this.getDashboardSnapshot().then(listener).catch(() => {});
    return this.bus.subscribe("telemetry", listener as any);
  }

  private publish(snapshot: DashboardSnapshot): void {
    this.bus.publish("telemetry", snapshot);
  }

  private hydrateEvent(rawEvent: TelemetryEvent, envelope: TelemetryEnvelope, meta: IngestMeta): TelemetryEvent {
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

  private async executePolicy(alert: ThreatAlert): Promise<ActionExecutionResult> {
    const actionTypes = buildRequestedActions(alert, this.responsePolicy);
    const actions: PolicyAction[] = [];
    for (const type of actionTypes) {
      actions.push(await this.executeAction(alert, type, type));
    }
    const result = wrapActionResult(actions);
    const primary = result.primaryAction;
    alert.responseState = primary?.mode === "dry-run"
      ? "dry-run"
      : primary?.mode === "notify-only"
        ? "notify-only"
        : actions.some((item: PolicyAction) => item.status === "failed")
          ? "failed"
          : "executed";
          
    await this.storage.putAlert(alert);

    // Real-time admin notification hooks
    if (alert.severity === "CRITICAL" || alert.severity === "HIGH") {
      this.fireWebhooks(alert).catch(err => {
        if(this.logger.error) this.logger.error({ err }, "Webhook notification failure");
      });
    }

    return result;
  }

  private async fireWebhooks(alert: ThreatAlert): Promise<void> {
    const webhooks = this.responsePolicy.targets.filter(t => t.type === 'webhook' && t.enabled !== false);
    for (const target of webhooks) {
      if(this.logger.info) this.logger.info(`Dispatching real-time alert ${alert.alertId} to ${target.name}`);
      try {
        const response = await fetch(target.endpoint, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(target.token ? { "Authorization": `Bearer ${target.token}` } : {})
          },
          body: JSON.stringify(alert)
        });
        if(!response.ok && this.logger.warn) {
           this.logger.warn(`Failed to dispatch alert to ${target.name}: ${response.status}`);
        }
      } catch(err) {
        if(this.logger.error) this.logger.error({ err }, `Network error notifying ${target.name}`);
      }
    }
  }

  private async executeAction(alert: ThreatAlert, type: PolicyAction["type"], reason: string): Promise<PolicyAction> {
    const sourceIp = alert.sourceIp;
    if (type === "block_ip" && (!sourceIp || this.responsePolicy.allowlistedIps.includes(sourceIp))) {
      const blocked = createPolicyAction(alert, type, this.responsePolicy.mode, "IP is missing or allowlisted", alert.evidence, {
        status: "blocked",
        completedAt: nowIso(),
        target: sourceIp,
        targetType: "ip",
      });
      await this.storage.putAction(blocked);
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
      await this.storage.putAction(skipped);
      return skipped;
    }
    this.actionDedup.set(dedupKey, Date.now());

    const action = createPolicyAction(alert, type, this.responsePolicy.mode, reason, alert.evidence, {
      target: sourceIp,
      targetType: type === "block_ip" || type === "unblock_ip" ? "ip" : "session",
      metadata: {
        targets: this.responsePolicy.targets.map((item: IntegrationTarget) => item.name),
        schemaVersion: SCHEMA_VERSION,
      },
    });

    if (this.responsePolicy.mode === "dry-run") {
      action.status = "blocked";
      action.completedAt = nowIso();
      await this.storage.putAction(action);
      return action;
    }

    action.status = "executed";
    action.completedAt = nowIso();
    await this.storage.putAction(action);
    return action;
  }
}
