import type {
  DetectionConfig,
  RiskSignal,
  SessionRiskState,
  TelemetryEvent,
  ThreatAlert,
  ThreatReason,
} from "./contracts.js";
import { clamp, dedupe, normalizeSeverity, nowIso, randomId, safeNumber, haversineDistanceKm } from "./utils.js";

export interface DetectionWindowState {
  siteKey: string;
  tenantId: string;
  actorId: string;
  windowStartedAt?: string;
  lastSeenAt: string;
  recentRoutes: string[];
  recentSensitiveCount: number;
  exportCount: number;
  exportBytes: number;
  lastIp?: string;
  lastRegion?: string;
  lastLat?: number;
  lastLon?: number;
  lastDeviceFingerprint?: string;
  lastBrowserFingerprint?: string;
  failureCount: number;
}

export interface DetectionResult {
  shouldAlert: boolean;
  alert?: ThreatAlert;
  sessionState: SessionRiskState;
}

export function createDefaultDetectionConfig(): DetectionConfig {
  return {
    enableHoneyRoutes: true,
    enableHoneyRecords: true,
    exfilWindowMs: 5 * 60 * 1000,
    sensitiveBurstThreshold: 6,
    exportBurstThreshold: 3,
    suspiciousDownloadBytes: 2_000_000,
    routeFanoutThreshold: 7,
    impossibleTravelVelocityKph: 800,
  };
}

function buildSessionRiskState(event: TelemetryEvent, score: number, flags: string[]): SessionRiskState {
  return {
    sessionId: event.actor.sessionId,
    currentIp: event.network.sourceIp,
    currentRoute: event.context.route,
    adminRole: event.actor.role,
    riskScore: Math.round(score),
    riskLevel: normalizeSeverity(score),
    flags: dedupe(flags),
    lastSeenAt: event.timestamp,
  };
}

function createSignal(reason: ThreatReason, score: number, evidence: string[]): RiskSignal {
  return {
    reason,
    score: clamp(score, 0, 1),
    evidence,
  };
}

export function evaluateThreat(
  event: TelemetryEvent,
  state: DetectionWindowState,
  config: DetectionConfig,
): DetectionResult {
  const reasons: ThreatReason[] = [];
  const signals: RiskSignal[] = [];
  const evidence: string[] = [];

  const bytes = safeNumber(event.metrics?.bytesTransferred);
  const rowCount = safeNumber(event.metrics?.rowCount);
  const action = String(event.action || "").toLowerCase();
  const route = String(event.context.route || "");
  const isExportAction = action.includes("export") || action.includes("download") || event.context.resourceKind === "export";
  const isSensitive = Boolean(event.context.sensitive || event.context.resourceKind === "record" || event.context.resourceKind === "api");

  if (!state.windowStartedAt) {
    state.windowStartedAt = event.timestamp;
  } else if (new Date(event.timestamp).getTime() - new Date(state.windowStartedAt).getTime() > config.exfilWindowMs) {
    state.recentSensitiveCount = 0;
    state.exportCount = 0;
    state.exportBytes = 0;
    state.recentRoutes = [];
    state.failureCount = 0;
    state.windowStartedAt = event.timestamp;
  }

  if (isSensitive) {
    state.recentSensitiveCount += 1;
  }
  if (isExportAction) {
    state.exportCount += 1;
    state.exportBytes += bytes;
  }
  if (route) {
    state.recentRoutes = [...state.recentRoutes.slice(-20), route];
  }
  if (safeNumber(event.metrics?.failureCount) > 0) {
    state.failureCount += safeNumber(event.metrics?.failureCount);
  }

  if (state.recentSensitiveCount >= config.sensitiveBurstThreshold) {
    reasons.push("bulk_sensitive_access");
    const signalEvidence = [`sensitive_reads=${state.recentSensitiveCount}`];
    signals.push(createSignal("bulk_sensitive_access", 0.76, signalEvidence));
    evidence.push(...signalEvidence);
  }

  if (state.exportCount >= config.exportBurstThreshold || state.exportBytes >= config.suspiciousDownloadBytes) {
    reasons.push("export_burst");
    const signalEvidence = [`exports=${state.exportCount}`, `bytes=${state.exportBytes}`];
    signals.push(createSignal("export_burst", 0.82, signalEvidence));
    evidence.push(...signalEvidence);
  }

  if (bytes >= config.suspiciousDownloadBytes || rowCount >= 10_000) {
    reasons.push("suspicious_download");
    const signalEvidence = [`bytes=${bytes}`, `rows=${rowCount}`];
    signals.push(createSignal("suspicious_download", 0.84, signalEvidence));
    evidence.push(...signalEvidence);
  }

  if (event.context.honey && config.enableHoneyRoutes) {
    reasons.push(event.context.resourceKind === "record" ? "honey_record_access" : "honeypot_access");
    const signalEvidence = [`honey=${event.context.resourceId || route || "true"}`];
    signals.push(createSignal(reasons[reasons.length - 1], 0.95, signalEvidence));
    evidence.push(...signalEvidence);
  }

  const uniqueRoutes = new Set(state.recentRoutes.filter(Boolean));
  if (uniqueRoutes.size >= config.routeFanoutThreshold) {
    reasons.push("sensitive_route_fanout");
    const signalEvidence = [`unique_routes=${uniqueRoutes.size}`];
    signals.push(createSignal("sensitive_route_fanout", 0.71, signalEvidence));
    evidence.push(...signalEvidence);
  }

  if (state.lastIp && event.network.sourceIp && state.lastIp !== event.network.sourceIp) {
    reasons.push("session_ip_drift");
    const signalEvidence = [`previous_ip=${state.lastIp}`, `current_ip=${event.network.sourceIp}`];
    signals.push(createSignal("session_ip_drift", 0.67, signalEvidence));
    evidence.push(...signalEvidence);
  }

  if (state.lastDeviceFingerprint && event.client.deviceFingerprint && state.lastDeviceFingerprint !== event.client.deviceFingerprint) {
    reasons.push("session_device_drift");
    const signalEvidence = [`device_drift=true`];
    signals.push(createSignal("session_device_drift", 0.68, signalEvidence));
    evidence.push(...signalEvidence);
  }

  const hasLastCoords = state.lastLat !== undefined && state.lastLon !== undefined;
  const hasCurrentCoords = event.network.latitude !== undefined && event.network.longitude !== undefined;
  if (hasLastCoords && hasCurrentCoords) {
    const distKm = haversineDistanceKm(state.lastLat!, state.lastLon!, event.network.latitude!, event.network.longitude!);
    const timeHours = (new Date(event.timestamp).getTime() - new Date(state.lastSeenAt).getTime()) / (1000 * 60 * 60);
    if (timeHours > 0) {
      const velocity = distKm / timeHours;
      if (velocity > config.impossibleTravelVelocityKph) {
        reasons.push("impossible_travel");
        const signalEvidence = [`velocity=${Math.round(velocity)}kph`, `distance=${Math.round(distKm)}km`];
        signals.push(createSignal("impossible_travel", 0.90, signalEvidence));
        evidence.push(...signalEvidence);
      }
    }
  }

  if (state.lastBrowserFingerprint && event.client.browserFingerprint && state.lastBrowserFingerprint !== event.client.browserFingerprint) {
    reasons.push("session_browser_drift");
    const signalEvidence = [`browser_drift=true`];
    signals.push(createSignal("session_browser_drift", 0.66, signalEvidence));
    evidence.push(...signalEvidence);
  }

  if (state.failureCount >= 5) {
    reasons.push("elevated_failure_rate");
    const signalEvidence = [`failures=${state.failureCount}`];
    signals.push(createSignal("elevated_failure_rate", 0.58, signalEvidence));
    evidence.push(...signalEvidence);
  }

  // Detect client tampering signals
  if (event.client.tamperDetected) {
    reasons.push("client_tampering");
    const signalEvidence = [`tamper_detected=true`];
    signals.push(createSignal("client_tampering", 0.88, signalEvidence));
    evidence.push(...signalEvidence);
  }

  // Detect bot behavior from client heuristics
  if (event.client.botLikelihood !== undefined && event.client.botLikelihood >= 0.8) {
    reasons.push("bot_behavior_detected");
    const signalEvidence = [`bot_likelihood=${event.client.botLikelihood}`];
    signals.push(createSignal("bot_behavior_detected", 0.85, signalEvidence));
    evidence.push(...signalEvidence);
  }

  // Use !== undefined to correctly handle zero-value coordinates (equator/prime meridian)
  state.lastIp = event.network.sourceIp ?? state.lastIp;
  state.lastRegion = event.network.region ?? state.lastRegion;
  state.lastLat = event.network.latitude !== undefined ? event.network.latitude : state.lastLat;
  state.lastLon = event.network.longitude !== undefined ? event.network.longitude : state.lastLon;
  state.lastDeviceFingerprint = event.client.deviceFingerprint ?? state.lastDeviceFingerprint;
  state.lastBrowserFingerprint = event.client.browserFingerprint ?? state.lastBrowserFingerprint;
  state.lastSeenAt = event.timestamp;

  const SIGNAL_WEIGHTS: Record<string, number> = {
    honeypot_access: 1.0,
    honey_record_access: 1.0,
    active_honeytoken_accessed: 1.0,
    impossible_travel: 0.9,
    client_tampering: 0.88,
    bot_behavior_detected: 0.85,
    export_burst: 0.85,
    suspicious_download: 0.84,
    bulk_sensitive_access: 0.76,
    sensitive_route_fanout: 0.71,
    session_device_drift: 0.68,
    session_ip_drift: 0.67,
    session_browser_drift: 0.66,
    elevated_failure_rate: 0.58,
  };

  let totalWeight = 0;
  let weightedSum = 0;
  for (const sig of signals) {
    const w = SIGNAL_WEIGHTS[sig.reason] || 0.5;
    weightedSum += sig.score * w;
    totalWeight += w;
  }
  
  const weightedScore = totalWeight > 0 ? clamp(weightedSum / totalWeight, 0, 1) : 0;
  let riskScore = Math.round(weightedScore * 100);

  // Correlation bonuses
  if (reasons.includes("session_ip_drift") && reasons.includes("impossible_travel")) {
    riskScore = Math.min(100, Math.round(riskScore * 1.15));
  }
  if (reasons.includes("bulk_sensitive_access") && reasons.includes("export_burst")) {
    riskScore = Math.min(100, Math.round(riskScore * 1.20));
  }

  if (reasons.includes("honeypot_access") || reasons.includes("honey_record_access")) {
    riskScore = Math.max(riskScore, 96);
  }
  if (reasons.includes("export_burst") && reasons.includes("suspicious_download")) {
    riskScore = Math.max(riskScore, 92);
  }
  const confidence = clamp(
    (totalWeight > 0 ? weightedSum / totalWeight : 0) + (reasons.length * 0.04),
    0,
    1,
  );
  const sessionState = buildSessionRiskState(event, riskScore, reasons);

  if (reasons.length === 0 || riskScore < 45) {
    return {
      shouldAlert: false,
      sessionState,
    };
  }

  const alert: ThreatAlert = {
    alertId: randomId("alert"),
    correlationId: randomId("corr"),
    createdAt: nowIso(),
    updatedAt: nowIso(),
    siteKey: event.context.siteKey,
    tenantId: event.context.tenantId,
    severity: normalizeSeverity(riskScore),
    confidence,
    riskScore,
    sourceIp: event.network.sourceIp,
    actor: event.actor,
    reasons: dedupe(reasons),
    signals,
    evidence: dedupe(evidence),
    eventIds: [event.id],
    sessionState,
    responseState: "pending",
  };

  return {
    shouldAlert: true,
    alert,
    sessionState,
  };
}
