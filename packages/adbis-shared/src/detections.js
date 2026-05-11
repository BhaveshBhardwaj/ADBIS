import { clamp, dedupe, normalizeSeverity, nowIso, randomId, safeNumber } from "./utils.js";
export function createDefaultDetectionConfig() {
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
function buildSessionRiskState(event, score, flags) {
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
function createSignal(reason, score, evidence) {
    return {
        reason,
        score: clamp(score, 0, 1),
        evidence,
    };
}
export function evaluateThreat(event, state, config) {
    const reasons = [];
    const signals = [];
    const evidence = [];
    const bytes = safeNumber(event.metrics?.bytesTransferred);
    const rowCount = safeNumber(event.metrics?.rowCount);
    const action = String(event.action || "").toLowerCase();
    const route = String(event.context.route || "");
    const isExportAction = action.includes("export") || action.includes("download") || event.context.resourceKind === "export";
    const isSensitive = Boolean(event.context.sensitive || event.context.resourceKind === "record" || event.context.resourceKind === "api");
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
    state.lastIp = event.network.sourceIp || state.lastIp;
    state.lastRegion = event.network.region || state.lastRegion;
    state.lastDeviceFingerprint = event.client.deviceFingerprint || state.lastDeviceFingerprint;
    state.lastBrowserFingerprint = event.client.browserFingerprint || state.lastBrowserFingerprint;
    state.lastSeenAt = event.timestamp;
    const averageScore = clamp(signals.reduce((sum, signal) => sum + signal.score, 0) / Math.max(1, signals.length), 0, 1);
    let riskScore = Math.round(averageScore * 100);
    if (reasons.includes("honeypot_access") || reasons.includes("honey_record_access")) {
        riskScore = Math.max(riskScore, 96);
    }
    if (reasons.includes("export_burst") && reasons.includes("suspicious_download")) {
        riskScore = Math.max(riskScore, 92);
    }
    const confidence = clamp((signals.reduce((sum, signal) => sum + signal.score, 0) / Math.max(1, signals.length)) + (reasons.length * 0.04), 0, 1);
    const sessionState = buildSessionRiskState(event, riskScore, reasons);
    if (reasons.length === 0 || riskScore < 45) {
        return {
            shouldAlert: false,
            sessionState,
        };
    }
    const alert = {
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
//# sourceMappingURL=detections.js.map