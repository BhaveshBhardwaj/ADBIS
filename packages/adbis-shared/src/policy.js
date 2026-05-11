import { nowIso, randomId } from "./utils.js";
export function createDefaultResponsePolicy() {
    return {
        mode: "enforce",
        allowlistedIps: [],
        trustedVpnIps: [],
        cooldownMs: 120_000,
        dedupWindowMs: 300_000,
        highConfidenceThreshold: 0.72,
        criticalConfidenceThreshold: 0.88,
        enableIpBlock: true,
        enableStepUpMfa: true,
        enableTokenRevoke: true,
        enableSessionFreeze: true,
        enableExportKill: true,
        enablePrivilegeDowngrade: true,
        enableAnalystReview: true,
        enableNotifications: true,
        targets: [],
    };
}
export function buildRequestedActions(alert, policy) {
    if (alert.severity === "CRITICAL") {
        return [
            "block_ip",
            "revoke_session",
            "freeze_session",
            "cancel_export_jobs",
            "disable_exports",
            "elevated_monitoring",
            "notify_admin",
            "notify_webhook",
            "analyst_review",
        ];
    }
    if (alert.severity === "HIGH") {
        return [
            "mark_session_high_risk",
            "step_up_mfa",
            "disable_exports",
            "notify_admin",
            "analyst_review",
        ];
    }
    return ["analyst_review"];
}
export function buildContainmentActions(request, policy) {
    if (request.requestedActions && request.requestedActions.length > 0) {
        return request.requestedActions;
    }
    const actions = ["analyst_review"];
    if (request.sourceIp && policy.enableIpBlock) {
        actions.unshift("block_ip");
    }
    return actions;
}
export function createPolicyAction(alert, type, mode, reason, evidence, extras = {}) {
    return {
        actionId: randomId("action"),
        alertId: alert.alertId,
        type,
        mode,
        status: mode === "enforce" ? "requested" : mode === "dry-run" ? "blocked" : "executed",
        createdAt: nowIso(),
        reason,
        evidence,
        ...extras,
    };
}
export function wrapActionResult(actions) {
    return {
        actions,
        primaryAction: actions[0],
    };
}
//# sourceMappingURL=policy.js.map