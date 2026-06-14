import type {
  ActionExecutionResult,
  ContainmentRequest,
  PolicyAction,
  PolicyActionType,
  ResponsePolicy,
  ThreatAlert,
  PolicyCondition,
  PolicyRule
} from "./contracts.js";
import { nowIso, randomId } from "./utils.js";

export function createDefaultResponsePolicy(): ResponsePolicy {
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
    rules: [],
  };
}

/** Allowlist of fields that policy conditions can reference. Prevents prototype pollution. */
const ALLOWED_CONDITION_FIELDS = new Set([
  "severity", "riskScore", "confidence", "sourceIp",
  "actor.userId", "actor.role", "actor.email",
  "reasons",
]);

export function evaluateCondition(condition: PolicyCondition, alert: ThreatAlert): boolean {
  // Block any field not in our explicit allowlist to prevent prototype pollution
  if (!ALLOWED_CONDITION_FIELDS.has(condition.field)) return false;

  let fieldValue: any;
  switch (condition.field) {
    case "severity":       fieldValue = alert.severity; break;
    case "riskScore":      fieldValue = alert.riskScore; break;
    case "confidence":     fieldValue = alert.confidence; break;
    case "sourceIp":       fieldValue = alert.sourceIp; break;
    case "actor.userId":   fieldValue = alert.actor.userId; break;
    case "actor.role":     fieldValue = alert.actor.role; break;
    case "actor.email":    fieldValue = alert.actor.email; break;
    case "reasons":        fieldValue = alert.reasons; break;
    default:               return false;
  }

  switch (condition.operator) {
    case "eq": return fieldValue === condition.value;
    case "neq": return fieldValue !== condition.value;
    case "contains": return Array.isArray(fieldValue) && fieldValue.includes(condition.value);
    case "contains_any": return Array.isArray(fieldValue) && Array.isArray(condition.value) && condition.value.some(v => fieldValue.includes(v as string));
    case "gt": return typeof fieldValue === "number" && typeof condition.value === "number" && fieldValue > condition.value;
    case "lt": return typeof fieldValue === "number" && typeof condition.value === "number" && fieldValue < condition.value;
    case "in": return Array.isArray(condition.value) && condition.value.includes(fieldValue);
    default: return false;
  }
}

export function buildRequestedActions(alert: ThreatAlert, policy: ResponsePolicy): PolicyActionType[] {
  const actions = new Set<PolicyActionType>();
  
  if (policy.rules && policy.rules.length > 0) {
    const sortedRules = [...policy.rules].sort((a, b) => b.priority - a.priority);
    for (const rule of sortedRules) {
      const match = rule.conditions.every(cond => evaluateCondition(cond, alert));
      if (match) {
        for (const action of rule.actions) {
          actions.add(action);
        }
      }
    }
  }

  // Fallback if no rules matched or if rules don't exist
  if (actions.size === 0) {
    if (alert.severity === "CRITICAL") {
      ["block_ip", "revoke_session", "freeze_session", "cancel_export_jobs", "disable_exports", "elevated_monitoring", "notify_admin", "notify_webhook", "analyst_review"].forEach(a => actions.add(a as PolicyActionType));
    } else if (alert.severity === "HIGH") {
      ["mark_session_high_risk", "step_up_mfa", "disable_exports", "notify_admin", "analyst_review"].forEach(a => actions.add(a as PolicyActionType));
    } else {
      actions.add("analyst_review");
    }
  }

  return Array.from(actions);
}

export function buildContainmentActions(request: ContainmentRequest, policy: ResponsePolicy): PolicyActionType[] {
  if (request.requestedActions && request.requestedActions.length > 0) {
    return request.requestedActions;
  }
  const actions: PolicyActionType[] = ["analyst_review"];
  if (request.sourceIp && policy.enableIpBlock) {
    actions.unshift("block_ip");
  }
  return actions;
}

export function createPolicyAction(
  alert: ThreatAlert,
  type: PolicyActionType,
  mode: ResponsePolicy["mode"],
  reason: string,
  evidence: string[],
  extras: Partial<PolicyAction> = {},
): PolicyAction {
  return {
    actionId: randomId("action"),
    alertId: alert.alertId,
    type,
    mode,
    status: mode === "enforce" ? "requested" : mode === "dry-run" ? "blocked" : "executed",
    createdAt: nowIso(),
    reason,
    evidence,
    expiresInMs: extras.expiresInMs,
    ...extras,
  };
}

export function wrapActionResult(actions: PolicyAction[]): ActionExecutionResult {
  return {
    actions,
    primaryAction: actions[0],
  };
}
