const DEFAULT_BASE_URL = "http://localhost:8000";
const DEFAULT_SOURCE = "adbis-browser-guard";
const WIDGET_STYLE_ID = "adbis-shield-widget-style";

function withBase(baseUrl = DEFAULT_BASE_URL) {
  return String(baseUrl || DEFAULT_BASE_URL).replace(/\/$/, "");
}

function nowIso() {
  return new Date().toISOString();
}

function randomId() {
  if (typeof globalThis.crypto !== "undefined" && typeof globalThis.crypto.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  return `${Date.now()}-${Math.floor(Math.random() * 1e9)}`;
}

function isBrowser() {
  return typeof window !== "undefined" && typeof document !== "undefined";
}

async function parseResponse(response) {
  const json = await response.json().catch(() => ({}));
  if (!response.ok) {
    const message = json.detail || json.error || `Request failed with status ${response.status}`;
    throw new Error(message);
  }
  return json;
}

function resolveDeviceFingerprint() {
  if (!isBrowser()) {
    return "node-client";
  }
  const ua = navigator.userAgent || "unknown-ua";
  const lang = navigator.language || "unknown-lang";
  const platform = navigator.platform || "unknown-platform";
  return `${platform}|${lang}|${ua}`.slice(0, 120);
}

function hashText(value = "") {
  let hash = 2166136261;
  const input = String(value || "");
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash += (hash << 1) + (hash << 4) + (hash << 7) + (hash << 8) + (hash << 24);
  }
  return `h${(hash >>> 0).toString(16)}`;
}

function resolveBrowserDNA() {
  if (!isBrowser()) {
    return "node-browser-dna";
  }
  const screenInfo = window.screen ? `${window.screen.width}x${window.screen.height}` : "no-screen";
  const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || "unknown-tz";
  const colorDepth = window.screen && window.screen.colorDepth ? window.screen.colorDepth : "na";
  const touch = typeof navigator.maxTouchPoints === "number" ? navigator.maxTouchPoints : 0;
  const hw = typeof navigator.hardwareConcurrency === "number" ? navigator.hardwareConcurrency : "na";
  const parts = [
    navigator.platform || "unknown-platform",
    navigator.language || "unknown-language",
    timezone,
    screenInfo,
    String(colorDepth),
    String(touch),
    String(hw),
  ];
  return hashText(parts.join("|"));
}

function readCookieValue(name) {
  if (!isBrowser()) {
    return "";
  }
  const prefix = `${name}=`;
  const parts = document.cookie ? document.cookie.split(";") : [];
  for (const raw of parts) {
    const part = raw.trim();
    if (part.startsWith(prefix)) {
      return part.slice(prefix.length);
    }
  }
  return "";
}

function ensureCookie(name, value) {
  if (!isBrowser()) {
    return;
  }
  const safeName = String(name || "adbis_sid");
  if (readCookieValue(safeName)) {
    return;
  }
  const safeValue = encodeURIComponent(String(value || randomId()));
  document.cookie = `${safeName}=${safeValue}; path=/; SameSite=Lax`;
}

function resolveSessionCookieHash(cookieName = "adbis_sid") {
  if (!isBrowser()) {
    return hashText("node-session");
  }
  ensureCookie(cookieName, randomId());
  const rawValue = decodeURIComponent(readCookieValue(cookieName) || "anonymous-session");
  return hashText(rawValue);
}

function estimateBehaviorAnomaly(velocity, baselineVelocity) {
  const baseline = Math.max(0.01, Number(baselineVelocity || 0));
  const ratio = Number(velocity || 0) / baseline;
  const normalized = Math.max(0, Math.min(1, ratio / 3));
  return Number(normalized.toFixed(3));
}

function defaultUserIdResolver() {
  if (!isBrowser()) {
    return "server-user";
  }
  return window.location.hostname || "browser-user";
}

function timestampLabel() {
  const value = new Date();
  const hh = String(value.getHours()).padStart(2, "0");
  const mm = String(value.getMinutes()).padStart(2, "0");
  const ss = String(value.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

function normalizeSeverity(value) {
  const normalized = String(value || "").toUpperCase();
  if (["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(normalized)) {
    return normalized;
  }
  return "LOW";
}

function isLikelyBreachAlert(alert = {}) {
  const severity = normalizeSeverity(alert.severity);
  const reasons = Array.isArray(alert?.deviations?.reasons) ? alert.deviations.reasons.map((x) => String(x)) : [];
  if (severity === "CRITICAL") {
    return true;
  }
  if (severity === "HIGH" && reasons.some((reason) => [
    "potential_data_breach",
    "bulk_sensitive_access",
    "exfil_pattern",
    "browser_dna_drift",
    "cookie_rotation",
  ].includes(reason))) {
    return true;
  }
  return false;
}

function ensureWidgetStyles() {
  if (!isBrowser()) {
    return;
  }
  if (document.getElementById(WIDGET_STYLE_ID)) {
    return;
  }

  const style = document.createElement("style");
  style.id = WIDGET_STYLE_ID;
  style.textContent = `
.adbis-shield-root { position: fixed; right: 18px; bottom: 18px; z-index: 999999; font-family: "Space Grotesk", "IBM Plex Sans", "Segoe UI", sans-serif; color: #f4fbff; }
.adbis-shield-toggle { all: unset; cursor: pointer; background: linear-gradient(135deg, #0f2a44, #0f7a6d); color: #f4fbff; padding: 10px 14px; border-radius: 12px; box-shadow: 0 12px 26px rgba(9, 28, 44, 0.35); font-size: 13px; font-weight: 700; letter-spacing: 0.01em; }
.adbis-shield-panel { width: min(380px, 92vw); margin-top: 10px; background: #101a2a; border: 1px solid #234462; border-radius: 14px; box-shadow: 0 20px 40px rgba(4, 12, 20, 0.45); overflow: hidden; }
.adbis-shield-panel[hidden] { display: none; }
.adbis-shield-head { padding: 12px 12px 10px; border-bottom: 1px solid #1d314a; background: linear-gradient(180deg, #11233a, #0d1a2b); }
.adbis-shield-title { font-size: 13px; font-weight: 700; margin: 0; }
.adbis-shield-state { margin-top: 6px; display: inline-flex; align-items: center; gap: 8px; font-size: 12px; color: #c7d9ea; }
.adbis-shield-dot { width: 8px; height: 8px; border-radius: 999px; background: #7089a3; box-shadow: 0 0 0 3px rgba(112, 137, 163, 0.2); }
.adbis-shield-dot[data-state='online'] { background: #2dc16e; box-shadow: 0 0 0 3px rgba(45, 193, 110, 0.22); }
.adbis-shield-dot[data-state='warning'] { background: #ffb020; box-shadow: 0 0 0 3px rgba(255, 176, 32, 0.22); }
.adbis-shield-body { padding: 11px 12px 12px; }
.adbis-shield-controls { display: flex; flex-wrap: wrap; gap: 7px; margin-bottom: 10px; }
.adbis-shield-btn { all: unset; cursor: pointer; border-radius: 8px; padding: 6px 9px; font-size: 12px; font-weight: 700; }
.adbis-shield-btn.main { color: #06141f; background: #57d2ff; }
.adbis-shield-btn.alt { color: #d8ebf8; background: #1a2f4a; }
.adbis-shield-btn.warn { color: #312300; background: #ffcc5a; }
.adbis-shield-btn:disabled { opacity: 0.6; cursor: not-allowed; }
.adbis-shield-metrics { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 6px; margin-bottom: 10px; }
.adbis-shield-metric { background: #16293e; border: 1px solid #254263; border-radius: 8px; padding: 6px; }
.adbis-shield-metric-label { display: block; font-size: 10px; color: #9bb4cc; text-transform: uppercase; letter-spacing: 0.04em; }
.adbis-shield-metric-value { display: block; margin-top: 2px; font-size: 14px; color: #f2fbff; font-weight: 700; }
.adbis-shield-subtitle { font-size: 11px; font-weight: 700; color: #9bb8d2; margin-bottom: 6px; letter-spacing: 0.03em; text-transform: uppercase; }
.adbis-shield-threats { list-style: none; margin: 0; padding: 0; max-height: 155px; overflow: auto; }
.adbis-shield-threat { border: 1px solid #24405d; background: #112236; border-radius: 8px; padding: 7px 8px; margin-bottom: 6px; }
.adbis-shield-threat:last-child { margin-bottom: 0; }
.adbis-shield-threat-head { display: flex; justify-content: space-between; gap: 8px; font-size: 11px; color: #bdd2e7; margin-bottom: 4px; }
.adbis-shield-severity { font-weight: 700; }
.adbis-shield-severity[data-level='LOW'] { color: #63c58f; }
.adbis-shield-severity[data-level='MEDIUM'] { color: #ffd067; }
.adbis-shield-severity[data-level='HIGH'] { color: #ff9d5d; }
.adbis-shield-severity[data-level='CRITICAL'] { color: #ff6666; }
.adbis-shield-threat-body { font-size: 11px; color: #dce9f4; line-height: 1.32; }
.adbis-shield-log { margin-top: 10px; border: 1px solid #223f5d; background: #0b1523; border-radius: 8px; padding: 7px; max-height: 120px; overflow: auto; }
.adbis-shield-log-line { font-size: 11px; color: #b7cce1; margin-bottom: 4px; line-height: 1.25; }
.adbis-shield-log-line:last-child { margin-bottom: 0; }
`;

  document.head.appendChild(style);
}

function resolveMountNode(target) {
  if (!isBrowser()) {
    return null;
  }
  if (typeof target === "string") {
    return document.querySelector(target);
  }
  if (target && typeof target.appendChild === "function") {
    return target;
  }
  return document.body;
}

class Emitter {
  constructor() {
    this.handlers = new Map();
  }

  on(event, handler) {
    const existing = this.handlers.get(event) || [];
    existing.push(handler);
    this.handlers.set(event, existing);
    return this;
  }

  off(event, handler) {
    const existing = this.handlers.get(event) || [];
    this.handlers.set(
      event,
      existing.filter((candidate) => candidate !== handler),
    );
    return this;
  }

  emit(event, payload) {
    const handlers = this.handlers.get(event) || [];
    for (const handler of handlers) {
      try {
        handler(payload);
      } catch {
        // Keep emitter resilient and never break main flow.
      }
    }
  }
}

function authHeaders(options = {}) {
  const headers = {};
  if (options.authToken) {
    headers.Authorization = `Bearer ${options.authToken}`;
  }
  if (options.apiKey) {
    headers["X-API-Key"] = options.apiKey;
  }
  return headers;
}

export async function health(baseUrl = DEFAULT_BASE_URL) {
  const response = await fetch(`${withBase(baseUrl)}/health`);
  return parseResponse(response);
}

export async function runRealtimeDemo(options = {}) {
  const { baseUrl = DEFAULT_BASE_URL, source = "github_events", maxEvents = 25 } = options;
  const response = await fetch(`${withBase(baseUrl)}/demo/realtime/run`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ source, max_events: maxEvents }),
  });
  return parseResponse(response);
}

export async function runAttackDemo(options = {}) {
  const {
    baseUrl = DEFAULT_BASE_URL,
    scenario = "lotl_powershell",
    entityId = "red-team@corp.local",
    maxEvents = 8,
    watchSeconds = 4,
    autoResponsePolicy = true,
  } = options;

  const response = await fetch(`${withBase(baseUrl)}/demo/attack/run`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      scenario,
      entity_id: entityId,
      max_events: maxEvents,
      watch_seconds: watchSeconds,
      auto_response_policy: autoResponsePolicy,
    }),
  });
  return parseResponse(response);
}

export async function getCorrelationSummary(correlationId, baseUrl = DEFAULT_BASE_URL) {
  const encoded = encodeURIComponent(correlationId);
  const response = await fetch(`${withBase(baseUrl)}/demo/correlation/${encoded}`);
  return parseResponse(response);
}

export async function requestTwoFactorChallenge(options = {}) {
  const {
    baseUrl = DEFAULT_BASE_URL,
    authToken,
    entityId,
    reason = "risk_based_authentication",
    riskScore = 70,
    cookieHash,
    deviceFingerprint,
    browserDna,
    expiresInSeconds = 300,
  } = options;

  if (!entityId) {
    throw new Error("entityId is required for 2FA challenge");
  }

  const response = await fetch(`${withBase(baseUrl)}/auth/2fa/challenge`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...authHeaders({ authToken }),
    },
    body: JSON.stringify({
      entity_id: entityId,
      reason,
      risk_score: Number(riskScore),
      cookie_hash: cookieHash || null,
      device_fingerprint: deviceFingerprint || null,
      browser_dna: browserDna || null,
      expires_in_seconds: Number(expiresInSeconds),
    }),
  });
  return parseResponse(response);
}

export async function getTwoFactorChallengeStatus(challengeId, options = {}) {
  const { baseUrl = DEFAULT_BASE_URL, authToken } = options;
  if (!challengeId) {
    throw new Error("challengeId is required");
  }
  const response = await fetch(`${withBase(baseUrl)}/auth/2fa/challenge/${encodeURIComponent(challengeId)}`, {
    headers: {
      ...authHeaders({ authToken }),
    },
  });
  return parseResponse(response);
}

export async function verifyTwoFactorChallenge(options = {}) {
  const {
    baseUrl = DEFAULT_BASE_URL,
    challengeId,
    otpCode,
    cookieHash,
    deviceFingerprint,
    browserDna,
  } = options;

  if (!challengeId || !otpCode) {
    throw new Error("challengeId and otpCode are required");
  }

  const response = await fetch(`${withBase(baseUrl)}/auth/2fa/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      challenge_id: challengeId,
      otp_code: otpCode,
      cookie_hash: cookieHash || null,
      device_fingerprint: deviceFingerprint || null,
      browser_dna: browserDna || null,
    }),
  });
  return parseResponse(response);
}

export class ADBISClient {
  constructor(options = {}) {
    this.options = {
      baseUrl: DEFAULT_BASE_URL,
      source: DEFAULT_SOURCE,
      flushIntervalMs: 3000,
      maxBatchSize: 20,
      pollIntervalMs: 4000,
      autoCapture: true,
      sessionCookieName: "adbis_sid",
      ...options,
    };

    this.emitter = new Emitter();
    this.queue = [];
    this.started = false;
    this.flushTimer = null;
    this.pollTimer = null;
    this.cleanupFns = [];
    this.seenAlertIds = new Set();
    this.behavior = {
      lastEventAt: Date.now(),
      baselineVelocity: 1,
      lastVelocity: 1,
    };
  }

  on(event, handler) {
    this.emitter.on(event, handler);
    return this;
  }

  off(event, handler) {
    this.emitter.off(event, handler);
    return this;
  }

  async connect() {
    if (this.started) {
      return this;
    }
    this.started = true;
    this.flushTimer = setInterval(() => {
      this.flushTelemetry().catch((error) => this.emitter.emit("error", error));
    }, this.options.flushIntervalMs);

    if (this.options.autoCapture) {
      this.startAutoCapture();
    }
    await this.ensureAuthToken();

    if (this.options.authToken) {
      this.startThreatPolling();
    }

    this.emitter.emit("status", { state: "connected" });
    return this;
  }

  async ensureAuthToken() {
    if (this.options.authToken || this.options.autoAcquireToken === false) {
      return;
    }
    try {
      const response = await fetch(`${withBase(this.options.baseUrl)}/demo/admin/token`, {
        method: "POST",
      });
      if (!response.ok) {
        return;
      }
      const payload = await parseResponse(response);
      if (payload && payload.access_token) {
        this.options.authToken = payload.access_token;
        this.emitter.emit("status", { state: "token-acquired", source: payload.source || "auto" });
      }
    } catch {
      // Ignore token auto-fetch failures and continue in telemetry-only mode.
    }
  }

  async requestTwoFactorChallenge(options = {}) {
    await this.ensureAuthToken();
    return requestTwoFactorChallenge({
      baseUrl: this.options.baseUrl,
      authToken: this.options.authToken,
      entityId: options.entityId || this.options.entityId || defaultUserIdResolver(),
      reason: options.reason,
      riskScore: options.riskScore,
      cookieHash: options.cookieHash || resolveSessionCookieHash(this.options.sessionCookieName),
      deviceFingerprint: options.deviceFingerprint || resolveDeviceFingerprint(),
      browserDna: options.browserDna || resolveBrowserDNA(),
      expiresInSeconds: options.expiresInSeconds,
    });
  }

  async getTwoFactorChallengeStatus(challengeId) {
    await this.ensureAuthToken();
    return getTwoFactorChallengeStatus(challengeId, {
      baseUrl: this.options.baseUrl,
      authToken: this.options.authToken,
    });
  }

  async verifyTwoFactorChallenge(options = {}) {
    return verifyTwoFactorChallenge({
      baseUrl: this.options.baseUrl,
      challengeId: options.challengeId,
      otpCode: options.otpCode,
      cookieHash: options.cookieHash || resolveSessionCookieHash(this.options.sessionCookieName),
      deviceFingerprint: options.deviceFingerprint || resolveDeviceFingerprint(),
      browserDna: options.browserDna || resolveBrowserDNA(),
    });
  }

  disconnect() {
    this.started = false;
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
      this.flushTimer = null;
    }
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    for (const cleanup of this.cleanupFns) {
      try {
        cleanup();
      } catch {
        // no-op
      }
    }
    this.cleanupFns = [];
    this.emitter.emit("status", { state: "disconnected" });
  }

  normalizeEvent(payload = {}) {
    const locationPath = isBrowser() ? `${window.location.pathname}${window.location.search}` : "server";
    const userResolver = this.options.userIdResolver || defaultUserIdResolver;
    const userId = payload.user_id || userResolver();
    const cookieHash = payload.session_cookie_hash || resolveSessionCookieHash(this.options.sessionCookieName);
    const browserDna = payload.browser_dna || resolveBrowserDNA();
    const behaviorVelocity = Number(payload.behavior_velocity ?? this.behavior.lastVelocity ?? 0);
    const behaviorAnomalyScore = Number(
      payload.behavior_anomaly_score ?? estimateBehaviorAnomaly(behaviorVelocity, this.behavior.baselineVelocity),
    );

    return {
      source: payload.source || this.options.source || DEFAULT_SOURCE,
      user_id: userId,
      ip: payload.ip || "browser-client",
      user_agent: payload.user_agent || (isBrowser() ? navigator.userAgent : "node-client"),
      event_type: payload.event_type || "browser_event",
      resource: payload.resource || locationPath,
      sensitivity: payload.sensitivity || "low",
      access_count: Number(payload.access_count || 1),
      timestamp: payload.timestamp || nowIso(),
      geo: payload.geo || "unknown",
      device_fingerprint: payload.device_fingerprint || resolveDeviceFingerprint(),
      session_cookie_hash: cookieHash,
      browser_dna: browserDna,
      behavior_velocity: Number.isFinite(behaviorVelocity) ? behaviorVelocity : 0,
      behavior_anomaly_score: Number.isFinite(behaviorAnomalyScore) ? behaviorAnomalyScore : 0,
      failed_2fa_attempts: Number(payload.failed_2fa_attempts || 0),
    };
  }

  track(payload = {}, options = {}) {
    const event = this.normalizeEvent(payload);
    const velocity = Number(event.behavior_velocity || 0);
    if (Number.isFinite(velocity) && velocity >= 0) {
      const alpha = 0.15;
      this.behavior.baselineVelocity = (this.behavior.baselineVelocity * (1 - alpha)) + (velocity * alpha);
      this.behavior.lastVelocity = velocity;
      this.behavior.lastEventAt = Date.now();
    }
    this.queue.push(event);
    if (this.queue.length >= this.options.maxBatchSize || options.immediate) {
      this.flushTelemetry().catch((error) => this.emitter.emit("error", error));
    }
    this.emitter.emit("telemetry:queued", event);
    return event;
  }

  async flushTelemetry() {
    if (this.queue.length === 0) {
      return { sent: 0 };
    }
    const batch = this.queue.splice(0, this.options.maxBatchSize);
    const correlationId = randomId();

    const response = await fetch(`${withBase(this.options.baseUrl)}/telemetry/batch?correlation_id=${encodeURIComponent(correlationId)}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(this.options),
      },
      body: JSON.stringify({ events: batch }),
    });
    const result = await parseResponse(response);
    this.emitter.emit("telemetry:sent", {
      correlation_id: correlationId,
      sent: batch.length,
      result,
    });
    return { correlation_id: correlationId, sent: batch.length, result };
  }

  startAutoCapture() {
    if (!isBrowser()) {
      return;
    }

    const computeVelocity = () => {
      const now = Date.now();
      const elapsedMs = Math.max(1, now - this.behavior.lastEventAt);
      const velocity = Math.min(20, 1000 / elapsedMs);
      this.behavior.lastEventAt = now;
      this.behavior.lastVelocity = velocity;
      return velocity;
    };

    const onClick = (event) => {
      const target = event.target;
      const tag = target && target.tagName ? target.tagName.toLowerCase() : "unknown";
      const id = target && target.id ? `#${target.id}` : "";
      const velocity = computeVelocity();
      this.track({
        event_type: "ui_click",
        resource: `${window.location.pathname} ${tag}${id}`,
        sensitivity: "low",
        behavior_velocity: velocity,
        behavior_anomaly_score: estimateBehaviorAnomaly(velocity, this.behavior.baselineVelocity),
      });
    };

    const onSubmit = (event) => {
      const form = event.target;
      const formId = form && form.id ? `#${form.id}` : "form";
      const velocity = computeVelocity();
      this.track({
        event_type: "form_submit",
        resource: `${window.location.pathname} ${formId}`,
        sensitivity: "medium",
        behavior_velocity: velocity,
        behavior_anomaly_score: estimateBehaviorAnomaly(velocity, this.behavior.baselineVelocity),
      });
    };

    const onError = (event) => {
      const velocity = computeVelocity();
      this.track(
        {
          event_type: "js_error",
          resource: `${event.filename || "unknown"}:${event.lineno || 0}`,
          sensitivity: "high",
          access_count: 5,
          behavior_velocity: velocity,
          behavior_anomaly_score: estimateBehaviorAnomaly(velocity, this.behavior.baselineVelocity),
        },
        { immediate: true },
      );
    };

    const onUnhandled = () => {
      const velocity = computeVelocity();
      this.track(
        {
          event_type: "promise_rejection",
          resource: window.location.pathname,
          sensitivity: "high",
          access_count: 4,
          behavior_velocity: velocity,
          behavior_anomaly_score: estimateBehaviorAnomaly(velocity, this.behavior.baselineVelocity),
        },
        { immediate: true },
      );
    };

    document.addEventListener("click", onClick, { passive: true });
    document.addEventListener("submit", onSubmit, true);
    window.addEventListener("error", onError);
    window.addEventListener("unhandledrejection", onUnhandled);

    this.cleanupFns.push(() => document.removeEventListener("click", onClick));
    this.cleanupFns.push(() => document.removeEventListener("submit", onSubmit, true));
    this.cleanupFns.push(() => window.removeEventListener("error", onError));
    this.cleanupFns.push(() => window.removeEventListener("unhandledrejection", onUnhandled));
  }

  startThreatPolling() {
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
    }

    const pollOnce = async () => {
      const response = await fetch(`${withBase(this.options.baseUrl)}/alerts?limit=30`, {
        headers: {
          ...authHeaders(this.options),
        },
      });
      const data = await parseResponse(response);
      const alerts = data.items || [];

      for (const alert of alerts) {
        if (!alert || !alert.alert_id) {
          continue;
        }
        if (this.options.entityId && alert.entity_id !== this.options.entityId) {
          continue;
        }
        if (this.seenAlertIds.has(alert.alert_id)) {
          continue;
        }
        this.seenAlertIds.add(alert.alert_id);
        this.emitter.emit("threat", alert);
        if (isLikelyBreachAlert(alert)) {
          this.emitter.emit("breach", alert);
        }
      }
    };

    this.pollTimer = setInterval(() => {
      pollOnce().catch((error) => this.emitter.emit("error", error));
    }, this.options.pollIntervalMs);
    pollOnce().catch((error) => this.emitter.emit("error", error));
  }

  async runAttackScenario(options = {}) {
    const result = await runAttackDemo({
      baseUrl: this.options.baseUrl,
      scenario: options.scenario || "lotl_powershell",
      entityId: options.entityId || this.options.entityId || "red-team@corp.local",
      maxEvents: options.maxEvents || 8,
      watchSeconds: options.watchSeconds || 4,
      autoResponsePolicy: options.autoResponsePolicy !== false,
    });
    this.emitter.emit("attack", result);
    return result;
  }

  async watchCorrelation(correlationId, options = {}) {
    const attempts = Number(options.attempts || 20);
    const intervalMs = Number(options.intervalMs || 1000);
    for (let i = 0; i < attempts; i += 1) {
      const summary = await getCorrelationSummary(correlationId, this.options.baseUrl);
      const counts = summary.counts || {};
      this.emitter.emit("summary", summary);
      if ((counts.audit_records || 0) > 0 || i === attempts - 1) {
        return summary;
      }
      await new Promise((resolve) => setTimeout(resolve, intervalMs));
    }
    return { correlation_id: correlationId, counts: {} };
  }
}

export function createClient(options = {}) {
  return new ADBISClient(options);
}

export class ADBISShieldWidget {
  constructor(options = {}) {
    this.options = {
      title: "ADBIS Sight Guard",
      mount: null,
      autoStart: true,
      maxAlerts: 8,
      healthIntervalMs: 15000,
      realtimeSource: "github_events",
      realtimeMaxEvents: 25,
      attackScenario: "lotl_powershell",
      attackEntityId: options.entityId || defaultUserIdResolver(),
      attackMaxEvents: 8,
      attackWatchSeconds: 4,
      ...options,
    };

    this.client = options.client instanceof ADBISClient ? options.client : new ADBISClient(options);
    this.mounted = false;
    this.started = false;
    this.alerts = [];
    this.logLines = [];
    this.healthTimer = null;
    this.handlers = null;

    this.root = null;
    this.panel = null;
    this.toggleBtn = null;
    this.stateDot = null;
    this.stateText = null;
    this.metrics = null;
    this.threatList = null;
    this.logNode = null;
    this.startBtn = null;
    this.liveBtn = null;
    this.attackBtn = null;
  }

  mount(target = this.options.mount) {
    if (!isBrowser()) {
      throw new Error("ADBISShieldWidget can only mount in browser environments");
    }
    if (this.mounted) {
      return this;
    }

    ensureWidgetStyles();
    const host = resolveMountNode(target);
    if (!host) {
      throw new Error("Unable to resolve mount element for ADBISShieldWidget");
    }

    const root = document.createElement("div");
    root.className = "adbis-shield-root";

    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = "adbis-shield-toggle";
    toggleBtn.textContent = "ADBIS Live Defense";

    const panel = document.createElement("section");
    panel.className = "adbis-shield-panel";
    panel.hidden = false;

    const head = document.createElement("div");
    head.className = "adbis-shield-head";

    const title = document.createElement("p");
    title.className = "adbis-shield-title";
    title.textContent = String(this.options.title || "ADBIS Sight Guard");

    const state = document.createElement("div");
    state.className = "adbis-shield-state";

    const stateDot = document.createElement("span");
    stateDot.className = "adbis-shield-dot";
    stateDot.dataset.state = "warning";

    const stateText = document.createElement("span");
    stateText.textContent = "Not connected";

    state.appendChild(stateDot);
    state.appendChild(stateText);
    head.appendChild(title);
    head.appendChild(state);

    const body = document.createElement("div");
    body.className = "adbis-shield-body";

    const controls = document.createElement("div");
    controls.className = "adbis-shield-controls";

    const startBtn = document.createElement("button");
    startBtn.type = "button";
    startBtn.className = "adbis-shield-btn main";
    startBtn.textContent = "Start";

    const liveBtn = document.createElement("button");
    liveBtn.type = "button";
    liveBtn.className = "adbis-shield-btn alt";
    liveBtn.textContent = "Run Live Feed";

    const attackBtn = document.createElement("button");
    attackBtn.type = "button";
    attackBtn.className = "adbis-shield-btn warn";
    attackBtn.textContent = "Run Attack Lab";

    controls.appendChild(startBtn);
    controls.appendChild(liveBtn);
    controls.appendChild(attackBtn);

    const metrics = document.createElement("div");
    metrics.className = "adbis-shield-metrics";
    metrics.innerHTML = `
      <div class="adbis-shield-metric"><span class="adbis-shield-metric-label">Alerts</span><span class="adbis-shield-metric-value" data-key="alerts">0</span></div>
      <div class="adbis-shield-metric"><span class="adbis-shield-metric-label">Enrich</span><span class="adbis-shield-metric-value" data-key="enrichments">0</span></div>
      <div class="adbis-shield-metric"><span class="adbis-shield-metric-label">Response</span><span class="adbis-shield-metric-value" data-key="responses">0</span></div>
      <div class="adbis-shield-metric"><span class="adbis-shield-metric-label">Audit</span><span class="adbis-shield-metric-value" data-key="audit_records">0</span></div>
    `;

    const subtitle = document.createElement("div");
    subtitle.className = "adbis-shield-subtitle";
    subtitle.textContent = "Live Threat Stream";

    const threatList = document.createElement("ul");
    threatList.className = "adbis-shield-threats";

    const logTitle = document.createElement("div");
    logTitle.className = "adbis-shield-subtitle";
    logTitle.style.marginTop = "10px";
    logTitle.textContent = "Defense Log";

    const logNode = document.createElement("div");
    logNode.className = "adbis-shield-log";

    body.appendChild(controls);
    body.appendChild(metrics);
    body.appendChild(subtitle);
    body.appendChild(threatList);
    body.appendChild(logTitle);
    body.appendChild(logNode);

    panel.appendChild(head);
    panel.appendChild(body);
    root.appendChild(toggleBtn);
    root.appendChild(panel);
    host.appendChild(root);

    this.root = root;
    this.panel = panel;
    this.toggleBtn = toggleBtn;
    this.stateDot = stateDot;
    this.stateText = stateText;
    this.metrics = metrics;
    this.threatList = threatList;
    this.logNode = logNode;
    this.startBtn = startBtn;
    this.liveBtn = liveBtn;
    this.attackBtn = attackBtn;

    toggleBtn.addEventListener("click", () => {
      panel.hidden = !panel.hidden;
    });

    startBtn.addEventListener("click", () => {
      if (this.started) {
        this.stop();
      } else {
        this.start().catch((error) => this.writeLog(`start failed: ${error.message || error}`, "warning"));
      }
    });

    liveBtn.addEventListener("click", () => {
      this.runRealtimeDemo().catch((error) => this.writeLog(`live demo failed: ${error.message || error}`, "warning"));
    });

    attackBtn.addEventListener("click", () => {
      this.runAttackDemo().catch((error) => this.writeLog(`attack demo failed: ${error.message || error}`, "warning"));
    });

    this.mounted = true;
    this.updateConnectionState("warning", "Waiting to start");
    this.writeLog("widget mounted");
    this.renderThreats();

    if (this.options.autoStart !== false) {
      this.start().catch((error) => this.writeLog(`auto start failed: ${error.message || error}`, "warning"));
    }

    return this;
  }

  bindClientEvents() {
    if (this.handlers) {
      return;
    }
    const onThreat = (alert) => {
      this.pushAlert(alert);
      this.writeLog(
        `threat ${normalizeSeverity(alert.severity)} risk=${alert.risk_score || "?"} entity=${alert.entity_id || "unknown"}`,
        "info",
      );
    };
    const onSummary = (summary) => {
      this.renderSummary(summary);
    };
    const onTelemetry = (payload) => {
      this.writeLog(`telemetry sent ${payload.sent} events corr=${payload.correlation_id}`, "info");
    };
    const onStatus = (payload) => {
      if (!payload || !payload.state) {
        return;
      }
      if (payload.state === "connected") {
        this.updateConnectionState("online", "Connected");
      } else if (payload.state === "disconnected") {
        this.updateConnectionState("warning", "Disconnected");
      } else if (payload.state === "token-acquired") {
        this.writeLog(`auth token acquired (${payload.source || "auto"})`, "info");
      }
    };
    const onError = (error) => {
      const message = error && error.message ? error.message : String(error);
      this.updateConnectionState("warning", "Degraded");
      this.writeLog(`error: ${message}`, "warning");
    };
    const onBreach = (alert) => {
      this.writeLog(
        `BREACH signal ${normalizeSeverity(alert.severity)} risk=${alert.risk_score || "?"} alert=${alert.alert_id || "unknown"}`,
        "warning",
      );
    };

    this.handlers = { onThreat, onSummary, onTelemetry, onStatus, onError, onBreach };
    this.client.on("threat", onThreat);
    this.client.on("breach", onBreach);
    this.client.on("summary", onSummary);
    this.client.on("telemetry:sent", onTelemetry);
    this.client.on("status", onStatus);
    this.client.on("error", onError);
  }

  unbindClientEvents() {
    if (!this.handlers) {
      return;
    }
    this.client.off("threat", this.handlers.onThreat);
    this.client.off("breach", this.handlers.onBreach);
    this.client.off("summary", this.handlers.onSummary);
    this.client.off("telemetry:sent", this.handlers.onTelemetry);
    this.client.off("status", this.handlers.onStatus);
    this.client.off("error", this.handlers.onError);
    this.handlers = null;
  }

  updateConnectionState(state, text) {
    if (this.stateDot) {
      this.stateDot.dataset.state = state;
    }
    if (this.stateText) {
      this.stateText.textContent = text;
    }
    if (this.startBtn) {
      this.startBtn.textContent = this.started ? "Pause" : "Start";
    }
  }

  setActionButtonsLoading(loading) {
    if (this.liveBtn) {
      this.liveBtn.disabled = loading;
    }
    if (this.attackBtn) {
      this.attackBtn.disabled = loading;
    }
  }

  writeLog(message, level = "info") {
    const line = `${timestampLabel()} ${String(message)}`;
    this.logLines.unshift({ line, level });
    this.logLines = this.logLines.slice(0, 40);

    if (!this.logNode) {
      return;
    }
    this.logNode.innerHTML = "";
    for (const item of this.logLines) {
      const node = document.createElement("div");
      node.className = "adbis-shield-log-line";
      node.textContent = item.level === "warning" ? `! ${item.line}` : item.line;
      this.logNode.appendChild(node);
    }
  }

  pushAlert(alert) {
    if (!alert || !alert.alert_id) {
      return;
    }
    this.alerts = [alert, ...this.alerts.filter((item) => item.alert_id !== alert.alert_id)].slice(0, this.options.maxAlerts);
    this.renderThreats();
  }

  renderThreats() {
    if (!this.threatList) {
      return;
    }
    this.threatList.innerHTML = "";

    if (this.alerts.length === 0) {
      const empty = document.createElement("li");
      empty.className = "adbis-shield-threat";
      empty.textContent = "No threats observed yet. Keep the defense running.";
      this.threatList.appendChild(empty);
      return;
    }

    for (const alert of this.alerts) {
      const severity = normalizeSeverity(alert.severity);

      const row = document.createElement("li");
      row.className = "adbis-shield-threat";

      const head = document.createElement("div");
      head.className = "adbis-shield-threat-head";

      const sevNode = document.createElement("span");
      sevNode.className = "adbis-shield-severity";
      sevNode.dataset.level = severity;
      sevNode.textContent = severity;

      const scoreNode = document.createElement("span");
      scoreNode.textContent = `risk ${alert.risk_score || "?"}`;

      head.appendChild(sevNode);
      head.appendChild(scoreNode);

      const body = document.createElement("div");
      body.className = "adbis-shield-threat-body";
      body.textContent = `${alert.entity_id || "unknown"} :: ${alert.alert_id || "no-id"}`;

      row.appendChild(head);
      row.appendChild(body);
      this.threatList.appendChild(row);
    }
  }

  renderSummary(summary = {}) {
    const counts = summary.counts || {};
    if (this.metrics) {
      const mapping = {
        alerts: counts.alerts || 0,
        enrichments: counts.enrichments || 0,
        responses: counts.responses || 0,
        audit_records: counts.audit_records || 0,
      };
      this.metrics.querySelectorAll("[data-key]").forEach((node) => {
        const key = node.dataset.key;
        node.textContent = String(mapping[key] || 0);
      });
    }

    const summaryAlerts = Array.isArray(summary.alerts) ? summary.alerts : [];
    for (const alert of summaryAlerts) {
      this.pushAlert(alert);
    }

    if (summary.correlation_id) {
      this.writeLog(`correlation ${summary.correlation_id} alerts=${counts.alerts || 0} responses=${counts.responses || 0}`);
    }
  }

  async refreshHealth() {
    const result = await health(this.client.options.baseUrl);
    this.writeLog(`health ${result.status || "ok"}`);
    if (this.started) {
      this.updateConnectionState("online", "Connected");
    }
    return result;
  }

  async start() {
    if (this.started) {
      return this;
    }
    this.started = true;
    this.bindClientEvents();
    await this.client.connect();
    this.updateConnectionState("online", "Connected");
    this.writeLog("defense engine started");

    try {
      await this.refreshHealth();
    } catch (error) {
      this.writeLog(`health check failed: ${error.message || error}`, "warning");
    }

    this.healthTimer = setInterval(() => {
      this.refreshHealth().catch((error) => this.writeLog(`health check failed: ${error.message || error}`, "warning"));
    }, this.options.healthIntervalMs);

    this.updateConnectionState("online", "Connected");
    return this;
  }

  stop() {
    this.started = false;
    if (this.healthTimer) {
      clearInterval(this.healthTimer);
      this.healthTimer = null;
    }
    this.unbindClientEvents();
    this.client.disconnect();
    this.updateConnectionState("warning", "Paused");
    this.writeLog("defense engine paused");
  }

  destroy() {
    this.stop();
    if (this.root && this.root.parentNode) {
      this.root.parentNode.removeChild(this.root);
    }
    this.root = null;
    this.mounted = false;
  }

  async runRealtimeDemo(options = {}) {
    this.setActionButtonsLoading(true);
    try {
      const result = await runRealtimeDemo({
        baseUrl: this.client.options.baseUrl,
        source: options.source || this.options.realtimeSource,
        maxEvents: Number(options.maxEvents || this.options.realtimeMaxEvents),
      });
      this.writeLog(`live run accepted corr=${result.correlation_id}`);
      const summary = await this.client.watchCorrelation(result.correlation_id, {
        attempts: Number(options.attempts || 30),
        intervalMs: Number(options.intervalMs || 1000),
      });
      this.renderSummary(summary);
      return { result, summary };
    } finally {
      this.setActionButtonsLoading(false);
    }
  }

  async runAttackDemo(options = {}) {
    this.setActionButtonsLoading(true);
    try {
      const result = await this.client.runAttackScenario({
        scenario: options.scenario || this.options.attackScenario,
        entityId: options.entityId || this.options.attackEntityId,
        maxEvents: Number(options.maxEvents || this.options.attackMaxEvents),
        watchSeconds: Number(options.watchSeconds || this.options.attackWatchSeconds),
        autoResponsePolicy: options.autoResponsePolicy !== false,
      });
      const summary = result.summary || (await this.client.watchCorrelation(result.correlation_id));
      this.renderSummary(summary);
      this.writeLog(`attack run ${result.scenario} corr=${result.correlation_id}`);
      return { result, summary };
    } finally {
      this.setActionButtonsLoading(false);
    }
  }

  track(payload = {}, options = {}) {
    return this.client.track(payload, options);
  }
}

export function createShieldWidget(options = {}) {
  return new ADBISShieldWidget(options);
}

export function installADBISProtection(options = {}) {
  const widget = new ADBISShieldWidget({ autoStart: true, ...options });
  widget.mount(options.mount);
  return {
    client: widget.client,
    widget,
  };
}

export default {
  ADBISClient,
  ADBISShieldWidget,
  createClient,
  createShieldWidget,
  installADBISProtection,
  health,
  runRealtimeDemo,
  runAttackDemo,
  getCorrelationSummary,
  requestTwoFactorChallenge,
  getTwoFactorChallengeStatus,
  verifyTwoFactorChallenge,
};
