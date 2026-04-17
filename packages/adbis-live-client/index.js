const DEFAULT_BASE_URL = "http://localhost:8000";
const DEFAULT_SOURCE = "adbis-browser-guard";
const WIDGET_STYLE_ID = "adbis-shield-widget-style";
const SDK_SCHEMA_VERSION = "2.0";
const WIDGET_UI_VERSION = "0.6.3";

const SECRET_TOKEN_RE = /(token|password|secret|api[_-]?key|authorization|bearer|session)=([^&\s]+)/gi;
const MITRE_REASON_TAGS = {
  credential_stuffing: "TA0006:T1110",
  repeated_2fa_failure: "TA0006:T1110",
  browser_dna_drift_local: "TA0005:T1550",
  device_fingerprint_drift_local: "TA0001:T1078",
  network_failure_signal: "TA0010:T1048",
  runtime_failure_signal: "TA0002:T1059",
  potential_data_breach: "TA0010:T1020",
};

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

function isFailureEventType(value = "") {
  const eventType = String(value || "").toLowerCase();
  return eventType === "js_error" || eventType === "promise_rejection" || eventType.includes("failed") || eventType.includes("exception");
}

function isLocalBaseUrl(baseUrl = DEFAULT_BASE_URL) {
  try {
    const url = new URL(withBase(baseUrl));
    const host = String(url.hostname || "").toLowerCase();
    return host === "localhost" || host === "127.0.0.1" || host.endsWith(".local");
  } catch {
    return true;
  }
}

function inferMode(mode, source) {
  const raw = String(mode || "").toLowerCase();
  if (raw === "observed" || raw === "synthetic") {
    return raw;
  }
  const src = String(source || "").toLowerCase();
  if (src.startsWith("attack-lab:") || src.startsWith("demo-") || src.includes("synthetic")) {
    return "synthetic";
  }
  return "observed";
}

function watermarkAlert(alert = {}) {
  const mode = inferMode(alert.mode, alert.source || alert?.deviations?.event?.source);
  if (mode === "synthetic") {
    return {
      ...alert,
      mode,
      demo_watermark: alert.demo_watermark || "DEMO / SYNTHETIC SIGNAL",
      schema_version: alert.schema_version || SDK_SCHEMA_VERSION,
    };
  }
  return {
    ...alert,
    mode,
    schema_version: alert.schema_version || SDK_SCHEMA_VERSION,
  };
}

function resolveDebugHeaders(options = {}, context = {}) {
  if (typeof options.debugSignatureProvider !== "function") {
    return {};
  }
  try {
    const headers = options.debugSignatureProvider({
      method: context.method || "GET",
      path: context.path || "/",
      timestamp: Date.now(),
    });
    if (!headers || typeof headers !== "object") {
      return {};
    }
    return headers;
  } catch {
    return {};
  }
}

function resolveProductionMode(options = {}, baseUrl = DEFAULT_BASE_URL) {
  const legacyStrict = options.strictProductionMode !== false;
  const legacyAllowDemo = options.allowDemoEndpoints === true;
  const rawMode = options.productionMode && typeof options.productionMode === "object" ? options.productionMode : {};

  const enabled = typeof rawMode.enabled === "boolean" ? rawMode.enabled : legacyStrict;
  const allowDemoEndpoints = typeof rawMode.allowDemoEndpoints === "boolean"
    ? rawMode.allowDemoEndpoints
    : legacyAllowDemo;
  const localOnlyDemoOptIn = typeof rawMode.localOnlyDemoOptIn === "boolean"
    ? rawMode.localOnlyDemoOptIn
    : true;
  const demoOptedIn = allowDemoEndpoints === true;
  const blockedByLocalPolicy = localOnlyDemoOptIn && !isLocalBaseUrl(baseUrl);
  const blockDemoRequests = enabled ? (!demoOptedIn || blockedByLocalPolicy) : false;

  return {
    enabled,
    allowDemoEndpoints,
    localOnlyDemoOptIn,
    demoOptedIn,
    blockDemoRequests,
  };
}

function shouldBlockDemoRequest(options = {}, baseUrl = DEFAULT_BASE_URL) {
  return resolveProductionMode(options, baseUrl).blockDemoRequests;
}

function resolveAutonomousResponseConfig(options = {}) {
  const defaults = {
    enabled: true,
    severityLevels: ["HIGH", "CRITICAL"],
    cooldownMs: 120000,
    dedupWindowMs: 300000,
    actions: {
      blockIp: true,
      revokeToken: false,
      stepUpAuth: false,
    },
    mitigation: {
      blockIpEndpoints: ["/mitigation/block-ip", "/response/block-ip", "/actions/block-ip"],
      revokeTokenEndpoints: ["/auth/revoke", "/response/revoke-token"],
      stepUpEndpoints: ["/auth/step-up", "/response/step-up"],
      requestTimeoutMs: 3500,
      retryAttempts: 1,
    },
  };

  const input = options.autonomousResponse && typeof options.autonomousResponse === "object"
    ? options.autonomousResponse
    : {};
  const inputActions = input.actions && typeof input.actions === "object" ? input.actions : {};
  const inputMitigation = input.mitigation && typeof input.mitigation === "object" ? input.mitigation : {};

  return {
    ...defaults,
    ...input,
    severityLevels: Array.isArray(input.severityLevels)
      ? input.severityLevels.map((value) => normalizeSeverity(value))
      : defaults.severityLevels,
    actions: {
      ...defaults.actions,
      ...inputActions,
    },
    mitigation: {
      ...defaults.mitigation,
      ...inputMitigation,
      blockIpEndpoints: Array.isArray(inputMitigation.blockIpEndpoints)
        ? inputMitigation.blockIpEndpoints.map((value) => String(value))
        : defaults.mitigation.blockIpEndpoints,
      revokeTokenEndpoints: Array.isArray(inputMitigation.revokeTokenEndpoints)
        ? inputMitigation.revokeTokenEndpoints.map((value) => String(value))
        : defaults.mitigation.revokeTokenEndpoints,
      stepUpEndpoints: Array.isArray(inputMitigation.stepUpEndpoints)
        ? inputMitigation.stepUpEndpoints.map((value) => String(value))
        : defaults.mitigation.stepUpEndpoints,
    },
  };
}

function resolveIntegrationSinksConfig(options = {}) {
  const defaults = {
    enabled: false,
    retryAttempts: 1,
    timeoutMs: 3000,
    sinks: [],
  };
  const input = options.integrationSinks && typeof options.integrationSinks === "object"
    ? options.integrationSinks
    : {};

  const normalizedSinks = Array.isArray(input.sinks)
    ? input.sinks
      .filter((sink) => sink && sink.endpoint)
      .map((sink, index) => ({
        name: String(sink.name || `sink-${index + 1}`),
        type: String(sink.type || "http").toLowerCase(),
        endpoint: String(sink.endpoint),
        headers: sink.headers && typeof sink.headers === "object" ? sink.headers : {},
        authToken: sink.authToken ? String(sink.authToken) : "",
        channels: Array.isArray(sink.channels)
          ? sink.channels.map((value) => String(value).toLowerCase())
          : ["telemetry", "threat", "response"],
        retryAttempts: Number.isFinite(Number(sink.retryAttempts))
          ? Number(sink.retryAttempts)
          : undefined,
        timeoutMs: Number.isFinite(Number(sink.timeoutMs))
          ? Number(sink.timeoutMs)
          : undefined,
      }))
    : defaults.sinks;

  return {
    ...defaults,
    ...input,
    sinks: normalizedSinks,
  };
}

function resolveHoneypotConfig(options = {}) {
  const defaults = {
    enabled: true,
    trapFieldSelectors: [
      "input[name='website']",
      "input[name='company_website']",
      "input[name='hp_field']",
      "input[data-adbis-honeypot='true']",
    ],
    decoyPaths: ["/admin-backup", "/.env", "/.git/config", "/internal/finance/export"],
    severityBoost: 0.35,
  };
  const input = options.honeypot && typeof options.honeypot === "object" ? options.honeypot : {};
  return {
    ...defaults,
    ...input,
    trapFieldSelectors: Array.isArray(input.trapFieldSelectors)
      ? input.trapFieldSelectors.map((value) => String(value))
      : defaults.trapFieldSelectors,
    decoyPaths: Array.isArray(input.decoyPaths)
      ? input.decoyPaths.map((value) => String(value).toLowerCase())
      : defaults.decoyPaths,
  };
}

function resolveSiteBaselineConfig(options = {}) {
  const defaults = {
    enabled: true,
    velocityAlpha: 0.15,
    errorAlpha: 0.2,
    deviationThreshold: 1.5,
  };
  const input = options.perSiteBaseline && typeof options.perSiteBaseline === "object"
    ? options.perSiteBaseline
    : {};
  return {
    ...defaults,
    ...input,
  };
}

function resolveSelfLearningConfig(options = {}) {
  const defaults = {
    enabled: true,
    learningRate: 0.04,
    minWeight: 0.1,
    maxWeight: 0.8,
    feedbackWindow: 120,
  };
  const input = options.selfLearning && typeof options.selfLearning === "object"
    ? options.selfLearning
    : {};
  return {
    ...defaults,
    ...input,
  };
}

function sanitizeIpAddress(value) {
  if (!value) {
    return "";
  }
  const raw = String(value).trim();
  if (!raw || raw === "browser-client" || raw === "unknown") {
    return "";
  }
  return raw;
}

function extractIpFromText(value = "") {
  const text = String(value || "");
  const ipv4 = text.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/);
  if (ipv4 && ipv4[0]) {
    return sanitizeIpAddress(ipv4[0]);
  }
  const ipv6 = text.match(/\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/);
  if (ipv6 && ipv6[0]) {
    return sanitizeIpAddress(ipv6[0]);
  }
  return "";
}

function extractIpFromEvent(event = {}) {
  const direct = sanitizeIpAddress(event.ip || event.client_ip || event.source_ip || event.remote_ip);
  if (direct) {
    return direct;
  }
  if (event.headers && typeof event.headers === "object") {
    const xff = sanitizeIpAddress(event.headers["x-forwarded-for"] || event.headers["X-Forwarded-For"]);
    if (xff) {
      return xff.split(",")[0].trim();
    }
  }
  const fromResource = extractIpFromText(event.resource || event.path || event.url || "");
  if (fromResource) {
    return fromResource;
  }
  return "";
}

async function fetchWithTimeout(url, init = {}, timeoutMs = 3500) {
  const duration = Math.max(100, Number(timeoutMs || 3500));
  if (typeof AbortController === "undefined") {
    return fetch(url, init);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), duration);
  try {
    return await fetch(url, {
      ...init,
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

async function waitMs(durationMs) {
  const ms = Math.max(0, Number(durationMs || 0));
  await new Promise((resolve) => setTimeout(resolve, ms));
}

function resolvePrivacyPolicy(options = {}) {
  const base = {
    stripQueryParams: true,
    stripSecretTokens: true,
    queryAllowList: [],
    includeDeviceFingerprint: true,
    includeSessionCookieHash: true,
    includeBrowserDna: true,
    redactUserAgent: false,
  };

  const tier = String(options.privacyTier || "balanced").toLowerCase();
  if (tier === "strict") {
    base.includeDeviceFingerprint = false;
    base.includeSessionCookieHash = false;
    base.includeBrowserDna = false;
    base.redactUserAgent = true;
  } else if (tier === "diagnostic") {
    base.stripQueryParams = false;
    base.stripSecretTokens = true;
  }

  const overrides = options.redaction || {};
  return {
    ...base,
    ...overrides,
    queryAllowList: Array.isArray(overrides.queryAllowList)
      ? overrides.queryAllowList.map((x) => String(x))
      : base.queryAllowList,
  };
}

function sanitizeResource(resource, policy) {
  let value = String(resource || "");
  if (policy.stripQueryParams && value.includes("?")) {
    const [basePath, rawQuery = ""] = value.split("?");
    if (policy.queryAllowList.length > 0 && rawQuery) {
      const params = new URLSearchParams(rawQuery);
      const kept = new URLSearchParams();
      for (const key of policy.queryAllowList) {
        if (params.has(key)) {
          kept.set(key, params.get(key) || "");
        }
      }
      const keptQuery = kept.toString();
      value = keptQuery ? `${basePath}?${keptQuery}` : basePath;
    } else {
      value = basePath;
    }
  }

  if (policy.stripSecretTokens) {
    value = value.replace(SECRET_TOKEN_RE, "$1=[REDACTED]");
  }
  return value;
}

function getSecureServerAlert(alert) {
  // Delegate the logic to server-sent 'breach_flag' or explicit high confidence mapping
  return alert?.is_breach_alert === true || (normalizeSeverity(alert.severity) === "CRITICAL" && alert.confidence_score > 0.85);
}

function isLikelyBreachAlert(alert = {}) {
  // Use optimal backend-verified breach flag instead of arbitrary client-side reason codes
  if (alert.is_breach_alert !== undefined) {
    return alert.is_breach_alert;
  }
  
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
:root {
  --adbis-bg-a: #071627;
  --adbis-bg-b: #0b2440;
  --adbis-surface: rgba(11, 31, 53, 0.86);
  --adbis-border: #22527f;
  --adbis-accent: #33d4ff;
  --adbis-accent-2: #26d48f;
  --adbis-warn: #ffbf4a;
  --adbis-danger: #ff6f61;
}
.adbis-shield-root {
  position: fixed;
  right: 18px;
  bottom: 18px;
  z-index: 999999;
  font-family: "Space Grotesk", "IBM Plex Sans", "Segoe UI", sans-serif;
  color: #f4fbff;
}
.adbis-shield-toggle {
  all: unset;
  cursor: pointer;
  background: linear-gradient(135deg, #0d2945, #137f72);
  color: #e9fbff;
  padding: 11px 16px;
  border-radius: 14px;
  box-shadow: 0 14px 28px rgba(4, 19, 35, 0.42);
  font-size: 15px;
  font-weight: 700;
  letter-spacing: 0.01em;
  transition: transform 160ms ease, filter 160ms ease;
}
.adbis-shield-toggle:hover { transform: translateY(-1px); filter: saturate(1.08); }
.adbis-shield-panel {
  width: min(460px, 95vw);
  max-height: min(88vh, 760px);
  margin-top: 12px;
  background: radial-gradient(120% 140% at 100% 0%, rgba(46, 180, 255, 0.18), transparent 55%), linear-gradient(165deg, var(--adbis-bg-b), var(--adbis-bg-a));
  border: 1px solid var(--adbis-border);
  border-radius: 18px;
  box-shadow: 0 22px 44px rgba(2, 12, 25, 0.54);
  overflow: hidden;
  animation: adbis-panel-in 260ms ease;
  display: flex;
  flex-direction: column;
}
.adbis-shield-panel[hidden] { display: none; }
.adbis-shield-head {
  padding: 14px 14px 12px;
  border-bottom: 1px solid rgba(69, 116, 160, 0.34);
  background: linear-gradient(180deg, rgba(17, 45, 76, 0.92), rgba(9, 30, 52, 0.8));
}
.adbis-shield-title { font-size: 18px; font-weight: 700; margin: 0; letter-spacing: 0.01em; }
.adbis-shield-state { margin-top: 8px; display: inline-flex; align-items: center; gap: 8px; font-size: 14px; color: #cfe8ff; }
.adbis-shield-dot { width: 9px; height: 9px; border-radius: 999px; background: #7089a3; box-shadow: 0 0 0 4px rgba(112, 137, 163, 0.2); }
.adbis-shield-dot[data-state='online'] { background: #26d48f; box-shadow: 0 0 0 4px rgba(38, 212, 143, 0.22); animation: adbis-pulse 1.8s infinite; }
.adbis-shield-dot[data-state='warning'] { background: #ffb020; box-shadow: 0 0 0 4px rgba(255, 176, 32, 0.22); }
.adbis-shield-body {
  padding: 13px 14px 14px;
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  overscroll-behavior: contain;
}
.adbis-shield-controls { display: grid; grid-template-columns: 1fr; gap: 8px; margin-bottom: 12px; }
.adbis-shield-action-row { display: flex; flex-wrap: wrap; gap: 7px; }
.adbis-shield-btn {
  all: unset;
  cursor: pointer;
  border-radius: 10px;
  padding: 7px 11px;
  font-size: 12px;
  font-weight: 700;
  border: 1px solid transparent;
  transition: transform 140ms ease, filter 140ms ease;
}
.adbis-shield-btn:hover { transform: translateY(-1px); filter: brightness(1.08); }
.adbis-shield-btn:disabled { opacity: 0.6; cursor: not-allowed; transform: none; }
.adbis-shield-btn.main { color: #041521; background: linear-gradient(135deg, #67e3ff, #2ec8ff); }
.adbis-shield-btn.alt { color: #d8ebf8; background: #1a3658; border-color: #2b5685; }
.adbis-shield-btn.warn { color: #312300; background: linear-gradient(135deg, #ffd468, #ffbc44); }
.adbis-shield-btn.feature-honey { color: #17330d; background: linear-gradient(135deg, #bff980, #87db44); }
.adbis-shield-btn.feature-ai { color: #091f39; background: linear-gradient(135deg, #8ed6ff, #62bfff); }
.adbis-shield-btn.feature-packet { color: #141b06; background: linear-gradient(135deg, #fff29c, #ffdd57); }
.adbis-shield-btn.feature-flush { color: #e7f6ff; background: #0f4f70; border-color: #2a7aa1; }
.adbis-shield-btn.feature-sink { color: #f5efff; background: #3a2f6a; border-color: #5f4ea4; }
.adbis-shield-metrics { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 7px; margin-bottom: 12px; }
.adbis-shield-metric { background: rgba(26, 49, 79, 0.7); border: 1px solid #2c5988; border-radius: 9px; padding: 8px; }
.adbis-shield-metric-label { display: block; font-size: 10px; color: #95c1e5; text-transform: uppercase; letter-spacing: 0.04em; }
.adbis-shield-metric-value { display: block; margin-top: 3px; font-size: 17px; color: #eff9ff; font-weight: 700; }
.adbis-shield-subtitle { font-size: 12px; font-weight: 700; color: #a3c5e6; margin-bottom: 7px; letter-spacing: 0.03em; text-transform: uppercase; }
.adbis-shield-threats { list-style: none; margin: 0; padding: 0; max-height: 184px; overflow: auto; }
.adbis-shield-threat { border: 1px solid #2a5b89; background: rgba(16, 37, 61, 0.75); border-radius: 10px; padding: 8px 9px; margin-bottom: 7px; }
.adbis-shield-threat:last-child { margin-bottom: 0; }
.adbis-shield-threat-head { display: flex; justify-content: space-between; gap: 8px; font-size: 12px; color: #c7def3; margin-bottom: 5px; }
.adbis-shield-severity { font-weight: 700; }
.adbis-shield-severity[data-level='LOW'] { color: #74dba2; }
.adbis-shield-severity[data-level='MEDIUM'] { color: #ffd56b; }
.adbis-shield-severity[data-level='HIGH'] { color: #ffac64; }
.adbis-shield-severity[data-level='CRITICAL'] { color: #ff7b73; }
.adbis-shield-threat-body { font-size: 12px; color: #deecf8; line-height: 1.36; }
.adbis-shield-insights { margin-top: 12px; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 7px; }
.adbis-shield-insight { border: 1px solid #2a5b89; background: rgba(15, 36, 59, 0.82); border-radius: 10px; padding: 8px; min-height: 92px; }
.adbis-shield-insight-title { font-size: 10px; color: #99c4e6; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 5px; }
.adbis-shield-insight-value { font-size: 12px; color: #e6f3fe; line-height: 1.32; }
.adbis-shield-response-list { margin: 0; padding: 0; list-style: none; max-height: 80px; overflow: auto; }
.adbis-shield-response-item { font-size: 12px; color: #d3e8f8; margin-bottom: 4px; line-height: 1.27; }
.adbis-shield-response-item:last-child { margin-bottom: 0; }
.adbis-shield-response-item[data-status='succeeded'] { color: #8af0ba; }
.adbis-shield-response-item[data-status='failed'] { color: #ffacaa; }
.adbis-shield-response-item[data-status='skipped'] { color: #f7da8e; }
.adbis-shield-health-ok { color: #8af0ba; }
.adbis-shield-health-bad { color: #ffacaa; }
.adbis-shield-honey-on { color: #9cf05f; }
.adbis-shield-honey-off { color: #ffb991; }
.adbis-shield-log {
  margin-top: 11px;
  border: 1px solid #2c5d8a;
  background: rgba(8, 23, 38, 0.9);
  border-radius: 10px;
  padding: 8px;
  max-height: 178px;
  overflow: auto;
}
.adbis-shield-log-head,
.adbis-shield-log-line {
  display: grid;
  grid-template-columns: 56px 64px 74px minmax(0, 1fr);
  gap: 6px;
  align-items: start;
}
.adbis-shield-log-head {
  font-size: 10px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: #8fb9da;
  padding-bottom: 6px;
  border-bottom: 1px solid rgba(73, 112, 146, 0.45);
  margin-bottom: 6px;
}
.adbis-shield-log-line {
  font-size: 12px;
  color: #bfd8ee;
  line-height: 1.3;
  margin-bottom: 6px;
}
.adbis-shield-log-line:last-child { margin-bottom: 0; }
.adbis-log-level {
  text-transform: uppercase;
  font-weight: 700;
}
.adbis-log-level[data-level='warning'] { color: #ffcd85; }
.adbis-log-level[data-level='error'] { color: #ff9e9a; }
.adbis-log-category {
  color: #8ec6ea;
  text-transform: uppercase;
  font-size: 11px;
}
.adbis-log-message {
  color: #d7eafa;
  word-break: break-word;
}
.adbis-shield-reasoning {
  margin-top: 11px;
  border: 1px solid #2d5a88;
  border-radius: 10px;
  background: rgba(13, 33, 54, 0.88);
  padding: 8px;
}
.adbis-shield-reasoning-status {
  font-size: 10px;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: #8fb9da;
  margin-bottom: 5px;
}
.adbis-shield-reasoning-body {
  font-size: 12px;
  line-height: 1.34;
  color: #e6f3fe;
}

@keyframes adbis-panel-in {
  from { opacity: 0; transform: translateY(10px) scale(0.98); }
  to { opacity: 1; transform: translateY(0) scale(1); }
}
@keyframes adbis-pulse {
  0% { box-shadow: 0 0 0 0 rgba(38, 212, 143, 0.35); }
  70% { box-shadow: 0 0 0 7px rgba(38, 212, 143, 0); }
  100% { box-shadow: 0 0 0 0 rgba(38, 212, 143, 0); }
}
@media (max-width: 640px) {
  .adbis-shield-panel { width: min(96vw, 430px); }
  .adbis-shield-metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .adbis-shield-insights { grid-template-columns: 1fr; }
  .adbis-shield-log-head,
  .adbis-shield-log-line { grid-template-columns: 50px 56px 64px minmax(0, 1fr); }
}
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

export const ADBIS_CONTRACT_SCHEMAS = {
  schema_version: SDK_SCHEMA_VERSION,
  telemetry_event: {
    type: "object",
    required: ["mode", "source", "user_id", "event_type", "resource", "timestamp"],
    properties: {
      mode: { type: "string", enum: ["observed", "synthetic"] },
      source: { type: "string" },
      user_id: { type: "string" },
      event_type: { type: "string" },
      resource: { type: "string" },
      timestamp: { type: "string" },
    },
  },
  alert: {
    type: "object",
    required: ["alert_id", "entity_id", "mode", "risk_score", "severity", "confidence_score"],
    properties: {
      alert_id: { type: "string" },
      entity_id: { type: "string" },
      mode: { type: "string", enum: ["observed", "synthetic"] },
      risk_score: { type: "number" },
      confidence_score: { type: "number" },
      severity: { type: "string", enum: ["LOW", "MEDIUM", "HIGH", "CRITICAL"] },
      reason_codes: { type: "array" },
      evidence: { type: "array" },
    },
  },
};

export const ADBIS_TEST_FIXTURES = {
  schema_version: SDK_SCHEMA_VERSION,
  telemetry: [
    {
      mode: "observed",
      source: "fixture-browser",
      user_id: "fixture-user",
      event_type: "ui_click",
      resource: "/admin",
      timestamp: "2026-01-01T00:00:00.000Z",
    },
    {
      mode: "synthetic",
      source: "attack-lab:credential_stuffing",
      user_id: "fixture-attacker",
      event_type: "login_failed",
      resource: "auth/login",
      timestamp: "2026-01-01T00:00:05.000Z",
    },
  ],
};

export async function health(baseUrl = DEFAULT_BASE_URL) {
  const response = await fetch(`${withBase(baseUrl)}/health`);
  return parseResponse(response);
}

export async function runRealtimeDemo(options = {}) {
  const { baseUrl = DEFAULT_BASE_URL, source = "github_events", maxEvents = 25 } = options;
  if (shouldBlockDemoRequest(options, baseUrl)) {
    throw new Error("Demo endpoints are blocked. Enable allowDemoEndpoints as explicit local opt-in in productionMode.");
  }
  const response = await fetch(`${withBase(baseUrl)}/demo/realtime/run`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...resolveDebugHeaders(options, { method: "POST", path: "/demo/realtime/run" }),
    },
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

  if (shouldBlockDemoRequest(options, baseUrl)) {
    throw new Error("Demo endpoints are blocked. Enable allowDemoEndpoints as explicit local opt-in in productionMode.");
  }

  const response = await fetch(`${withBase(baseUrl)}/demo/attack/run`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...resolveDebugHeaders(options, { method: "POST", path: "/demo/attack/run" }),
    },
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

class MicroLSTMScorer {
  constructor() {
    this.hiddenState = 0;
    this.cellState = 0;
    this.weights = {
      forgetGate: { wInput: 0.45, wHidden: 0.25, bias: 0.1 },
      inputGate: { wInput: 0.35, wHidden: 0.40, bias: -0.1 },
      candidate: { wInput: 0.55, wHidden: 0.30, bias: 0.05 },
      outputGate: { wInput: 0.60, wHidden: 0.20, bias: 0.15 }
    };
  }
  sigmoid(x) { return 1 / (1 + Math.exp(-x)); }
  step(velocityNorm, anomalyNorm, isError) {
    const inputSignal = (velocityNorm * 0.4) + (anomalyNorm * 0.4) + (isError ? 0.2 : 0);
    const f_t = this.sigmoid((inputSignal * this.weights.forgetGate.wInput) + (this.hiddenState * this.weights.forgetGate.wHidden) + this.weights.forgetGate.bias);
    const i_t = this.sigmoid((inputSignal * this.weights.inputGate.wInput) + (this.hiddenState * this.weights.inputGate.wHidden) + this.weights.inputGate.bias);
    const c_tilde = Math.tanh((inputSignal * this.weights.candidate.wInput) + (this.hiddenState * this.weights.candidate.wHidden) + this.weights.candidate.bias);
    this.cellState = (f_t * this.cellState) + (i_t * c_tilde);
    const o_t = this.sigmoid((inputSignal * this.weights.outputGate.wInput) + (this.hiddenState * this.weights.outputGate.wHidden) + this.weights.outputGate.bias);
    this.hiddenState = o_t * Math.tanh(this.cellState);
    return Math.max(0, Math.min(1, this.hiddenState));
  }
}

export class ADBISClient {
  constructor(options = {}) {
    this.options = {
      baseUrl: DEFAULT_BASE_URL,
      source: DEFAULT_SOURCE,
      mode: "observed",
      schemaVersion: SDK_SCHEMA_VERSION,
      flushIntervalMs: 3000,
      maxBatchSize: 20,
      maxQueueSize: 2000,
      offlineQueueMax: 2500,
      offlineRetentionMs: 24 * 60 * 60 * 1000,
      enableAdaptiveSampling: true,
      samplingHighWatermark: 300,
      samplingLowRate: 0.25,
      pollIntervalMs: 4000,
      suppressionWindowMs: 120000,
      autoCapture: true,
      autoThreatAnalysis: true,
      autoCollectNetwork: true,
      autoCollectPerformance: true,
      strictProductionMode: true,
      allowDemoEndpoints: false,
      productionMode: {
        enabled: true,
        allowDemoEndpoints: false,
        localOnlyDemoOptIn: true,
      },
      privacyTier: "balanced",
      redaction: {},
      connectors: {},
      autonomousResponse: {},
      integrationSinks: {},
      honeypot: {},
      siteId: "",
      perSiteBaseline: {},
      selfLearning: {},
      hostSnapshotIntervalMs: 8000,
      analysisWindowMs: 60000,
      analysisHighThreshold: 0.65,
      analysisCriticalThreshold: 0.85,
      sessionCookieName: "adbis_sid",
      ...options,
    };

    this.productionMode = resolveProductionMode(this.options, this.options.baseUrl);
    this.options.strictProductionMode = this.productionMode.enabled;
    this.options.allowDemoEndpoints = this.productionMode.allowDemoEndpoints;
    this.options.productionMode = this.productionMode;
    this.autonomousResponse = resolveAutonomousResponseConfig(this.options);
    this.integrationSinks = resolveIntegrationSinksConfig(this.options);
    this.honeypotConfig = resolveHoneypotConfig(this.options);
    this.siteBaselineConfig = resolveSiteBaselineConfig(this.options);
    this.selfLearningConfig = resolveSelfLearningConfig(this.options);
    this.sequenceModel = new MicroLSTMScorer();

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
    this.analysisState = {
      recentEvents: [],
      stableFingerprint: null,
      stableBrowserDna: null,
      localThreatCounter: 0,
      riskHistory: [],
      suppressionMap: new Map(),
    };
    this.privacyPolicy = resolvePrivacyPolicy(this.options);
    this.offlineQueue = [];
    this.alertsCache = new Map();
    this.backpressure = {
      dropped_events: 0,
      sampled_out_events: 0,
      queue_size: 0,
      offline_queue_size: 0,
    };
    this.responseState = {
      recentActions: new Map(),
      actionCounter: 0,
      totalResponses: 0,
    };
    this.integrationState = {
      sink_success_count: 0,
      sink_failure_count: 0,
      sink_last_error: "",
      sinks: {},
    };
    this.siteBaselines = new Map();
    this.selfLearningState = {
      weights: {
        heuristic: 0.6,
        baseline: 0.25,
        sequence: 0.15,
      },
      history: [],
      adjustments: 0,
      last_reward: 0,
      last_updated_at: "",
    };
    this.sessionCorrelationId = `SESSION-${randomId()}`;
    this.timeline = new Map();
    this.connectorRegistry = new Map(Object.entries(this.options.connectors || {}));
    this.connectorCleanup = new Map();
    this.snapshotTimer = null;
  }

  on(event, handler) {
    this.emitter.on(event, handler);
    return this;
  }

  off(event, handler) {
    this.emitter.off(event, handler);
    return this;
  }

  recordTimeline(correlationId, eventType, payload = {}) {
    const key = String(correlationId || this.sessionCorrelationId);
    const existing = this.timeline.get(key) || [];
    existing.push({
      occurred_at: nowIso(),
      event_type: eventType,
      payload,
    });
    this.timeline.set(key, existing.slice(-500));
  }

  getIncidentTimeline(correlationId = this.sessionCorrelationId) {
    return {
      correlation_id: correlationId,
      schema_version: this.options.schemaVersion,
      items: [...(this.timeline.get(String(correlationId)) || [])],
    };
  }

  buildEvidencePacket(alertOrId) {
    let alert = null;
    if (typeof alertOrId === "string") {
      alert = this.alertsCache?.get(alertOrId) || null;
    } else if (alertOrId && typeof alertOrId === "object") {
      alert = alertOrId;
    }

    const correlationId = alert?.correlation_id || this.sessionCorrelationId;
    const packet = {
      schema_version: this.options.schemaVersion,
      generated_at: nowIso(),
      correlation_id: correlationId,
      alert: alert || null,
      timeline: this.getIncidentTimeline(correlationId).items,
      recent_analysis: this.analysisState.recentEvents.slice(-50),
      backpressure: { ...this.backpressure },
    };
    this.emitter.emit("evidence_packet", packet);
    return packet;
  }

  getBackpressureMetrics() {
    return { ...this.backpressure };
  }

  registerConnector(name, connector) {
    if (!name || !connector || typeof connector.start !== "function") {
      throw new Error("connector must provide a start(client) function");
    }
    this.connectorRegistry.set(String(name), connector);
    return this;
  }

  unregisterConnector(name) {
    const key = String(name || "");
    const cleanup = this.connectorCleanup.get(key);
    if (typeof cleanup === "function") {
      try {
        cleanup();
      } catch {
        // no-op
      }
    }
    this.connectorCleanup.delete(key);
    this.connectorRegistry.delete(key);
    return this;
  }

  async startConnectors() {
    for (const [name, connector] of this.connectorRegistry.entries()) {
      if (this.connectorCleanup.has(name)) {
        continue;
      }
      try {
        const cleanup = await connector.start(this);
        if (typeof cleanup === "function") {
          this.connectorCleanup.set(name, cleanup);
        }
      } catch (error) {
        this.emitter.emit("error", new Error(`connector ${name} failed: ${error?.message || error}`));
      }
    }
  }

  stopConnectors() {
    for (const [name, cleanup] of this.connectorCleanup.entries()) {
      try {
        cleanup();
      } catch {
        this.emitter.emit("error", new Error(`connector ${name} cleanup failed`));
      }
    }
    this.connectorCleanup.clear();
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
    await this.startConnectors();
    await this.ensureAuthToken();

    this.emitter.emit("status", { state: "connected" });
    return this;
  }

  async ensureAuthToken() {
    if (this.options.authToken || this.options.autoAcquireToken === false) {
      return;
    }
    if (shouldBlockDemoRequest(this.options, this.options.baseUrl)) {
      return;
    }
    try {
      const response = await fetch(`${withBase(this.options.baseUrl)}/demo/admin/token`, {
        method: "POST",
        headers: {
          ...resolveDebugHeaders(this.options, { method: "POST", path: "/demo/admin/token" }),
        },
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
    if (this.snapshotTimer) {
      clearInterval(this.snapshotTimer);
      this.snapshotTimer = null;
    }
    for (const cleanup of this.cleanupFns) {
      try {
        cleanup();
      } catch {
        // no-op
      }
    }
    this.cleanupFns = [];
    this.stopConnectors();
    this.emitter.emit("status", { state: "disconnected" });
  }

  getIntegrationHealth() {
    return {
      enabled: Boolean(this.integrationSinks.enabled),
      configured_sinks: Array.isArray(this.integrationSinks.sinks) ? this.integrationSinks.sinks.length : 0,
      sink_success_count: Number(this.integrationState.sink_success_count || 0),
      sink_failure_count: Number(this.integrationState.sink_failure_count || 0),
      sink_last_error: this.integrationState.sink_last_error || "",
      sinks: { ...(this.integrationState.sinks || {}) },
    };
  }

  getOrCreateSiteBaseline(siteId) {
    const key = String(siteId || this.options.siteId || (isBrowser() ? window.location.hostname : "default-site"));
    if (!this.siteBaselines.has(key)) {
      this.siteBaselines.set(key, {
        velocityEwma: 1,
        errorRateEwma: 0,
        eventCounts: {},
        updatedAt: Date.now(),
      });
    }
    return this.siteBaselines.get(key);
  }

  updateSiteBaseline(siteId, event, isErrorEvent) {
    const baseline = this.getOrCreateSiteBaseline(siteId);
    if (!this.siteBaselineConfig.enabled) {
      return baseline;
    }
    const velocity = Number(event.behavior_velocity || 0);
    const vAlpha = Math.max(0.01, Math.min(1, Number(this.siteBaselineConfig.velocityAlpha || 0.15)));
    const eAlpha = Math.max(0.01, Math.min(1, Number(this.siteBaselineConfig.errorAlpha || 0.2)));
    baseline.velocityEwma = (baseline.velocityEwma * (1 - vAlpha)) + (Math.max(0, velocity) * vAlpha);
    baseline.errorRateEwma = (baseline.errorRateEwma * (1 - eAlpha)) + ((isErrorEvent ? 1 : 0) * eAlpha);
    const eventType = String(event.event_type || "unknown");
    baseline.eventCounts[eventType] = Number(baseline.eventCounts[eventType] || 0) + 1;
    baseline.updatedAt = Date.now();
    return baseline;
  }

  getSelfLearningSnapshot() {
    return {
      enabled: Boolean(this.selfLearningConfig?.enabled),
      adjustments: Number(this.selfLearningState?.adjustments || 0),
      last_reward: Number(this.selfLearningState?.last_reward || 0),
      last_updated_at: this.selfLearningState?.last_updated_at || "",
      weights: {
        heuristic: Number(this.selfLearningState?.weights?.heuristic || 0),
        baseline: Number(this.selfLearningState?.weights?.baseline || 0),
        sequence: Number(this.selfLearningState?.weights?.sequence || 0),
      },
    };
  }

  updateSelfLearning(event, analysisContext = {}) {
    if (!this.selfLearningConfig.enabled) {
      return this.getSelfLearningSnapshot();
    }

    const learningRate = Math.max(0.001, Math.min(0.2, Number(this.selfLearningConfig.learningRate || 0.04)));
    const minWeight = Math.max(0.01, Number(this.selfLearningConfig.minWeight || 0.1));
    const maxWeight = Math.max(minWeight, Number(this.selfLearningConfig.maxWeight || 0.8));
    const weights = this.selfLearningState.weights;
    const heuristicScore = Number(analysisContext.heuristicScore || 0);
    const baselineScore = Number(analysisContext.baselineScore || 0);
    const sequenceScore = Number(analysisContext.sequenceScore || 0);
    const severity = normalizeSeverity(analysisContext.severity);
    const reasons = Array.isArray(analysisContext.reasons) ? analysisContext.reasons : [];
    const score = Number(analysisContext.score || 0);

    const strongSignal = Boolean(
      event.honeypot_trigger
      || reasons.includes("honeypot_interaction")
      || reasons.includes("runtime_failure_signal")
      || reasons.includes("repeated_runtime_failures")
      || reasons.includes("network_failure_signal"),
    );
    const lowSignal = !strongSignal && Number(event.behavior_anomaly_score || 0) < 0.45 && String(event.sensitivity || "low").toLowerCase() === "low";
    const severityBoost = severity === "CRITICAL" ? 0.2 : severity === "HIGH" ? 0.12 : severity === "MEDIUM" ? 0.04 : -0.05;

    let reward = severityBoost;
    if (strongSignal && score < 0.62) {
      reward += 0.18;
    }
    if (lowSignal && (severity === "HIGH" || severity === "CRITICAL")) {
      reward -= 0.24;
    }
    if (strongSignal && (severity === "HIGH" || severity === "CRITICAL")) {
      reward += 0.08;
    }

    const parts = {
      heuristic: Math.max(0.0001, heuristicScore),
      baseline: Math.max(0.0001, baselineScore),
      sequence: Math.max(0.0001, sequenceScore),
    };
    const partSum = parts.heuristic + parts.baseline + parts.sequence;
    const gradients = {
      heuristic: parts.heuristic / partSum,
      baseline: parts.baseline / partSum,
      sequence: parts.sequence / partSum,
    };

    weights.heuristic = Math.max(minWeight, Math.min(maxWeight, weights.heuristic + (learningRate * reward * gradients.heuristic)));
    weights.baseline = Math.max(minWeight, Math.min(maxWeight, weights.baseline + (learningRate * reward * gradients.baseline)));
    weights.sequence = Math.max(minWeight, Math.min(maxWeight, weights.sequence + (learningRate * reward * gradients.sequence)));

    const total = weights.heuristic + weights.baseline + weights.sequence;
    if (total > 0) {
      weights.heuristic /= total;
      weights.baseline /= total;
      weights.sequence /= total;
    }

    this.selfLearningState.adjustments += 1;
    this.selfLearningState.last_reward = Number(reward.toFixed(4));
    this.selfLearningState.last_updated_at = nowIso();
    this.selfLearningState.history.push({
      updated_at: this.selfLearningState.last_updated_at,
      reward: this.selfLearningState.last_reward,
      severity,
      weights: {
        heuristic: Number(weights.heuristic.toFixed(4)),
        baseline: Number(weights.baseline.toFixed(4)),
        sequence: Number(weights.sequence.toFixed(4)),
      },
    });
    this.selfLearningState.history = this.selfLearningState.history.slice(-Math.max(20, Number(this.selfLearningConfig.feedbackWindow || 120)));

    return this.getSelfLearningSnapshot();
  }

  isHoneypotResource(resource) {
    if (!this.honeypotConfig.enabled) {
      return false;
    }
    const value = String(resource || "").toLowerCase();
    return this.honeypotConfig.decoyPaths.some((path) => value.includes(String(path).toLowerCase()));
  }

  detectHoneypotTrap(formNode) {
    if (!isBrowser() || !this.honeypotConfig.enabled || !formNode) {
      return false;
    }
    for (const selector of this.honeypotConfig.trapFieldSelectors) {
      const candidate = formNode.querySelector(selector);
      if (!candidate) {
        continue;
      }
      const value = typeof candidate.value === "string" ? candidate.value.trim() : "";
      if (value.length > 0) {
        return true;
      }
    }
    return false;
  }

  shouldRunAutonomousResponse(alert) {
    if (!this.autonomousResponse.enabled || !this.autonomousResponse.actions.blockIp) {
      return false;
    }
    if (alert && alert.suppressed) {
      return false;
    }
    const severity = normalizeSeverity(alert?.severity);
    const allowed = Array.isArray(this.autonomousResponse.severityLevels)
      ? this.autonomousResponse.severityLevels
      : ["HIGH", "CRITICAL"];
    return allowed.includes(severity);
  }

  async maybeRunAutonomousResponse(alert, source = "local") {
    if (!this.shouldRunAutonomousResponse(alert)) {
      return null;
    }

    const event = alert?.deviations?.event || alert || {};
    const ipAddress = sanitizeIpAddress(extractIpFromEvent(event));
    const actionId = `RESP-${Date.now()}-${this.responseState.actionCounter + 1}`;
    this.responseState.actionCounter += 1;
    const correlationId = String(alert?.correlation_id || event?.correlation_id || this.sessionCorrelationId);
    const dedupKey = String(alert?.dedup_key || "");
    const baseResult = {
      schema_version: this.options.schemaVersion,
      action_id: actionId,
      alert_id: alert?.alert_id || "",
      correlation_id: correlationId,
      action_type: "block_ip",
      source,
      severity: normalizeSeverity(alert?.severity),
      reason_codes: Array.isArray(alert?.reason_codes) ? alert.reason_codes : [],
      dedup_key: dedupKey,
      target_ip: ipAddress || "",
      status: "requested",
      requested_at: nowIso(),
    };

    if (!ipAddress) {
      const skipped = {
        ...baseResult,
        status: "skipped",
        error_message: "unable_to_resolve_ip",
        completed_at: nowIso(),
      };
      this.recordTimeline(correlationId, "response.skipped", skipped);
      this.emitter.emit("response", skipped);
      return skipped;
    }

    const actionKey = `block_ip|${alert?.entity_id || "unknown"}|${ipAddress}|${dedupKey}`;
    const now = Date.now();
    const previous = this.responseState.recentActions.get(actionKey);
    const cooldownMs = Math.max(1000, Number(this.autonomousResponse.cooldownMs || 120000));
    const dedupWindowMs = Math.max(1000, Number(this.autonomousResponse.dedupWindowMs || 300000));
    if (previous && (now - previous.last_attempt_ms) < cooldownMs) {
      const skipped = {
        ...baseResult,
        status: "skipped",
        error_message: "cooldown_active",
        completed_at: nowIso(),
      };
      this.recordTimeline(correlationId, "response.skipped", skipped);
      this.emitter.emit("response", skipped);
      return skipped;
    }
    if (previous && previous.last_success_ms && (now - previous.last_success_ms) < dedupWindowMs) {
      const skipped = {
        ...baseResult,
        status: "skipped",
        error_message: "dedup_window_active",
        completed_at: nowIso(),
      };
      this.recordTimeline(correlationId, "response.skipped", skipped);
      this.emitter.emit("response", skipped);
      return skipped;
    }

    this.responseState.recentActions.set(actionKey, {
      last_attempt_ms: now,
      last_success_ms: previous?.last_success_ms || 0,
    });

    const result = await this.executeBlockIpAction(alert, ipAddress, source, baseResult);
    if (result.status === "succeeded") {
      const current = this.responseState.recentActions.get(actionKey) || {};
      this.responseState.recentActions.set(actionKey, {
        ...current,
        last_success_ms: Date.now(),
      });
    }
    this.responseState.totalResponses += 1;

    if (alert && typeof alert === "object") {
      const existing = Array.isArray(alert.mitigation_actions) ? alert.mitigation_actions : [];
      alert.mitigation_actions = [...existing, result];
      alert.last_action_result = result;
    }

    this.recordTimeline(correlationId, result.status === "succeeded" ? "response.executed" : "response.failed", result);
    this.emitter.emit("response", result);
    this.dispatchIntegrationPayload("response", result).catch((error) => this.emitter.emit("error", error));
    return result;
  }

  async executeBlockIpAction(alert, ipAddress, source, baseResult) {
    const startedAtMs = Date.now();
    const mitigation = this.autonomousResponse.mitigation || {};
    const endpoints = Array.isArray(mitigation.blockIpEndpoints) ? mitigation.blockIpEndpoints : [];
    const timeoutMs = Number(mitigation.requestTimeoutMs || 3500);
    const retries = Math.max(0, Number(mitigation.retryAttempts || 0));
    const attempts = [];

    if (endpoints.length === 0) {
      return {
        ...baseResult,
        status: "failed",
        error_message: "no_mitigation_endpoints_configured",
        completed_at: nowIso(),
        duration_ms: Date.now() - startedAtMs,
      };
    }

    for (const endpoint of endpoints) {
      const resolvedUrl = String(endpoint).startsWith("http") ? String(endpoint) : `${withBase(this.options.baseUrl)}${endpoint}`;
      for (let attempt = 0; attempt <= retries; attempt += 1) {
        const body = {
          action: "block_ip",
          target_ip: ipAddress,
          entity_id: alert?.entity_id || "",
          alert_id: alert?.alert_id || "",
          correlation_id: alert?.correlation_id || this.sessionCorrelationId,
          severity: normalizeSeverity(alert?.severity),
          reason_codes: Array.isArray(alert?.reason_codes) ? alert.reason_codes : [],
          source,
          requested_at: nowIso(),
        };
        try {
          const response = await fetchWithTimeout(
            resolvedUrl,
            {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                ...authHeaders(this.options),
              },
              body: JSON.stringify(body),
            },
            timeoutMs,
          );
          const parsed = await parseResponse(response);
          attempts.push({ endpoint: resolvedUrl, attempt, ok: true });
          return {
            ...baseResult,
            status: "succeeded",
            endpoint: resolvedUrl,
            endpoint_response: parsed,
            completed_at: nowIso(),
            duration_ms: Date.now() - startedAtMs,
            attempts,
          };
        } catch (error) {
          attempts.push({
            endpoint: resolvedUrl,
            attempt,
            ok: false,
            error: String(error?.message || error),
          });
          if (attempt < retries) {
            await waitMs(120 * (attempt + 1));
          }
        }
      }
    }

    return {
      ...baseResult,
      status: "failed",
      error_message: "all_mitigation_endpoints_failed",
      completed_at: nowIso(),
      duration_ms: Date.now() - startedAtMs,
      attempts,
    };
  }

  async dispatchIntegrationPayload(channel, payload) {
    if (!this.integrationSinks.enabled) {
      return;
    }
    const sinks = Array.isArray(this.integrationSinks.sinks) ? this.integrationSinks.sinks : [];
    if (sinks.length === 0) {
      return;
    }

    const envelope = {
      schema_version: this.options.schemaVersion,
      sent_at: nowIso(),
      channel: String(channel || "event").toLowerCase(),
      site_id: payload?.site_id || this.options.siteId || (isBrowser() ? window.location.hostname : "default-site"),
      entity_id: payload?.entity_id || "",
      correlation_id: payload?.correlation_id || this.sessionCorrelationId,
      payload,
    };

    const tasks = sinks.map(async (sink) => {
      if (Array.isArray(sink.channels) && sink.channels.length > 0 && !sink.channels.includes(envelope.channel)) {
        return;
      }
      await this.postToIntegrationSink(sink, envelope);
    });

    const results = await Promise.allSettled(tasks);
    for (const result of results) {
      if (result.status !== "fulfilled") {
        const message = String(result.reason?.message || result.reason || "integration sink failure");
        this.integrationState.sink_failure_count += 1;
        this.integrationState.sink_last_error = message;
        this.emitter.emit("error", new Error(`integration sink dispatch failed: ${message}`));
      }
    }
    this.emitter.emit("integration:status", this.getIntegrationHealth());
  }

  async postToIntegrationSink(sink, envelope) {
    const retryAttempts = Math.max(
      0,
      Number(
        sink.retryAttempts ?? this.integrationSinks.retryAttempts ?? 1,
      ),
    );
    const timeoutMs = Math.max(
      100,
      Number(
        sink.timeoutMs ?? this.integrationSinks.timeoutMs ?? 3000,
      ),
    );
    const sinkName = String(sink.name || "sink");
    const headers = {
      "Content-Type": "application/json",
      ...(sink.headers || {}),
    };
    if (sink.authToken) {
      headers.Authorization = `Bearer ${sink.authToken}`;
    }

    let lastError = null;
    for (let attempt = 0; attempt <= retryAttempts; attempt += 1) {
      try {
        const response = await fetchWithTimeout(
          sink.endpoint,
          {
            method: "POST",
            headers,
            body: JSON.stringify(envelope),
          },
          timeoutMs,
        );
        await parseResponse(response);
        this.integrationState.sink_success_count += 1;
        this.integrationState.sinks[sinkName] = {
          ...(this.integrationState.sinks[sinkName] || {}),
          success_count: Number(this.integrationState.sinks[sinkName]?.success_count || 0) + 1,
          failure_count: Number(this.integrationState.sinks[sinkName]?.failure_count || 0),
          last_success_at: nowIso(),
          last_error: "",
        };
        return;
      } catch (error) {
        lastError = error;
        this.integrationState.sinks[sinkName] = {
          ...(this.integrationState.sinks[sinkName] || {}),
          success_count: Number(this.integrationState.sinks[sinkName]?.success_count || 0),
          failure_count: Number(this.integrationState.sinks[sinkName]?.failure_count || 0) + 1,
          last_error: String(error?.message || error),
          last_error_at: nowIso(),
        };
        if (attempt < retryAttempts) {
          await waitMs(120 * (attempt + 1));
        }
      }
    }
    throw lastError || new Error(`sink ${sinkName} failed`);
  }

  normalizeEvent(payload = {}) {
    const locationPath = isBrowser() ? `${window.location.pathname}${window.location.search}` : "server";
    const userResolver = this.options.userIdResolver || defaultUserIdResolver;
    const userId = payload.user_id || userResolver();
    const privacy = this.privacyPolicy;
    const rawCookieHash = payload.session_cookie_hash || resolveSessionCookieHash(this.options.sessionCookieName);
    const rawBrowserDna = payload.browser_dna || resolveBrowserDNA();
    const behaviorVelocity = Number(payload.behavior_velocity ?? this.behavior.lastVelocity ?? 0);
    const behaviorAnomalyScore = Number(
      payload.behavior_anomaly_score ?? estimateBehaviorAnomaly(behaviorVelocity, this.behavior.baselineVelocity),
    );

    const source = payload.source || this.options.source || DEFAULT_SOURCE;
    const resource = sanitizeResource(payload.resource || locationPath, privacy);
    const inferredMode = inferMode(payload.mode || this.options.mode, source);
    const siteId = String(payload.site_id || this.options.siteId || (isBrowser() ? window.location.hostname : "default-site"));
    const normalizedIp = sanitizeIpAddress(payload.ip || extractIpFromText(resource)) || "browser-client";
    const userAgent = privacy.redactUserAgent
      ? "redacted-user-agent"
      : (payload.user_agent || (isBrowser() ? navigator.userAgent : "node-client"));

    return {
      schema_version: this.options.schemaVersion,
      mode: inferredMode,
      source,
      site_id: siteId,
      user_id: userId,
      ip: normalizedIp,
      user_agent: userAgent,
      event_type: payload.event_type || "browser_event",
      resource,
      sensitivity: payload.sensitivity || "low",
      access_count: Number(payload.access_count || 1),
      timestamp: payload.timestamp || nowIso(),
      geo: payload.geo || "unknown",
      device_fingerprint: privacy.includeDeviceFingerprint
        ? (payload.device_fingerprint || resolveDeviceFingerprint())
        : null,
      session_cookie_hash: privacy.includeSessionCookieHash ? rawCookieHash : null,
      browser_dna: privacy.includeBrowserDna ? rawBrowserDna : null,
      behavior_velocity: Number.isFinite(behaviorVelocity) ? behaviorVelocity : 0,
      behavior_anomaly_score: Number.isFinite(behaviorAnomalyScore) ? behaviorAnomalyScore : 0,
      failed_2fa_attempts: Number(payload.failed_2fa_attempts || 0),
      honeypot_trigger: Boolean(payload.honeypot_trigger),
      correlation_id: payload.correlation_id || this.sessionCorrelationId,
    };
  }

  track(payload = {}, options = {}) {
    const event = this.normalizeEvent(payload);

    if (
      this.options.enableAdaptiveSampling
      && this.queue.length >= Number(this.options.samplingHighWatermark || 300)
      && Math.random() > Number(this.options.samplingLowRate || 0.25)
    ) {
      this.backpressure.sampled_out_events += 1;
      this.emitter.emit("telemetry:dropped", {
        reason: "adaptive_sampling",
        sampled_out_events: this.backpressure.sampled_out_events,
      });
      return event;
    }

    const velocity = Number(event.behavior_velocity || 0);
    if (Number.isFinite(velocity) && velocity >= 0) {
      const alpha = 0.15;
      this.behavior.baselineVelocity = (this.behavior.baselineVelocity * (1 - alpha)) + (velocity * alpha);
      this.behavior.lastVelocity = velocity;
      this.behavior.lastEventAt = Date.now();
    }

    const analysis = this.analyzeEvent(event);
    this.emitter.emit("analysis", analysis);
    if (analysis.severity === "HIGH" || analysis.severity === "CRITICAL") {
      const localThreat = this.buildLocalThreat(event, analysis);
      if (localThreat.suppressed) {
        this.emitter.emit("threat:suppressed", localThreat);
      } else {
        this.alertsCache.set(localThreat.alert_id, localThreat);
        this.emitter.emit("threat", localThreat);
        this.recordTimeline(localThreat.correlation_id || this.sessionCorrelationId, "threat.generated", localThreat);
        this.dispatchIntegrationPayload("threat", localThreat).catch((error) => this.emitter.emit("error", error));
        this.maybeRunAutonomousResponse(localThreat, "local").catch((error) => this.emitter.emit("error", error));
      }
      if (analysis.severity === "CRITICAL" && !localThreat.suppressed) {
        this.emitter.emit("breach", localThreat);
      }
    }

    if (this.queue.length >= Number(this.options.maxQueueSize || 2000)) {
      this.queue.shift();
      this.backpressure.dropped_events += 1;
      this.emitter.emit("telemetry:dropped", {
        reason: "queue_backpressure",
        dropped_events: this.backpressure.dropped_events,
      });
    }

    this.queue.push(event);
    this.backpressure.queue_size = this.queue.length;
    this.recordTimeline(event.correlation_id || this.sessionCorrelationId, "telemetry.captured", {
      event_type: event.event_type,
      resource: event.resource,
      mode: event.mode,
    });
    if (this.queue.length >= this.options.maxBatchSize || options.immediate) {
      this.flushTelemetry().catch((error) => this.emitter.emit("error", error));
    }
    this.emitter.emit("telemetry:queued", event);
    return event;
  }

  buildLocalThreat(event, analysis) {
    this.analysisState.localThreatCounter += 1;
    const dedupKey = analysis.dedup_key || hashText(`${event.user_id}|${event.event_type}|${event.resource}`);
    const now = Date.now();
    const previous = this.analysisState.suppressionMap.get(dedupKey);
    const firstSeen = previous ? previous.first_seen : nowIso();
    const frequency = previous ? previous.frequency + 1 : 1;
    const suppressionWindowMs = Number(this.options.suppressionWindowMs || 120000);
    const suppressed = Boolean(
      previous
      && (now - previous.last_seen_ms) < suppressionWindowMs
      && analysis.severity !== "CRITICAL"
    );
    this.analysisState.suppressionMap.set(dedupKey, {
      first_seen: firstSeen,
      last_seen_ms: now,
      frequency,
    });

    const threat = {
      schema_version: this.options.schemaVersion,
      alert_id: `LOCAL-${Date.now()}-${this.analysisState.localThreatCounter}`,
      correlation_id: event.correlation_id || this.sessionCorrelationId,
      site_id: event.site_id || this.options.siteId || (isBrowser() ? window.location.hostname : "default-site"),
      entity_id: event.user_id,
      mode: event.mode || inferMode(null, event.source),
      risk_score: Math.round(analysis.score * 100),
      confidence_score: Number(analysis.confidence_score || 0),
      severity: analysis.severity,
      reason_codes: analysis.reason_codes || analysis.reasons || [],
      top_signals: analysis.top_signals || [],
      evidence: analysis.evidence || [],
      baseline_delta: analysis.baseline_delta || {},
      entity_risk_history: analysis.entity_risk_history || [],
      dedup_key: dedupKey,
      suppression_window_ms: suppressionWindowMs,
      first_seen: firstSeen,
      last_seen: nowIso(),
      frequency,
      suppressed,
      technique_tags: analysis.technique_tags || [],
      model_scores: {
        local_sdk_analyzer: Number(analysis.score.toFixed(3)),
        heuristic_score: Number(analysis.model_scores?.heuristic_score || 0),
        baseline_score: Number(analysis.model_scores?.baseline_score || 0),
        sequence_score: Number(analysis.model_scores?.sequence_score || 0),
        adaptive_weight_heuristic: Number(analysis.model_scores?.adaptive_weight_heuristic || 0),
        adaptive_weight_baseline: Number(analysis.model_scores?.adaptive_weight_baseline || 0),
        adaptive_weight_sequence: Number(analysis.model_scores?.adaptive_weight_sequence || 0),
      },
      learning_state: analysis.learning_state || this.getSelfLearningSnapshot(),
      deviations: {
        reasons: analysis.reason_codes || analysis.reasons,
        event,
      },
      created_at: nowIso(),
    };
    if (threat.mode === "synthetic") {
      threat.demo_watermark = "DEMO / SYNTHETIC SIGNAL";
    }
    return threat;
  }

  analyzeEvent(event) {
    if (!this.options.autoThreatAnalysis) {
      return {
        score: 0,
        severity: "LOW",
        reasons: [],
      };
    }

    const now = Date.now();
    const windowMs = Math.max(5000, Number(this.options.analysisWindowMs || 60000));
    const eventTs = Date.parse(event.timestamp || nowIso());
    const ts = Number.isFinite(eventTs) ? eventTs : now;
    const siteId = String(event.site_id || this.options.siteId || (isBrowser() ? window.location.hostname : "default-site"));

    this.analysisState.recentEvents.push({
      ts,
      site_id: siteId,
      event_type: String(event.event_type || "unknown"),
      resource: String(event.resource || ""),
      behavior_anomaly_score: Number(event.behavior_anomaly_score || 0),
      behavior_velocity: Number(event.behavior_velocity || 0),
      sensitivity: String(event.sensitivity || "low"),
    });
    this.analysisState.recentEvents = this.analysisState.recentEvents.filter((item) => now - item.ts <= windowMs);

    const anomaly = Number(event.behavior_anomaly_score || 0);
    const velocity = Number(event.behavior_velocity || 0);
    const eventType = String(event.event_type || "").toLowerCase();
    const isError = isFailureEventType(eventType);
    const baseline = this.getOrCreateSiteBaseline(siteId);
    
    const velocityNorm = Math.min(1, Math.abs(velocity - (baseline.velocityEwma || 1)) / 10);
    
    let sequenceScore = this.sequenceModel.step(velocityNorm, anomaly, isError);
    let heuristicScore = 0.12;
    let baselineScore = velocityNorm;
    const reasons = [];

    if (sequenceScore > 0.6) {
      reasons.push("lstm_sequence_anomaly");
    }

    if (anomaly >= 0.7) {
      heuristicScore += 0.25;
      reasons.push("behavior_anomaly_local");
    }
    if (velocity >= 8) {
      heuristicScore += 0.12;
      reasons.push("velocity_spike_local");
    }

    const resource = String(event.resource || "").toLowerCase();
    if (eventType === "js_error" || eventType === "promise_rejection" || eventType.includes("exception")) {
      heuristicScore += 0.3;
      reasons.push("runtime_failure_signal");
    }
    if (eventType.includes("network_request_failed") || eventType.includes("network_request_exception")) {
      heuristicScore += 0.22;
      reasons.push("network_failure_signal");
    }

    if (
      resource.includes("/login") ||
      resource.includes("/auth") ||
      resource.includes("token") ||
      resource.includes("password") ||
      resource.includes("admin")
    ) {
      heuristicScore += 0.1;
      reasons.push("sensitive_surface_access");
    }

    let recentErrors = 0;
    let sameEventBurst = 0;
    let sameResourceBurst = 0;
    for (const item of this.analysisState.recentEvents) {
      if (isFailureEventType(item.event_type)) {
        recentErrors += 1;
      }
      if (item.site_id !== siteId) {
        continue;
      }
      if (item.event_type === eventType) {
        sameEventBurst += 1;
      }
      if (item.resource === resource) {
        sameResourceBurst += 1;
      }
    }
    if (recentErrors >= 5) {
      heuristicScore += 0.2;
      reasons.push("repeated_runtime_failures");
    }

    if (!this.analysisState.stableFingerprint) {
      this.analysisState.stableFingerprint = event.device_fingerprint;
    } else if (event.device_fingerprint && this.analysisState.stableFingerprint !== event.device_fingerprint) {
      heuristicScore += 0.2;
      reasons.push("device_fingerprint_drift_local");
    }

    if (!this.analysisState.stableBrowserDna) {
      this.analysisState.stableBrowserDna = event.browser_dna;
    } else if (event.browser_dna && this.analysisState.stableBrowserDna !== event.browser_dna) {
      heuristicScore += 0.2;
      reasons.push("browser_dna_drift_local");
    }

    if (String(event.sensitivity || "low").toLowerCase() === "high") {
      heuristicScore += 0.08;
    }

    if (event.honeypot_trigger || this.isHoneypotResource(resource)) {
      heuristicScore += Math.max(0.15, Number(this.honeypotConfig.severityBoost || 0.35));
      reasons.push("honeypot_interaction");
    }

    const velocityDeviation = Math.abs(velocity - baseline.velocityEwma) / Math.max(0.01, baseline.velocityEwma);
    if (velocityDeviation >= Number(this.siteBaselineConfig.deviationThreshold || 1.5)) {
      baselineScore += Math.min(0.3, velocityDeviation * 0.1);
      reasons.push("site_velocity_baseline_drift");
    }

    if (sameEventBurst >= 8) {
      sequenceScore += Math.min(0.25, sameEventBurst / 80);
      reasons.push("event_sequence_burst");
    }
    if (sameResourceBurst >= 6 && (resource.includes("/login") || resource.includes("/auth") || resource.includes("admin"))) {
      sequenceScore += Math.min(0.22, sameResourceBurst / 60);
      reasons.push("resource_sequence_burst");
    }

    const isErrorEvent = isFailureEventType(eventType);
    this.updateSiteBaseline(siteId, event, isErrorEvent);

    const activeWeights = this.selfLearningState.weights || { heuristic: 0.6, baseline: 0.25, sequence: 0.15 };
    let score = (heuristicScore * activeWeights.heuristic)
      + (baselineScore * activeWeights.baseline)
      + (sequenceScore * activeWeights.sequence);
    score = Math.max(0, Math.min(1, score));
    const criticalThreshold = Number(this.options.analysisCriticalThreshold || 0.85);
    const highThreshold = Number(this.options.analysisHighThreshold || 0.65);
    let severity = "LOW";
    if (score >= criticalThreshold) {
      severity = "CRITICAL";
    } else if (score >= highThreshold) {
      severity = "HIGH";
    } else if (score >= 0.45) {
      severity = "MEDIUM";
    }

    const baselineDelta = {
      behavior_velocity_delta: Number((Math.abs(velocity - this.behavior.baselineVelocity) / Math.max(this.behavior.baselineVelocity, 0.01)).toFixed(3)),
      behavior_anomaly_delta: Number((Math.abs(anomaly - 0.5) / 0.5).toFixed(3)),
      site_velocity_drift: Number(velocityDeviation.toFixed(3)),
      site_error_rate: Number((baseline.errorRateEwma || 0).toFixed(3)),
    };

    const confidenceScore = Number(
      Math.max(
        0,
        Math.min(
          1,
          (score * 0.58)
            + (Math.min(reasons.length, 8) / 8 * 0.2)
            + (severity === "CRITICAL" ? 0.2 : severity === "HIGH" ? 0.12 : 0.05)
            + (event.honeypot_trigger ? 0.07 : 0),
        ),
      ).toFixed(4),
    );

    const techniqueTags = Array.from(
      new Set(
        reasons
          .map((reason) => MITRE_REASON_TAGS[reason])
          .filter(Boolean),
      ),
    );

    const dedupKey = hashText(`${event.user_id}|${event.event_type}|${event.resource}|${reasons.slice().sort().join(",")}`);

    this.analysisState.riskHistory.push(Math.round(score * 100));
    this.analysisState.riskHistory = this.analysisState.riskHistory.slice(-20);

    const evidence = [
      { type: "score", name: "local_sdk_score", value: Number(score.toFixed(4)) },
      { type: "score", name: "heuristic_score", value: Number(heuristicScore.toFixed(4)) },
      { type: "score", name: "baseline_score", value: Number(baselineScore.toFixed(4)) },
      { type: "score", name: "sequence_score", value: Number(sequenceScore.toFixed(4)) },
      { type: "confidence", name: "confidence_score", value: confidenceScore },
      { type: "signal", name: "behavior_anomaly_score", value: Number(anomaly.toFixed(4)) },
      { type: "signal", name: "behavior_velocity", value: Number(velocity.toFixed(4)) },
      { type: "weight", name: "adaptive_weight_heuristic", value: Number(activeWeights.heuristic.toFixed(4)) },
      { type: "weight", name: "adaptive_weight_baseline", value: Number(activeWeights.baseline.toFixed(4)) },
      { type: "weight", name: "adaptive_weight_sequence", value: Number(activeWeights.sequence.toFixed(4)) },
      ...reasons.slice(0, 6).map((reason) => ({ type: "reason_code", name: reason, value: 1 })),
    ];

    const learningState = this.updateSelfLearning(event, {
      heuristicScore,
      baselineScore,
      sequenceScore,
      score,
      severity,
      reasons,
    });

    return {
      score,
      confidence_score: confidenceScore,
      severity,
      reasons,
      reason_codes: reasons,
      top_signals: reasons.slice(0, 5),
      evidence,
      baseline_delta: baselineDelta,
      entity_risk_history: [...this.analysisState.riskHistory],
      dedup_key: dedupKey,
      technique_tags: techniqueTags,
      model_scores: {
        heuristic_score: Number(heuristicScore.toFixed(4)),
        baseline_score: Number(baselineScore.toFixed(4)),
        sequence_score: Number(sequenceScore.toFixed(4)),
        adaptive_weight_heuristic: Number(activeWeights.heuristic.toFixed(4)),
        adaptive_weight_baseline: Number(activeWeights.baseline.toFixed(4)),
        adaptive_weight_sequence: Number(activeWeights.sequence.toFixed(4)),
      },
      confidence_breakdown: {
        score_component: Number((score * 0.58).toFixed(4)),
        reason_component: Number((Math.min(reasons.length, 8) / 8 * 0.2).toFixed(4)),
        severity_component: Number((severity === "CRITICAL" ? 0.2 : severity === "HIGH" ? 0.12 : 0.05).toFixed(4)),
        honeypot_component: event.honeypot_trigger ? 0.07 : 0,
      },
      event_type: event.event_type,
      resource: event.resource,
      site_id: siteId,
      observed_at: nowIso(),
      learning_state: learningState,
    };
  }

  async flushTelemetry() {
    const now = Date.now();
    this.offlineQueue = this.offlineQueue.filter(
      (item) => (now - item.enqueued_at_ms) <= Number(this.options.offlineRetentionMs || 24 * 60 * 60 * 1000),
    );

    if (this.queue.length === 0 && this.offlineQueue.length === 0) {
      return { sent: 0 };
    }

    const freshBatch = this.queue.splice(0, this.options.maxBatchSize);
    const replayCapacity = Math.max(0, Number(this.options.maxBatchSize) - freshBatch.length);
    const replayBatch = this.offlineQueue.splice(0, replayCapacity).map((item) => item.event);
    const batch = [...replayBatch, ...freshBatch];
    const correlationId = randomId();
    try {
      const response = await fetch(`${withBase(this.options.baseUrl)}/telemetry/batch?correlation_id=${encodeURIComponent(correlationId)}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(this.options),
        },
        body: JSON.stringify({ events: batch }),
      });
      const result = await parseResponse(response);
      this.backpressure.queue_size = this.queue.length;
      this.backpressure.offline_queue_size = this.offlineQueue.length;
      this.recordTimeline(correlationId, "telemetry.sent", {
        sent: batch.length,
        blocked_count: Number(result.blocked_count || 0),
      });
      this.emitter.emit("telemetry:sent", {
        correlation_id: correlationId,
        sent: batch.length,
        result,
        backpressure: { ...this.backpressure },
        integration: this.getIntegrationHealth(),
      });
      this.dispatchIntegrationPayload("telemetry", {
        correlation_id: correlationId,
        sent: batch.length,
        blocked_count: Number(result.blocked_count || 0),
        site_id: batch[0]?.site_id || this.options.siteId || "",
        result,
      }).catch((error) => this.emitter.emit("error", error));
      this.emitter.emit("telemetry:backpressure", { ...this.backpressure });
      return { correlation_id: correlationId, sent: batch.length, result };
    } catch (error) {
      const maxOffline = Number(this.options.offlineQueueMax || 2500);
      for (const event of batch) {
        if (this.offlineQueue.length >= maxOffline) {
          this.backpressure.dropped_events += 1;
          continue;
        }
        this.offlineQueue.push({ event, enqueued_at_ms: now });
      }
      this.backpressure.queue_size = this.queue.length;
      this.backpressure.offline_queue_size = this.offlineQueue.length;
      this.recordTimeline(correlationId, "telemetry.retry_queued", {
        queued_for_retry: batch.length,
        offline_queue_size: this.offlineQueue.length,
      });
      this.emitter.emit("telemetry:backpressure", { ...this.backpressure });
      throw error;
    }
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
      const honeypotTriggered = this.detectHoneypotTrap(form);
      this.track({
        event_type: honeypotTriggered ? "honeypot_trap_triggered" : "form_submit",
        resource: `${window.location.pathname} ${formId}`,
        sensitivity: honeypotTriggered ? "high" : "medium",
        access_count: honeypotTriggered ? 5 : 1,
        behavior_velocity: velocity,
        behavior_anomaly_score: estimateBehaviorAnomaly(velocity, this.behavior.baselineVelocity),
        honeypot_trigger: honeypotTriggered,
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

    const onVisibilityChange = () => {
      const velocity = computeVelocity();
      this.track({
        event_type: "page_visibility",
        resource: `${window.location.pathname} state:${document.visibilityState}`,
        sensitivity: document.visibilityState === "hidden" ? "low" : "medium",
        behavior_velocity: velocity,
        behavior_anomaly_score: estimateBehaviorAnomaly(velocity, this.behavior.baselineVelocity),
      });
    };

    const onOffline = () => {
      const velocity = computeVelocity();
      this.track(
        {
          event_type: "network_offline",
          resource: `${window.location.pathname} offline`,
          sensitivity: "high",
          access_count: 3,
          behavior_velocity: velocity,
          behavior_anomaly_score: estimateBehaviorAnomaly(velocity, this.behavior.baselineVelocity),
        },
        { immediate: true },
      );
    };

    const onOnline = () => {
      const velocity = computeVelocity();
      this.track({
        event_type: "network_online",
        resource: `${window.location.pathname} online`,
        sensitivity: "medium",
        behavior_velocity: velocity,
        behavior_anomaly_score: estimateBehaviorAnomaly(velocity, this.behavior.baselineVelocity),
      });
    };

    if (this.options.autoCollectNetwork && typeof window.fetch === "function") {
      const originalFetch = window.fetch.bind(window);
      const base = withBase(this.options.baseUrl);
      window.fetch = async (input, init = {}) => {
        const startedAt = Date.now();
        const requestUrl = typeof input === "string" ? input : (input && input.url) || "";

        // Avoid recursively logging SDK traffic to the control-plane.
        if (requestUrl.startsWith(base)) {
          return originalFetch(input, init);
        }

        try {
          const response = await originalFetch(input, init);
          const durationMs = Date.now() - startedAt;
          const method = String((init && init.method) || "GET").toUpperCase();
          const status = Number(response.status || 0);
          const velocity = computeVelocity();
          const honeypotResource = this.isHoneypotResource(requestUrl);
          this.track(
            {
              event_type: honeypotResource
                ? "honeypot_decoy_access"
                : (status >= 400 ? "network_request_failed" : "network_request"),
              resource: `${method} ${requestUrl || "unknown"} status:${status} latency_ms:${durationMs}`,
              sensitivity: honeypotResource ? "high" : (status >= 400 ? "high" : "low"),
              access_count: Math.max(1, Math.round(durationMs / 100)),
              behavior_velocity: velocity,
              behavior_anomaly_score: estimateBehaviorAnomaly(velocity, this.behavior.baselineVelocity),
              honeypot_trigger: honeypotResource,
            },
            { immediate: status >= 500 || honeypotResource },
          );
          return response;
        } catch (error) {
          const durationMs = Date.now() - startedAt;
          const method = String((init && init.method) || "GET").toUpperCase();
          const velocity = computeVelocity();
          this.track(
            {
              event_type: "network_request_exception",
              resource: `${method} ${requestUrl || "unknown"} latency_ms:${durationMs}`,
              sensitivity: "high",
              access_count: Math.max(2, Math.round(durationMs / 100)),
              behavior_velocity: velocity,
              behavior_anomaly_score: estimateBehaviorAnomaly(velocity, this.behavior.baselineVelocity),
            },
            { immediate: true },
          );
          throw error;
        }
      };
      this.cleanupFns.push(() => {
        window.fetch = originalFetch;
      });
    }

    if (this.options.autoCollectPerformance && typeof PerformanceObserver !== "undefined") {
      try {
        const observer = new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            const duration = Number(entry.duration || 0);
            if (!Number.isFinite(duration) || duration < 800) {
              continue;
            }
            const velocity = computeVelocity();
            this.track({
              event_type: "performance_anomaly",
              resource: `${entry.entryType}:${entry.name || "unknown"} duration_ms:${Math.round(duration)}`,
              sensitivity: duration >= 1500 ? "high" : "medium",
              access_count: Math.max(1, Math.round(duration / 200)),
              behavior_velocity: velocity,
              behavior_anomaly_score: estimateBehaviorAnomaly(velocity, this.behavior.baselineVelocity),
            });
          }
        });
        observer.observe({ entryTypes: ["resource", "longtask", "navigation"] });
        this.cleanupFns.push(() => observer.disconnect());
      } catch {
        // PerformanceObserver entryTypes differ by browser; ignore unsupported combinations.
      }
    }

    const snapshotIntervalMs = Math.max(2000, Number(this.options.hostSnapshotIntervalMs || 8000));
    this.snapshotTimer = setInterval(() => {
      const velocity = computeVelocity();
      const mem =
        window.performance && window.performance.memory
          ? `${window.performance.memory.usedJSHeapSize || 0}/${window.performance.memory.jsHeapSizeLimit || 0}`
          : "na";
      this.track({
        event_type: "host_snapshot",
        resource: `path:${window.location.pathname} online:${navigator.onLine} visibility:${document.visibilityState} mem:${mem}`,
        sensitivity: "low",
        behavior_velocity: velocity,
        behavior_anomaly_score: estimateBehaviorAnomaly(velocity, this.behavior.baselineVelocity),
      });
    }, snapshotIntervalMs);

    document.addEventListener("click", onClick, { passive: true });
    document.addEventListener("submit", onSubmit, true);
    window.addEventListener("error", onError);
    window.addEventListener("unhandledrejection", onUnhandled);
    document.addEventListener("visibilitychange", onVisibilityChange);
    window.addEventListener("offline", onOffline);
    window.addEventListener("online", onOnline);

    this.cleanupFns.push(() => document.removeEventListener("click", onClick));
    this.cleanupFns.push(() => document.removeEventListener("submit", onSubmit, true));
    this.cleanupFns.push(() => window.removeEventListener("error", onError));
    this.cleanupFns.push(() => window.removeEventListener("unhandledrejection", onUnhandled));
    this.cleanupFns.push(() => document.removeEventListener("visibilitychange", onVisibilityChange));
    this.cleanupFns.push(() => window.removeEventListener("offline", onOffline));
    this.cleanupFns.push(() => window.removeEventListener("online", onOnline));
  }

  async watchCorrelation(correlationId, options = {}) {
    const attempts = Number(options.attempts || 20);
    const intervalMs = Number(options.intervalMs || 1000);
    for (let i = 0; i < attempts; i += 1) {
      const summary = await getCorrelationSummary(correlationId, this.options.baseUrl);
      const counts = summary.counts || {};
      const audit = Array.isArray(summary.audit) ? summary.audit : [];
      for (const item of audit.slice(-50)) {
        this.recordTimeline(correlationId, item.event_type || "audit.event", item.payload || item);
      }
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
      title: `ADBIS Defense Console v${WIDGET_UI_VERSION}`,
      mount: null,
      autoStart: true,
      maxAlerts: 8,
      healthIntervalMs: 15000,
      aiReasoning: {
        enabled: true,
        provider: "groq",
        endpoint: "https://api.groq.com/openai/v1/chat/completions",
        model: "llama-3.3-70b-versatile",
        intervalMs: 22000,
        maxLogLines: 20,
      },
      ...options,
    };

    this.client = options.client instanceof ADBISClient ? options.client : new ADBISClient(options);
    this.mounted = false;
    this.started = false;
    this.alerts = [];
    this.logLines = [];
    this.responseCount = 0;
    this.responseTimeline = [];
    this.latestAnalysis = null;
    this.integrationHealth = null;
    this.reasoningState = {
      status: "idle",
      summary: "Awaiting logs and model signals...",
      provider: "local",
      updated_at: "",
    };
    this.reasoningTimer = null;
    this.reasoningInFlight = false;
    this.honeypotState = {
      enabled: Boolean(this.client?.honeypotConfig?.enabled),
      trap_events: 0,
      decoy_events: 0,
      interaction_events: 0,
      score_boost: Number(this.client?.honeypotConfig?.severityBoost || 0.35),
      last_signal: "none",
    };
    this.demoLocked = false;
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
    this.responseNode = null;
    this.modelNode = null;
    this.integrationNode = null;
    this.honeypotNode = null;
    this.learningNode = null;
    this.reasoningNode = null;
    this.startBtn = null;
    this.honeypotBtn = null;
    this.aiSpikeBtn = null;
    this.flushBtn = null;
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
    toggleBtn.textContent = `ADBIS Live Defense v${WIDGET_UI_VERSION}`;

    const panel = document.createElement("section");
    panel.className = "adbis-shield-panel";
    panel.hidden = false;

    const head = document.createElement("div");
    head.className = "adbis-shield-head";

    const title = document.createElement("p");
    title.className = "adbis-shield-title";
    title.textContent = String(this.options.title || `ADBIS Defense Console v${WIDGET_UI_VERSION}`);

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

    const primaryActions = document.createElement("div");
    primaryActions.className = "adbis-shield-action-row";

    const featureActions = document.createElement("div");
    featureActions.className = "adbis-shield-action-row";

    const startBtn = document.createElement("button");
    startBtn.type = "button";
    startBtn.className = "adbis-shield-btn main";
    startBtn.textContent = "Start";

    const honeypotBtn = document.createElement("button");
    honeypotBtn.type = "button";
    honeypotBtn.className = "adbis-shield-btn feature-honey";
    honeypotBtn.textContent = "Trigger Honeypot";

    const aiSpikeBtn = document.createElement("button");
    aiSpikeBtn.type = "button";
    aiSpikeBtn.className = "adbis-shield-btn feature-ai";
    aiSpikeBtn.textContent = "AI Spike Test";

    const flushBtn = document.createElement("button");
    flushBtn.type = "button";
    flushBtn.className = "adbis-shield-btn feature-flush";
    flushBtn.textContent = "Flush Queue";

    primaryActions.appendChild(startBtn);
    featureActions.appendChild(honeypotBtn);
    featureActions.appendChild(aiSpikeBtn);
    featureActions.appendChild(flushBtn);
    controls.appendChild(primaryActions);
    controls.appendChild(featureActions);

    const metrics = document.createElement("div");
    metrics.className = "adbis-shield-metrics";
    metrics.innerHTML = `
      <div class="adbis-shield-metric"><span class="adbis-shield-metric-label">Alerts</span><span class="adbis-shield-metric-value" data-key="alerts">0</span></div>
      <div class="adbis-shield-metric"><span class="adbis-shield-metric-label">Enrich</span><span class="adbis-shield-metric-value" data-key="enrichments">0</span></div>
      <div class="adbis-shield-metric"><span class="adbis-shield-metric-label">Response</span><span class="adbis-shield-metric-value" data-key="responses">0</span></div>
      <div class="adbis-shield-metric"><span class="adbis-shield-metric-label">Audit</span><span class="adbis-shield-metric-value" data-key="audit_records">0</span></div>
      <div class="adbis-shield-metric"><span class="adbis-shield-metric-label">Honeypot</span><span class="adbis-shield-metric-value" data-key="honeypot">0</span></div>
    `;

    const subtitle = document.createElement("div");
    subtitle.className = "adbis-shield-subtitle";
    subtitle.textContent = "Live Threat Stream";

    const threatList = document.createElement("ul");
    threatList.className = "adbis-shield-threats";

    const insights = document.createElement("div");
    insights.className = "adbis-shield-insights";

    const responseInsight = document.createElement("div");
    responseInsight.className = "adbis-shield-insight";
    responseInsight.innerHTML = `
      <div class="adbis-shield-insight-title">Autonomous Actions</div>
      <ul class="adbis-shield-response-list" data-kind="responses"></ul>
    `;

    const modelInsight = document.createElement("div");
    modelInsight.className = "adbis-shield-insight";
    modelInsight.innerHTML = `
      <div class="adbis-shield-insight-title">AI Model Signals</div>
      <div class="adbis-shield-insight-value" data-kind="model">Awaiting analysis...</div>
    `;

    const integrationInsight = document.createElement("div");
    integrationInsight.className = "adbis-shield-insight";
    integrationInsight.innerHTML = `
      <div class="adbis-shield-insight-title">Integration Health</div>
      <div class="adbis-shield-insight-value" data-kind="integration">Sinks disabled</div>
    `;

    const honeypotInsight = document.createElement("div");
    honeypotInsight.className = "adbis-shield-insight";
    honeypotInsight.innerHTML = `
      <div class="adbis-shield-insight-title">Honeypot Signals</div>
      <div class="adbis-shield-insight-value" data-kind="honeypot">enabled trap=0 decoy=0 boost=0.35</div>
    `;

    const learningInsight = document.createElement("div");
    learningInsight.className = "adbis-shield-insight";
    learningInsight.innerHTML = `
      <div class="adbis-shield-insight-title">Self Learning Loop</div>
      <div class="adbis-shield-insight-value" data-kind="learning">w[h=0.60 b=0.25 s=0.15] adj=0</div>
    `;

    insights.appendChild(responseInsight);
    insights.appendChild(modelInsight);
    insights.appendChild(integrationInsight);
    insights.appendChild(honeypotInsight);
    insights.appendChild(learningInsight);

    const logTitle = document.createElement("div");
    logTitle.className = "adbis-shield-subtitle";
    logTitle.style.marginTop = "10px";
    logTitle.textContent = "Defense Log";

    const logNode = document.createElement("div");
    logNode.className = "adbis-shield-log";

    const reasoningTitle = document.createElement("div");
    reasoningTitle.className = "adbis-shield-subtitle";
    reasoningTitle.style.marginTop = "10px";
    reasoningTitle.textContent = "AI Reasoning Layer";

    const reasoningNode = document.createElement("div");
    reasoningNode.className = "adbis-shield-reasoning";
    reasoningNode.innerHTML = `
      <div class="adbis-shield-reasoning-status" data-kind="reasoning-status">IDLE</div>
      <div class="adbis-shield-reasoning-body" data-kind="reasoning-body">Awaiting logs and model signals...</div>
    `;

    body.appendChild(controls);
    body.appendChild(metrics);
    body.appendChild(subtitle);
    body.appendChild(threatList);
    body.appendChild(insights);
    body.appendChild(logTitle);
    body.appendChild(logNode);
    body.appendChild(reasoningTitle);
    body.appendChild(reasoningNode);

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
    this.responseNode = insights.querySelector("[data-kind='responses']");
    this.modelNode = insights.querySelector("[data-kind='model']");
    this.integrationNode = insights.querySelector("[data-kind='integration']");
    this.honeypotNode = insights.querySelector("[data-kind='honeypot']");
    this.learningNode = insights.querySelector("[data-kind='learning']");
    this.reasoningNode = reasoningNode;
    this.startBtn = startBtn;
    this.honeypotBtn = honeypotBtn;
    this.aiSpikeBtn = aiSpikeBtn;
    this.flushBtn = flushBtn;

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

    honeypotBtn.addEventListener("click", () => {
      this.runHoneypotSimulation();
    });

    aiSpikeBtn.addEventListener("click", () => {
      this.runAiSpikeSimulation();
    });

    flushBtn.addEventListener("click", () => {
      this.flushTelemetryNow();
    });

    this.mounted = true;
    this.updateConnectionState("warning", "Waiting to start");
    this.writeLog("widget mounted");
    this.renderResponseTimeline();
    this.renderModelSignals();
    this.renderIntegrationHealth();
    this.renderHoneypotSignals();
    this.renderLearningLoop();
    this.renderReasoning();
    this.startReasoningLoop();
    this.updateMetric("honeypot", this.honeypotState.interaction_events);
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
      this.requestReasoningRefresh();
      this.writeLog(
        `threat ${normalizeSeverity(alert.severity)} risk=${alert.risk_score || "?"} conf=${Math.round(Number(alert.confidence_score || 0) * 100)} mode=${alert.mode || "observed"} entity=${alert.entity_id || "unknown"}`,
        "info",
        "threat",
      );
      if (alert.demo_watermark) {
        this.writeLog(`watermark ${alert.demo_watermark}`, "warning", "threat");
      }
      const reasons = Array.isArray(alert.reason_codes) ? alert.reason_codes.slice(0, 5).join(",") : "none";
      this.writeLog(`rationale alert_id=${alert.alert_id || "?"} reasons=${reasons}`, "info", "analysis");
    };
    const onSummary = (summary) => {
      this.renderSummary(summary);
    };
    const onTelemetry = (payload) => {
      this.requestReasoningRefresh();
      this.writeLog(`telemetry sent ${payload.sent} events corr=${payload.correlation_id}`, "info", "telemetry");
      if (payload.integration && payload.integration.enabled) {
        this.integrationHealth = payload.integration;
        this.renderIntegrationHealth();
        this.writeLog(
          `sink health ok=${payload.integration.sink_success_count || 0} fail=${payload.integration.sink_failure_count || 0}`,
          (payload.integration.sink_failure_count || 0) > 0 ? "warning" : "info",
          "integration",
        );
      }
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
        this.writeLog(`auth token acquired (${payload.source || "auto"})`, "info", "auth");
      }
    };
    const onError = (error) => {
      const message = error && error.message ? error.message : String(error);
      this.updateConnectionState("warning", "Degraded");
      this.requestReasoningRefresh();
      this.writeLog(`error: ${message}`, "error", "runtime");
    };
    const onAnalysis = (analysis) => {
      if (!analysis || !analysis.severity) {
        return;
      }
      this.latestAnalysis = analysis;
      this.renderModelSignals();
      this.renderLearningLoop();
      this.requestReasoningRefresh();
      
      const reasons = Array.isArray(analysis.reason_codes || analysis.reasons) ? (analysis.reason_codes || analysis.reasons) : [];
      if (reasons.includes("honeypot_interaction")) {
        this.honeypotState.interaction_events += 1;
        if (analysis.event_type === "honeypot_trap_triggered") {
          this.honeypotState.trap_events += 1;
          this.honeypotState.last_signal = "trap";
        } else if (analysis.event_type === "honeypot_decoy_access") {
          this.honeypotState.decoy_events += 1;
          this.honeypotState.last_signal = "decoy";
        } else {
          this.honeypotState.last_signal = "interaction";
        }
        this.updateMetric("honeypot", this.honeypotState.interaction_events);
        this.renderHoneypotSignals();
      }

      const evtType = analysis.event_type || 'unknown_event';
      const localAlert = {
        alert_id: analysis.dedup_key || `lcl-${Date.now()}`,
        severity: analysis.severity,
        risk_score: Math.round(Number(analysis.score || 0) * 100),
        confidence_score: analysis.confidence_score,
        mode: "realtime",
        entity_id: analysis.site_id || "local-host",
        reason_codes: reasons.length ? reasons : [evtType]
      };
      
      this.pushAlert(localAlert);

      if (analysis.severity === "HIGH" || analysis.severity === "CRITICAL") {
        this.writeLog(
          `auto-analysis ${analysis.severity} score=${Math.round((analysis.score || 0) * 100)} confidence=${Math.round(Number(analysis.confidence_score || 0) * 100)} reasons=${(analysis.reason_codes || analysis.reasons || []).join(",") || "none"}`,
          "warning",
          "analysis",
        );
        return;
      }
      if (analysis.severity === "MEDIUM" || analysis.severity === "LOW") {
        this.writeLog(
          `auto-analysis ${analysis.severity} event=${evtType} score=${Math.round((analysis.score || 0) * 100)}`,
          "info",
          "analysis",
        );
      }
    };
    const onBreach = (alert) => {
      this.writeLog(
        `BREACH signal ${normalizeSeverity(alert.severity)} risk=${alert.risk_score || "?"} alert=${alert.alert_id || "unknown"}`,
        "warning",
        "breach",
      );
    };
    const onResponse = (response) => {
      if (!response) {
        return;
      }
      this.responseCount += 1;
      this.responseTimeline.unshift({
        occurred_at: String(response.completed_at || response.requested_at || nowIso()),
        status: String(response.status || "unknown"),
        action_type: String(response.action_type || "unknown"),
        target_ip: String(response.target_ip || "n/a"),
      });
      this.responseTimeline = this.responseTimeline.slice(0, 20);
      this.updateMetric("responses", this.responseCount);
      this.renderResponseTimeline();
      this.requestReasoningRefresh();
      this.writeLog(
        `response ${response.status || "unknown"} action=${response.action_type || "unknown"} ip=${response.target_ip || "n/a"}`,
        response.status === "succeeded" ? "info" : "warning",
        "response",
      );
    };
    const onIntegration = (healthState) => {
      if (!healthState || !healthState.enabled) {
        return;
      }
      this.integrationHealth = healthState;
      this.renderIntegrationHealth();
      if (Number(healthState.sink_failure_count || 0) > 0) {
        this.writeLog(`integration degraded: ${healthState.sink_last_error || "sink error"}`, "warning", "integration");
      }
    };

    this.handlers = {
      onThreat,
      onSummary,
      onTelemetry,
      onStatus,
      onError,
      onAnalysis,
      onBreach,
      onResponse,
      onIntegration,
    };
    this.client.on("threat", onThreat);
    this.client.on("breach", onBreach);
    this.client.on("response", onResponse);
    this.client.on("integration:status", onIntegration);
    this.client.on("analysis", onAnalysis);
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
    this.client.off("response", this.handlers.onResponse);
    this.client.off("integration:status", this.handlers.onIntegration);
    this.client.off("analysis", this.handlers.onAnalysis);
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

  updateMetric(key, value) {
    if (!this.metrics) {
      return;
    }
    const node = this.metrics.querySelector(`[data-key='${String(key)}']`);
    if (!node) {
      return;
    }
    node.textContent = String(value);
  }

  renderResponseTimeline() {
    if (!this.responseNode) {
      return;
    }
    this.responseNode.innerHTML = "";
    if (this.responseTimeline.length === 0) {
      const empty = document.createElement("li");
      empty.className = "adbis-shield-response-item";
      empty.textContent = "No autonomous actions yet";
      this.responseNode.appendChild(empty);
      return;
    }
    for (const item of this.responseTimeline.slice(0, 4)) {
      const row = document.createElement("li");
      row.className = "adbis-shield-response-item";
      row.dataset.status = String(item.status || "unknown").toLowerCase();
      row.textContent = `${String(item.status || "unknown").toUpperCase()} ${item.action_type} ${item.target_ip}`;
      this.responseNode.appendChild(row);
    }
  }

  renderModelSignals() {
    if (!this.modelNode) {
      return;
    }
    if (!this.latestAnalysis) {
      this.modelNode.textContent = "Awaiting analysis...";
      return;
    }
    const analysis = this.latestAnalysis;
    const severity = normalizeSeverity(analysis.severity);
    const score = Math.round(Number(analysis.score || 0) * 100);
    const confidence = Math.round(Number(analysis.confidence_score || 0) * 100);
    const modelScores = analysis.model_scores || {};
    const heur = Math.round(Number(modelScores.heuristic_score || 0) * 100);
    const base = Math.round(Number(modelScores.baseline_score || 0) * 100);
    const seq = Math.round(Number(modelScores.sequence_score || 0) * 100);
    const wHeur = Number(modelScores.adaptive_weight_heuristic || 0.6).toFixed(2);
    const wBase = Number(modelScores.adaptive_weight_baseline || 0.25).toFixed(2);
    const wSeq = Number(modelScores.adaptive_weight_sequence || 0.15).toFixed(2);
    this.modelNode.textContent = `${severity} risk=${score} conf=${confidence} | heur=${heur} base=${base} seq=${seq} | w=${wHeur}/${wBase}/${wSeq}`;
  }

  renderIntegrationHealth() {
    if (!this.integrationNode) {
      return;
    }
    const snapshot = this.integrationHealth
      || (typeof this.client.getIntegrationHealth === "function" ? this.client.getIntegrationHealth() : null);
    if (!snapshot || !snapshot.enabled) {
      this.integrationNode.textContent = "Sinks disabled";
      this.integrationNode.className = "adbis-shield-insight-value";
      return;
    }
    const ok = Number(snapshot.sink_success_count || 0);
    const fail = Number(snapshot.sink_failure_count || 0);
    this.integrationNode.textContent = `ok=${ok} fail=${fail} sinks=${Number(snapshot.configured_sinks || 0)}`;
    this.integrationNode.className = `adbis-shield-insight-value ${fail > 0 ? "adbis-shield-health-bad" : "adbis-shield-health-ok"}`;
  }

  renderHoneypotSignals() {
    if (!this.honeypotNode) {
      return;
    }
    const state = this.honeypotState || {};
    const enabled = Boolean(state.enabled);
    const trap = Number(state.trap_events || 0);
    const decoy = Number(state.decoy_events || 0);
    const boost = Number(state.score_boost || 0.35);
    const last = String(state.last_signal || "none");
    this.honeypotNode.textContent = `${enabled ? "enabled" : "disabled"} trap=${trap} decoy=${decoy} boost=${boost.toFixed(2)} last=${last}`;
    this.honeypotNode.className = `adbis-shield-insight-value ${enabled ? "adbis-shield-honey-on" : "adbis-shield-honey-off"}`;
  }

  renderLearningLoop() {
    if (!this.learningNode) {
      return;
    }
    const snapshot = this.latestAnalysis?.learning_state
      || (typeof this.client.getSelfLearningSnapshot === "function" ? this.client.getSelfLearningSnapshot() : null);
    if (!snapshot || !snapshot.enabled) {
      this.learningNode.textContent = "Self learning disabled";
      return;
    }
    const weights = snapshot.weights || {};
    this.learningNode.textContent = `w[h=${Number(weights.heuristic || 0).toFixed(2)} b=${Number(weights.baseline || 0).toFixed(2)} s=${Number(weights.sequence || 0).toFixed(2)}] adj=${Number(snapshot.adjustments || 0)} reward=${Number(snapshot.last_reward || 0).toFixed(2)}`;
  }

  renderReasoning() {
    if (!this.reasoningNode) {
      return;
    }
    const statusNode = this.reasoningNode.querySelector("[data-kind='reasoning-status']");
    const bodyNode = this.reasoningNode.querySelector("[data-kind='reasoning-body']");
    if (statusNode) {
      const provider = this.reasoningState.provider ? `/${String(this.reasoningState.provider).toUpperCase()}` : "";
      const updated = this.reasoningState.updated_at ? ` @ ${this.reasoningState.updated_at.slice(11, 19)}` : "";
      statusNode.textContent = `${String(this.reasoningState.status || "idle").toUpperCase()}${provider}${updated}`;
    }
    if (bodyNode) {
      bodyNode.textContent = this.reasoningState.summary || "Awaiting logs and model signals...";
    }
  }

  buildReasoningPromptContext() {
    const maxLogLines = Math.max(6, Number(this.options.aiReasoning?.maxLogLines || 20));
    const recentLogs = this.logLines.slice(0, maxLogLines).map((item) => `${item.timestamp} [${item.level}] [${item.category}] ${item.message}`);
    const latest = this.latestAnalysis || {};
    const reasons = Array.isArray(latest.reason_codes || latest.reasons) ? (latest.reason_codes || latest.reasons).slice(0, 6) : [];
    return {
      latestSeverity: latest.severity || "LOW",
      latestScore: Number(latest.score || 0),
      confidence: Number(latest.confidence_score || 0),
      reasons,
      responseCount: Number(this.responseCount || 0),
      honeypotSignals: {
        trap: Number(this.honeypotState.trap_events || 0),
        decoy: Number(this.honeypotState.decoy_events || 0),
        interactions: Number(this.honeypotState.interaction_events || 0),
      },
      learning: typeof this.client.getSelfLearningSnapshot === "function" ? this.client.getSelfLearningSnapshot() : null,
      logs: recentLogs,
    };
  }

  buildLocalReasoningSummary(context) {
    const sev = normalizeSeverity(context.latestSeverity || "LOW");
    const risk = Math.round(Number(context.latestScore || 0) * 100);
    const confidence = Math.round(Number(context.confidence || 0) * 100);
    const reasons = Array.isArray(context.reasons) && context.reasons.length > 0 ? context.reasons.join(", ") : "no dominant reasons";
    const learning = context.learning || {};
    const weights = learning.weights || {};
    return `Risk posture=${sev} risk=${risk} confidence=${confidence}. Top reasons: ${reasons}. Honeypot interactions=${Number(context.honeypotSignals?.interactions || 0)} responses=${Number(context.responseCount || 0)}. Learning weights h=${Number(weights.heuristic || 0).toFixed(2)} b=${Number(weights.baseline || 0).toFixed(2)} s=${Number(weights.sequence || 0).toFixed(2)}.`;
  }

  async generateGroqReasoning(context) {
    const key = String(this.options.groqApiKey || this.client.options.groqApiKey || "").trim();
    if (!key || !isBrowser() || typeof fetch !== "function") {
      return null;
    }
    const endpoint = String(this.options.aiReasoning?.endpoint || "https://api.groq.com/openai/v1/chat/completions");
    const model = String(this.options.aiReasoning?.model || "llama-3.3-70b-versatile");
    const response = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${key}`,
      },
      body: JSON.stringify({
        model,
        temperature: 0.2,
        max_tokens: 220,
        messages: [
          {
            role: "system",
            content: "You are a SOC reasoning layer. Produce a concise operational summary from logs: current risk, likely cause, and immediate next action.",
          },
          {
            role: "user",
            content: JSON.stringify(context),
          },
        ],
      }),
    });
    const parsed = await parseResponse(response);
    const text = parsed?.choices?.[0]?.message?.content || "";
    return String(text).trim() || null;
  }

  async runReasoningCycle() {
    if (!this.options.aiReasoning?.enabled || this.reasoningInFlight) {
      return;
    }
    this.reasoningInFlight = true;
    this.reasoningState.status = "running";
    this.renderReasoning();
    const context = this.buildReasoningPromptContext();
    try {
      const groqSummary = await this.generateGroqReasoning(context);
      if (groqSummary) {
        this.reasoningState = {
          status: "ready",
          summary: groqSummary,
          provider: "groq",
          updated_at: nowIso(),
        };
      } else {
        this.reasoningState = {
          status: "ready",
          summary: this.buildLocalReasoningSummary(context),
          provider: "local",
          updated_at: nowIso(),
        };
      }
    } catch (error) {
      this.reasoningState = {
        status: "fallback",
        summary: this.buildLocalReasoningSummary(context),
        provider: "local",
        updated_at: nowIso(),
      };
      this.writeLog(`reasoning fallback: ${error?.message || error}`, "warning", "reasoning");
    } finally {
      this.reasoningInFlight = false;
      this.renderReasoning();
    }
  }

  requestReasoningRefresh() {
    if (!this.options.aiReasoning?.enabled) {
      return;
    }
    this.runReasoningCycle().catch(() => {
      // Keep reasoning background updates resilient.
    });
  }

  startReasoningLoop() {
    if (!this.options.aiReasoning?.enabled || this.reasoningTimer) {
      return;
    }
    const interval = Math.max(8000, Number(this.options.aiReasoning.intervalMs || 22000));
    this.reasoningTimer = setInterval(() => {
      this.runReasoningCycle().catch(() => {
        // Keep periodic reasoning resilient.
      });
    }, interval);
  }

  stopReasoningLoop() {
    if (this.reasoningTimer) {
      clearInterval(this.reasoningTimer);
      this.reasoningTimer = null;
    }
  }

  runHoneypotSimulation() {
    const payload = {
      event_type: "honeypot_trap_triggered",
      resource: `${isBrowser() ? window.location.pathname : "/"}#honeypot-demo`,
      sensitivity: "high",
      access_count: 5,
      behavior_velocity: 11.3,
      behavior_anomaly_score: 0.94,
      honeypot_trigger: true,
      source: "widget-honeypot-sim",
      client_ip: "203.0.113.88", // Added to demonstrate immediate IP ban
    };
    this.track(payload, { immediate: true });
    this.writeLog("honeypot simulation emitted", "warning");
    
    // Demonstrate automated response on UI immediately for honeypot
    setTimeout(() => {
      this.client.emitter.emit("response", {
        action_type: "block_ip",
        target_ip: "203.0.113.88",
        status: "succeeded",
        source: "honeypot-auto-kill"
      });
    }, 400);
  }

  runAiSpikeSimulation() {
    const payload = {
      event_type: "network_request_exception",
      resource: "GET /internal/finance/export latency_ms:1880",
      sensitivity: "high",
      access_count: 7,
      behavior_velocity: 12.2,
      behavior_anomaly_score: 0.96,
      failed_2fa_attempts: 2,
      source: "widget-ai-spike-sim",
      client_ip: "198.51.100.42", // Added to demonstrate automated IP blocking response
    };
    this.track(payload, { immediate: true });
    this.writeLog("ai spike simulation emitted", "warning");

    // Force an autonomous response simulation for demonstration purposes to the widget
    setTimeout(() => {
      this.client.emitter.emit("response", {
        action_type: "block_ip",
        target_ip: "198.51.100.42",
        status: "succeeded",
        source: "ai-auto-block"
      });
    }, 800);
  }

  async flushTelemetryNow() {
    try {
      const result = await this.client.flushTelemetry();
      this.writeLog(`telemetry flush sent=${Number(result?.sent || 0)} corr=${result?.correlation_id || "none"}`, "info");
    } catch (error) {
      this.writeLog(`flush failed: ${error?.message || error}`, "warning");
    }
  }

  generateEvidencePacket() {
    const packet = this.client.buildEvidencePacket();
    this.writeLog(`evidence packet corr=${packet.correlation_id} timeline=${Array.isArray(packet.timeline) ? packet.timeline.length : 0}`, "info");
  }

  inspectIntegrationSinks() {
    this.integrationHealth = typeof this.client.getIntegrationHealth === "function" ? this.client.getIntegrationHealth() : null;
    this.renderIntegrationHealth();
    if (!this.integrationHealth || !this.integrationHealth.enabled) {
      this.writeLog("integration sinks disabled", "warning");
      return;
    }
    this.writeLog(
      `integration ok=${Number(this.integrationHealth.sink_success_count || 0)} fail=${Number(this.integrationHealth.sink_failure_count || 0)}`,
      Number(this.integrationHealth.sink_failure_count || 0) > 0 ? "warning" : "info",
    );
  }

  writeLog(message, level = "info", category = "system") {
    const entry = {
      timestamp: timestampLabel(),
      level: String(level || "info").toLowerCase(),
      category: String(category || "system").toLowerCase(),
      message: String(message || ""),
    };
    this.logLines.unshift(entry);
    this.logLines = this.logLines.slice(0, 40);

    if (!this.logNode) {
      return;
    }
    this.logNode.innerHTML = "";

    const head = document.createElement("div");
    head.className = "adbis-shield-log-head";
    ["time", "level", "scope", "event"].forEach((label) => {
      const cell = document.createElement("span");
      cell.textContent = label;
      head.appendChild(cell);
    });
    this.logNode.appendChild(head);

    for (const item of this.logLines) {
      const row = document.createElement("div");
      row.className = "adbis-shield-log-line";

      const timeNode = document.createElement("span");
      timeNode.textContent = item.timestamp;

      const levelNode = document.createElement("span");
      levelNode.className = "adbis-log-level";
      levelNode.dataset.level = item.level;
      levelNode.textContent = item.level;

      const categoryNode = document.createElement("span");
      categoryNode.className = "adbis-log-category";
      categoryNode.textContent = item.category;

      const messageNode = document.createElement("span");
      messageNode.className = "adbis-log-message";
      messageNode.textContent = item.message;

      row.appendChild(timeNode);
      row.appendChild(levelNode);
      row.appendChild(categoryNode);
      row.appendChild(messageNode);
      this.logNode.appendChild(row);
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
      const confidencePct = Math.round(Number(alert.confidence_score || 0) * 100);
      scoreNode.textContent = `risk ${alert.risk_score || "?"} conf ${confidencePct}`;

      head.appendChild(sevNode);
      head.appendChild(scoreNode);

      const body = document.createElement("div");
      body.className = "adbis-shield-threat-body";
      const watermark = alert.demo_watermark ? ` [${alert.demo_watermark}]` : "";
      body.textContent = `${alert.entity_id || "unknown"} :: ${alert.alert_id || "no-id"} mode=${alert.mode || "observed"}${watermark}`;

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
        responses: Math.max(Number(counts.responses || 0), this.responseCount),
        audit_records: counts.audit_records || 0,
        honeypot: Number(this.honeypotState.interaction_events || 0),
      };
      this.metrics.querySelectorAll("[data-key]").forEach((node) => {
        const key = node.dataset.key;
        node.textContent = String(mapping[key] || 0);
      });
    }

    const summaryAlerts = Array.isArray(summary.alerts) ? summary.alerts : [];
    for (const alert of summaryAlerts) {
      this.pushAlert(watermarkAlert(alert));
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
    this.startReasoningLoop();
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
    this.stopReasoningLoop();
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
    this.stopReasoningLoop();
    if (this.root && this.root.parentNode) {
      this.root.parentNode.removeChild(this.root);
    }
    this.root = null;
    this.mounted = false;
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
  ADBIS_CONTRACT_SCHEMAS,
  ADBIS_TEST_FIXTURES,
  health,
  getCorrelationSummary,
  requestTwoFactorChallenge,
  getTwoFactorChallengeStatus,
  verifyTwoFactorChallenge,
};

// Expose on global window object for easy CDNs and "any random website" injection
if (typeof window !== "undefined") {
  window.AdbisSecurity = window.AdbisSecurity || {
    init: installADBISProtection,
    ADBISClient,
    ADBISShieldWidget
  };
}
