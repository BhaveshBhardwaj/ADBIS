import { nowIso, randomId, SCHEMA_VERSION, } from "@bhaveshbhardwaj7/adbis-shared";
class Emitter {
    handlers = new Map();
    on(event, handler) {
        const existing = this.handlers.get(event) || [];
        this.handlers.set(event, [...existing, handler]);
    }
    off(event, handler) {
        const existing = this.handlers.get(event) || [];
        this.handlers.set(event, existing.filter((item) => item !== handler));
    }
    emit(event, payload) {
        for (const handler of this.handlers.get(event) || []) {
            handler(payload);
        }
    }
}
function isBrowser() {
    return typeof window !== "undefined" && typeof document !== "undefined";
}
function withBase(value) {
    return String(value || "http://localhost:8000").replace(/\/$/, "");
}
function resolveMount(target) {
    if (!isBrowser()) {
        return null;
    }
    if (!target) {
        return document.body;
    }
    if (typeof target === "string") {
        return document.querySelector(target);
    }
    return target;
}
function resolveAdminEnabled(admin) {
    return Boolean(admin?.enabled ?? true);
}
function maybeRedactRoute(route, privacy) {
    if (!privacy?.redactQueryParams) {
        return route;
    }
    const [path] = route.split("?");
    return path;
}
function isSensitiveRoute(route) {
    return /(admin|billing|finance|hr|user|export|download|audit)/i.test(route);
}
export class ADBISClient {
    options;
    emitter = new Emitter();
    resources = new Map();
    queue = [];
    sensitiveRoutes = new Set();
    eventCleanups = [];
    alertCache = new Map();
    sessionContext;
    pollTimer;
    connectPromise;
    constructor(input) {
        this.options = {
            ...input,
            apiBaseUrl: withBase(input.apiBaseUrl || input.baseUrl),
            autoCapture: input.autoCapture ?? true,
            pollIntervalMs: input.pollIntervalMs ?? 4000,
            admin: {
                enabled: true,
                ...input.admin,
            },
            dashboard: {
                mode: "both",
                embedPath: "/dashboard",
                title: input.widgetTitle || "ADBIS Defense Console",
                ...input.dashboard,
            },
            privacy: {
                metadataOnly: true,
                redactQueryParams: true,
                redactUserAgent: false,
                allowPayloadCapture: false,
                ...input.privacy,
            },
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
        if (this.connectPromise) {
            return this.connectPromise;
        }
        this.connectPromise = this.start();
        return this.connectPromise;
    }
    async start() {
        if (isBrowser() && this.options.autoCapture) {
            this.startAutoCapture();
        }
        await this.fetchAlerts();
        this.pollTimer = setInterval(() => {
            this.fetchAlerts().catch((error) => this.emitter.emit("error", error));
        }, this.options.pollIntervalMs);
        this.emitter.emit("status", { state: "connected" });
        return this;
    }
    disconnect() {
        if (this.pollTimer) {
            clearInterval(this.pollTimer);
            this.pollTimer = undefined;
        }
        for (const cleanup of this.eventCleanups) {
            cleanup();
        }
        this.eventCleanups.length = 0;
        this.emitter.emit("status", { state: "disconnected" });
    }
    identifyAdmin(context) {
        this.sessionContext = context;
        return this;
    }
    setSessionContext(context) {
        this.sessionContext = context;
        return this;
    }
    registerSensitiveResources(resources) {
        for (const resource of resources) {
            this.resources.set(resource.path, resource);
            this.sensitiveRoutes.add(resource.path);
        }
        return this;
    }
    async reportFeedback(feedback) {
        const payload = {
            id: feedback.id || randomId("feedback"),
            createdAt: feedback.createdAt || nowIso(),
            ...feedback,
        };
        const response = await fetch(`${this.options.apiBaseUrl}/feedback`, {
            method: "POST",
            headers: {
                "content-type": "application/json",
            },
            body: JSON.stringify(payload),
        });
        return response.json();
    }
    async requestContainment(request) {
        const payload = {
            ...request,
            actor: request.actor || {
                userId: this.sessionContext?.userId || "admin",
                sessionId: this.sessionContext?.sessionId,
                email: this.sessionContext?.email,
                role: this.sessionContext?.role,
            },
        };
        const response = await fetch(`${this.options.apiBaseUrl}/containment`, {
            method: "POST",
            headers: {
                "content-type": "application/json",
            },
            body: JSON.stringify(payload),
        });
        return response.json();
    }
    async track(input) {
        const event = this.normalizeEvent(input);
        this.queue.push(event);
        if (this.queue.length >= 10) {
            await this.flush();
        }
        return event;
    }
    async flush() {
        if (this.queue.length === 0) {
            return { accepted: 0 };
        }
        const envelope = {
            schemaVersion: SCHEMA_VERSION,
            sentAt: nowIso(),
            siteKey: this.options.siteKey,
            events: this.queue.splice(0, this.queue.length),
        };
        if (this.options.integrations?.signatureProvider) {
            envelope.signature = await this.options.integrations.signatureProvider(envelope);
        }
        const response = await fetch(`${this.options.apiBaseUrl}/telemetry/batch`, {
            method: "POST",
            headers: {
                "content-type": "application/json",
            },
            body: JSON.stringify(envelope),
        });
        return response.json();
    }
    async openDashboard() {
        if (!isBrowser()) {
            return;
        }
        const hostedUrl = this.options.dashboard?.hostedUrl || `${this.options.apiBaseUrl}${this.options.dashboard?.embedPath || "/dashboard"}`;
        window.open(hostedUrl, "_blank", "noopener,noreferrer");
    }
    getAlerts() {
        return [...this.alertCache.values()];
    }
    async fetchAlerts() {
        const response = await fetch(`${this.options.apiBaseUrl}/alerts`);
        const payload = await response.json();
        const alerts = Array.isArray(payload.alerts) ? payload.alerts : [];
        for (const alert of alerts) {
            const existing = this.alertCache.get(alert.alertId);
            this.alertCache.set(alert.alertId, alert);
            if (!existing) {
                this.emitter.emit("alert", alert);
                if (alert.severity === "CRITICAL") {
                    this.emitter.emit("breach", alert);
                }
            }
        }
    }
    normalizeEvent(input) {
        const route = isBrowser() ? maybeRedactRoute(window.location.pathname + window.location.search, this.options.privacy) : "/";
        const resource = this.resources.get(route);
        const actor = {
            userId: input.actor?.userId || this.sessionContext?.userId || this.options.admin?.userId || "anonymous-admin",
            role: input.actor?.role || this.sessionContext?.role || this.options.admin?.role,
            email: input.actor?.email || this.sessionContext?.email || this.options.admin?.email,
            sessionId: input.actor?.sessionId || this.sessionContext?.sessionId || this.options.admin?.sessionId,
        };
        return {
            id: input.id || randomId("evt"),
            timestamp: input.timestamp || nowIso(),
            mode: input.mode || "observed",
            type: input.type,
            action: input.action,
            source: input.source || "sdk",
            actor,
            network: {
                sourceIp: input.network?.sourceIp,
                forwardedFor: input.network?.forwardedFor,
                country: input.network?.country,
                region: input.network?.region,
                city: input.network?.city,
                asn: input.network?.asn,
            },
            client: {
                deviceFingerprint: input.client?.deviceFingerprint || (isBrowser() ? navigator.platform : "server"),
                browserFingerprint: input.client?.browserFingerprint || (isBrowser() ? navigator.userAgent.slice(0, 80) : "server"),
                userAgent: this.options.privacy?.redactUserAgent ? undefined : (input.client?.userAgent || (isBrowser() ? navigator.userAgent : "server")),
                headless: input.client?.headless,
                tamperDetected: input.client?.tamperDetected,
            },
            metrics: input.metrics,
            context: {
                siteKey: this.options.siteKey,
                tenantId: input.context?.tenantId || this.options.siteKey,
                admin: {
                    enabled: resolveAdminEnabled(this.options.admin),
                    ...this.options.admin,
                },
                route,
                referrer: input.context?.referrer || (isBrowser() ? document.referrer : undefined),
                routeTags: input.context?.routeTags,
                resourceId: input.context?.resourceId || resource?.id,
                resourceKind: input.context?.resourceKind || resource?.kind,
                sensitive: input.context?.sensitive ?? resource?.sensitivity === "high" || isSensitiveRoute(route),
                honey: input.context?.honey ?? resource?.honey,
                exportJobId: input.context?.exportJobId,
            },
            details: this.options.privacy?.metadataOnly ? undefined : input.details,
        };
    }
    startAutoCapture() {
        if (!isBrowser()) {
            return;
        }
        const onClick = (event) => {
            const target = event.target;
            void this.track({
                type: "ui.click",
                action: "click",
                context: {
                    sensitive: Boolean(target?.closest("[data-adbis-sensitive='true']")) || isSensitiveRoute(window.location.pathname),
                    honey: Boolean(target?.closest("[data-adbis-honey='true']")),
                },
            }).catch((error) => this.emitter.emit("error", error));
        };
        const onSubmit = (event) => {
            const target = event.target;
            void this.track({
                type: "form.submit",
                action: target?.action?.includes("export") ? "export" : "submit",
                context: {
                    sensitive: isSensitiveRoute(window.location.pathname),
                    honey: Boolean(target?.dataset.adbisHoney === "true"),
                },
            }).catch((error) => this.emitter.emit("error", error));
        };
        const onCopy = () => {
            void this.track({
                type: "clipboard.copy",
                action: "copy",
                context: {
                    sensitive: isSensitiveRoute(window.location.pathname),
                },
            }).catch((error) => this.emitter.emit("error", error));
        };
        const onBeforePrint = () => {
            void this.track({
                type: "window.print",
                action: "print",
                context: {
                    sensitive: isSensitiveRoute(window.location.pathname),
                },
            }).catch((error) => this.emitter.emit("error", error));
        };
        const originalFetch = window.fetch.bind(window);
        window.fetch = async (input, init) => {
            const response = await originalFetch(input, init);
            const url = typeof input === "string" ? input : input.url;
            if (!url.startsWith(this.options.apiBaseUrl || "")) {
                const action = /(export|download)/i.test(url) ? "export" : "fetch";
                void this.track({
                    type: "network.fetch",
                    action,
                    metrics: {
                        bytesTransferred: Number(response.headers.get("content-length") || 0),
                    },
                    context: {
                        sensitive: isSensitiveRoute(url) || isSensitiveRoute(window.location.pathname),
                        honey: /honeypot|decoy|canary/i.test(url),
                    },
                }).catch((error) => this.emitter.emit("error", error));
            }
            return response;
        };
        const originalSendBeacon = navigator.sendBeacon?.bind(navigator);
        if (originalSendBeacon) {
            navigator.sendBeacon = (url, data) => {
                void this.track({
                    type: "network.beacon",
                    action: "beacon",
                    context: {
                        sensitive: isSensitiveRoute(String(url)),
                        honey: /honeypot|decoy|canary/i.test(String(url)),
                    },
                    metrics: {
                        bytesTransferred: typeof data === "string" ? data.length : 0,
                    },
                }).catch((error) => this.emitter.emit("error", error));
                return originalSendBeacon(url, data);
            };
            this.eventCleanups.push(() => {
                navigator.sendBeacon = originalSendBeacon;
            });
        }
        document.addEventListener("click", onClick, { passive: true });
        document.addEventListener("submit", onSubmit, true);
        document.addEventListener("copy", onCopy);
        window.addEventListener("beforeprint", onBeforePrint);
        window.addEventListener("beforeunload", () => {
            void this.flush();
        });
        this.eventCleanups.push(() => document.removeEventListener("click", onClick));
        this.eventCleanups.push(() => document.removeEventListener("submit", onSubmit, true));
        this.eventCleanups.push(() => document.removeEventListener("copy", onCopy));
        this.eventCleanups.push(() => window.removeEventListener("beforeprint", onBeforePrint));
        this.eventCleanups.push(() => {
            window.fetch = originalFetch;
        });
    }
}
export class ADBISShieldWidget {
    client;
    root;
    alertNode;
    statusNode;
    started = false;
    constructor(options) {
        this.client = options.client || new ADBISClient(options);
        if (options.autoStart !== false) {
            void this.start();
        }
    }
    mount(target) {
        if (!isBrowser()) {
            return this;
        }
        const mountNode = resolveMount(target);
        if (!mountNode) {
            return this;
        }
        const root = document.createElement("div");
        root.style.position = "fixed";
        root.style.right = "16px";
        root.style.bottom = "16px";
        root.style.zIndex = "999999";
        root.style.width = "min(360px, calc(100vw - 24px))";
        root.style.border = "1px solid rgba(61, 215, 255, 0.25)";
        root.style.background = "linear-gradient(180deg, rgba(8,25,40,.96), rgba(4,18,29,.96))";
        root.style.color = "#e8f5ff";
        root.style.borderRadius = "16px";
        root.style.boxShadow = "0 20px 40px rgba(0,0,0,.32)";
        root.style.fontFamily = "\"IBM Plex Sans\", sans-serif";
        root.innerHTML = `
      <div style="padding:14px 14px 10px;border-bottom:1px solid rgba(61,215,255,.15);">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
          <strong>${this.client.options.dashboard?.title || "ADBIS Defense Console"}</strong>
          <button type="button" data-action="open" style="border:0;border-radius:10px;background:#149870;color:white;padding:8px 10px;cursor:pointer;">Open</button>
        </div>
        <div data-kind="status" style="margin-top:8px;font-size:12px;color:#96b5ca;">Connecting...</div>
      </div>
      <div data-kind="alerts" style="padding:12px;display:grid;gap:10px;font-size:13px;"></div>
    `;
        root.querySelector("[data-action='open']")?.addEventListener("click", () => {
            void this.client.openDashboard();
        });
        this.root = root;
        this.statusNode = root.querySelector("[data-kind='status']");
        this.alertNode = root.querySelector("[data-kind='alerts']");
        mountNode.appendChild(root);
        return this;
    }
    async start() {
        if (this.started) {
            return this;
        }
        this.started = true;
        this.client.on("status", (payload) => {
            if (this.statusNode) {
                this.statusNode.textContent = `State: ${payload.state}`;
            }
        });
        this.client.on("alert", () => {
            this.renderAlerts();
        });
        await this.client.connect();
        this.renderAlerts();
        return this;
    }
    stop() {
        this.client.disconnect();
    }
    destroy() {
        this.stop();
        this.root?.remove();
    }
    renderAlerts() {
        if (!this.alertNode) {
            return;
        }
        const alerts = this.client.getAlerts().slice(0, 5);
        if (alerts.length === 0) {
            this.alertNode.innerHTML = `<div style="color:#96b5ca;">No high-priority alerts yet.</div>`;
            return;
        }
        this.alertNode.innerHTML = alerts.map((alert) => `
      <article style="padding:10px;border-radius:12px;background:rgba(255,255,255,.03);border:1px solid rgba(255,255,255,.08);">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
          <strong>${alert.severity}</strong>
          <span style="color:#96b5ca;">risk ${alert.riskScore}</span>
        </div>
        <div style="margin-top:6px;">${alert.actor.userId} from ${alert.sourceIp || "unresolved"}</div>
        <div style="margin-top:6px;color:#96b5ca;">${alert.reasons.join(", ")}</div>
      </article>
    `).join("");
    }
}
export function createClient(options) {
    return new ADBISClient(options);
}
export function createShieldWidget(options) {
    return new ADBISShieldWidget(options);
}
export function installADBISProtection(options) {
    const client = new ADBISClient(options);
    const widget = new ADBISShieldWidget({ ...options, client, autoStart: options.autoStart ?? true });
    if (isBrowser()) {
        widget.mount(options.mount);
    }
    return { client, widget };
}
export default {
    ADBISClient,
    ADBISShieldWidget,
    createClient,
    createShieldWidget,
    installADBISProtection,
};
//# sourceMappingURL=index.js.map