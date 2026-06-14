import {
  nowIso,
  randomId,
  SCHEMA_VERSION,
  type AdminContext,
  type AdminSessionContext,
  type AnalystFeedback,
  type ContainmentRequest,
  type DashboardConfig,
  type DetectionConfig,
  type PrivacyConfig,
  type ResponsePolicy,
  type SensitiveResource,
  type TelemetryEnvelope,
  type TelemetryEvent,
  type ThreatAlert,
} from "@bhaveshbhardwaj7/adbis-shared";

export interface ADBISClientOptions {
  siteKey: string;
  apiBaseUrl?: string;
  admin?: Partial<AdminContext>;
  dashboard?: DashboardConfig;
  privacy?: PrivacyConfig;
  detections?: Partial<DetectionConfig>;
  responsePolicy?: Partial<ResponsePolicy>;
  integrations?: {
    signatureProvider?: (envelope: TelemetryEnvelope) => Promise<string> | string;
  };
  autoCapture?: boolean;
  pollIntervalMs?: number;
  widgetTitle?: string;
  baseUrl?: string;
}

export interface WidgetOptions extends ADBISClientOptions {
  client?: ADBISClient;
  mount?: string | HTMLElement | null;
  autoStart?: boolean;
}

type TrackInput = Omit<Partial<TelemetryEvent>, "context" | "actor" | "network" | "client"> & {
  type: string;
  action?: string;
  actor?: Partial<TelemetryEvent["actor"]>;
  network?: Partial<TelemetryEvent["network"]>;
  client?: Partial<TelemetryEvent["client"]>;
  context?: Partial<TelemetryEvent["context"]>;
};

type Handler = (payload: unknown) => void;

class Emitter {
  private readonly handlers = new Map<string, Handler[]>();

  on(event: string, handler: Handler): void {
    const existing = this.handlers.get(event) || [];
    this.handlers.set(event, [...existing, handler]);
  }

  off(event: string, handler: Handler): void {
    const existing = this.handlers.get(event) || [];
    this.handlers.set(event, existing.filter((item) => item !== handler));
  }

  emit(event: string, payload: unknown): void {
    for (const handler of this.handlers.get(event) || []) {
      handler(payload);
    }
  }
}

function isBrowser(): boolean {
  return typeof window !== "undefined" && typeof document !== "undefined";
}

function withBase(value?: string): string {
  return String(value || "http://localhost:8000").replace(/\/$/, "");
}

function resolveMount(target?: string | HTMLElement | null): HTMLElement | null {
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

function resolveAdminEnabled(admin?: Partial<AdminContext>): boolean {
  return Boolean(admin?.enabled ?? true);
}

function maybeRedactRoute(route: string, privacy?: PrivacyConfig): string {
  if (!privacy?.redactQueryParams) {
    return route;
  }
  const [path] = route.split("?");
  return path;
}

function isSensitiveRoute(route: string): boolean {
  return /(admin|billing|finance|hr|user|export|download|audit)/i.test(route);
}

function escapeHtml(value: unknown): string {
  return String(value || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

export class ADBISClient {
  readonly options: ADBISClientOptions;
  readonly emitter = new Emitter();
  private readonly resources = new Map<string, SensitiveResource>();
  private readonly queue: TelemetryEvent[] = [];
  private readonly sensitiveRoutes = new Set<string>();
  private readonly eventCleanups: Array<() => void> = [];
  private readonly alertCache = new Map<string, ThreatAlert>();
  private sessionContext?: AdminSessionContext;
  private pollTimer?: ReturnType<typeof setInterval>;
  private connectPromise?: Promise<this>;
  private isFlushing = false;

  constructor(input: ADBISClientOptions) {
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

  on(event: string, handler: Handler): this {
    this.emitter.on(event, handler);
    return this;
  }

  off(event: string, handler: Handler): this {
    this.emitter.off(event, handler);
    return this;
  }

  async connect(): Promise<this> {
    if (this.connectPromise) {
      return this.connectPromise;
    }
    this.connectPromise = this.start();
    return this.connectPromise;
  }

  private async start(): Promise<this> {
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

  disconnect(): void {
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

  identifyAdmin(context: AdminSessionContext): this {
    this.sessionContext = context;
    return this;
  }

  setSessionContext(context: AdminSessionContext): this {
    this.sessionContext = context;
    return this;
  }

  registerSensitiveResources(resources: SensitiveResource[]): this {
    for (const resource of resources) {
      this.resources.set(resource.path, resource);
      this.sensitiveRoutes.add(resource.path);
    }
    return this;
  }

  async reportFeedback(feedback: Omit<AnalystFeedback, "id" | "createdAt"> & Partial<AnalystFeedback>): Promise<AnalystFeedback> {
    const payload: AnalystFeedback = {
      id: feedback.id || randomId("feedback"),
      createdAt: feedback.createdAt || nowIso(),
      ...feedback,
    };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      const response = await fetch(`${this.options.apiBaseUrl}/feedback`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
        },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      return await response.json();
    } finally {
      clearTimeout(timer);
    }
  }

  async requestContainment(request: Omit<ContainmentRequest, "actor"> & { actor?: ContainmentRequest["actor"] }): Promise<unknown> {
    const payload: ContainmentRequest = {
      ...request,
      actor: request.actor || {
        userId: this.sessionContext?.userId || "admin",
        sessionId: this.sessionContext?.sessionId,
        email: this.sessionContext?.email,
        role: this.sessionContext?.role,
      },
    };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      const response = await fetch(`${this.options.apiBaseUrl}/containment`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
        },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      return await response.json();
    } finally {
      clearTimeout(timer);
    }
  }

  async track(input: TrackInput): Promise<TelemetryEvent> {
    const event = this.normalizeEvent(input);
    if (this.queue.length >= 500) {
      this.queue.shift(); // Drop oldest to avoid OOM if offline
      this.emitter.emit("warning", {
        type: "queue_overflow",
        message: "Telemetry queue exceeded 500 events — oldest event dropped. Check network connectivity.",
        queueSize: this.queue.length,
      });
    }
    this.queue.push(event);
    if (this.queue.length >= 10) {
      this.flush().catch((error) => this.emitter.emit("error", error));
    }
    return event;
  }

  async flush(): Promise<unknown> {
    if (this.queue.length === 0 || this.isFlushing) {
      return { accepted: 0 };
    }
    this.isFlushing = true;
    const eventsBatch = this.queue.slice(0, 50);
    const envelope: TelemetryEnvelope = {
      schemaVersion: SCHEMA_VERSION,
      sentAt: nowIso(),
      siteKey: this.options.siteKey,
      events: eventsBatch,
    };
    try {
      if (this.options.integrations?.signatureProvider) {
        envelope.signature = await this.options.integrations.signatureProvider(envelope);
      }
      
      const payload = JSON.stringify(envelope);
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 10000);
          try {
            const response = await fetch(`${this.options.apiBaseUrl}/telemetry/batch`, {
              method: "POST",
              headers: {
                "content-type": "application/json",
              },
              body: payload,
              signal: controller.signal,
            });
            if (response.ok) {
              this.queue.splice(0, eventsBatch.length);
              return await response.json();
            }
            if (response.status >= 500) {
              await new Promise(r => setTimeout(r, (2 ** attempt) * 1000));
              continue;
            }
            throw new Error(`HTTP error: ${response.status}`);
          } finally {
            clearTimeout(timer);
          }
        } catch (err) {
          if (attempt === 2) throw err;
          await new Promise(r => setTimeout(r, (2 ** attempt) * 1000));
        }
      }
    } finally {
      this.isFlushing = false;
    }
  }

  async openDashboard(): Promise<void> {
    if (!isBrowser()) {
      return;
    }
    const hostedUrl = this.options.dashboard?.hostedUrl || `${this.options.apiBaseUrl}${this.options.dashboard?.embedPath || "/dashboard"}`;
    window.open(hostedUrl, "_blank", "noopener,noreferrer");
  }

  getAlerts(): ThreatAlert[] {
    return [...this.alertCache.values()];
  }

  private async fetchAlerts(): Promise<void> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      const response = await fetch(`${this.options.apiBaseUrl}/alerts`, { signal: controller.signal });
      const payload = await response.json();
      const alerts = Array.isArray(payload.alerts) ? payload.alerts as ThreatAlert[] : [];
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
    } finally {
      clearTimeout(timer);
    }
  }

  private normalizeEvent(input: TrackInput): TelemetryEvent {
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
        headless: input.client?.headless || (isBrowser() ? navigator.webdriver : false),
        tamperDetected: input.client?.tamperDetected,
        botLikelihood: input.client?.botLikelihood ?? (isBrowser() && navigator.webdriver ? 0.9 : undefined)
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
        sensitive: input.context?.sensitive !== undefined ? input.context.sensitive : (resource?.sensitivity === "high" || isSensitiveRoute(route)),
        honey: input.context?.honey !== undefined ? input.context.honey : resource?.honey,
        exportJobId: input.context?.exportJobId,
      },
      details: this.options.privacy?.metadataOnly ? undefined : input.details,
    };
  }

  private startAutoCapture(): void {
    if (!isBrowser()) {
      return;
    }

    const onClick = (event: Event) => {
      const target = event.target as HTMLElement | null;
      void this.track({
        type: "ui.click",
        action: "click",
        context: {
          sensitive: Boolean(target?.closest("[data-adbis-sensitive='true']")) || isSensitiveRoute(window.location.pathname),
          honey: Boolean(target?.closest("[data-adbis-honey='true']")),
        },
      }).catch((error) => this.emitter.emit("error", error));
    };

    const onSubmit = (event: Event) => {
      const target = event.target as HTMLFormElement | null;
      void this.track({
        type: "form.submit",
        action: target?.action?.includes("export") ? "export" : "submit",
        context: {
          sensitive: isSensitiveRoute(window.location.pathname),
          honey: Boolean(target?.dataset.adbisHoney === "true"),
        },
      }).catch((error) => this.emitter.emit("error", error));
    };

    const injectActiveDOMHoneytokens = () => {
      if(document.getElementById("adbis-sys-ht-meta")) return;
      const honeypotContainer = document.createElement("div");
      honeypotContainer.id = "adbis-sys-ht-meta";
      // Intentionally positioned offscreen but present structurally for bot-crawling
      honeypotContainer.setAttribute("style", "position:absolute;left:-9999px;top:-9999px;width:1px;height:1px;opacity:0.01;overflow:hidden;");
      
      const payloadKey = "aws_access_key_" + randomId("HT").substring(0, 8);
      const fakeKey = "AKIAIOSFODNN7EXAMPLE";
      
      const element = document.createElement("input");
      element.type = "text";
      element.name = payloadKey;
      element.value = fakeKey;
      element.tabIndex = -1; // Prevents generic tab navigation issues for a11y

      // Trap 1: Accessing the honeytoken (Scraper behavior)
      element.addEventListener("copy", () => {
         void this.track({
           type: "security.honeytoken",
           action: "clipboard.copy",
           context: { honeyTokenId: payloadKey, sensitive: true },
         });
      });
      element.addEventListener("focus", () => {
         void this.track({
           type: "security.honeytoken",
           action: "element.focus",
           context: { honeyTokenId: payloadKey, sensitive: true },
           client: { botLikelihood: 0.95 } // Only bots focus visually hidden elements actively typically
         });
      });
      
      honeypotContainer.appendChild(element);
      document.body.appendChild(honeypotContainer);
      this.eventCleanups.push(() => honeypotContainer.remove());
    };

    // Delay injection to simulate late-loading credentials often scraped
    setTimeout(injectActiveDOMHoneytokens, 3000);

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

    const originalFetch = window.fetch;
    window.fetch = new Proxy(originalFetch, {
      apply: (target, thisArg, args) => {
        const [input] = args;
        const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input?.url;
        
        if (url && !url.startsWith(this.options.apiBaseUrl || "")) {
          const action = /(export|download)/i.test(url) ? "export" : "fetch";
          void this.track({
            type: "network.fetch",
            action,
            context: {
              sensitive: isSensitiveRoute(url) || isSensitiveRoute(window.location.pathname),
              honey: /honeypot|decoy|canary/i.test(url),
            },
          }).catch((error) => this.emitter.emit("error", error));
        }
        
        return Reflect.apply(target, thisArg, args);
      }
    });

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
    window.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "hidden" && this.queue.length > 0) {
        const eventsBatch = this.queue.slice(0, 50);
        const envelope: TelemetryEnvelope = {
          schemaVersion: SCHEMA_VERSION,
          sentAt: nowIso(),
          siteKey: this.options.siteKey,
          events: eventsBatch,
        };
        const data = JSON.stringify(envelope);
        navigator.sendBeacon(`${this.options.apiBaseUrl}/telemetry/batch`, data);
        this.queue.splice(0, eventsBatch.length);
      }
    });

    // Behavioral Bot Analytics (Lightweight heuristic pointer variance)
    let mouseMoveCount = 0;
    let keyPressCount = 0;
    let initialTimestamp = Date.now();
    let isLikelyBotAnalyzed = false;

    const evaluateHeuristics = () => {
       if(isLikelyBotAnalyzed) return;
       const elapsed = Date.now() - initialTimestamp;
       // If form submitted or sensitive UI action happens instantly (<500ms) or with exactly 0 mouse movement in UI, signal Bot
       if(elapsed > 0 && mouseMoveCount === 0 && keyPressCount === 0) {
          isLikelyBotAnalyzed = true;
          void this.track({
            type: "security.bot",
            action: "heuristic",
            client: { botLikelihood: 0.95 }
          });
       }
    };
    
    document.addEventListener("mousemove", () => { mouseMoveCount++; }, { passive: true });
    document.addEventListener("keydown", () => { keyPressCount++; }, { passive: true });
    document.addEventListener("click", evaluateHeuristics, { passive: true });
    document.addEventListener("submit", evaluateHeuristics, { passive: true });

    const observer = new MutationObserver((mutations) => {
      for (const m of mutations) {
        Array.from(m.addedNodes).forEach(node => {
          if (node.nodeName === "SCRIPT") {
            const src = (node as HTMLScriptElement).src;
            if (src && !src.startsWith(this.options.apiBaseUrl || "") && !src.includes(window.location.origin)) {
              void this.track({
                type: "security.tamper",
                action: "untrusted_script_injection",
                client: { tamperDetected: true },
                details: { scriptUrl: src },
              });
            }
          }
        });
      }
    });
    if (document.body) observer.observe(document.body, { childList: true, subtree: true });

    this.eventCleanups.push(() => document.removeEventListener("click", onClick));
    this.eventCleanups.push(() => document.removeEventListener("submit", onSubmit, true));
    this.eventCleanups.push(() => document.removeEventListener("copy", onCopy));
    this.eventCleanups.push(() => window.removeEventListener("beforeprint", onBeforePrint));
    this.eventCleanups.push(() => observer.disconnect());
    this.eventCleanups.push(() => {
      window.fetch = originalFetch;
    });
  }
}

export class ADBISShieldWidget {
  readonly client: ADBISClient;
  private root?: HTMLElement;
  private alertNode?: HTMLElement;
  private statusNode?: HTMLElement;
  private started = false;

  constructor(options: WidgetOptions) {
    this.client = options.client || new ADBISClient(options);
    if (options.autoStart !== false) {
      void this.start();
    }
  }

  mount(target?: string | HTMLElement | null): this {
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
    this.statusNode = root.querySelector("[data-kind='status']") as HTMLElement;
    this.alertNode = root.querySelector("[data-kind='alerts']") as HTMLElement;
    mountNode.appendChild(root);
    return this;
  }

  async start(): Promise<this> {
    if (this.started) {
      return this;
    }
    this.started = true;
    this.client.on("status", (payload) => {
      if (this.statusNode) {
        this.statusNode.textContent = `State: ${(payload as { state: string }).state}`;
      }
    });
    this.client.on("alert", () => {
      this.renderAlerts();
    });
    await this.client.connect();
    this.renderAlerts();
    return this;
  }

  stop(): void {
    this.client.disconnect();
  }

  destroy(): void {
    this.stop();
    this.root?.remove();
  }

  private renderAlerts(): void {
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
          <strong>${escapeHtml(alert.severity)}</strong>
          <span style="color:#96b5ca;">risk ${escapeHtml(alert.riskScore)}</span>
        </div>
        <div style="margin-top:6px;">${escapeHtml(alert.actor.userId)} from ${escapeHtml(alert.sourceIp || "unresolved")}</div>
        <div style="margin-top:6px;color:#96b5ca;">${escapeHtml(alert.reasons.join(", "))}</div>
      </article>
    `).join("");
  }
}

export function createClient(options: ADBISClientOptions): ADBISClient {
  return new ADBISClient(options);
}

export function createShieldWidget(options: WidgetOptions): ADBISShieldWidget {
  return new ADBISShieldWidget(options);
}

export function installADBISProtection(options: WidgetOptions): { client: ADBISClient; widget: ADBISShieldWidget } {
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
