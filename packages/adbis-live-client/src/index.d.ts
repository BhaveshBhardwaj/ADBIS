import { type AdminContext, type AdminSessionContext, type AnalystFeedback, type ContainmentRequest, type DashboardConfig, type DetectionConfig, type PrivacyConfig, type ResponsePolicy, type SensitiveResource, type TelemetryEnvelope, type TelemetryEvent, type ThreatAlert } from "@bhaveshbhardwaj7/adbis-shared";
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
type Handler = (payload: unknown) => void;
declare class Emitter {
    private readonly handlers;
    on(event: string, handler: Handler): void;
    off(event: string, handler: Handler): void;
    emit(event: string, payload: unknown): void;
}
export declare class ADBISClient {
    readonly options: ADBISClientOptions;
    readonly emitter: Emitter;
    private readonly resources;
    private readonly queue;
    private readonly sensitiveRoutes;
    private readonly eventCleanups;
    private readonly alertCache;
    private sessionContext?;
    private pollTimer?;
    private connectPromise?;
    constructor(input: ADBISClientOptions);
    on(event: string, handler: Handler): this;
    off(event: string, handler: Handler): this;
    connect(): Promise<this>;
    private start;
    disconnect(): void;
    identifyAdmin(context: AdminSessionContext): this;
    setSessionContext(context: AdminSessionContext): this;
    registerSensitiveResources(resources: SensitiveResource[]): this;
    reportFeedback(feedback: Omit<AnalystFeedback, "id" | "createdAt"> & Partial<AnalystFeedback>): Promise<AnalystFeedback>;
    requestContainment(request: Omit<ContainmentRequest, "actor"> & {
        actor?: ContainmentRequest["actor"];
    }): Promise<unknown>;
    track(input: Partial<TelemetryEvent> & {
        type: string;
        action?: string;
    }): Promise<TelemetryEvent>;
    flush(): Promise<unknown>;
    openDashboard(): Promise<void>;
    getAlerts(): ThreatAlert[];
    private fetchAlerts;
    private normalizeEvent;
    private startAutoCapture;
}
export declare class ADBISShieldWidget {
    readonly client: ADBISClient;
    private root?;
    private alertNode?;
    private statusNode?;
    private started;
    constructor(options: WidgetOptions);
    mount(target?: string | HTMLElement | null): this;
    start(): Promise<this>;
    stop(): void;
    destroy(): void;
    private renderAlerts;
}
export declare function createClient(options: ADBISClientOptions): ADBISClient;
export declare function createShieldWidget(options: WidgetOptions): ADBISShieldWidget;
export declare function installADBISProtection(options: WidgetOptions): {
    client: ADBISClient;
    widget: ADBISShieldWidget;
};
declare const _default: {
    ADBISClient: typeof ADBISClient;
    ADBISShieldWidget: typeof ADBISShieldWidget;
    createClient: typeof createClient;
    createShieldWidget: typeof createShieldWidget;
    installADBISProtection: typeof installADBISProtection;
};
export default _default;
//# sourceMappingURL=index.d.ts.map