import type { FastifyRequest } from "fastify";
import { type ActionExecutionResult, type AnalystFeedback, type ContainmentRequest, type DashboardSnapshot, type DetectionConfig, type EvidencePacket, type HealthSnapshot, type PolicyAction, type ResponsePolicy, type TelemetryEnvelope, type ThreatAlert } from "@bhaveshbhardwaj7/adbis-shared";
export interface RuntimeOptions {
    responsePolicy?: Partial<ResponsePolicy>;
    detectionConfig?: Partial<DetectionConfig>;
}
export interface IngestMeta {
    sourceIp?: string;
    forwardedFor: string[];
    userAgent?: string;
}
type Subscriber = (snapshot: DashboardSnapshot) => void;
export declare function resolveTrustedIp(request: FastifyRequest): {
    sourceIp?: string;
    forwardedFor: string[];
};
export declare class ADBISRuntime {
    readonly responsePolicy: ResponsePolicy;
    readonly detectionConfig: DetectionConfig;
    private readonly events;
    private readonly alerts;
    private readonly actions;
    private readonly feedback;
    private readonly windows;
    private readonly subscribers;
    private readonly actionDedup;
    private lastEventAt?;
    constructor(options?: RuntimeOptions);
    processEnvelope(envelope: TelemetryEnvelope, meta: IngestMeta): DashboardSnapshot;
    requestContainment(request: ContainmentRequest): ActionExecutionResult;
    addFeedback(entry: AnalystFeedback): AnalystFeedback;
    rollbackAction(actionId: string): PolicyAction | null;
    listAlerts(): ThreatAlert[];
    listActions(): PolicyAction[];
    getEvidence(alertId: string): EvidencePacket | null;
    getHealthSnapshot(): HealthSnapshot;
    getDashboardSnapshot(): DashboardSnapshot;
    subscribe(listener: Subscriber): () => void;
    private publish;
    private hydrateEvent;
    private executePolicy;
    private executeAction;
}
export {};
//# sourceMappingURL=runtime.d.ts.map