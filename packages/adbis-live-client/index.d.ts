export type DemoSource = "github_events";
export type AttackScenario =
  | "lotl_powershell"
  | "ssrf_metadata_exfil"
  | "data_exfiltration_burst"
  | "credential_stuffing";

export type SignalMode = "observed" | "synthetic";
export type PrivacyTier = "strict" | "balanced" | "diagnostic";

export type DebugSignatureContext = {
  method: string;
  path: string;
  timestamp: number;
};

export type DebugSignatureProvider = (context: DebugSignatureContext) => Record<string, string>;

export type PrivacyRedactionOptions = {
  stripQueryParams?: boolean;
  stripSecretTokens?: boolean;
  queryAllowList?: string[];
  includeDeviceFingerprint?: boolean;
  includeSessionCookieHash?: boolean;
  includeBrowserDna?: boolean;
  redactUserAgent?: boolean;
};

export type ConnectorAdapter = {
  start: (client: ADBISClient) => void | (() => void) | Promise<void | (() => void)>;
};

export type ProductionModeConfig = {
  enabled?: boolean;
  allowDemoEndpoints?: boolean;
  localOnlyDemoOptIn?: boolean;
};

export type AutonomousResponseActions = {
  blockIp?: boolean;
  revokeToken?: boolean;
  stepUpAuth?: boolean;
};

export type AutonomousResponseMitigation = {
  blockIpEndpoints?: string[];
  revokeTokenEndpoints?: string[];
  stepUpEndpoints?: string[];
  requestTimeoutMs?: number;
  retryAttempts?: number;
};

export type AutonomousResponseConfig = {
  enabled?: boolean;
  severityLevels?: Array<"HIGH" | "CRITICAL" | "MEDIUM" | "LOW">;
  cooldownMs?: number;
  dedupWindowMs?: number;
  actions?: AutonomousResponseActions;
  mitigation?: AutonomousResponseMitigation;
};

export type MitigationActionResult = {
  schema_version?: string;
  action_id: string;
  alert_id?: string;
  correlation_id?: string;
  action_type: string;
  source?: string;
  severity?: string;
  reason_codes?: string[];
  target_ip?: string;
  status: "requested" | "skipped" | "failed" | "succeeded";
  requested_at?: string;
  completed_at?: string;
  duration_ms?: number;
  endpoint?: string;
  endpoint_response?: Record<string, unknown>;
  error_message?: string;
  attempts?: Array<Record<string, unknown>>;
  [key: string]: unknown;
};

export type IntegrationSinkConfig = {
  name?: string;
  type?: "kafka" | "loki" | "prometheus" | "http";
  endpoint: string;
  headers?: Record<string, string>;
  authToken?: string;
  channels?: Array<"telemetry" | "threat" | "response">;
  retryAttempts?: number;
  timeoutMs?: number;
};

export type IntegrationSinksConfig = {
  enabled?: boolean;
  retryAttempts?: number;
  timeoutMs?: number;
  sinks?: IntegrationSinkConfig[];
};

export type HoneypotConfig = {
  enabled?: boolean;
  trapFieldSelectors?: string[];
  decoyPaths?: string[];
  severityBoost?: number;
};

export type PerSiteBaselineConfig = {
  enabled?: boolean;
  velocityAlpha?: number;
  errorAlpha?: number;
  deviationThreshold?: number;
};

export type SelfLearningConfig = {
  enabled?: boolean;
  learningRate?: number;
  minWeight?: number;
  maxWeight?: number;
  feedbackWindow?: number;
};

export type SelfLearningSnapshot = {
  enabled: boolean;
  adjustments: number;
  last_reward: number;
  last_updated_at: string;
  weights: {
    heuristic: number;
    baseline: number;
    sequence: number;
  };
};

export type AIReasoningOptions = {
  enabled?: boolean;
  provider?: "groq" | "local";
  endpoint?: string;
  model?: string;
  intervalMs?: number;
  maxLogLines?: number;
};

export type IntegrationHealth = {
  enabled: boolean;
  configured_sinks: number;
  sink_success_count: number;
  sink_failure_count: number;
  sink_last_error: string;
  sinks: Record<string, unknown>;
};

export type HealthResponse = {
  status: string;
  timestamp: string;
};

export type CorrelationSummary = {
  schema_version?: string;
  correlation_id: string;
  contains_synthetic?: boolean;
  counts?: {
    alerts?: number;
    enrichments?: number;
    responses?: number;
    audit_records?: number;
  };
  alerts_by_severity?: Record<string, number>;
  response_statuses?: Record<string, number>;
  alerts?: Array<Record<string, unknown>>;
  enrichments?: Array<Record<string, unknown>>;
  responses?: Array<Record<string, unknown>>;
  mitigation_actions?: MitigationActionResult[];
  audit?: Array<Record<string, unknown>>;
};

export type BackpressureMetrics = {
  dropped_events: number;
  sampled_out_events: number;
  queue_size: number;
  offline_queue_size: number;
};

export type EvidenceItem = {
  type: string;
  name: string;
  value: unknown;
};

export type ThreatAlert = {
  schema_version?: string;
  alert_id: string;
  correlation_id?: string;
  site_id?: string;
  entity_id: string;
  mode?: SignalMode;
  risk_score: number;
  confidence_score?: number;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  reason_codes?: string[];
  top_signals?: string[];
  evidence?: EvidenceItem[];
  baseline_delta?: Record<string, number>;
  entity_risk_history?: number[];
  dedup_key?: string;
  suppression_window_ms?: number;
  first_seen?: string;
  last_seen?: string;
  frequency?: number;
  suppressed?: boolean;
  technique_tags?: string[];
  demo_watermark?: string;
  mitigation_actions?: MitigationActionResult[];
  last_action_result?: MitigationActionResult;
  created_at?: string;
  [key: string]: unknown;
};

export type AnalysisPayload = {
  score: number;
  confidence_score?: number;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  reasons: string[];
  reason_codes?: string[];
  top_signals?: string[];
  evidence?: EvidenceItem[];
  baseline_delta?: Record<string, number>;
  entity_risk_history?: number[];
  dedup_key?: string;
  technique_tags?: string[];
  model_scores?: {
    heuristic_score?: number;
    baseline_score?: number;
    sequence_score?: number;
    adaptive_weight_heuristic?: number;
    adaptive_weight_baseline?: number;
    adaptive_weight_sequence?: number;
  };
  learning_state?: SelfLearningSnapshot;
  confidence_breakdown?: {
    score_component?: number;
    reason_component?: number;
    severity_component?: number;
    honeypot_component?: number;
  };
  site_id?: string;
  event_type?: string;
  resource?: string;
  observed_at?: string;
};

export type IncidentTimelineItem = {
  occurred_at: string;
  event_type: string;
  payload: Record<string, unknown>;
};

export type IncidentTimeline = {
  correlation_id: string;
  schema_version?: string;
  items: IncidentTimelineItem[];
};

export type EvidencePacket = {
  schema_version?: string;
  generated_at: string;
  correlation_id: string;
  alert: ThreatAlert | null;
  timeline: IncidentTimelineItem[];
  recent_analysis: Array<Record<string, unknown>>;
  backpressure: BackpressureMetrics;
};

export type TelemetryEventInput = {
  schema_version?: string;
  mode?: SignalMode;
  source?: string;
  site_id?: string;
  user_id?: string;
  ip?: string;
  user_agent?: string;
  event_type?: string;
  resource?: string;
  sensitivity?: "low" | "medium" | "high";
  access_count?: number;
  timestamp?: string;
  geo?: string;
  device_fingerprint?: string;
  session_cookie_hash?: string;
  browser_dna?: string;
  behavior_velocity?: number;
  behavior_anomaly_score?: number;
  failed_2fa_attempts?: number;
  honeypot_trigger?: boolean;
  correlation_id?: string;
};

export type ADBISClientOptions = {
  baseUrl?: string;
  apiKey?: string;
  authToken?: string;
  autoAcquireToken?: boolean;
  productionMode?: ProductionModeConfig;
  strictProductionMode?: boolean;
  allowDemoEndpoints?: boolean;
  debugSignatureProvider?: DebugSignatureProvider;
  source?: string;
  mode?: SignalMode;
  schemaVersion?: string;
  entityId?: string;
  userIdResolver?: () => string;
  flushIntervalMs?: number;
  maxBatchSize?: number;
  maxQueueSize?: number;
  offlineQueueMax?: number;
  offlineRetentionMs?: number;
  enableAdaptiveSampling?: boolean;
  samplingHighWatermark?: number;
  samplingLowRate?: number;
  suppressionWindowMs?: number;
  pollIntervalMs?: number;
  autoCapture?: boolean;
  autoThreatAnalysis?: boolean;
  autoCollectNetwork?: boolean;
  autoCollectPerformance?: boolean;
  privacyTier?: PrivacyTier;
  redaction?: PrivacyRedactionOptions;
  connectors?: Record<string, ConnectorAdapter>;
  autonomousResponse?: AutonomousResponseConfig;
  integrationSinks?: IntegrationSinksConfig;
  honeypot?: HoneypotConfig;
  siteId?: string;
  perSiteBaseline?: PerSiteBaselineConfig;
  selfLearning?: SelfLearningConfig;
  groqApiKey?: string;
  hostSnapshotIntervalMs?: number;
  analysisWindowMs?: number;
  analysisHighThreshold?: number;
  analysisCriticalThreshold?: number;
  sessionCookieName?: string;
};

export type TwoFactorChallengeOptions = {
  baseUrl?: string;
  authToken?: string;
  entityId: string;
  reason?: string;
  riskScore?: number;
  cookieHash?: string;
  deviceFingerprint?: string;
  browserDna?: string;
  expiresInSeconds?: number;
};

export type TwoFactorVerifyOptions = {
  baseUrl?: string;
  challengeId: string;
  otpCode: string;
  cookieHash?: string;
  deviceFingerprint?: string;
  browserDna?: string;
};

export type WatchOptions = {
  attempts?: number;
  intervalMs?: number;
};

export type WidgetMountTarget = string | HTMLElement;

export type ADBISShieldWidgetOptions = ADBISClientOptions & {
  client?: ADBISClient;
  title?: string;
  mount?: WidgetMountTarget | null;
  autoStart?: boolean;
  maxAlerts?: number;
  healthIntervalMs?: number;
  realtimeSource?: DemoSource;
  realtimeMaxEvents?: number;
  attackScenario?: AttackScenario;
  attackEntityId?: string;
  attackMaxEvents?: number;
  attackWatchSeconds?: number;
  aiReasoning?: AIReasoningOptions;
};

export class ADBISClient {
  constructor(options?: ADBISClientOptions);
  on(event: string, handler: (payload: any) => void): this;
  off(event: string, handler: (payload: any) => void): this;
  connect(): Promise<this>;
  disconnect(): void;
  track(payload?: TelemetryEventInput, options?: { immediate?: boolean }): TelemetryEventInput;
  flushTelemetry(): Promise<{ correlation_id?: string; sent: number; result?: any }>;
  watchCorrelation(correlationId: string, options?: WatchOptions): Promise<CorrelationSummary>;
  getIncidentTimeline(correlationId?: string): IncidentTimeline;
  buildEvidencePacket(alertOrId?: string | ThreatAlert): EvidencePacket;
  getBackpressureMetrics(): BackpressureMetrics;
  getIntegrationHealth(): IntegrationHealth;
  getSelfLearningSnapshot(): SelfLearningSnapshot;
  registerConnector(name: string, connector: ConnectorAdapter): this;
}

export class ADBISShieldWidget {
  constructor(options?: ADBISShieldWidgetOptions);
  client: ADBISClient;
  mount(target?: WidgetMountTarget | null): this;
  start(): Promise<this>;
  stop(): void;
  destroy(): void;
  refreshHealth(): Promise<HealthResponse>;
  track(payload?: TelemetryEventInput, options?: { immediate?: boolean }): TelemetryEventInput;
}

export function createClient(options?: ADBISClientOptions): ADBISClient;
export function createShieldWidget(options?: ADBISShieldWidgetOptions): ADBISShieldWidget;
export function installADBISProtection(options?: ADBISShieldWidgetOptions): {
  client: ADBISClient;
  widget: ADBISShieldWidget;
};

export function health(baseUrl?: string): Promise<HealthResponse>;
export function getCorrelationSummary(
  correlationId: string,
  baseUrl?: string,
): Promise<CorrelationSummary>;
export function requestTwoFactorChallenge(options: TwoFactorChallengeOptions): Promise<Record<string, any>>;
export function getTwoFactorChallengeStatus(
  challengeId: string,
  options?: { baseUrl?: string; authToken?: string },
): Promise<Record<string, any>>;
export function verifyTwoFactorChallenge(options: TwoFactorVerifyOptions): Promise<Record<string, any>>;
export const ADBIS_CONTRACT_SCHEMAS: Record<string, unknown>;
export const ADBIS_TEST_FIXTURES: Record<string, unknown>;

declare const _default: {
  ADBISClient: typeof ADBISClient;
  ADBISShieldWidget: typeof ADBISShieldWidget;
  createClient: typeof createClient;
  createShieldWidget: typeof createShieldWidget;
  installADBISProtection: typeof installADBISProtection;
  ADBIS_CONTRACT_SCHEMAS: typeof ADBIS_CONTRACT_SCHEMAS;
  ADBIS_TEST_FIXTURES: typeof ADBIS_TEST_FIXTURES;
  health: typeof health;
  getCorrelationSummary: typeof getCorrelationSummary;
  requestTwoFactorChallenge: typeof requestTwoFactorChallenge;
  getTwoFactorChallengeStatus: typeof getTwoFactorChallengeStatus;
  verifyTwoFactorChallenge: typeof verifyTwoFactorChallenge;
};

export default _default;
