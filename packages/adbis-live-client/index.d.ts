export type DemoSource = "github_events";
export type AttackScenario =
  | "lotl_powershell"
  | "ssrf_metadata_exfil"
  | "data_exfiltration_burst"
  | "credential_stuffing";

export type HealthResponse = {
  status: string;
  timestamp: string;
};

export type CorrelationSummary = {
  correlation_id: string;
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
  audit?: Array<Record<string, unknown>>;
};

export type RunRealtimeDemoOptions = {
  baseUrl?: string;
  source?: DemoSource;
  maxEvents?: number;
};

export type RunAttackDemoOptions = {
  baseUrl?: string;
  scenario?: AttackScenario;
  entityId?: string;
  maxEvents?: number;
  watchSeconds?: number;
  autoResponsePolicy?: boolean;
};

export type RunRealtimeDemoResponse = {
  status: string;
  source: DemoSource;
  events_ingested: number;
  correlation_id: string;
  summary: CorrelationSummary;
};

export type RunAttackDemoResponse = {
  status: string;
  mode: "attack-lab";
  scenario: AttackScenario;
  entity_id: string;
  events_ingested: number;
  correlation_id: string;
  summary: CorrelationSummary;
};

export type TelemetryEventInput = {
  source?: string;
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
};

export type ADBISClientOptions = {
  baseUrl?: string;
  apiKey?: string;
  authToken?: string;
  autoAcquireToken?: boolean;
  source?: string;
  entityId?: string;
  userIdResolver?: () => string;
  flushIntervalMs?: number;
  maxBatchSize?: number;
  pollIntervalMs?: number;
  autoCapture?: boolean;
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
};

export class ADBISClient {
  constructor(options?: ADBISClientOptions);
  on(event: string, handler: (payload: any) => void): this;
  off(event: string, handler: (payload: any) => void): this;
  connect(): Promise<this>;
  disconnect(): void;
  track(payload?: TelemetryEventInput, options?: { immediate?: boolean }): TelemetryEventInput;
  flushTelemetry(): Promise<{ correlation_id?: string; sent: number; result?: any }>;
  runAttackScenario(options?: RunAttackDemoOptions): Promise<RunAttackDemoResponse>;
  watchCorrelation(correlationId: string, options?: WatchOptions): Promise<CorrelationSummary>;
  ensureAuthToken(): Promise<void>;
  requestTwoFactorChallenge(options: Omit<TwoFactorChallengeOptions, "baseUrl" | "authToken">): Promise<Record<string, any>>;
  getTwoFactorChallengeStatus(challengeId: string): Promise<Record<string, any>>;
  verifyTwoFactorChallenge(options: Omit<TwoFactorVerifyOptions, "baseUrl">): Promise<Record<string, any>>;
}

export class ADBISShieldWidget {
  constructor(options?: ADBISShieldWidgetOptions);
  client: ADBISClient;
  mount(target?: WidgetMountTarget | null): this;
  start(): Promise<this>;
  stop(): void;
  destroy(): void;
  refreshHealth(): Promise<HealthResponse>;
  runRealtimeDemo(options?: RunRealtimeDemoOptions & WatchOptions): Promise<{ result: RunRealtimeDemoResponse; summary: CorrelationSummary }>;
  runAttackDemo(options?: RunAttackDemoOptions): Promise<{ result: RunAttackDemoResponse; summary: CorrelationSummary }>;
  track(payload?: TelemetryEventInput, options?: { immediate?: boolean }): TelemetryEventInput;
}

export function createClient(options?: ADBISClientOptions): ADBISClient;
export function createShieldWidget(options?: ADBISShieldWidgetOptions): ADBISShieldWidget;
export function installADBISProtection(options?: ADBISShieldWidgetOptions): {
  client: ADBISClient;
  widget: ADBISShieldWidget;
};

export function health(baseUrl?: string): Promise<HealthResponse>;
export function runRealtimeDemo(options?: RunRealtimeDemoOptions): Promise<RunRealtimeDemoResponse>;
export function runAttackDemo(options?: RunAttackDemoOptions): Promise<RunAttackDemoResponse>;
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

declare const _default: {
  ADBISClient: typeof ADBISClient;
  ADBISShieldWidget: typeof ADBISShieldWidget;
  createClient: typeof createClient;
  createShieldWidget: typeof createShieldWidget;
  installADBISProtection: typeof installADBISProtection;
  health: typeof health;
  runRealtimeDemo: typeof runRealtimeDemo;
  runAttackDemo: typeof runAttackDemo;
  getCorrelationSummary: typeof getCorrelationSummary;
  requestTwoFactorChallenge: typeof requestTwoFactorChallenge;
  getTwoFactorChallengeStatus: typeof getTwoFactorChallengeStatus;
  verifyTwoFactorChallenge: typeof verifyTwoFactorChallenge;
};

export default _default;
