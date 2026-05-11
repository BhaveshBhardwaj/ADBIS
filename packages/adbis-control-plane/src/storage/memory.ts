import type { AnalystFeedback, PolicyAction, Severity, StorageAdapter, TelemetryEvent, ThreatAlert } from "@bhaveshbhardwaj7/adbis-shared";

export class InMemoryStorageAdapter implements StorageAdapter {
  private readonly events = new Map<string, TelemetryEvent>();
  private readonly alerts = new Map<string, ThreatAlert>();
  private readonly actions = new Map<string, PolicyAction>();
  private readonly windows = new Map<string, any>();
  private readonly feedback = new Map<string, AnalystFeedback[]>();

  private readonly maxEvents = 10000;
  private readonly maxMapSize = 1000;

  async putEvent(event: TelemetryEvent): Promise<void> {
    if (this.events.size >= this.maxEvents) {
      this.events.delete(this.events.keys().next().value!);
    }
    this.events.set(event.id, event);
  }

  async putAlert(alert: ThreatAlert): Promise<void> {
    if (this.alerts.size >= this.maxMapSize) {
      this.alerts.delete(this.alerts.keys().next().value!);
    }
    this.alerts.set(alert.alertId, alert);
  }

  async putAction(action: PolicyAction): Promise<void> {
    if (this.actions.size >= this.maxMapSize) {
      this.actions.delete(this.actions.keys().next().value!);
    }
    this.actions.set(action.actionId, action);
  }

  async getAlert(alertId: string): Promise<ThreatAlert | null> {
    return this.alerts.get(alertId) || null;
  }

  async listAlerts(opts?: { limit?: number; offset?: number; severity?: Severity }): Promise<ThreatAlert[]> {
    let result = Array.from(this.alerts.values()).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    if (opts?.severity) {
      result = result.filter(a => a.severity === opts.severity);
    }
    if (opts?.offset) result = result.slice(opts.offset);
    if (opts?.limit) result = result.slice(0, opts.limit);
    return result;
  }

  async listActions(opts?: { limit?: number; alertId?: string }): Promise<PolicyAction[]> {
    let result = Array.from(this.actions.values()).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    if (opts?.alertId) {
      result = result.filter(a => a.alertId === opts.alertId);
    }
    if (opts?.limit) result = result.slice(0, opts.limit);
    return result;
  }

  async getDetectionWindow(key: string): Promise<any | null> {
    return this.windows.get(key) || null;
  }

  async putDetectionWindow(key: string, state: any): Promise<void> {
    if (this.windows.size >= this.maxMapSize) {
      this.windows.delete(this.windows.keys().next().value!);
    }
    this.windows.set(key, state);
  }

  async putFeedback(feedback: AnalystFeedback): Promise<void> {
    const existing = this.feedback.get(feedback.alertId) || [];
    this.feedback.set(feedback.alertId, [...existing, feedback]);
  }

  async getFeedback(alertId: string): Promise<AnalystFeedback[]> {
    return this.feedback.get(alertId) || [];
  }

  async getEventsByIds(ids: string[]): Promise<TelemetryEvent[]> {
    return ids.map(id => this.events.get(id)).filter((e): e is TelemetryEvent => e !== undefined);
  }
}
