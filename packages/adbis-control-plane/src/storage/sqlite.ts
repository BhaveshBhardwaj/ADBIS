import Database from 'better-sqlite3';
import type { AnalystFeedback, PolicyAction, Severity, StorageAdapter, TelemetryEvent, ThreatAlert } from "@bhaveshbhardwaj7/adbis-shared";

export class SQLiteStorageAdapter implements StorageAdapter {
  private db: Database.Database;

  constructor(filename = 'adbis.sqlite') {
    this.db = new Database(filename);
    this.db.pragma('journal_mode = WAL');
    this.initSchema();
  }

  private initSchema() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY,
        timestamp TEXT,
        data TEXT
      );
      CREATE TABLE IF NOT EXISTS alerts (
        id TEXT PRIMARY KEY,
        createdAt TEXT,
        severity TEXT,
        data TEXT
      );
      CREATE TABLE IF NOT EXISTS actions (
        id TEXT PRIMARY KEY,
        alertId TEXT,
        createdAt TEXT,
        data TEXT
      );
      CREATE TABLE IF NOT EXISTS windows (
        key TEXT PRIMARY KEY,
        data TEXT
      );
      CREATE TABLE IF NOT EXISTS feedback (
        id TEXT PRIMARY KEY,
        alertId TEXT,
        data TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
      CREATE INDEX IF NOT EXISTS idx_actions_alertId ON actions(alertId);
      CREATE INDEX IF NOT EXISTS idx_feedback_alertId ON feedback(alertId);
    `);
  }

  async putEvent(event: TelemetryEvent): Promise<void> {
    const stmt = this.db.prepare('INSERT OR REPLACE INTO events (id, timestamp, data) VALUES (?, ?, ?)');
    stmt.run(event.id, event.timestamp, JSON.stringify(event));
  }

  async putAlert(alert: ThreatAlert): Promise<void> {
    const stmt = this.db.prepare('INSERT OR REPLACE INTO alerts (id, createdAt, severity, data) VALUES (?, ?, ?, ?)');
    stmt.run(alert.alertId, alert.createdAt, alert.severity, JSON.stringify(alert));
  }

  async putAction(action: PolicyAction): Promise<void> {
    const stmt = this.db.prepare('INSERT OR REPLACE INTO actions (id, alertId, createdAt, data) VALUES (?, ?, ?, ?)');
    stmt.run(action.actionId, action.alertId, action.createdAt, JSON.stringify(action));
  }

  async getAlert(alertId: string): Promise<ThreatAlert | null> {
    const stmt = this.db.prepare('SELECT data FROM alerts WHERE id = ?');
    const row = stmt.get(alertId) as { data: string } | undefined;
    return row ? JSON.parse(row.data) : null;
  }

  async listAlerts(opts?: { limit?: number; offset?: number; severity?: Severity }): Promise<ThreatAlert[]> {
    let query = 'SELECT data FROM alerts';
    const params: any[] = [];
    if (opts?.severity) {
      query += ' WHERE severity = ?';
      params.push(opts.severity);
    }
    query += ' ORDER BY createdAt DESC';
    if (opts?.limit) {
      query += ' LIMIT ?';
      params.push(opts.limit);
      if (opts?.offset) {
        query += ' OFFSET ?';
        params.push(opts.offset);
      }
    }
    
    const stmt = this.db.prepare(query);
    const rows = stmt.all(...params) as { data: string }[];
    return rows.map(r => JSON.parse(r.data));
  }

  async listActions(opts?: { limit?: number; alertId?: string }): Promise<PolicyAction[]> {
    let query = 'SELECT data FROM actions';
    const params: any[] = [];
    if (opts?.alertId) {
      query += ' WHERE alertId = ?';
      params.push(opts.alertId);
    }
    query += ' ORDER BY createdAt DESC';
    if (opts?.limit) {
      query += ' LIMIT ?';
      params.push(opts.limit);
    }
    
    const stmt = this.db.prepare(query);
    const rows = stmt.all(...params) as { data: string }[];
    return rows.map(r => JSON.parse(r.data));
  }

  async getDetectionWindow(key: string): Promise<any | null> {
    const stmt = this.db.prepare('SELECT data FROM windows WHERE key = ?');
    const row = stmt.get(key) as { data: string } | undefined;
    return row ? JSON.parse(row.data) : null;
  }

  async putDetectionWindow(key: string, state: any): Promise<void> {
    const stmt = this.db.prepare('INSERT OR REPLACE INTO windows (key, data) VALUES (?, ?)');
    stmt.run(key, JSON.stringify(state));
  }

  async putFeedback(feedback: AnalystFeedback): Promise<void> {
    const stmt = this.db.prepare('INSERT OR REPLACE INTO feedback (id, alertId, data) VALUES (?, ?, ?)');
    stmt.run(feedback.id, feedback.alertId, JSON.stringify(feedback));
  }

  async getFeedback(alertId: string): Promise<AnalystFeedback[]> {
    const stmt = this.db.prepare('SELECT data FROM feedback WHERE alertId = ?');
    const rows = stmt.all(alertId) as { data: string }[];
    return rows.map(r => JSON.parse(r.data));
  }

  async getEventsByIds(ids: string[]): Promise<TelemetryEvent[]> {
    if (ids.length === 0) return [];
    const placeholders = ids.map(() => '?').join(',');
    const stmt = this.db.prepare(`SELECT data FROM events WHERE id IN (${placeholders})`);
    const rows = stmt.all(...ids) as { data: string }[];
    return rows.map(r => JSON.parse(r.data));
  }
}
