class Topics:
    TELEMETRY_RAW = "telemetry.raw"
    TELEMETRY_NORMALIZED = "telemetry.normalized"
    PROFILE_UPDATED = "profile.updated"
    ANOMALY_SCORES = "anomaly.scores"
    ALERTS_GENERATED = "alerts.generated"
    ALERTS_ENRICHED = "alerts.enriched"
    RESPONSE_ACTIONS = "response.actions"
    AUDIT_EVENTS = "audit.events"
    INCIDENT_LABELS = "incident.labels"
    MODEL_RETRAIN_REQUESTS = "model.retrain.requests"
    MODEL_PROMOTIONS = "model.promotions"
    DECEPTION_ENGAGEMENTS = "deception.engagements"
    DATA_MIGRATION_REQUESTS = "data.migration.requests"
    DATA_MIGRATION_STATUS = "data.migration.status"

    ALL = [
        TELEMETRY_RAW,
        TELEMETRY_NORMALIZED,
        PROFILE_UPDATED,
        ANOMALY_SCORES,
        ALERTS_GENERATED,
        ALERTS_ENRICHED,
        RESPONSE_ACTIONS,
        AUDIT_EVENTS,
        INCIDENT_LABELS,
        MODEL_RETRAIN_REQUESTS,
        MODEL_PROMOTIONS,
        DECEPTION_ENGAGEMENTS,
        DATA_MIGRATION_REQUESTS,
        DATA_MIGRATION_STATUS,
    ]
