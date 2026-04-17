from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = "dev"
    app_name: str = "adbis-mvp"
    log_level: str = "INFO"

    database_url: str = "postgresql+psycopg://adbis:adbis@localhost:5432/adbis"
    redis_url: str = "redis://localhost:6379/0"
    kafka_bootstrap_servers: str = "localhost:9092"
    kafka_group_prefix: str = "adbis"

    elasticsearch_url: str = "http://localhost:9200"
    elasticsearch_username: str | None = None
    elasticsearch_password: str | None = None

    keycloak_base_url: str = "http://localhost:8080"
    keycloak_realm: str = "adbis"
    keycloak_client_id: str = "adbis-control-plane"
    keycloak_client_secret: str = "change-me"
    keycloak_admin_client_id: str = "admin-cli"
    keycloak_admin_username: str = "admin"
    keycloak_admin_password: str = "admin"
    oidc_audience: str = "account"
    demo_admin_token: str = "adbis-dev-admin-token"

    openai_api_key: str | None = None
    openai_model: str = "gpt-4o-mini"
    openai_timeout_seconds: int = 8

    rate_limit_per_minute: int = 120
    enable_kafka: bool = True
    enable_kube_isolation: bool = False
    otel_exporter_otlp_endpoint: str | None = None

    kafka_consumer_auto_commit: bool = True
    kafka_dlq_suffix: str = ".dlq"
    kafka_publish_retry_attempts: int = 3
    kafka_publish_retry_backoff_seconds: float = 0.2
    kafka_publish_retry_max_backoff_seconds: float = 2.0
    kafka_publish_retry_jitter_factor: float = 0.2

    aes_master_key_b64: str | None = Field(default=None)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
