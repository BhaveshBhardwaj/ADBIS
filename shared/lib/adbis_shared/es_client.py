from __future__ import annotations

from elasticsearch import Elasticsearch

from shared.lib.adbis_shared.settings import get_settings


def get_es_client() -> Elasticsearch:
    settings = get_settings()
    if settings.elasticsearch_username and settings.elasticsearch_password:
        return Elasticsearch(
            settings.elasticsearch_url,
            basic_auth=(settings.elasticsearch_username, settings.elasticsearch_password),
        )
    return Elasticsearch(settings.elasticsearch_url)
