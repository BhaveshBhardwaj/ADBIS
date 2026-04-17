from __future__ import annotations

from datetime import datetime, timezone

from shared.contracts.adbis_contracts import EventEnvelope, ProfileSnapshot, Topics
from shared.lib.adbis_shared.es_client import get_es_client
from shared.lib.adbis_shared.kafka_bus import EventPublisher
from shared.lib.adbis_shared.redis_client import get_redis_client


class BDPService:
    def __init__(self, publisher: EventPublisher):
        self.publisher = publisher
        self.redis = get_redis_client()
        self.es = get_es_client()

    async def update_profile(self, normalized_payload: dict, correlation_id: str) -> ProfileSnapshot:
        entity_id = normalized_payload["user_id"]
        key = f"profile:{entity_id}"
        existing = await self.redis.get(key)

        if existing:
            profile = ProfileSnapshot.model_validate_json(existing)
        else:
            profile = ProfileSnapshot(entity_id=entity_id)

        hour = datetime.fromisoformat(normalized_payload["timestamp"]).astimezone(timezone.utc).hour
        hour_key = str(hour)
        profile.login_hours_histogram[hour_key] = profile.login_hours_histogram.get(hour_key, 0) + 1

        geo = normalized_payload.get("geo") or "unknown"
        profile.geo_histogram[geo] = profile.geo_histogram.get(geo, 0) + 1

        sensitivity = normalized_payload.get("sensitivity", "low")
        profile.sensitivity_distribution[sensitivity] = profile.sensitivity_distribution.get(sensitivity, 0) + 1

        fingerprint = normalized_payload.get("device_fingerprint") or "unknown-fingerprint"
        profile.fingerprint_histogram[fingerprint] = profile.fingerprint_histogram.get(fingerprint, 0) + 1

        cookie_hash = normalized_payload.get("session_cookie_hash") or "unknown-cookie"
        profile.cookie_histogram[cookie_hash] = profile.cookie_histogram.get(cookie_hash, 0) + 1

        browser_dna = normalized_payload.get("browser_dna") or "unknown-browser-dna"
        profile.browser_dna_histogram[browser_dna] = profile.browser_dna_histogram.get(browser_dna, 0) + 1

        profile.event_count += 1
        access_count = int(normalized_payload.get("access_count", 1))
        profile.avg_access_count = (
            (profile.avg_access_count * (profile.event_count - 1)) + access_count
        ) / max(profile.event_count, 1)

        behavior_velocity = float(normalized_payload.get("behavior_velocity") or 0.0)
        profile.avg_behavior_velocity = (
            (profile.avg_behavior_velocity * (profile.event_count - 1)) + behavior_velocity
        ) / max(profile.event_count, 1)

        behavior_anomaly_score = float(normalized_payload.get("behavior_anomaly_score") or 0.0)
        profile.avg_behavior_anomaly_score = (
            (profile.avg_behavior_anomaly_score * (profile.event_count - 1)) + behavior_anomaly_score
        ) / max(profile.event_count, 1)

        profile.sequence_window.append(normalized_payload.get("event_type", "unknown"))
        profile.sequence_window = profile.sequence_window[-500:]
        profile.updated_at = datetime.now(timezone.utc)

        await self.redis.set(key, profile.model_dump_json())
        self.es.index(index="adbis-profiles", id=entity_id, document=profile.model_dump(mode="json"))

        envelope = EventEnvelope(
            event_type="profile.updated",
            entity_id=entity_id,
            correlation_id=correlation_id,
            payload=profile.model_dump(mode="json"),
        )
        await self.publisher.publish(Topics.PROFILE_UPDATED, envelope)
        return profile

    async def checkpoint_all_profiles(self) -> int:
        count = 0
        async for key in self.redis.scan_iter(match="profile:*"):
            raw = await self.redis.get(key)
            if not raw:
                continue
            profile = ProfileSnapshot.model_validate_json(raw)
            self.es.index(
                index="adbis-profiles-checkpoints",
                id=f"{profile.entity_id}-{int(profile.updated_at.timestamp())}",
                document=profile.model_dump(mode="json"),
            )
            count += 1
        return count
