from __future__ import annotations

import asyncio

from aiokafka.admin import AIOKafkaAdminClient, NewTopic

from shared.contracts.adbis_contracts import Topics
from shared.lib.adbis_shared.settings import get_settings


async def main() -> None:
    settings = get_settings()
    admin = AIOKafkaAdminClient(bootstrap_servers=settings.kafka_bootstrap_servers)
    await admin.start()
    try:
        existing = await admin.list_topics()
        to_create = [
            NewTopic(name=topic, num_partitions=3, replication_factor=1)
            for topic in Topics.ALL
            if topic not in existing
        ]
        if to_create:
            await admin.create_topics(to_create)
            print(f"Created topics: {[t.name for t in to_create]}")
        else:
            print("All topics already exist")
    finally:
        await admin.close()


if __name__ == "__main__":
    asyncio.run(main())
