from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from shared.lib.adbis_shared.database import Base

from services.bat.service import BATService


class DummyPublisher:
    async def publish(self, topic: str, envelope):
        return None


class DummyES:
    def index(self, index: str, id: str, document: dict):
        return {"result": "created"}


async def test_bat_hash_chain_integrity() -> None:
    engine = create_engine("sqlite+pysqlite:///:memory:", future=True)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    db = Session()

    service = BATService(DummyPublisher(), db)
    service.es = DummyES()

    first = await service.append("alerts.generated", "corr-1", {"x": 1}, "e1")
    second = await service.append("response.actions", "corr-1", {"y": 2}, "e1")

    assert first.prev_hash == "0" * 64
    assert second.prev_hash == first.record_hash
    assert second.record_hash != first.record_hash
