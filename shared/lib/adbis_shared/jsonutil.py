import json
from datetime import datetime
from decimal import Decimal
from uuid import UUID


def json_default(value: object) -> object:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, Decimal):
        return float(value)
    raise TypeError(f"Type not serializable: {type(value)!r}")


def dumps(data: object) -> str:
    return json.dumps(data, default=json_default, separators=(",", ":"))


def loads(data: str) -> object:
    return json.loads(data)
