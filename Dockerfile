FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml README.md /app/
COPY shared /app/shared
COPY services /app/services
COPY alembic.ini /app/alembic.ini
COPY alembic /app/alembic

RUN pip install --upgrade pip && pip install .[dev]

CMD ["uvicorn", "services.control_plane.main:app", "--host", "0.0.0.0", "--port", "8000"]
