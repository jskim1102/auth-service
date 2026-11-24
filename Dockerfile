FROM python:3.11-slim

WORKDIR /app

# Install runtime dependencies first for layer caching.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source and migrations ONLY. The RS256 signing keys are NEVER
# baked into the image — they are mounted read-only at runtime (compose:
# ./keys:/app/keys:ro), so the image carries no secrets. JWT_*_KEY_PATH still
# points at /app/keys.
COPY app/ ./app/
COPY alembic/ ./alembic/
COPY alembic.ini ./

EXPOSE 8000

# alembic/env.py prefers TEST_DATABASE_URL — clear it here so a host .env that carries it (annodock's
# docker-compose.auth.yml reuses this module's .env) never points the in-container migration at the test DB.
CMD ["sh", "-c", "TEST_DATABASE_URL= alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port 8000"]
