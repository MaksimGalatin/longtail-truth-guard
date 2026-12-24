FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ARCHITECTURE.md ./
COPY truth_guard ./truth_guard

RUN pip install --no-cache-dir -e .

ENV TRUTH_GUARD_DB=/data/truth_guard.db PYTHONUNBUFFERED=1
VOLUME ["/data"]
EXPOSE 8787

CMD ["truth-guard", "--db", "/data/truth_guard.db", "serve", "--host", "0.0.0.0", "--port", "8787"]
