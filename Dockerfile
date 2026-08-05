# Two stages: build the React UI with Node, then serve it (and the API) from Python.
# The result is a single service — the frontend's relative /api/... calls hit the
# same origin, so there is no CORS and no API-base URL to configure.

# --- stage 1: build the UI -------------------------------------------------
FROM node:20-alpine AS ui

WORKDIR /ui

# Install deps first so this layer caches unless the lockfile changes.
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build          # -> /ui/dist


# --- stage 2: the service --------------------------------------------------
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# The scanner package and the HTTP layer.
COPY mcpscan/ ./mcpscan/
COPY api/ ./api/

# The built UI, where api/app.py expects to find it.
COPY --from=ui /ui/dist ./frontend/dist

# Render provides $PORT; default to 8000 for a plain `docker run`.
ENV PORT=8000
CMD ["sh", "-c", "uvicorn api.app:app --host 0.0.0.0 --port ${PORT}"]
