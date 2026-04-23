# Bidirectional Threat Intelligence Browser Lab

This project runs suspicious URLs inside an isolated Firefox desktop, captures HTTPS traffic with `mitmproxy`, and turns observed behavior into labeled JSONL training data.

## Final Architecture

The original tcpdump/PCAP idea was intentionally replaced with mitmproxy because HTTPS response bodies are encrypted in raw packet captures. The current flow keeps the plan's goal but uses a better capture layer:

```text
User submits URL
  -> Flask starts a Docker sandbox
  -> Firefox opens TARGET_URL inside XFCE/noVNC
  -> Firefox sends HTTP and HTTPS through mitmproxy
  -> mitmproxy decrypts, observes, and writes .mitm flows
  -> Flask ends the session
  -> labeling_engine reads flows with FlowReader
  -> detection rules assign behavior labels
  -> feature_extractor adds 120 URL features
  -> JSONL training data is saved under data/sessions
```

## What Is Implemented

- Docker sandbox image tagged as `threat-sandbox:latest`
- XFCE desktop, Firefox, Xvfb, x11vnc, noVNC, websockify
- mitmproxy HTTPS interception with Firefox CA trust via `policies.json`
- Flask orchestration API for start/end/list/results
- Session dashboard at `/dashboard`
- Active noVNC iframe embed
- End Session button that triggers labeling
- Results table for labeled records
- FlowReader-based labeling engine
- Rule coverage for SQLi, XSS, command injection, path traversal, blocked, and benign
- 120-feature extractor integration
- Automated Step 5 tests

## Run

Install host Python dependencies:

```bash
python -m pip install -r requirements.txt
```

Build the sandbox image:

```bash
docker compose build
```

Make sure Docker Desktop is running before starting sessions. The dashboard includes a Docker health indicator; sessions cannot launch if the Docker Linux engine is stopped.

Start Flask:

```bash
python app.py
```

Open:

```text
http://localhost:5000
```

Login password:

```text
demo1234
```

## Dashboard Flow

1. Enter a suspicious URL.
2. Click `Start Session`.
3. Use the embedded noVNC desktop to browse inside the container.
4. Click `End Session`.
5. The backend stops the container, reads mitmproxy flows, labels observed behavior, extracts 120 features, and writes JSONL output.
6. Click `Load Results` to view labeled rows.

## Output Layout

```text
data/sessions/session_<id>/
  flows/
    session-*.mitm
    http-flows-*.jsonl
  labels/
    session_<id>_labeled.jsonl
  mitmproxy/
    mitmproxy-ca-cert.pem
  metadata.json
```

## API

- `POST /session/start` with `{"url": "https://example.com"}`
- `POST /session/end` with `{"session_id": "<id>"}`
- `GET /api/sessions`
- `GET /api/session/<session_id>`
- `GET /api/session/<session_id>/records?limit=100`

## Validation

Validate Step 5 labeling:

```bash
python -m unittest tests.test_labeling_engine -v
```

Syntax check:

```bash
python -m py_compile app.py labeling_engine.py feature_extractor.py tests/test_labeling_engine.py
```

## Current Phase Status

- Phase 1: represented by the local 120-feature extractor; external trained XGBoost/pattern-combiner artifacts are not included in this repo.
- Phase 2: implemented with Docker, noVNC, mitmproxy capture, Flask orchestration, automatic labeling, and dashboard UI.
- Phase 3: not implemented yet; retraining and continuous-learning automation are the next major phase.
