import base64
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from mitmproxy import http


OUTPUT_DIR = Path(os.getenv("FLOW_LOG_JSONL_DIR", "/data/flows"))
OUTPUT_FILE = OUTPUT_DIR / os.getenv("FLOW_LOG_JSONL_NAME", "http-flows.jsonl")


def _serialize_message(message: http.Message) -> tuple[str, str]:
    content = message.content or b""
    if not content:
        return "", "empty"

    try:
        return message.get_text(strict=False), "text"
    except Exception:
        return base64.b64encode(content).decode("ascii"), "base64"


def response(flow: http.HTTPFlow) -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    request_body, request_body_kind = _serialize_message(flow.request)
    response_body, response_body_kind = _serialize_message(flow.response)

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "request": {
            "method": flow.request.method,
            "url": flow.request.pretty_url,
            "scheme": flow.request.scheme,
            "host": flow.request.host,
            "port": flow.request.port,
            "path": flow.request.path,
            "http_version": flow.request.http_version,
            "headers": list(flow.request.headers.items(multi=True)),
            "query": list(flow.request.query.items(multi=True)),
            "body_kind": request_body_kind,
            "body": request_body,
        },
        "response": {
            "status_code": flow.response.status_code,
            "reason": flow.response.reason,
            "http_version": flow.response.http_version,
            "headers": list(flow.response.headers.items(multi=True)),
            "body_kind": response_body_kind,
            "body": response_body,
        },
    }

    with OUTPUT_FILE.open("a", encoding="utf-8") as handle:
        json.dump(record, handle, ensure_ascii=True)
        handle.write("\n")
