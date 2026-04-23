import json
import re
import time
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlparse

from mitmproxy.io import FlowReader

from feature_extractor import extract_features


SQL_ERROR_PATTERNS = [
    r"You have an error in your SQL syntax",
    r"mysql_fetch",
    r"ORA-\d{5}",
    r"PostgreSQL.*ERROR",
    r"Microsoft OLE DB.*error",
    r"Unclosed quotation mark",
]

XSS_PATTERNS = [
    r"<script[^>]*>.*?</script>",
    r"javascript:",
    r"onerror\s*=",
    r"onload\s*=",
]

CMD_INJECTION_PATTERNS = [
    r"root:.*:/bin/",
    r"uid=\d+\(root\)",
    r"\[sudo\] password for",
    r"sh: .*: not found",
]

PATH_TRAVERSAL_PATTERNS = [
    r"\[boot loader\]",
    r"root:x:0:0:",
    r"\[extensions\]",
]

XSS_URL_MARKERS = [
    "<script",
    "%3cscript",
    "javascript:",
    "onerror=",
    "onload=",
]

DANGEROUS_FILE_EXTENSIONS = [
    ".exe",
    ".dll",
    ".bat",
    ".cmd",
    ".com",
    ".scr",
    ".msi",
    ".ps1",
    ".vbs",
    ".jar",
    ".hta",
    ".apk",
    ".sh",
    ".elf",
]

SUSPICIOUS_ARCHIVE_EXTENSIONS = [
    ".zip",
    ".rar",
    ".7z",
    ".tar",
    ".gz",
]

DANGEROUS_CONTENT_TYPES = [
    "application/x-msdownload",
    "application/x-msdos-program",
    "application/vnd.microsoft.portable-executable",
    "application/x-dosexec",
    "application/x-executable",
    "application/x-sh",
    "application/x-bat",
    "application/java-archive",
]

LABEL_SEVERITY = {
    "sql_injection_success": "high",
    "xss_success": "high",
    "command_injection_success": "critical",
    "path_traversal_success": "critical",
    "suspicious_file_download": "high",
    "risky_archive_download": "medium",
    "blocked": "low",
    "benign": "info",
}

RISK_WEIGHTS = {
    "critical": 100,
    "high": 80,
    "medium": 50,
    "low": 20,
    "info": 0,
}


def _headers_to_dict(headers):
    if not headers:
        return {}

    if hasattr(headers, "items"):
        return {str(key).lower(): str(value) for key, value in headers.items()}

    return {str(key).lower(): str(value) for key, value in headers}


def _filename_from_headers(response_headers):
    disposition = response_headers.get("content-disposition", "")
    match = re.search(r"filename\*?=(?:UTF-8''|\"?)([^\";]+)", disposition, re.IGNORECASE)
    return unquote(match.group(1)) if match else ""


def _path_has_extension(value, extensions):
    lowered = unquote(value or "").lower()
    parsed_path = urlparse(lowered).path
    filename = parsed_path.rsplit("/", 1)[-1]
    return any(filename.endswith(extension) for extension in extensions)


def detect_file_download(url, response_headers=None, response_content=b""):
    headers = _headers_to_dict(response_headers)
    content_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
    filename = _filename_from_headers(headers)
    content = response_content or b""
    evidence = []
    disposition = headers.get("content-disposition", "").lower()
    has_attachment_header = "attachment" in disposition

    if _path_has_extension(url, DANGEROUS_FILE_EXTENSIONS):
        evidence.append("Dangerous file extension in URL")
    if _path_has_extension(filename, DANGEROUS_FILE_EXTENSIONS):
        evidence.append("Dangerous file extension in Content-Disposition filename")
    if has_attachment_header and _path_has_extension(filename or url, [".js"]):
        evidence.append("JavaScript file delivered as an attachment")
    if content_type in DANGEROUS_CONTENT_TYPES:
        evidence.append(f"Dangerous content type: {content_type}")
    if content.startswith(b"MZ"):
        evidence.append("Windows PE executable magic bytes found")
    if content.startswith(b"\x7fELF"):
        evidence.append("Linux ELF executable magic bytes found")

    if evidence:
        return "suspicious_file_download", 0.88, evidence

    archive_evidence = []
    if _path_has_extension(url, SUSPICIOUS_ARCHIVE_EXTENSIONS):
        archive_evidence.append("Archive file extension in URL")
    if _path_has_extension(filename, SUSPICIOUS_ARCHIVE_EXTENSIONS):
        archive_evidence.append("Archive file extension in Content-Disposition filename")

    if archive_evidence:
        return "risky_archive_download", 0.70, archive_evidence

    return None


def detect_outcome(url, response_body, status_code, response_headers=None, response_content=b""):
    """Returns (label, confidence, evidence)."""

    if status_code == 403:
        return "blocked", 1.0, ["HTTP 403 Forbidden returned"]

    file_detection = detect_file_download(url, response_headers, response_content)
    if file_detection:
        return file_detection

    normalized_url = unquote(url or "").lower()
    body = (response_body or "").lower()
    evidence = []

    for pattern in SQL_ERROR_PATTERNS:
        if re.search(pattern, body, re.IGNORECASE):
            evidence.append(f"SQL error: {pattern}")
    if evidence:
        confidence = 0.98 if status_code >= 500 else 0.95
        return "sql_injection_success", confidence, evidence

    if any(marker in normalized_url for marker in XSS_URL_MARKERS):
        for pattern in XSS_PATTERNS:
            if re.search(pattern, body, re.IGNORECASE):
                evidence.append(f"XSS reflected: {pattern}")
        if evidence:
            return "xss_success", 0.93, evidence

    if "../" in normalized_url or "..\\" in normalized_url or "%2e%2e" in normalized_url:
        for pattern in PATH_TRAVERSAL_PATTERNS:
            if re.search(pattern, body, re.IGNORECASE):
                evidence.append(f"File content leaked: {pattern}")
        if evidence:
            return "path_traversal_success", 0.96, evidence

    for pattern in CMD_INJECTION_PATTERNS:
        if re.search(pattern, body, re.IGNORECASE):
            evidence.append(f"Command output found: {pattern}")
    if evidence:
        return "command_injection_success", 0.97, evidence

    return "benign", 0.80, ["No attack patterns found in response"]


def _pick_flow_file(session_path, attempts=20, delay=0.5):
    flows_dir = session_path / "flows"
    for _ in range(attempts):
        explicit_path = flows_dir / "session.mitm"
        if explicit_path.exists():
            return explicit_path

        flow_files = sorted(flows_dir.glob("*.mitm"))
        if flow_files:
            return flow_files[-1]

        time.sleep(delay)

    raise FileNotFoundError(f"No mitmproxy flow file found in {flows_dir}")


def _response_text(flow):
    if not getattr(flow, "response", None):
        return ""

    try:
        return flow.response.get_text(strict=False)
    except Exception:
        return ""


def _response_content(flow):
    if not getattr(flow, "response", None):
        return b""
    return flow.response.content or b""


def _response_headers(flow):
    if not getattr(flow, "response", None):
        return {}
    return _headers_to_dict(flow.response.headers)


def _severity_for(label):
    return LABEL_SEVERITY.get(label, "info")


def _human_summary(label, url, status_code, evidence):
    joined_evidence = "; ".join(evidence)
    if label == "benign":
        return f"No harmful behavior was observed for {url}."
    if label == "blocked":
        return f"The request was blocked with HTTP {status_code}. Evidence: {joined_evidence}."
    return f"{label.replace('_', ' ').title()} observed for {url}. Evidence: {joined_evidence}."


def _write_human_report(session_id, original_url, records, labels_dir):
    label_counts = Counter(record["gold_label"] for record in records)
    severity_counts = Counter(record["severity"] for record in records)
    top_hosts = Counter(record["host"] for record in records if record.get("host"))
    max_risk = max((RISK_WEIGHTS.get(record["severity"], 0) for record in records), default=0)
    suspicious_records = [
        record for record in records
        if record["gold_label"] not in ("benign", "blocked")
    ][:20]

    summary = {
        "session_id": session_id,
        "original_url": original_url,
        "total_records": len(records),
        "risk_score": max_risk,
        "label_counts": dict(label_counts),
        "severity_counts": dict(severity_counts),
        "top_hosts": dict(top_hosts.most_common(10)),
        "suspicious_count": len([record for record in records if record["gold_label"] not in ("benign", "blocked")]),
    }

    summary_file = labels_dir / "analysis_summary.json"
    with summary_file.open("w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2, ensure_ascii=True)

    report_file = labels_dir / "human_report.md"
    with report_file.open("w", encoding="utf-8") as handle:
        handle.write(f"# Threat Session Report: {session_id}\n\n")
        handle.write(f"- Original URL: `{original_url}`\n")
        handle.write(f"- Total observed HTTP records: `{len(records)}`\n")
        handle.write(f"- Risk score: `{max_risk}`\n")
        handle.write(f"- Suspicious records: `{summary['suspicious_count']}`\n\n")

        handle.write("## Label Counts\n\n")
        for label, count in label_counts.most_common():
            handle.write(f"- `{label}`: {count}\n")

        handle.write("\n## Severity Counts\n\n")
        for severity, count in severity_counts.most_common():
            handle.write(f"- `{severity}`: {count}\n")

        handle.write("\n## Top Hosts\n\n")
        for host, count in top_hosts.most_common(10):
            handle.write(f"- `{host}`: {count}\n")

        handle.write("\n## Human-Readable Findings\n\n")
        if suspicious_records:
            for record in suspicious_records:
                handle.write(f"- `{record['gold_label']}` on `{record['url']}`\n")
                handle.write(f"  Evidence: {'; '.join(record['evidence'])}\n")
        else:
            handle.write("- No successful attack or suspicious download patterns were observed.\n")

    return summary, summary_file, report_file


def analyze_session(session_id, session_dir, original_url):
    session_path = Path(session_dir)
    labels_dir = session_path / "labels"
    labels_dir.mkdir(parents=True, exist_ok=True)

    flow_file = _pick_flow_file(session_path)
    output_file = labels_dir / f"session_{session_id}_labeled.jsonl"

    results = []
    with flow_file.open("rb") as handle, output_file.open("w", encoding="utf-8") as out:
        reader = FlowReader(handle)
        for flow in reader.stream():
            if not hasattr(flow, "request"):
                continue

            url = flow.request.pretty_url
            method = flow.request.method
            status_code = flow.response.status_code if getattr(flow, "response", None) else 0
            response_body = _response_text(flow)
            response_content = _response_content(flow)
            response_headers = _response_headers(flow)

            label, confidence, evidence = detect_outcome(
                url,
                response_body,
                status_code,
                response_headers=response_headers,
                response_content=response_content,
            )
            severity = _severity_for(label)
            features = extract_features(url)

            record = {
                "session_id": session_id,
                "original_url": original_url,
                "url": url,
                "host": flow.request.host,
                "method": method,
                "status_code": status_code,
                "gold_label": label,
                "severity": severity,
                "confidence": confidence,
                "evidence": evidence,
                "human_summary": _human_summary(label, url, status_code, evidence),
                "response_content_type": response_headers.get("content-type", ""),
                "response_size": len(response_content),
                "features": features,
            }
            results.append(record)
            out.write(json.dumps(record, ensure_ascii=True) + "\n")

    summary, summary_file, report_file = _write_human_report(
        session_id,
        original_url,
        results,
        labels_dir,
    )

    return {
        "labeled_count": len(results),
        "output_file": str(output_file),
        "summary_file": str(summary_file),
        "report_file": str(report_file),
        "summary": summary,
    }
