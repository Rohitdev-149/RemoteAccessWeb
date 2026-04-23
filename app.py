import datetime
import json
import os
import time
import uuid
from pathlib import Path

import docker
from docker.errors import DockerException, NotFound
from flask import Flask, jsonify, redirect, render_template, request, session

from labeling_engine import analyze_session

app = Flask(__name__)
app.secret_key = 'honeypot_secret_2024'

VNC_PASSWORD = "demo1234"
VNC_HOST     = "10.136.199.199"
VNC_PORT     = "6080"
SANDBOX_IMAGE = os.getenv("SANDBOX_IMAGE", "threat-sandbox:latest")
DEFAULT_DATA_DIR = Path(__file__).resolve().parent / "data" / "sessions"
DATA_DIR = Path(os.getenv("DOCKER_DATA_DIR", str(DEFAULT_DATA_DIR)))
active_sessions = {}


def get_docker_client():
    return docker.from_env()


def docker_health():
    try:
        client = get_docker_client()
        client.ping()
        return {"available": True, "message": "Docker engine is reachable."}
    except DockerException as exc:
        return {
            "available": False,
            "message": f"Docker engine is not reachable. Start Docker Desktop and make sure the Linux engine is running. Details: {exc}",
        }


def ensure_session_dir(session_id):
    session_dir = DATA_DIR / f"session_{session_id}"
    session_dir.mkdir(parents=True, exist_ok=True)
    return session_dir


def metadata_path(session_dir):
    return Path(session_dir) / "metadata.json"


def save_session_metadata(session_data):
    path = metadata_path(session_data["session_dir"])
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(session_data, handle, indent=2, ensure_ascii=True)


def load_existing_sessions():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    sessions = {}
    for metadata_file in DATA_DIR.glob("session_*/metadata.json"):
        try:
            with metadata_file.open("r", encoding="utf-8") as handle:
                session_data = json.load(handle)
        except (OSError, json.JSONDecodeError):
            continue

        session_id = session_data.get("session_id")
        if session_id:
            sessions[session_id] = session_data
    return sessions


def get_session_data(session_id):
    if not session_id:
        return None

    session_data = active_sessions.get(session_id)
    if session_data:
        return session_data

    session_dir = DATA_DIR / f"session_{session_id}"
    path = metadata_path(session_dir)
    if not path.exists():
        return None

    try:
        with path.open("r", encoding="utf-8") as handle:
            session_data = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return None

    active_sessions[session_id] = session_data
    return session_data


def read_labeled_records(session_data, limit=100):
    results = session_data.get("results") or {}
    output_file = results.get("output_file")
    if not output_file:
        return []

    path = Path(output_file)
    if not path.exists():
        return []

    records = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue

            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue

            records.append(record)
            if len(records) >= limit:
                break
    return records


def summarize_session(session_data):
    records = read_labeled_records(session_data, limit=5000)
    label_counts = {}
    for record in records:
        label = record.get("gold_label", "unknown")
        label_counts[label] = label_counts.get(label, 0) + 1

    return {
        "session_id": session_data.get("session_id"),
        "url": session_data.get("url"),
        "start_time": session_data.get("start_time"),
        "end_time": session_data.get("end_time"),
        "status": session_data.get("status"),
        "novnc_port": session_data.get("novnc_port"),
        "novnc_url": session_data.get("novnc_url"),
        "session_dir": session_data.get("session_dir"),
        "results": session_data.get("results"),
        "label_counts": label_counts,
    }


def refresh_container_status(session_data):
    if session_data.get("status") != "active" or not session_data.get("container_id"):
        return session_data

    try:
        container = get_docker_client().containers.get(session_data["container_id"])
        container.reload()
        if container.status not in ("created", "running"):
            session_data["status"] = "stopped"
            save_session_metadata(session_data)
    except NotFound:
        session_data["status"] = "stopped"
        save_session_metadata(session_data)
    except DockerException:
        pass

    return session_data


def wait_for_host_port(container, container_port, attempts=20, delay=0.5):
    for _ in range(attempts):
        container.reload()
        port_bindings = container.ports.get(container_port) or []
        if port_bindings and port_bindings[0].get("HostPort"):
            return port_bindings[0]["HostPort"]
        time.sleep(delay)
    raise RuntimeError(f"Timed out waiting for port mapping for {container_port}")

@app.route('/', methods=['GET', 'POST'])
def index():
    error = None
    if request.method == 'GET' and session.get('auth'):
        return redirect('/dashboard')

    if request.method == 'POST':
        if request.form.get('password') == VNC_PASSWORD:
            session['auth'] = True
            return redirect('/dashboard')
        error = 'Wrong password. Try again.'
    return render_template('index.html', error=error)


@app.route('/dashboard')
def dashboard():
    if not session.get('auth'):
        return redirect('/')
    return render_template('dashboard.html')

@app.route('/vnc')
def vnc():
    if not session.get('auth'):
        return redirect('/')
    return render_template('vnc.html', host=VNC_HOST, port=VNC_PORT)

@app.route('/logout')
def logout():
    session.clear()
    return redirect('/')


@app.route('/api/sessions')
def list_sessions():
    sessions = [summarize_session(refresh_container_status(item)) for item in active_sessions.values()]
    sessions.sort(key=lambda item: item.get("start_time") or "", reverse=True)
    return jsonify({"sessions": sessions})


@app.route('/api/health')
def health():
    return jsonify({
        "docker": docker_health(),
        "sandbox_image": SANDBOX_IMAGE,
        "data_dir": str(DATA_DIR),
    })


@app.route('/api/session/<session_id>')
def get_session(session_id):
    session_data = get_session_data(session_id)
    if not session_data:
        return jsonify({"error": "Session not found"}), 404
    return jsonify(summarize_session(session_data))


@app.route('/api/session/<session_id>/records')
def get_session_records(session_id):
    session_data = get_session_data(session_id)
    if not session_data:
        return jsonify({"error": "Session not found"}), 404

    try:
        limit = min(int(request.args.get("limit", 100)), 1000)
    except ValueError:
        limit = 100

    return jsonify({"records": read_labeled_records(session_data, limit=limit)})


@app.route('/api/session/<session_id>/report')
def get_session_report(session_id):
    session_data = get_session_data(session_id)
    if not session_data:
        return jsonify({"error": "Session not found"}), 404

    report_file = ((session_data.get("results") or {}).get("report_file"))
    if not report_file:
        return jsonify({"report": "No human-readable report has been generated yet."})

    path = Path(report_file)
    if not path.exists():
        return jsonify({"report": "Report file is missing on disk."})

    return jsonify({"report": path.read_text(encoding="utf-8")})


@app.route('/session/start', methods=['POST'])
def start_session():
    payload = request.get_json(silent=True) or {}
    url = payload.get('url', '')
    session_id = str(uuid.uuid4())[:8]
    session_dir = ensure_session_dir(session_id)

    try:
        client = get_docker_client()
        container = client.containers.run(
            image=SANDBOX_IMAGE,
            detach=True,
            remove=False,
            environment={"TARGET_URL": url},
            ports={"6080/tcp": None},
            volumes={str(session_dir): {"bind": "/data", "mode": "rw"}},
            name=f"session-{session_id}"
        )
        novnc_port = wait_for_host_port(container, "6080/tcp")
    except DockerException as exc:
        health_state = docker_health()
        return jsonify({
            "error": health_state["message"] if not health_state["available"] else f"Failed to start container: {exc}",
        }), 500
    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 500

    active_sessions[session_id] = {
        "session_id": session_id,
        "container_id": container.id,
        "url": url,
        "start_time": datetime.datetime.now().isoformat(),
        "session_dir": str(session_dir),
        "novnc_port": novnc_port,
        "novnc_url": f"http://localhost:{novnc_port}/vnc.html?autoconnect=true&resize=scale",
        "status": "active",
    }
    save_session_metadata(active_sessions[session_id])

    return jsonify({
        "session_id": session_id,
        "novnc_url": active_sessions[session_id]["novnc_url"],
        "status": "started",
    })


@app.route('/session/end', methods=['POST'])
def end_session():
    payload = request.get_json(silent=True) or {}
    session_id = payload.get('session_id')
    session_data = get_session_data(session_id)
    if not session_data:
        return jsonify({"error": "Session not found"}), 404

    if session_data.get("status") == "complete":
        return jsonify({"session_id": session_id, "results": session_data.get("results")})

    try:
        client = get_docker_client()
        container = client.containers.get(session_data["container_id"])
        container.stop(timeout=10)
        container.remove()
    except NotFound:
        pass
    except DockerException as exc:
        return jsonify({"error": f"Failed to stop container: {exc}"}), 500

    try:
        results = analyze_session(
            session_id=session_id,
            session_dir=session_data["session_dir"],
            original_url=session_data["url"],
        )
    except FileNotFoundError as exc:
        results = {
            "labeled_count": 0,
            "output_file": None,
            "warning": str(exc),
        }

    session_data["status"] = "complete"
    session_data["end_time"] = datetime.datetime.now().isoformat()
    session_data["results"] = results
    save_session_metadata(session_data)

    return jsonify({"session_id": session_id, "results": results})


active_sessions.update(load_existing_sessions())

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
