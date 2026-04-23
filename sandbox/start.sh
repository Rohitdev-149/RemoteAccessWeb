#!/usr/bin/env bash
set -euo pipefail

mkdir -p /data/flows /data/labels "${MITM_CONF_DIR}" "${MITM_CERT_DIR}" "${FIREFOX_PROFILE_DIR}"
mkdir -p "${FIREFOX_PROFILE_DIR}"
cp /opt/firefox/user.js "${FIREFOX_PROFILE_DIR}/user.js"

SESSION_TS="$(date +%Y%m%d-%H%M%S)"
export FLOW_LOG_JSONL_NAME="http-flows-${SESSION_TS}.jsonl"
TARGET_URL="${TARGET_URL:-about:blank}"

PIDS=()

cleanup() {
    for pid in "${PIDS[@]:-}"; do
        if kill -0 "${pid}" 2>/dev/null; then
            kill "${pid}" 2>/dev/null || true
        fi
    done
}

trap cleanup EXIT

Xvfb :1 -screen 0 "${DISPLAY_WIDTH}x${DISPLAY_HEIGHT}x${DISPLAY_DEPTH}" -ac +extension RANDR >/tmp/xvfb.log 2>&1 &
export DISPLAY=:1
PIDS+=("$!")
sleep 2

mitmdump --set confdir="${MITM_CONF_DIR}" --listen-host 127.0.0.1 --listen-port "${MITM_PROXY_PORT}" >/tmp/mitm-init.log 2>&1 &
INIT_PID=$!

for _ in $(seq 1 30); do
    if [ -f "${MITM_CONF_DIR}/mitmproxy-ca-cert.pem" ]; then
        break
    fi
    sleep 1
done

if [ ! -f "${MITM_CONF_DIR}/mitmproxy-ca-cert.pem" ]; then
    echo "mitmproxy CA generation failed"
    exit 1
fi

kill "${INIT_PID}" 2>/dev/null || true
wait "${INIT_PID}" 2>/dev/null || true
cp "${MITM_CONF_DIR}/mitmproxy-ca-cert.pem" "${MITM_CERT_DIR}/mitmproxy-ca-cert.pem"
chmod 0644 "${MITM_CERT_DIR}/mitmproxy-ca-cert.pem"
sleep 1

FLOW_FILE="/data/flows/session-${SESSION_TS}.mitm"
mitmweb \
    --set confdir="${MITM_CONF_DIR}" \
    --listen-host 0.0.0.0 \
    --listen-port "${MITM_PROXY_PORT}" \
    --web-host 0.0.0.0 \
    --web-port "${MITM_WEB_PORT}" \
    -s /opt/mitmproxy/log_flows.py \
    -w "${FLOW_FILE}" >/tmp/mitmweb.log 2>&1 &
PIDS+=("$!")

dbus-launch --exit-with-session startxfce4 >/tmp/xfce.log 2>&1 &
PIDS+=("$!")

x11vnc -display :1 -nopw -listen 0.0.0.0 -forever -shared -rfbport "${VNC_PORT}" >/tmp/x11vnc.log 2>&1 &
PIDS+=("$!")

websockify --web /opt/novnc "${NOVNC_PORT}" "localhost:${VNC_PORT}" >/tmp/websockify.log 2>&1 &
PIDS+=("$!")

firefox-esr --no-remote --profile "${FIREFOX_PROFILE_DIR}" "${TARGET_URL}" >/tmp/firefox.log 2>&1 &
PIDS+=("$!")

echo "noVNC URL: http://localhost:${NOVNC_PORT}/vnc.html?autoconnect=true&resize=scale"
echo "mitmproxy proxy: http://localhost:${MITM_PROXY_PORT}"
echo "mitmweb UI: http://localhost:${MITM_WEB_PORT}"
echo "Flow dump: ${FLOW_FILE}"
echo "JSONL log: /data/flows/${FLOW_LOG_JSONL_NAME}"
echo "Target URL: ${TARGET_URL}"

wait -n "${PIDS[@]}"
