FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    DISPLAY=:1 \
    DISPLAY_WIDTH=1440 \
    DISPLAY_HEIGHT=900 \
    DISPLAY_DEPTH=24 \
    NOVNC_PORT=6080 \
    VNC_PORT=5900 \
    MITM_PROXY_PORT=8080 \
    MITM_WEB_PORT=8081 \
    MITM_CONF_DIR=/data/mitmproxy \
    MITM_CERT_DIR=/usr/local/share/mitmproxy \
    FIREFOX_PROFILE_DIR=/root/.mozilla/firefox/default.profile \
    TARGET_URL=https://example.com

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    dbus-x11 \
    firefox-esr \
    net-tools \
    python3 \
    python3-pip \
    python3-venv \
    wget \
    websockify \
    xfce4 \
    xfce4-goodies \
    x11vnc \
    xvfb \
    && rm -rf /var/lib/apt/lists/*

RUN python3 -m venv /opt/mitmproxy-venv \
    && /opt/mitmproxy-venv/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/mitmproxy-venv/bin/pip install --no-cache-dir mitmproxy

ENV PATH="/opt/mitmproxy-venv/bin:${PATH}"

RUN mkdir -p /opt/novnc /opt/mitmproxy /opt/firefox /etc/firefox/policies \
    /usr/local/share/mitmproxy /data/flows /data/labels /data/mitmproxy

COPY novnc /opt/novnc
COPY sandbox/firefox/user.js /opt/firefox/user.js
COPY sandbox/firefox/policies.json /etc/firefox/policies/policies.json
COPY sandbox/mitmproxy/log_flows.py /opt/mitmproxy/log_flows.py
COPY sandbox/start.sh /start.sh

RUN chmod +x /start.sh

EXPOSE 6080 8080 8081

CMD ["/start.sh"]
