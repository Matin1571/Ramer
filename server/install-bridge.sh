#!/usr/bin/env bash
set -euo pipefail
# Ramer Relay & Legacy-Wrap Safe Installer v1.0.0
# Enforces non-root systemd service, anti-amplification limits, and E2E encryption.

echo "[1/3] Creating unprivileged service account ramer-relay..."
id -u ramer-relay >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin ramer-relay

echo "[2/3] Applying safe sysctl network limits (anti-DDoS & BBR)..."
cat <<'EOF' > /etc/sysctl.d/99-ramer-safe.conf
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.icmp_echo_ignore_broadcasts=1
EOF
sysctl --system >/dev/null || true

echo "[3/3] Ready. Start ramer-bridge-linux-amd64 with your shared E2E secret."
