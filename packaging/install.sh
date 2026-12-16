#!/usr/bin/env bash
# Install the open-source fsagent read-only monitor (Linux/systemd).
#
# Usage (run as root on the server):
#   FSAGENT_TOKEN=<token> ./install.sh ./fsagent            # install a binary you built/pushed
#   FSAGENT_TOKEN=<token> FSAGENT_LISTEN=0.0.0.0:8799 \
#     FSAGENT_SIGNING_PUBLIC_KEY=<base64-ed25519-key> \
#     FSAGENT_SIGNING_MLDSA_PUBLIC_KEY=<base64-ml-dsa-65-key> ./install.sh ./fsagent
#
# Signing keys are hybrid (Ed25519 + ML-DSA-65) by default. To enroll an
# Ed25519-only key instead, set FSAGENT_ALLOW_CLASSICAL=1.
#
# The agent is read-only. It binds to loopback unless the operator explicitly
# chooses another address.
set -euo pipefail

BIN_SRC="${1:-./fsagent}"
LISTEN="${FSAGENT_LISTEN:-127.0.0.1:8799}"
TOKEN="${FSAGENT_TOKEN:-}"
NAME="${FSAGENT_NAME:-$(hostname)}"
SIGNING_KEY="${FSAGENT_SIGNING_PUBLIC_KEY:-}"
SIGNING_MLDSA_KEY="${FSAGENT_SIGNING_MLDSA_PUBLIC_KEY:-}"
ALLOW_CLASSICAL="${FSAGENT_ALLOW_CLASSICAL:-0}"
SIGNING_LABEL="${FSAGENT_SIGNING_LABEL:-local controller}"
REQUIRE_SIGN="${FSAGENT_REQUIRE_SIGN:-0}"

[ "${#TOKEN}" -ge 32 ] && [ "${#TOKEN}" -le 4096 ] && [[ "$TOKEN" =~ ^[A-Za-z0-9._~-]+$ ]] || {
  echo "FSAGENT_TOKEN must contain 32-4096 URL-safe characters"
  exit 2
}
[[ "$LISTEN" =~ ^[A-Za-z0-9.:\[\]-]{1,255}$ ]] || { echo "invalid FSAGENT_LISTEN"; exit 2; }
[[ "$NAME" =~ ^[A-Za-z0-9._-]{1,128}$ ]] || { echo "invalid FSAGENT_NAME"; exit 2; }
[ "$REQUIRE_SIGN" = 0 ] || [ "$REQUIRE_SIGN" = 1 ] || { echo "FSAGENT_REQUIRE_SIGN must be 0 or 1"; exit 2; }
[ "$ALLOW_CLASSICAL" = 0 ] || [ "$ALLOW_CLASSICAL" = 1 ] || { echo "FSAGENT_ALLOW_CLASSICAL must be 0 or 1"; exit 2; }
[ -z "$SIGNING_KEY" ] || [[ "$SIGNING_KEY" =~ ^[A-Za-z0-9+/=]{1,256}$ ]] || { echo "invalid FSAGENT_SIGNING_PUBLIC_KEY"; exit 2; }
[ -z "$SIGNING_MLDSA_KEY" ] || [[ "$SIGNING_MLDSA_KEY" =~ ^[A-Za-z0-9+/=]{2604}$ ]] || {
  echo "FSAGENT_SIGNING_MLDSA_PUBLIC_KEY must be the base64 raw 1952-byte ML-DSA-65 public key (one line)"
  exit 2
}
if [ -n "$SIGNING_KEY" ] && [ -z "$SIGNING_MLDSA_KEY" ] && [ "$ALLOW_CLASSICAL" != 1 ]; then
  echo "FSAGENT_SIGNING_MLDSA_PUBLIC_KEY is required (or set FSAGENT_ALLOW_CLASSICAL=1 for an Ed25519-only key)"
  exit 2
fi
[ -f "$BIN_SRC" ] || { echo "agent binary not found at $BIN_SRC (build with Go 1.27+: GOOS=linux go build -o fsagent .)"; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 2; }

if [ -n "$SIGNING_KEY" ]; then
  REQUIRE_SIGN=1
fi
case "$LISTEN" in
  127.0.0.1:*|localhost:*|'[::1]':*) ;;
  *)
    [ "$REQUIRE_SIGN" = 1 ] && [ -n "$SIGNING_KEY" ] || {
      echo "non-loopback installs require FSAGENT_SIGNING_PUBLIC_KEY for offline enrollment"
      exit 2
    }
    ;;
esac

id fsagent >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin fsagent
install -m 0755 "$BIN_SRC" /usr/local/bin/fsagent
install -d -m 0700 -o fsagent -g fsagent /var/lib/fsagent
install -d -m 0750 /etc/fsagent

cat > /etc/fsagent/agent.env <<EOF
FSAGENT_LISTEN=$LISTEN
FSAGENT_TOKEN=$TOKEN
FSAGENT_NAME=$NAME
FSAGENT_STATE=/var/lib/fsagent
FSAGENT_REQUIRE_SIGN=$REQUIRE_SIGN
EOF
chown root:fsagent /etc/fsagent/agent.env
chmod 0640 /etc/fsagent/agent.env

install -m 0644 "$(dirname "$0")/fsagent.service" /etc/systemd/system/fsagent.service

if [ -n "$SIGNING_KEY" ]; then
  if [ -n "$SIGNING_MLDSA_KEY" ]; then
    PQ_ARGS=(--mldsa-public-key "$SIGNING_MLDSA_KEY")
  else
    PQ_ARGS=(--allow-classical)
  fi
  FSAGENT_STATE=/var/lib/fsagent /usr/local/bin/fsagent enroll-key \
    --public-key "$SIGNING_KEY" "${PQ_ARGS[@]}" --label "$SIGNING_LABEL"
  chown fsagent:fsagent /var/lib/fsagent/keys.json
  chmod 0600 /var/lib/fsagent/keys.json
fi

# Revoke the passwordless read-only sudo policy installed by older releases.
rm -f /etc/sudoers.d/fsagent

systemctl daemon-reload
systemctl enable --now fsagent
sleep 1
echo "Installed. Minimal health response:"
curl -sk "https://127.0.0.1:${LISTEN##*:}/health" || systemctl status fsagent --no-pager | tail -5
if command -v openssl >/dev/null 2>&1; then
  echo "Local TLS certificate fingerprint (verify out of band before pinning):"
  openssl x509 -in /var/lib/fsagent/agent-cert.pem -noout -fingerprint -sha256
fi
