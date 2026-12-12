#!/usr/bin/env bash
# Loopback test for the AirUSB TLS-PSK design — no hardware needed.
#
# Verifies, on one PC:
#   1. A TLS 1.2 PSK-only handshake succeeds with the right key.
#   2. A wrong key FAILS the handshake.
#   3. A non-PSK (certificate) cipher FAILS — server speaks PSK only.
#   4. A TLS 1.3-only client FAILS — TLS 1.2 is pinned (psk_dhe_ke would
#      negotiate an elliptic-curve group by default in TLS 1.3).
#   5. Data actually flows through the tunnel (echo probe). Real throughput
#      numbers must come from the ESP32-S3 bench tests — loopback numbers
#      are memory/CPU-bound and meaningless for the device.
# Needs: openssl 3.x. Run: bash host/test-loopback.sh
set -u
cd "$(dirname "$0")"

KEY=$(openssl rand -hex 32)
IDENT="airusb"
PORT=13240
CIPHER="PSK-AES256-GCM-SHA384"
PASS=0; FAIL=0

cleanup() { [ -n "${SRV_PID:-}" ] && kill "$SRV_PID" 2>/dev/null; }
trap cleanup EXIT

# TLS endpoint speaking exactly the device branch's policy. -rev makes
# s_server a test echo (it sends received bytes back reversed).
openssl s_server -accept $PORT -tls1_2 -cipher $CIPHER \
  -psk "$KEY" -psk_identity "$IDENT" -nocert -quiet -rev >/tmp/airusb-srv.log 2>&1 &
SRV_PID=$!
sleep 1

t() { # name, expect(0/1), cmd...
  local name=$1 expect=$2; shift 2
  if "$@" >/tmp/airusb-cli.log 2>&1; then rc=0; else rc=1; fi
  if [ "$rc" -eq "$expect" ]; then echo "PASS  $name"; PASS=$((PASS+1));
  else echo "FAIL  $name (rc=$rc, wanted $expect)"; sed -n '1,5p' /tmp/airusb-cli.log; FAIL=$((FAIL+1)); fi
}

psk_client() { # extra args...
  timeout 10 openssl s_client -connect 127.0.0.1:$PORT "$@" </dev/null
}

t "TLS 1.2 PSK handshake, correct key" 0 \
  psk_client -tls1_2 -cipher $CIPHER -psk "$KEY" -psk_identity "$IDENT"

t "handshake with WRONG key is rejected" 1 \
  psk_client -tls1_2 -cipher $CIPHER -psk "$(openssl rand -hex 32)" -psk_identity "$IDENT"

t "non-PSK (certificate) cipher is rejected" 1 \
  psk_client -tls1_2 -cipher AES256-GCM-SHA384

t "TLS 1.3-only client is rejected (1.2 pinned)" 1 \
  psk_client -tls1_3 -psk "$KEY" -psk_identity "$IDENT"

echo "--- negotiated parameters (positive case) ---"
psk_client -tls1_2 -cipher $CIPHER -psk "$KEY" -psk_identity "$IDENT" 2>&1 \
  | grep -E '^\s*(Protocol|Cipher|PSK identity)' || true

echo "--- data path probe (echo through tunnel) ---"
PROBE="airusb-psk-probe-$(date +%s)"
WANT=$(printf '%s' "$PROBE" | awk '{l="";for(i=length($0);i>0;i--)l=l substr($0,i,1);print l}')  # -rev echo reverses
GOT=$({ printf '%s\n' "$PROBE"; sleep 2; } | timeout 15 openssl s_client -connect 127.0.0.1:$PORT \
        -tls1_2 -cipher $CIPHER -psk "$KEY" -psk_identity "$IDENT" -quiet 2>/dev/null | head -1)
if [ "$GOT" = "$WANT" ]; then
  echo "PASS  echo probe through tunnel"; PASS=$((PASS+1))
else
  echo "FAIL  echo probe through tunnel (got: ${GOT:-<nothing>})"; FAIL=$((FAIL+1))
fi

echo "=== $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
