#!/usr/bin/env bash
# Loopback test with a REAL stunnel client proxy — the exact setup the PC
# will run against the board. No hardware needed.
#
#   socat (plaintext, stands in for usbip) -> stunnel -> TLS 1.2 PSK -> openssl s_server (stands in for the board)
#
# Checks:
#   1. Data passes through the tunnel with the correct key.
#   2. Wrong key in stunnel: TLS alert, zero bytes passed (fail closed).
#   3. Optional: DHE-PSK cipher (dhe-psk-device branch) passes data.
#
# Needs: stunnel (set STUNNEL_BIN if not on PATH), openssl 3.x, socat.
# Run: bash host/test-stunnel-loopback.sh
set -u
STUNNEL_BIN=${STUNNEL_BIN:-stunnel}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"; kill $(jobs -p) 2>/dev/null' EXIT
PASS=0; FAIL=0

KEY=$(openssl rand -hex 32)
printf 'airusb:%s\n' "$KEY" > "$WORK/psk-good.txt"
printf 'airusb:%s\n' "$(openssl rand -hex 32)" > "$WORK/psk-bad.txt"
chmod 600 "$WORK"/psk-*.txt

mkconf() { # out, acceptport, secrets, ciphers
  cat > "$1" <<CONF
client = yes
foreground = yes
output = $2.log
[airusb]
accept = 127.0.0.1:$2
connect = 127.0.0.1:13240
sslVersion = TLSv1.2
ciphers = $4
PSKsecrets = $3
CONF
}

check() { # name, expect(0/1), got, want
  local name=$1 expect=$2 got=$3 want=$4
  if [ "$expect" -eq 0 ] && [ "$got" = "$want" ]; then echo "PASS  $name"; PASS=$((PASS+1)); return; fi
  if [ "$expect" -eq 1 ] && [ -z "$got" ]; then echo "PASS  $name"; PASS=$((PASS+1)); return; fi
  echo "FAIL  $name (got: ${got:-<nothing>})"; FAIL=$((FAIL+1))
}

reverse() { awk '{l="";for(i=length($0);i>0;i--)l=l substr($0,i,1);print l}'; }

run_case() { # label, cipher, dhparam-arg
  local label=$1 cipher=$2 dhp=$3
  openssl s_server -accept 13240 -tls1_2 -cipher "$cipher" $dhp \
    -psk "$KEY" -psk_identity airusb -nocert -quiet -rev > "$WORK/srv.log" 2>&1 &
  sleep 1
  mkconf "$WORK/good.conf" 13242 "$WORK/psk-good.txt" "$cipher"
  "$STUNNEL_BIN" "$WORK/good.conf" & sleep 1
  local probe="$label-probe-$$"
  local got want
  want=$(printf '%s' "$probe" | reverse)
  got=$({ printf '%s\n' "$probe"; sleep 2; } | socat - TCP:127.0.0.1:13242 | head -1)
  check "$label: real stunnel passes data, correct key" 0 "$got" "$want"
  kill %2 2>/dev/null; wait %2 2>/dev/null

  mkconf "$WORK/bad.conf" 13243 "$WORK/psk-bad.txt" "$cipher"
  "$STUNNEL_BIN" "$WORK/bad.conf" & sleep 1
  got=$({ printf 'x\n'; sleep 2; } | socat - TCP:127.0.0.1:13243 | head -1)
  check "$label: wrong key -> TLS alert, zero bytes passed" 1 "$got" ""
  kill %2 2>/dev/null; wait %2 2>/dev/null
  kill %1 2>/dev/null; wait %1 2>/dev/null
}

run_case "PSK" PSK-AES256-GCM-SHA384 ""

if command -v openssl >/dev/null && openssl dhparam -out "$WORK/dh.pem" 2048 2>/dev/null; then
  run_case "DHE-PSK" DHE-PSK-AES256-GCM-SHA384 "-dhparam $WORK/dh.pem"
else
  echo "SKIP  DHE-PSK (dhparam generation unavailable)"
fi

echo "=== $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
