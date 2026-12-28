#!/usr/bin/env bash
# Weak-network benchmark harness (NetBench) for baocode-relay.
#
# Reuses the 5-namespace NAT topology from tests/nat/run.sh (nb-wan, nb-r1,
# nb-r2, nb-a, nb-b) and applies Linux tc (tbf + netem) shaping to emulate a
# harsh weak-network profile:
#   - 500 ms RTT +/- 80 ms jitter (250 ms +/- 40 ms per direction)
#   - 2% packet loss (1% per direction, ~1.99% round-trip)
#   - 1 Mbps rate cap (tbf)
#
# Usage (Linux, root):
#   sudo tests/netbench/run.sh [target-dir]
#
# Environment overrides:
#   NETBENCH_RTT_MS=500       total RTT delay across both directions (ms)
#   NETBENCH_JITTER_MS=80     total RTT jitter across both directions (ms)
#   NETBENCH_LOSS_PCT=2       round-trip loss percentage (split per direction)
#   NETBENCH_RATE=1mbit       per-direction TBF rate cap
#   NETBENCH_BURST=32kbit     per-direction TBF burst
#   NETBENCH_PAIRS=2          soak concurrent pairs
#   NETBENCH_MINUTES=1        soak duration (minutes)
#   NETBENCH_BASELINE=0       set to 1 to also run an unimpaired baseline
#   NETBENCH_SKIP_SOAK=0      set to 1 to run only the peer throughput probe
set -euo pipefail

cd "$(dirname "$0")/../.."

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
fi

# Gracefully skip on platforms or environments without Linux netns/tc or root.
skip_reason=""
if [[ "$(uname -s)" != "Linux" ]]; then
  skip_reason="requires Linux (detected $(uname -s))"
elif [[ $EUID -ne 0 ]]; then
  skip_reason="requires root privileges for ip netns and tc"
elif ! command -v ip >/dev/null 2>&1; then
  skip_reason="missing 'ip' (iproute2)"
elif ! command -v tc >/dev/null 2>&1; then
  skip_reason="missing 'tc' (iproute2)"
elif ! command -v iptables >/dev/null 2>&1; then
  skip_reason="missing 'iptables'"
fi

if [[ -n "$skip_reason" ]]; then
  echo "netbench: SKIPPED ($skip_reason)"
  echo "netbench: run on Linux as root, or inside a privileged Linux container (see docs/operations.md)"
  exit 0
fi

TARGET=${1:-target/release}
RTT_MS=${NETBENCH_RTT_MS:-500}
JITTER_MS=${NETBENCH_JITTER_MS:-80}
LOSS_PCT=${NETBENCH_LOSS_PCT:-2}
RATE=${NETBENCH_RATE:-1mbit}
BURST=${NETBENCH_BURST:-32kbit}
PAIRS=${NETBENCH_PAIRS:-2}
MINUTES=${NETBENCH_MINUTES:-1}
BASELINE=${NETBENCH_BASELINE:-0}
SKIP_SOAK=${NETBENCH_SKIP_SOAK:-0}

HALF_RTT=$(awk -v r="$RTT_MS" 'BEGIN { printf "%.1f", r / 2.0 }')
HALF_JITTER=$(awk -v j="$JITTER_MS" 'BEGIN { printf "%.1f", j / 2.0 }')
HALF_LOSS=$(awk -v l="$LOSS_PCT" 'BEGIN { printf "%.3f", (1.0 - sqrt(1.0 - l / 100.0)) * 100.0 }')

if [[ ! -x $TARGET/baocode-relay || ! -x $TARGET/examples/peer || ( "$SKIP_SOAK" != "1" && ! -x $TARGET/examples/soak ) ]]; then
  cargo build --release --bin baocode-relay --example peer --example soak
  TARGET=target/release
fi

RELAY=$(realpath "$TARGET/baocode-relay")
PEER=$(realpath "$TARGET/examples/peer")
SOAK=""
if [[ "$SKIP_SOAK" != "1" ]]; then
  SOAK=$(realpath "$TARGET/examples/soak")
fi

WORK=$(mktemp -d)
NS=(nb-wan nb-r1 nb-r2 nb-a nb-b)

clean_ns() {
  for ns in "${NS[@]}"; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns del "$ns" 2>/dev/null || true
  done
}
trap 'clean_ns; rm -rf "$WORK"' EXIT
clean_ns

on() { local ns=$1; shift; ip netns exec "$ns" "$@"; }

for ns in "${NS[@]}"; do
  ip netns add "$ns"
  on "$ns" ip link set lo up
done

# The internet: a bridge in nb-wan, 10.0.0.0/24. The relay is 10.0.0.1.
on nb-wan ip link add br0 type bridge
on nb-wan ip addr add 10.0.0.1/24 dev br0
on nb-wan ip link set br0 up

# router <n>: 10.0.0.1<n> outside, 192.168.<n>.1 inside, host 192.168.<n>.2.
router() {
  local n=$1 r=nb-r$1 host=$2
  ip link add "w$n" netns nb-wan type veth peer name wan netns "$r"
  on nb-wan ip link set "w$n" master br0 up
  on "$r" ip addr add "10.0.0.1$n/24" dev wan
  on "$r" ip link set wan up
  ip link add lan netns "$r" type veth peer name eth0 netns "$host"
  on "$r" ip addr add "192.168.$n.1/24" dev lan
  on "$r" ip link set lan up
  on "$host" ip addr add "192.168.$n.2/24" dev eth0
  on "$host" ip link set eth0 up
  on "$host" ip route add default via "192.168.$n.1"
  on "$r" sysctl -qw net.ipv4.ip_forward=1
}
router 1 nb-a
router 2 nb-b

configure_nat() {
  local r=nb-r$1 mode=$2
  on "$r" iptables -t nat -F
  on "$r" iptables -F
  on "$r" iptables -A INPUT -i wan -m conntrack --ctstate NEW -j DROP
  case $mode in
    cone) on "$r" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE ;;
    no-udp)
      on "$r" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE
      on "$r" iptables -A FORWARD -p udp -j DROP
      ;;
  esac
  on "$r" conntrack -F 2>/dev/null || true
}

clear_shaping() {
  for r in nb-r1 nb-r2; do
    on "$r" tc qdisc del dev wan root 2>/dev/null || true
  done
}

apply_shaping() {
  local r
  for r in nb-r1 nb-r2; do
    on "$r" tc qdisc replace dev wan root handle 1: tbf rate "$RATE" burst "$BURST" latency 400ms
    if ! on "$r" tc qdisc replace dev wan parent 1:1 handle 10: \
      netem delay "${HALF_RTT}ms" "${HALF_JITTER}ms" distribution normal loss "${HALF_LOSS}%" 2>/dev/null; then
      # Fallback when normal.dist is absent on minimal images.
      on "$r" tc qdisc replace dev wan parent 1:1 handle 10: \
        netem delay "${HALF_RTT}ms" "${HALF_JITTER}ms" loss "${HALF_LOSS}%"
    fi
  done
}

"$PEER" cert 10.0.0.1 "$WORK"
cat > "$WORK/relay.toml" <<EOF
hostname = "10.0.0.1"
metrics = true
shutdown_drain_secs = 2
[bind]
http = "10.0.0.1:80"
https = "10.0.0.1:443"
quic = "10.0.0.1:7842"
metrics = "127.0.0.1:9090"
[tls]
mode = "files"
cert = "$WORK/cert.pem"
key = "$WORK/key.pem"
EOF
on nb-wan "$RELAY" --config "$WORK/relay.toml" 2> "$WORK/relay.log" &
sleep 1

URL=https://10.0.0.1
configure_nat 1 cone
configure_nat 2 no-udp

run_profile() {
  local label=$1
  echo ""
  echo "=== netbench profile: $label ==="
  on nb-a "$PEER" listen "$URL" "$WORK/cert.pem" > "$WORK/$label.id" 2> "$WORK/$label.listen.log" &
  local listener=$!
  for _ in $(seq 100); do [[ -s $WORK/$label.id ]] && break; sleep 0.2; done
  local id
  id=$(head -1 "$WORK/$label.id")
  if [[ -z $id ]]; then
    echo "[$label] FAIL: listener never came up"
    cat "$WORK/$label.listen.log"
    kill "$listener" 2>/dev/null || true
    return 1
  fi

  local out
  if out=$(on nb-b timeout 180 "$PEER" dial "$URL" "$id" "$WORK/cert.pem" 2> "$WORK/$label.dial.log"); then
    echo "[$label] peer: $(grep '^path:' <<< "$out"); $(grep '^echo:' <<< "$out")"
  else
    echo "[$label] peer: FAIL"
    tail -20 "$WORK/$label.dial.log"
  fi
  kill "$listener" 2>/dev/null || true
  wait "$listener" 2>/dev/null || true

  if [[ "$SKIP_SOAK" != "1" ]]; then
    echo "[$label] soak: ${PAIRS} pairs x ${MINUTES} min (SSL_CERT_FILE=$WORK/cert.pem)"
    if SSL_CERT_FILE="$WORK/cert.pem" on nb-a timeout $((MINUTES * 60 + 90)) \
      "$SOAK" "$URL" "$PAIRS" "$MINUTES" | tee "$WORK/$label.soak.log"; then
      local done_line
      done_line=$(grep -A1 '^done:' "$WORK/$label.soak.log" | tail -1 || true)
      echo "[$label] soak summary: $done_line"
    else
      echo "[$label] soak: exited non-zero (see $WORK/$label.soak.log)"
    fi
  fi
}

failed=0
if [[ "$BASELINE" == "1" ]]; then
  clear_shaping
  run_profile "baseline-relay" || failed=1
fi

apply_shaping
echo "shaping applied: RTT=${RTT_MS}ms (+/-${JITTER_MS}ms jitter, ${HALF_RTT}ms+/-${HALF_JITTER}ms/dir), loss=${LOSS_PCT}% (${HALF_LOSS}%/dir), rate=${RATE}, burst=${BURST}"
run_profile "weak-net-relay" || failed=1

echo ""
echo "=== relay metrics snapshot ==="
on nb-wan sh -c 'command -v curl >/dev/null && curl -fsS http://127.0.0.1:9090/metrics | grep -E "^(baocode_relay_|relayserver_(bytes_|conns_rx_ratelimited|accepts|disconnects))"' || true

if [[ $failed != 0 ]]; then
  echo "--- relay log"
  tail -40 "$WORK/relay.log"
  exit 1
fi
echo ""
echo "netbench complete"
