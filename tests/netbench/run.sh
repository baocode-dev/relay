#!/usr/bin/env bash
# Weak-network benchmark harness (NetBench) for baocode-relay.
#
# Reuses the 5-namespace NAT topology from tests/nat/run.sh (nb-wan, nb-r1,
# nb-r2, nb-a, nb-b) and applies symmetric Linux tc (tbf + netem) shaping on
# ALL FOUR WAN egress queues:
#   - Client -> Relay: nb-r1/wan, nb-r2/wan
#   - Relay -> Client: nb-wan/w1, nb-wan/w2
#
# Delay, jitter, and loss are split evenly across the 4 hops of a full A<->B
# round trip through the relay (A->relay->B->relay->A):
#   - Client <-> Relay RTT (2 hops) = NETBENCH_RTT_MS / 2
#   - A <-> B via Relay RTT (4 hops) = NETBENCH_RTT_MS
#   - Per-hop loss = 1 - (1 - NETBENCH_LOSS_PCT/100)^(1/4) so 4-hop RT ≈ LOSS_PCT
#   - Each egress queue is rate-limited to NETBENCH_RATE (tbf), exercising the
#     relay's own Linux TCP transmit path (FQ/BBR/tcp_notsent_lowat) as well.
#
# Usage (Linux, root):
#   sudo tests/netbench/run.sh [target-dir]
#
# Environment overrides:
#   NETBENCH_RTT_MS=500       total A<->B round-trip delay across 4 hops (ms)
#   NETBENCH_JITTER_MS=80     total A<->B round-trip jitter across 4 hops (ms)
#   NETBENCH_LOSS_PCT=2       total A<->B round-trip loss % (0 <= loss < 100)
#   NETBENCH_RATE=1mbit       per-egress-interface TBF rate cap
#   NETBENCH_BURST=32kbit     per-egress-interface TBF burst
#   NETBENCH_PAIRS=2          soak concurrent pairs
#   NETBENCH_MINUTES=1        soak duration (minutes)
#   NETBENCH_BASELINE=0       set to 1 to also run an unimpaired baseline
#   NETBENCH_SKIP_SOAK=0      set to 1 to run only the peer throughput probe
set -euo pipefail

cd "$(dirname "$0")/../.."

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'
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

# Strict allowlist validation before any arithmetic, awk, or tc invocation.
die() { echo "netbench: invalid config: $*" >&2; exit 2; }
[[ $RTT_MS =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "NETBENCH_RTT_MS='$RTT_MS'"
[[ $JITTER_MS =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "NETBENCH_JITTER_MS='$JITTER_MS'"
[[ $LOSS_PCT =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "NETBENCH_LOSS_PCT='$LOSS_PCT'"
awk -v r="$RTT_MS" 'BEGIN { exit (r < 60000) ? 0 : 1 }' || die "NETBENCH_RTT_MS must be < 60000"
awk -v l="$LOSS_PCT" 'BEGIN { exit (l >= 0 && l < 100) ? 0 : 1 }' || die "NETBENCH_LOSS_PCT must satisfy 0 <= loss < 100"
[[ $RATE =~ ^[0-9]+(bit|kbit|mbit|gbit|bps|kbps|mbps|gbps)$ ]] || die "NETBENCH_RATE='$RATE'"
[[ $BURST =~ ^[0-9]+(bit|kbit|mbit|gbit|b|k|m|kib|mib)$ ]] || die "NETBENCH_BURST='$BURST'"
[[ $PAIRS =~ ^[1-9][0-9]*$ ]] || die "NETBENCH_PAIRS='$PAIRS'"
[[ $MINUTES =~ ^[1-9][0-9]*$ ]] || die "NETBENCH_MINUTES='$MINUTES'"
[[ $BASELINE =~ ^[01]$ ]] || die "NETBENCH_BASELINE='$BASELINE'"
[[ $SKIP_SOAK =~ ^[01]$ ]] || die "NETBENCH_SKIP_SOAK='$SKIP_SOAK'"

HOP_RTT=$(awk -v r="$RTT_MS" 'BEGIN { printf "%.2f", r / 4.0 }')
HALF_RTT=$(awk -v r="$RTT_MS" 'BEGIN { printf "%.1f", r / 2.0 }')
HOP_JITTER=$(awk -v j="$JITTER_MS" 'BEGIN { printf "%.2f", j / 4.0 }')
HOP_LOSS=$(awk -v l="$LOSS_PCT" 'BEGIN { printf "%.4f", (1.0 - (1.0 - l / 100.0) ^ 0.25) * 100.0 }')
SOAK_TIMEOUT=$((MINUTES * 60 + 90))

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
    ip netns pids "$ns" 2>/dev/null | xargs -r kill -TERM 2>/dev/null || true
  done
  # Allow a short grace period for draining relays before SIGKILL.
  local waited=0
  while (( waited < 30 )); do
    local alive=0
    for ns in "${NS[@]}"; do
      if [[ -n "$(ip netns pids "$ns" 2>/dev/null || true)" ]]; then
        alive=1
        break
      fi
    done
    (( alive == 0 )) && break
    sleep 0.1
    waited=$((waited + 1))
  done
  for ns in "${NS[@]}"; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill -KILL 2>/dev/null || true
    ip netns del "$ns" 2>/dev/null || true
  done
}
trap 'clean_ns; rm -rf "$WORK"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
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

shape_iface() {
  local ns=$1 dev=$2
  on "$ns" tc qdisc replace dev "$dev" root handle 1: tbf rate "$RATE" burst "$BURST" latency 400ms
  if ! on "$ns" tc qdisc replace dev "$dev" parent 1:1 handle 10: \
    netem delay "${HOP_RTT}ms" "${HOP_JITTER}ms" distribution normal loss "${HOP_LOSS}%" 2>/dev/null; then
    # Fallback when normal.dist is absent on minimal images.
    on "$ns" tc qdisc replace dev "$dev" parent 1:1 handle 10: \
      netem delay "${HOP_RTT}ms" "${HOP_JITTER}ms" loss "${HOP_LOSS}%"
  fi
}

clear_shaping() {
  for r in nb-r1 nb-r2; do
    on "$r" tc qdisc del dev wan root 2>/dev/null || true
  done
  for dev in w1 w2; do
    on nb-wan tc qdisc del dev "$dev" root 2>/dev/null || true
  done
}

apply_shaping() {
  # Uplink (client -> relay)
  shape_iface nb-r1 wan
  shape_iface nb-r2 wan
  # Downlink (relay -> client)
  shape_iface nb-wan w1
  shape_iface nb-wan w2
}

wait_for_relay() {
  for _ in $(seq 100); do
    if on nb-wan bash -c '
      if command -v curl >/dev/null 2>&1; then
        curl -fsS http://127.0.0.1:9090/metrics >/dev/null 2>&1
      else
        exec 3<>/dev/tcp/10.0.0.1/443
      fi
    ' 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "netbench: FAIL: relay did not become ready within 10 s" >&2
  tail -40 "$WORK/relay.log" >&2 || true
  return 1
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
wait_for_relay

URL=https://10.0.0.1
configure_nat 1 cone
configure_nat 2 no-udp

run_profile() {
  local label=$1
  local profile_failed=0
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
    wait "$listener" 2>/dev/null || true
    return 1
  fi

  local out
  if out=$(on nb-b timeout 180 "$PEER" dial "$URL" "$id" "$WORK/cert.pem" 2> "$WORK/$label.dial.log"); then
    echo "[$label] peer: $(grep '^path:' <<< "$out"); $(grep '^echo:' <<< "$out")"
  else
    echo "[$label] peer: FAIL"
    tail -20 "$WORK/$label.dial.log"
    profile_failed=1
  fi
  kill "$listener" 2>/dev/null || true
  wait "$listener" 2>/dev/null || true

  if [[ "$SKIP_SOAK" != "1" ]]; then
    echo "[$label] soak: ${PAIRS} pairs x ${MINUTES} min (CA=$WORK/cert.pem)"
    if on nb-a timeout "$SOAK_TIMEOUT" \
      "$SOAK" "$URL" "$PAIRS" "$MINUTES" "$WORK/cert.pem" | tee "$WORK/$label.soak.log"; then
      local done_line
      done_line=$(grep -A1 '^done:' "$WORK/$label.soak.log" | tail -1 || true)
      echo "[$label] soak summary: $done_line"
    else
      echo "[$label] soak: FAIL (see $WORK/$label.soak.log)"
      profile_failed=1
    fi
  fi
  return "$profile_failed"
}

failed=0
if [[ "$BASELINE" == "1" ]]; then
  clear_shaping
  run_profile "baseline-relay" || failed=1
fi

apply_shaping
echo "shaping applied (4-hop A<->B RTT=${RTT_MS}ms +/-${JITTER_MS}ms, loss=${LOSS_PCT}%; per-hop ${HOP_RTT}ms +/-${HOP_JITTER}ms, loss=${HOP_LOSS}%; client<->relay 2-hop RTT=${HALF_RTT}ms; egress rate=${RATE}, burst=${BURST})"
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
