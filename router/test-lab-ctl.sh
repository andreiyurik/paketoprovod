#!/bin/sh
set -u

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
bin="$work/bin"
root="$work/lab"
calls="$work/calls.log"
mkdir -p "$bin" "$root/bin" "$root/run"
: > "$calls"
failures=0

cleanup() {
    for pid_file in "$root"/run/*.pid; do
        [ -f "$pid_file" ] && kill "$(cat "$pid_file")" 2>/dev/null
    done
    rm -rf "$work"
}
trap cleanup EXIT

pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; failures=$((failures + 1)); }

check() {
    name="$1"
    shift
    if "$@"; then pass "$name"; else fail "$name"; fi
}

fake() {
    printf '#!/bin/sh\n%s\n' "$2" > "$bin/$1"
    chmod +x "$bin/$1"
}

fake nft 'echo "nft $*" >> "$CALLS"
case "$1 $2" in
    "list table") [ -f "$NFT_STATE" ] && { cat "$NFT_STATE"; exit 0; } || exit 1 ;;
    "delete table") rm -f "$NFT_STATE"; exit 0 ;;
esac
if [ "$1" = add ]; then
    count="$(cat "$NFT_COUNT" 2>/dev/null || echo 0)"
    count=$((count + 1))
    echo "$count" > "$NFT_COUNT"
    if [ "${NFT_FAIL_AT:-0}" -eq "$count" ]; then echo "Error: injected nft failure" >&2; exit 1; fi
fi
case "$1 $2" in
    "add table") : > "$NFT_STATE" ;;
    "add rule") echo "$*" >> "$NFT_STATE" ;;
esac
exit 0'
fake tc 'echo "tc $*" >> "$CALLS"
if [ "$1 $2" = "qdisc show" ] && [ -f "$TC_STATE" ]; then cat "$TC_STATE"; fi
if [ "$1 $2" = "qdisc add" ]; then echo "qdisc netem 8001: root refid 1: limit 1000 delay 100ms  10ms loss 5%" > "$TC_STATE"; fi
if [ "$1 $2" = "qdisc del" ]; then rm -f "$TC_STATE"; fi
exit 0'
fake uci 'echo "uci $*" >> "$CALLS"; case "$*" in *" get "*) exit 1 ;; esac; exit 0'
fake tcpdump 'echo "tcpdump $*" >> "$CALLS"; sleep 300 & trap "kill $!; exit 0" TERM; wait'
fake logread 'exit 0'
fake nc 'echo "nc $*" >> "$CALLS"
if [ "$#" -ne 2 ]; then echo "BusyBox v1.37.0 multi-call binary. Usage: nc [IPADDR PORT]" >&2; exit 1; fi
case "$1" in -*) echo "Usage: nc [IPADDR PORT]" >&2; exit 1 ;; esac
if [ -f "$NC_HANG" ]; then echo "$$" > "$NC_HANG"; exec sleep 300; fi
[ -f "$NC_OPEN" ]'

real_nc="$(command -v nc || true)"
export CALLS="$calls" NFT_COUNT="$work/nft.count" NFT_STATE="$work/nft.state" TC_STATE="$work/tc.state" NC_OPEN="$work/nc.open" NC_HANG="$work/nc.hang"
export LAB_ROOT="$root" LAB_PROXY_WAIT_SECONDS=2
export PATH="$bin:$PATH"

port=$((20000 + $$ % 30000))
export LAB_PROXY_PORT="$port"

lab() { sh "$here/lab-ctl" "$@"; }
nft_adds() { grep -c '^nft add rule' "$calls"; }
kv() { sh "$here/lab-ctl" status --kv; }
kv_has() { kv | grep -qx "$1"; }

cat > "$work/good" <<GOOD
#!/bin/sh
$real_nc -l -p $port >/dev/null 2>&1 &
trap 'kill \$!; exit 0' TERM
wait
GOOD
chmod +x "$work/good"
printf '#!/bin/sh\nexit 0\n' > "$root/bin/PolarProxy"
chmod +x "$root/bin/PolarProxy"

: > "$calls"
lab mitm 2> "$work/err1" > /dev/null
code=$?
check "mitm with a dead local proxy exits non-zero" [ "$code" -ne 0 ]
check "mitm with a dead local proxy installs no nft rules" [ "$(nft_adds)" -eq 0 ]
check "mitm with a dead local proxy leaves no pid file" [ ! -f "$root/run/polarproxy.pid" ]
check "mitm failure gives a one-line reason" [ "$(wc -l < "$work/err1")" -eq 1 ]
check "state after failed mitm is passive" kv_has mode=passive

rm -f "$root/bin/PolarProxy"
lab mitm 2> "$work/err2" > /dev/null
check "mitm without PolarProxy binary is refused" [ $? -ne 0 ]
check "missing binary reason is reported" grep -q 'not found' "$work/err2"

if [ -n "$real_nc" ]; then
    cp "$work/good" "$root/bin/PolarProxy"
    : > "$calls"
    lab mitm > /dev/null 2>&1
    check "mitm with a listening local proxy succeeds" [ $? -eq 0 ]
    check "mitm with a listening local proxy installs nft rules" [ "$(nft_adds)" -ge 2 ]
    check "state reports mitm" kv_has mode=mitm
    check "state reports a healthy proxy" kv_has proxy=ok
    kill "$(cat "$root/run/polarproxy.pid")"
    sleep 1
    check "state reports a dead proxy as down" kv_has proxy=down
    lab stop > /dev/null 2>&1
else
    echo "SKIP local listening proxy cases: no nc available for a listener"
fi

sleep 300 &
stranger=$!
echo "$stranger" > "$root/run/tcpdump.pid"
echo "$stranger" > "$root/run/polarproxy.pid"
lab stop > /dev/null 2>&1
check "stale pid file pointing at an unrelated process does not kill it" kill -0 "$stranger"
check "stale pid file is removed" [ ! -f "$root/run/tcpdump.pid" ]
kill "$stranger" 2>/dev/null

printf '203.0.113.9\n' > "$root/proxy_host"
rm -f "$NC_OPEN"
: > "$calls"
lab mitm 2> "$work/err3" > /dev/null
check "mitm with an unreachable remote proxy exits non-zero" [ $? -ne 0 ]
check "mitm with an unreachable remote proxy installs no rules" [ "$(nft_adds)" -eq 0 ]
check "unreachable remote reason mentions the proxy" grep -q '203.0.113.9' "$work/err3"
check "unreachable remote leaves no uci firewall change" sh -c "! grep -q 'uci set' '$calls'"

: > "$NC_OPEN"
: > "$calls"
lab mitm > /dev/null 2>&1
check "mitm with a reachable remote proxy succeeds" [ $? -eq 0 ]
check "remote mitm installs a dnat rule" grep -q 'dnat ip to 203.0.113.9' "$calls"
check "remote proxy reported healthy" kv_has proxy=ok
rm -f "$NC_OPEN"
check "remote proxy going away is reported down" kv_has proxy=down
lab stop > /dev/null 2>&1

hang_case() {
    : > "$NC_HANG"
    started="$(date +%s)"
    lab mitm > /dev/null 2> "$work/err5"
    code=$?
    elapsed=$(( $(date +%s) - started ))
    hung_pid="$(cat "$NC_HANG")"
    rm -f "$NC_HANG"
    check "$1: hanging nc makes mitm fail" [ "$code" -ne 0 ]
    check "$1: hanging nc is bounded to a few seconds" [ "$elapsed" -le 8 ]
    check "$1: hanging nc leaves no stray process" sh -c "! kill -0 '$hung_pid' 2>/dev/null"
    check "$1: hanging nc installs no rules" [ ! -f "$NFT_STATE" ]
}
hang_case "native timeout"
printf '#!/bin/sh\nexit 125\n' > "$bin/timeout"
chmod +x "$bin/timeout"
hang_case "fallback timeout"
rm -f "$bin/timeout"

for fail_at in 1 3 5; do
    : > "$NC_OPEN"
    rm -f "$NFT_COUNT"
    : > "$calls"
    env NFT_FAIL_AT="$fail_at" sh "$here/lab-ctl" mitm > /dev/null 2> "$work/err4"
    check "nft failing at call $fail_at makes mitm exit non-zero" [ $? -ne 0 ]
    check "nft failing at call $fail_at leaves no table" [ ! -f "$NFT_STATE" ]
    check "nft failing at call $fail_at leaves state passive" kv_has mode=passive
    check "nft failing at call $fail_at starts no capture" sh -c "! grep -q '^tcpdump' '$calls'"
    check "nft failing at call $fail_at gives a reason" [ -s "$work/err4" ]
done
rm -f "$NFT_COUNT"

printf '127.0.0.1\n' > "$root/proxy_host"
: > "$NC_OPEN"
lab mitm > /dev/null 2>&1
check "loopback proxy_host is refused" [ $? -ne 0 ]
printf '203.0.113.9\n' > "$root/proxy_host"
lab mitm > /dev/null 2>&1
printf 'not-an-ip\n' > "$root/proxy_host"
check "invalid proxy_host reports the proxy as down" kv_has proxy=down
printf '203.0.113.9\n' > "$root/proxy_host"
lab stop > /dev/null 2>&1
rm -f "$root/proxy_host"

for sample in "delay 1s 10ms loss 5%:1000:10:5" "delay 1.5s 200us loss 5.5%:1500:0:6" "delay 250us loss 0.4%:0:0:0" "delay 100ms  10ms:100:10:0"; do
    line="${sample%%:*}"
    rest="${sample#*:}"
    echo "qdisc netem 8001: root refid 1: limit 1000 $line" > "$TC_STATE"
    check "netem line '$line' parses to $rest" sh -c "[ \"\$(sh '$here/lab-ctl' status --kv | sed -n 's/^delay=//p;s/^jitter=//p;s/^loss=//p' | tr '\\n' ':')\" = '$rest:' ]"
done
echo "qdisc netem 8001: root refid 1: limit 1000 duplicate 5%" > "$TC_STATE"
check "unrecognised netem line is reported as unparsed" kv_has netem=unparsed
rm -f "$TC_STATE"

lab chaos 100 10 5 > /dev/null 2>&1
check "state reports netem delay" kv_has delay=100
check "state reports netem jitter" kv_has jitter=10
check "state reports netem loss" kv_has loss=5

lab stop > /dev/null 2>&1
check "stop removes the nft table" [ ! -f "$NFT_STATE" ]
check "stop removes netem" [ ! -f "$TC_STATE" ]
check "stop removes pid files" [ -z "$(ls "$root"/run/*.pid 2>/dev/null)" ]
check "state after stop is passive" kv_has mode=passive
check "state after stop has no netem" kv_has netem=none
lab stop > /dev/null 2>&1
check "stop is idempotent" [ $? -eq 0 ]

if [ "$failures" -ne 0 ]; then
    echo "$failures failed"
    exit 1
fi
echo "all passed"
