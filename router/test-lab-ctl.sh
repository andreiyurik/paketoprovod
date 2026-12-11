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
    "list table") [ -f "$NFT_STATE" ] && exit 0 || exit 1 ;;
    "add table") : > "$NFT_STATE" ;;
    "delete table") rm -f "$NFT_STATE" ;;
esac
exit 0'
fake tc 'echo "tc $*" >> "$CALLS"
if [ "$1 $2" = "qdisc show" ] && [ -f "$TC_STATE" ]; then cat "$TC_STATE"; fi
if [ "$1 $2" = "qdisc add" ]; then echo "qdisc netem 8001: root refid 1: limit 1000 delay 100ms  10ms loss 5%" > "$TC_STATE"; fi
if [ "$1 $2" = "qdisc del" ]; then rm -f "$TC_STATE"; fi
exit 0'
fake uci 'echo "uci $*" >> "$CALLS"; case "$*" in *" get "*) exit 1 ;; esac; exit 0'
fake tcpdump 'echo "tcpdump $*" >> "$CALLS"; exec sleep 300'
fake logread 'exit 0'
fake nc 'echo "nc $*" >> "$CALLS"; [ -f "$NC_OPEN" ]'

export CALLS="$calls" NFT_STATE="$work/nft.state" TC_STATE="$work/tc.state" NC_OPEN="$work/nc.open"
export LAB_ROOT="$root" LAB_PROXY_WAIT_SECONDS=2
export PATH="$bin:$PATH"

port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
export LAB_PROXY_PORT="$port"

lab() { sh "$here/lab-ctl" "$@"; }
nft_adds() { grep -c '^nft add rule' "$calls"; }
kv() { sh "$here/lab-ctl" status --kv; }
kv_has() { kv | grep -qx "$1"; }

printf '#!/bin/sh\nexec python3 -c '"'"'import socket,time\ns=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\ns.bind(("0.0.0.0",%s)); s.listen(5); time.sleep(300)'"'"'\n' "$port" > "$work/good"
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
rm -f "$root/proxy_host"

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
