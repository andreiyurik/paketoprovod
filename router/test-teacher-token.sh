#!/bin/sh
set -u

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0

check() {
    name="$1"
    shift
    if "$@"; then echo "ok   $name"; else echo "FAIL $name"; failures=$((failures + 1)); fi
}

sed -n '/^ensure_teacher_token() {/,/^}/p' "$here/setup-lab-network.sh" > "$work/fn.sh"
LAB_TOKEN_FILE="$work/lab/api_token"
export LAB_TOKEN_FILE

run() { sh -c ". '$work/fn.sh'; ensure_teacher_token"; }

run > "$work/out1" 2>&1
check "token file exists" [ -s "$LAB_TOKEN_FILE" ]
check "token file mode is 600" [ "$(stat -c %a "$LAB_TOKEN_FILE" 2>/dev/null || stat -f %Lp "$LAB_TOKEN_FILE")" = "600" ]
secret="$(head -n 1 "$LAB_TOKEN_FILE")"
check "token has 16 characters" [ "${#secret}" -eq 16 ]
check "token uses only the unambiguous alphabet" sh -c "printf %s '$secret' | grep -Eqv '[^abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789]'"
check "output names the file" grep -q "cat $LAB_TOKEN_FILE" "$work/out1"
check "output does not print the secret" sh -c "! grep -q '$secret' '$work/out1'"

run > "$work/out2" 2>&1
check "second run keeps the token" [ "$(head -n 1 "$LAB_TOKEN_FILE")" = "$secret" ]
check "second run does not print the secret" sh -c "! grep -q '$secret' '$work/out2'"

if [ "$failures" -ne 0 ]; then
    echo "$failures failed"
    exit 1
fi
echo "all passed"
