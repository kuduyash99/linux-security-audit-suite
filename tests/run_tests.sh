#!/usr/bin/env bash
# End-to-end test against a throwaway fake root. Never touches the real system.
set -uo pipefail
HERE="$(cd -- "$(dirname -- "$0")/.." && pwd)"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
R="$TMP/root" OUT="$TMP/out" PASS=0 FAIL=0

mkdir -p "$R"/etc/{ssh,security} "$R"/opt/{app,drop}
printf 'PermitRootLogin yes\nX11Forwarding yes\nMaxAuthTries 10\n' >"$R/etc/ssh/sshd_config"
printf 'PASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_WARN_AGE\t7\n' >"$R/etc/login.defs"
printf 'root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash\nyash:x:1000:1000::/home/yash:/bin/bash\n' >"$R/etc/passwd"
printf 'root:!:1::::::\nguest::1::::::\n' >"$R/etc/shadow"
printf 'sudo:x:27:yash\n' >"$R/etc/group"
echo data >"$R/opt/app/open file.txt"
chmod 644 "$R"/etc/{passwd,group,login.defs,ssh/sshd_config}
chmod 666 "$R/etc/shadow" "$R/opt/app/open file.txt"
chmod 777 "$R/opt/drop"

snapshot() { (cd "$R" && find . -printf '%m %p\n' | sort && find . -type f -exec sha256sum {} + | sort); }
run() { "$HERE/secaudit.sh" -R "$R" -o "$OUT" "$@" >"$TMP/last.log" 2>&1; }
expect() { # DESCRIPTION COMMAND...
    local name=$1; shift
    if "$@"; then echo "PASS  $name"; ((PASS++)); else echo "FAIL  $name"; ((FAIL++)); fi
}
status_is() { run "${@:2}"; [[ $? -eq $1 ]]; }

before=$(snapshot)
expect "audit finds issues (exit 1)"  status_is 1
expect "dry run exits 1"              status_is 1 -m remediate -n
expect "dry run changes nothing"      test "$before" = "$(snapshot)"
run -m remediate
id=$(sed -n 's/.*secaudit.sh -r \([^ ]*\).*/\1/p' "$TMP/last.log")
expect "root login disabled"          grep -q '^PermitRootLogin no' "$R/etc/ssh/sshd_config"
expect "world-writable bit removed"   test "$(stat -c %a "$R/opt/app/open file.txt")" = 664
expect "sticky bit added"             test "$(stat -c %a "$R/opt/drop")" = 1777
expect "empty password locked"        grep -q '^guest:!:' "$R/etc/shadow"
run
expect "fixed issues do not recur"    test "$(grep -cE 'SSH-00[1345]|PWD-|FS-00[123]|ACC-002' "$TMP/last.log")" = 0
expect "rollback succeeds"            status_is 0 -r "$id"
expect "rollback restores everything" test "$before" = "$(snapshot)"
expect "bad option exits 2"           status_is 2 -z

echo "Passed: $PASS  Failed: $FAIL"
((FAIL == 0))
