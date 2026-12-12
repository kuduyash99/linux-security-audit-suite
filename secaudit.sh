#!/usr/bin/env bash
# shellcheck disable=SC2034  # variables set here are read by the sourced modules
# secaudit.sh - Linux security audit and hardening suite (orchestrator).
# -e is deliberately omitted: one failing check must not abort the whole audit.
set -uo pipefail
export LC_ALL=C

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

usage() {
    cat <<USAGE
Usage: ${0##*/} [options]
  -m MODE     audit (default) | remediate
  -p PROFILE  scan profile from profiles/ (default: full)
  -k LIST     comma-separated checks, overrides the profile
  -c FILE     configuration file (default: config/secaudit.conf)
  -o DIR      output directory for logs, reports and backups
  -R DIR      audit an alternate root filesystem (testing / mounted images)
  -n          dry run: show what remediate would change
  -f          force fixes that the lock-out guards would block
  -r RUN_ID   roll back the changes made by a remediation run
  -l          list checks and profiles
  -h          show this help
Exit status: 0 = clean, 1 = issues remain, 2 = usage or runtime error
USAGE
}

MODE=audit PROFILE=full CHECK_LIST="" CONFIG="$SCRIPT_DIR/config/secaudit.conf"
OUT_DIR="" ROOT="" DRY_RUN=0 FORCE=0 ROLLBACK_ID="" LIST=0

while getopts ':m:p:k:c:o:R:r:nflh' opt; do
    case $opt in
        m) MODE=$OPTARG ;;
        p) PROFILE=$OPTARG ;;
        k) CHECK_LIST=${OPTARG//,/ } ;;
        c) CONFIG=$OPTARG ;;
        o) OUT_DIR=$OPTARG ;;
        R) ROOT=${OPTARG%/} ; [[ -d $OPTARG ]] || die "No such root directory: $OPTARG" ;;
        r) ROLLBACK_ID=$OPTARG ;;
        n) DRY_RUN=1 ;;
        f) FORCE=1 ;;
        l) LIST=1 ;;
        h) usage; exit 0 ;;
        :) die "Option -$OPTARG requires an argument" ;;
        *) die "Unknown option -$OPTARG (see -h)" ;;
    esac
done

for module in "$SCRIPT_DIR"/checks/*.sh; do
    # shellcheck source=/dev/null
    source "$module"
done

if ((LIST)); then
    echo "Checks:";   declare -F | awk '$3 ~ /^check_/ {sub("check_", "  ", $3); print $3}'
    echo "Profiles:"; for f in "$SCRIPT_DIR"/profiles/*.conf; do f=${f##*/}; echo "  ${f%.conf}"; done
    exit 0
fi

[[ $MODE == audit || $MODE == remediate ]] || die "Mode must be 'audit' or 'remediate'"
[[ -z $OUT_DIR ]] && { ((EUID == 0)) && [[ -z $ROOT ]] && OUT_DIR=/var/log/secaudit || OUT_DIR=$PWD/reports; }

if [[ -n $ROLLBACK_ID ]]; then
    rollback "$ROLLBACK_ID"
    exit
fi

# The config is executed as shell code, so refuse files that others can edit.
load_config "$CONFIG"
load_config "$SCRIPT_DIR/profiles/$PROFILE.conf"
[[ -n $CHECK_LIST ]] && CHECKS=$CHECK_LIST

for name in $CHECKS; do
    declare -F "check_$name" >/dev/null || die "Unknown check: $name (see -l)"
done

if [[ $MODE == remediate && $DRY_RUN -eq 0 && -z $ROOT && $EUID -ne 0 ]]; then
    die "Remediation of a live system requires root (try sudo)"
fi

init_run
[[ -z $ROOT && $EUID -ne 0 ]] && log WARN "Not running as root; some checks will be incomplete"
log INFO "Run $RUN_ID | mode=$MODE dry_run=$DRY_RUN profile=$PROFILE root=${ROOT:-/}"

for name in $CHECKS; do
    log INFO "--- Check: $name ---"
    "check_$name" || log ERROR "Check '$name' did not complete"
done

summarize
