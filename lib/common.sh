# shellcheck shell=bash
# Shared helpers: logging, findings, remediation, backup and rollback.

declare -A COUNT=([CRITICAL]=0 [HIGH]=0 [MEDIUM]=0 [LOW]=0)
FIXED=0 OPEN=0 RUN_ID="" LOG_FILE="" REPORT_FILE="" BACKUP_DIR="" MANIFEST=""

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
is_live() { [[ -z $ROOT ]]; }
have() { command -v "$1" >/dev/null 2>&1; }

log() {
    local level=$1; shift
    local line
    line="$(date '+%Y-%m-%dT%H:%M:%S%z') [$level] ${*//$'\n'/ }"
    printf '%s\n' "$line"
    if [[ -n $LOG_FILE ]]; then printf '%s\n' "$line" >>"$LOG_FILE"; fi
}

load_config() {
    local file=$1 perms
    [[ -r $file ]] || die "Cannot read config: $file"
    perms=$(stat -c %a "$file")
    if ((EUID == 0 && (8#$perms & 8#002))); then
        die "Refusing world-writable config: $file"
    fi
    # shellcheck source=/dev/null
    source "$file"
}

init_run() {
    umask 077
    RUN_ID="$(date +%Y%m%d-%H%M%S)-$$"
    mkdir -p "$OUT_DIR" || die "Cannot create $OUT_DIR"
    OUT_DIR=$(cd "$OUT_DIR" && pwd)
    LOG_FILE="$OUT_DIR/audit-$RUN_ID.log"
    REPORT_FILE="$OUT_DIR/report-$RUN_ID.csv"
    BACKUP_DIR="$OUT_DIR/backups/$RUN_ID"
    MANIFEST="$BACKUP_DIR/manifest"
    echo 'timestamp,severity,id,status,issue,remediation' >"$REPORT_FILE"
}

csv() { local v=${1//$'\n'/ }; printf '"%s"' "${v//\"/\"\"}"; }

# report SEVERITY ID ISSUE REMEDIATION [FIX_FUNCTION ARGS...]
# A fix function returns 0 (fixed), 2 (blocked by a safety guard) or other (failed).
report() {
    local severity=$1 id=$2 issue=$3 advice=$4 status=OPEN rc
    shift 4
    ((COUNT[$severity]++))
    log "$severity" "$id: $issue | Remediation: $advice"

    if [[ $MODE == remediate ]]; then
        if (($# == 0)) || [[ " $AUTO_FIX " != *" $id "* ]]; then
            status=MANUAL
        elif ((DRY_RUN)); then
            status=WOULD_FIX
        else
            "$@"; rc=$?
            case $rc in
                0) status=FIXED ;;
                2) status=BLOCKED ;;
                *) status=FAILED ;;
            esac
        fi
        log INFO "$id: $status"
    fi

    if [[ $status == FIXED ]]; then ((FIXED++)); else ((OPEN++)); fi
    printf '%s,%s,%s,%s,%s,%s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$severity" "$id" \
        "$status" "$(csv "$issue")" "$(csv "$advice")" >>"$REPORT_FILE"
}

summarize() {
    log INFO "Summary: critical=${COUNT[CRITICAL]} high=${COUNT[HIGH]} medium=${COUNT[MEDIUM]} low=${COUNT[LOW]} fixed=$FIXED open=$OPEN"
    log INFO "Log: $LOG_FILE"
    log INFO "Report: $REPORT_FILE"
    if [[ -s $MANIFEST ]]; then log INFO "Undo with: secaudit.sh -r $RUN_ID -o $OUT_DIR"; fi
    ((OPEN == 0))
}

# ---- Change tracking: every modification is recorded before it is made ----

record() { mkdir -p "$BACKUP_DIR" && printf '%s\t%s\t%s\n' "$1" "$2" "${3-}" >>"$MANIFEST"; }

backup_file() {
    local file=$1 copy="$BACKUP_DIR/files$1"
    [[ -e $copy ]] && return 0
    if [[ -e $file ]]; then
        mkdir -p "$(dirname "$copy")" && cp -a "$file" "$copy" && record file "$file"
    else
        mkdir -p "$(dirname "$file")" && record created "$file"
    fi
}

safe_chmod() { # MODE PATH
    record mode "$2" "$(stat -c %a "$2")" && chmod "$1" "$2"
}

# set_kv FILE KEY VALUE SEPARATOR: update an active setting or append it.
set_kv() {
    local file=$1 tmp
    backup_file "$file" || return 1
    [[ -e $file ]] || { : >"$file" && chmod 644 "$file"; }
    tmp=$(mktemp) || return 1
    awk -v k="$2" -v v="$3" -v s="$4" '
        { split($0, f, /[ \t=]+/); key = (f[1] == "") ? f[2] : f[1] }
        key == k { if (!done) print k s v; done = 1; next }
        { print }
        END { if (!done) print k s v }
    ' "$file" >"$tmp" && cat "$tmp" >"$file"   # cat keeps owner and mode
    local rc=$?
    rm -f "$tmp"
    return $rc
}

rollback() {
    local dir="$OUT_DIR/backups/$1" type path extra failed=0
    [[ -r $dir/manifest ]] || die "No rollback data for run '$1' in $OUT_DIR"
    while IFS=$'\t' read -r type path extra; do
        case $type in
            file)    cp -a "$dir/files$path" "$path" ;;
            created) rm -f -- "$path" ;;
            mode)    chmod "$extra" "$path" ;;
            sysctl)  sysctl -q -w "$path=$extra" ;;
        esac || { echo "Could not restore: $path" >&2; failed=1; }
    done < <(tac "$dir/manifest")
    if is_live && have systemctl; then
        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null
    fi
    ((failed)) && return 2
    echo "Rollback of run $1 complete"
}
