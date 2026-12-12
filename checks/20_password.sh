# shellcheck shell=bash
# Password ageing and complexity policy.

_read_kv() { # FILE KEY
    awk -v k="$2" '{ sub(/^[ \t]+/, ""); split($0, f, /[ \t=]+/) } f[1] == k { v = f[2] } END { print v }' \
        "$1" 2>/dev/null
}

# _policy FILE KEY min|max LIMIT SEVERITY ID SEPARATOR
_policy() {
    local file=$1 key=$2 type=$3 limit=$4 actual
    actual=$(_read_kv "$file" "$key")
    if [[ $actual =~ ^[0-9]+$ ]]; then
        [[ $type == min ]] && ((10#$actual >= limit)) && return 0
        [[ $type == max ]] && ((10#$actual <= limit)) && return 0
    fi
    report "$5" "$6" "$key is '${actual:-unset}' (policy: $type $limit)" \
        "Set $key to $limit in ${file#"$ROOT"}" set_kv "$file" "$key" "$limit" "$7"
}

check_password() {
    local defs="$ROOT/etc/login.defs" quality="$ROOT/etc/security/pwquality.conf"
    if [[ -f $defs ]]; then
        _policy "$defs" PASS_MAX_DAYS max "$PASS_MAX_DAYS" MEDIUM PWD-001 ' '
        _policy "$defs" PASS_MIN_DAYS min "$PASS_MIN_DAYS" LOW    PWD-002 ' '
        _policy "$defs" PASS_WARN_AGE min "$PASS_WARN_AGE" LOW    PWD-003 ' '
    fi
    _policy "$quality" minlen min "$PASS_MIN_LEN" MEDIUM PWD-004 ' = '
}
