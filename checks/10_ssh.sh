# shellcheck shell=bash
# SSH daemon hardening.

# First value wins in sshd_config; follow Include files and stop at Match blocks.
_ssh_scan() { # FILE lowercase_key
    local k v rest inc
    [[ -r $1 ]] || return 1
    while IFS=$' \t=' read -r k v rest || [[ -n $k ]]; do
        case ${k,,} in
            match) break ;;
            include)
                [[ $v == /* ]] || v="/etc/ssh/$v"
                for inc in "$ROOT"$v; do _ssh_scan "$inc" "$2" && return 0; done ;;
            "$2") echo "${v//\"/}"; return 0 ;;
        esac
    done <"$1"
    return 1
}

ssh_get() { # KEY DEFAULT
    local value=""
    if is_live && ((EUID == 0)) && have sshd; then
        value=$(sshd -T 2>/dev/null | awk -v k="${1,,}" '$1 == k {print $2; exit}')
    fi
    [[ -n $value ]] || value=$(_ssh_scan "$ROOT/etc/ssh/sshd_config" "${1,,}") || value=$2
    [[ $value == without-password ]] && value=prohibit-password
    echo "$value"
}

# Lock-out guards: never close a door unless another one is known to be open.
_has_other_admin() {
    awk -F: '$1 ~ /^(sudo|wheel|admin)$/ && $4 != "" && $4 != "root" {found=1} END {exit !found}' \
        "$ROOT/etc/group" 2>/dev/null
}
_has_ssh_key() {
    local f
    for f in "$ROOT"/home/*/.ssh/authorized_keys; do [[ -s $f ]] && return 0; done
    return 1
}

fix_ssh() { # KEY VALUE
    local file="$ROOT/etc/ssh/sshd_config" tmp old
    if ((!FORCE)); then
        case "$1=$2" in
            PermitRootLogin=no) _has_other_admin || {
                log WARN "No non-root sudo user; refusing to disable root login (-f overrides)"; return 2; } ;;
            PasswordAuthentication=no) _has_ssh_key || {
                log WARN "No user SSH key found; refusing to disable passwords (-f overrides)"; return 2; } ;;
        esac
    fi
    backup_file "$file" || return 1
    tmp=$(mktemp) && old=$(mktemp) || return 1
    cp "$file" "$old"
    # Put the setting on line 1 so it beats later lines and Include files.
    { echo "$1 $2 # secaudit"; grep -Eiv "^$1[ =].*# secaudit$" "$old"; } >"$tmp"
    cat "$tmp" >"$file"
    rm -f "$tmp"
    if is_live && have sshd && ! sshd -t; then
        cat "$old" >"$file"; rm -f "$old"
        log ERROR "sshd rejected the new config; change reverted"
        return 1
    fi
    rm -f "$old"
    if is_live && have systemctl; then
        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null ||
            log WARN "Reload sshd manually to apply the change"
    fi
}

check_ssh() {
    [[ -f $ROOT/etc/ssh/sshd_config ]] || { log INFO "SSH server not installed; skipped"; return 0; }
    local rule key want severity id default actual bad
    for rule in "${SSH_RULES[@]}"; do
        IFS='|' read -r key want severity id default <<<"$rule"
        actual=$(ssh_get "$key" "$default")
        if [[ $key == MaxAuthTries ]]; then
            ((actual > want)) && bad=1 || bad=0
        else
            [[ ${actual,,} != "${want,,}" ]] && bad=1 || bad=0
        fi
        ((bad)) && report "$severity" "$id" "sshd $key is '$actual' (policy: $want)" \
            "Set '$key $want' in sshd_config and reload sshd" fix_ssh "$key" "$want"
    done
    return 0
}
