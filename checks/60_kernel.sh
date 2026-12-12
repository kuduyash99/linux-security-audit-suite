# shellcheck shell=bash
# Kernel network and memory protections (sysctl).

fix_sysctl() { # KEY VALUE OLD
    local file=/etc/sysctl.d/99-zz-secaudit.conf
    record sysctl "$1" "$3" || return 1
    sysctl -q -w "$1=$2" || return 1
    set_kv "$file" "$1" "$2" ' = ' && chmod 644 "$file"
}

check_kernel() {
    is_live || { log INFO "Alternate root: kernel checks skipped"; return 0; }
    local rule key want actual
    for rule in "${SYSCTL_RULES[@]}"; do
        IFS='=' read -r key want <<<"$rule"
        actual=$(sysctl -n "$key" 2>/dev/null) || continue
        [[ $actual == "$want" ]] || report MEDIUM KRN-001 "$key is $actual (policy: $want)" \
            "sysctl -w $key=$want and persist it" fix_sysctl "$key" "$want" "$actual"
    done
}
