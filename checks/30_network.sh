# shellcheck shell=bash
# Listening ports and firewall state (report only: auto-closing can cut access).

check_network() {
    is_live || { log INFO "Alternate root: network checks skipped"; return 0; }
    have ss || { log WARN "'ss' not found (install iproute2); port scan skipped"; return 0; }

    local proto addr port severity
    while read -r proto addr; do
        port=${addr##*:}
        case $addr in 127.*|'[::1]'*) continue ;; esac
        [[ " $ALLOWED_PORTS " == *" $port "* ]] && continue
        severity=MEDIUM
        [[ " $RISKY_PORTS " == *" $port "* ]] && severity=HIGH
        report "$severity" NET-001 "Unapproved $proto port $port listening on ${addr%:*}" \
            "Identify it with 'ss -tulnp', then disable the service or add it to ALLOWED_PORTS"
    done < <(ss -H -tuln | awk '{print $1, $5}' | sort -u)

    if ((EUID != 0)); then
        log INFO "Firewall check needs root; skipped"
    elif ! { { have ufw && ufw status | grep -q '^Status: active'; } ||
             { have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; } ||
             { have nft && [[ -n $(nft list ruleset) ]]; } ||
             { have iptables && iptables -S | grep -Eq '^-A|^-P INPUT DROP'; }; }; then
        report HIGH NET-002 "No active firewall detected" \
            "Allow SSH first, then enable ufw or firewalld"
    fi
}
