# shellcheck shell=bash
# Privileged and passwordless accounts.

lock_account() { # USER: replace the empty hash with '!'
    local file="$ROOT/etc/shadow" tmp
    backup_file "$file" || return 1
    tmp=$(mktemp) || return 1
    awk -F: -v OFS=: -v u="$1" '$1 == u && $2 == "" { $2 = "!" } { print }' "$file" >"$tmp" &&
        cat "$tmp" >"$file"
    local rc=$?
    rm -f "$tmp"
    return $rc
}

check_accounts() {
    local user
    while IFS= read -r user; do
        report CRITICAL ACC-001 "Extra UID 0 account: $user" \
            "Investigate, then remove it or assign a unique UID"
    done < <(awk -F: '$3 == 0 && $1 != "root" {print $1}' "$ROOT/etc/passwd")

    if [[ ! -r $ROOT/etc/shadow ]]; then
        log WARN "Cannot read /etc/shadow; empty-password check skipped"
        return 0
    fi
    while IFS= read -r user; do
        report CRITICAL ACC-002 "Account '$user' has an empty password" \
            "Lock the account (passwd -l $user)" lock_account "$user"
    done < <(awk -F: '$2 == "" {print $1}' "$ROOT/etc/shadow")
}
