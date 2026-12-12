# shellcheck shell=bash
# World-writable paths, sensitive file permissions and unexpected SUID binaries.

_excluded() {
    local prefix
    for prefix in $EXCLUDE_PATHS; do [[ $1 == "$prefix" || $1 == "$prefix"/* ]] && return 0; done
    return 1
}

check_filesystem() {
    local entry path max actual dir
    for entry in "${SENSITIVE_FILES[@]}"; do
        IFS='|' read -r path max <<<"$entry"
        [[ -f $ROOT$path ]] || continue
        actual=$(stat -c %a "$ROOT$path")
        # Flag only bits beyond the maximum; fixing never adds permissions.
        ((8#$actual & ~8#$max)) && report HIGH FS-001 "$path has mode $actual (maximum $max)" \
            "Remove the excess permission bits" \
            safe_chmod "$(printf '%o' $((8#$actual & 8#$max)))" "$ROOT$path"
    done

    local -a targets=()
    for dir in $SCAN_PATHS; do [[ -d $ROOT$dir ]] && targets+=("$ROOT$dir"); done
    ((${#targets[@]})) || return 0

    # One traversal finds all three problem types.
    while IFS= read -r -d '' entry; do
        local type=${entry%% *}
        path=${entry#* }
        _excluded "${path#"$ROOT"}" && continue
        actual=$(stat -c %a "$path") || continue
        if [[ $type == f ]] && ((8#$actual & 8#002)); then
            report HIGH FS-002 "World-writable file: ${path#"$ROOT"} ($actual)" \
                "chmod o-w" safe_chmod o-w "$path"
        fi
        if [[ $type == d ]] && ((8#$actual & 8#002 && !(8#$actual & 8#1000))); then
            report MEDIUM FS-003 "World-writable directory without sticky bit: ${path#"$ROOT"}" \
                "chmod +t" safe_chmod +t "$path"
        fi
        if [[ $type == f ]] && ((8#$actual & 8#4000)) && [[ " $SUID_ALLOWLIST " != *" ${path##*/} "* ]]; then
            report MEDIUM FS-004 "Unexpected SUID binary: ${path#"$ROOT"}" \
                "Verify its package; remove with 'chmod u-s' if unneeded"
        fi
    done < <(find "${targets[@]}" -xdev \( -type f \( -perm -0002 -o -perm -4000 \) \
                 -o -type d -perm -0002 ! -perm -1000 \) -printf '%y %p\0' 2>/dev/null)
}
