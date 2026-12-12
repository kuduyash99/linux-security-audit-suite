# secaudit: Security Audit and Hardening Automation Suite

Bash tool that audits a Linux server, logs every issue, and optionally fixes a
configurable subset with full rollback.

## Requirements
Bash 4+, GNU coreutils, findutils, awk, grep. `ss` (iproute2) and `sysctl`
(procps) for the live network and kernel checks. Targets Ubuntu/Debian and
CentOS/RHEL-family systems.

## Usage
    chmod +x secaudit.sh tests/run_tests.sh
    sudo ./secaudit.sh                      # audit only
    sudo ./secaudit.sh -m remediate -n      # preview fixes
    sudo ./secaudit.sh -m remediate         # apply fixes
    sudo ./secaudit.sh -r RUN_ID            # undo a remediation run
    sudo ./secaudit.sh -p quick             # choose a profile
    sudo ./secaudit.sh -k ssh,accounts      # choose checks
    ./secaudit.sh -l                        # list checks and profiles
    tests/run_tests.sh                      # safe end-to-end test

Exit status: `0` clean, `1` issues remain, `2` usage or runtime error.

## Checks
| Check | IDs | What it looks for | Auto-fix |
|---|---|---|---|
| ssh | SSH-001..005 | Root login, passwords, empty passwords, X11, auth tries | Yes (SSH-002 opt-in) |
| password | PWD-001..004 | Password ageing and minimum length | Yes |
| network | NET-001..002 | Unapproved listening ports, no firewall | No |
| filesystem | FS-001..004 | Sensitive file modes, world-writable paths, SUID | Yes, except SUID |
| accounts | ACC-001..002 | Extra UID 0 accounts, empty passwords | Empty passwords only |
| kernel | KRN-001 | sysctl network and memory settings | Yes |

## Configuration
Edit `config/secaudit.conf` for thresholds, allowed ports, scan paths, SSH and
sysctl rules, and `AUTO_FIX` (the IDs remediation may change). A profile in
`profiles/` sets `CHECKS` and may override any setting.

## Output
Written to `/var/log/secaudit` (live, as root) or `./reports`, or `-o DIR`:
a timestamped `audit-*.log`, a `report-*.csv` and `backups/RUN_ID/`.

Statuses in remediate mode: `FIXED`, `WOULD_FIX`, `MANUAL`, `BLOCKED`, `FAILED`.

## Safety
- Audit is the default and dry run changes nothing on the system.
- Root login is not disabled unless another sudo/wheel user is listed, and
  passwords are not disabled unless a user SSH key exists (`-f` overrides).
- SSH changes are validated with `sshd -t` before reload.
- Keep a second session or console open when hardening a remote server.

## Adding a check
Create `checks/NN_name.sh` defining `check_name`, call `report` for each issue,
and add `name` to a profile.

## Limitations
- Not a substitute for CIS benchmarking tools or a manual review.
- Password ageing changes apply to new accounts; use `chage` for existing ones.
  `minlen` is enforced only if the PAM pwquality module is enabled.
- The admin guard does not verify that the other account can actually log in.
- SSH `Match` blocks are not audited.
- Rollback restores whole files, so later manual edits to them are overwritten.
- `-R` skips the network and kernel checks, and is meant for trusted test trees:
  symlinks inside it can point outside it.
- Filesystem scan stays on one filesystem per scan path.
