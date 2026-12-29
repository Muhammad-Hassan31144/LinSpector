#!/usr/bin/env bash
# Exercise the real report code with synthetic inputs only.
set -eu
export LC_ALL=C
script="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)/Linspector.sh"
bash -n "$script"
# shellcheck source=../Linspector.sh
source "$script"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
require_line() {
    grep -Fxq -- "$2" <<< "$1" || fail "Missing line: $2"
}

QUIET_MODE=1
INSPECT_VERSIONS=1
pause() { :; }
hostname() { echo sample-host; }
date() { echo 2025-12-30; }
ssh() { echo 'OpenSSH_9.6p1, example' >&2; }
sshd() { echo 'OpenSSH_9.7p12, example' >&2; }
systemctl() { echo 'systemd 255 (255.4)'; }
collect_all_versions() {
    store_version Python3 3.12.3 'python3 --version'
    store_version Bash 5.2.21 'bash --version'
    store_version Missing '' 'unavailable'
    get_ssh_version >/dev/null
    get_systemd_version >/dev/null
}

inventory=$(version_inventory_report)
expected=$(printf '%-20s | %-15s | %s\n' \
    Bash 5.2.21 'bash --version' \
    'OpenSSH Client' 9.6p1 'ssh -V' \
    'OpenSSH Server' 9.7p12 'sshd -V' \
    Python3 3.12.3 'python3 --version' \
    systemd 255 'systemctl --version')
[[ $inventory == *"$expected"* && $inventory != *'Missing'* ]] || fail 'Inventory rows'
require_line "$inventory" 'Total components found: 5'
grep -E '^(COMPONENT|Bash|OpenSSH|Python3|systemd|Total components)' <<< "$inventory"

# Check details, ordering and counts independently of any host checks.
review_permissions() { :; }
review_writable_files() { :; }
review_services() { :; }
review_schedules() { :; }
empty=$(review_summary)
require_line "$empty" 'Total findings: 0'
for severity in CRITICAL HIGH MEDIUM; do
    require_line "$empty" "### $severity (0) ###"
done
review_schedules() { record_finding HIGH 'Sample B'; }
one=$(review_summary)
require_line "$one" '### HIGH (1) ###'
require_line "$one" '[HIGH] Sample B'
require_line "$one" 'Total findings: 1'
review_permissions() {
    record_finding MEDIUM 'Sample C'
    record_finding CRITICAL 'Sample A' $'Supporting detail A\nSecond line [HIGH]'
}
review_services() { record_finding HIGH 'Sample D'; }
summary=$(review_summary)
for line in '### CRITICAL (1) ###' '### HIGH (2) ###' '### MEDIUM (1) ###' \
            '    Supporting detail A' '    Second line [HIGH]' 'Total findings: 4'; do
    require_line "$summary" "$line"
done
titles=$(grep '^\[' <<< "$summary")
[[ $titles == $'[CRITICAL] Sample A\n[HIGH] Sample B\n[HIGH] Sample D\n[MEDIUM] Sample C' ]] || fail 'Row order or duplicate'
[[ $(review_summary) == "$summary" ]] || fail 'Counts leaked across runs'
printf '%s\n' "$summary"

# Exercise report publication with no collectors, even under a permissive umask.
# Keep the production call order, replacing only the host-facing sections.
debug_info() { :; }
system_info() { :; }
user_info() { :; }
environmental_info() { :; }
job_info() { :; }
networking_info() { :; }
services_info() { :; }
software_configs() { :; }
interesting_files() { :; }
docker_checks() { :; }
umask 000
report="$work/private report"
write_report "$report" > "$work/terminal"
quiet_report=$(<"$report")
[[ ! -s $work/terminal && $quiet_report == *"$inventory"*"$summary"*'=== SCAN COMPLETE ==='* ]] || fail 'Quiet output'
[[ $(stat -c %a "$report") == 600 ]] || fail 'Report permissions'
QUIET_MODE=0
write_report "$work/normal" > "$work/terminal"
cmp "$work/normal" "$work/terminal" || fail 'Terminal output did not match report'
[[ $(<"$work/normal") == *"$summary"* ]] || fail 'Normal summary differed from quiet summary'
[[ $(stat -c %a "$work/normal") == 600 ]] || fail 'Normal report permissions'
ln -s "$work/missing" "$work/link"
call_each() { echo changed; }
for dest in "$report" "$work/link" "$work/missing-dir/file"; do
    if write_report "$dest" >/dev/null 2>&1; then fail "Unexpected write to $dest"; fi
done
[[ $(<"$report") == "$quiet_report" && ! -e $work/missing ]] || fail 'Unsafe overwrite'
call_each() { echo partial; return 1; }
if write_report "$work/partial" >/dev/null 2>&1; then fail 'Failed writer accepted'; fi
[[ ! -e $work/partial ]] || fail 'Partial report was published'
call_each() { echo concurrent > "$work/race"; echo 'late report'; }
if write_report "$work/race" >/dev/null 2>&1; then fail 'Race overwrote destination'; fi
[[ $(<"$work/race") == concurrent ]] || fail 'Concurrent report changed'
if compgen -G "$work/*.tmp.*" >/dev/null; then fail 'Temporary report left behind'; fi
printf '\nPASS: inventory, summary, private reports and collision handling\n'
