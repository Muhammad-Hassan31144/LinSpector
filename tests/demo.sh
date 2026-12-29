#!/usr/bin/env bash
# Reproduce the v1.7.0 report with fictional inputs. Never source the whole script.
set -eu
export LC_ALL=C
shopt -u lastpipe
script="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)/Linspector.sh"
bash -n "$script"

# Load only the two renderers and three inventory helpers. All data
# providers below are fixtures, including the clock and machine name.
definitions=$(sed -nE '/^(store_version|get_ssh_version|get_systemd_version|version_inventory_report|privilege_escalation_summary)\(\) \{$/,/^\}$/p' "$script")
if [[ $(grep -c '^}' <<< "$definitions") != 5 ]] || grep -q '^while getopts' <<< "$definitions"; then
    echo 'Unexpected function layout. Review the fixture before running.' >&2
    exit 1
fi
source /dev/stdin <<< "$definitions"
for name in store_version get_ssh_version get_systemd_version version_inventory_report privilege_escalation_summary; do
    declare -F "$name" >/dev/null || { echo "Missing renderer dependency: $name" >&2; exit 1; }
done

QUIET_MODE=1
INSPECT_VERSIONS=1
declare -A VERSION_INVENTORY=()
pause() { :; }
hostname() { echo sample-host; }
date() { echo 2025-12-30; }
collect_all_versions() {
    store_version "Python3" "3.12.3" "python3 --version"
    store_version "Bash" "5.2.21" "bash --version"
    store_version "Missing" "" "unavailable"
}

# One synthetic message travels through a pipeline. Another uses the
# unpiped caller's return convention from Linspector.sh lines 1262–1278.
analyze_sudo_exploits() {
    if [[ $scenario == pipeline ]]; then
        echo '[CRITICAL] Sample A'
        echo 'Supporting detail A'
        ((PRIVESC_FINDINGS += 1))
    fi
    return 1
}
analyze_suid_exploits() {
    if [[ $scenario == status ]]; then
        echo '[HIGH] Sample B'
        ((PRIVESC_FINDINGS += 1))
    fi
    return 1
}
analyze_container_breakouts() { return 1; }
analyze_path_hijacking() { return 1; }
analyze_capabilities() { return 1; }
analyze_writable_files() { return 1; }
analyze_cron_vectors() { return 1; }
analyze_nfs_exploits() { return 1; }
analyze_kernel_vulns() { return 1; }

require_line() {
    if ! grep -Fq -- "$2" <<< "$1"; then
        printf 'Expected v1.7.0 output missing: %s\n' "$2" >&2
        exit 1
    fi
}

printf 'Synthetic inventory\n'
inventory=$(version_inventory_report)
require_line "$inventory" 'Total components found: 2'
expected_rows=$(printf '%-20s | %-15s | %s\n' Bash 5.2.21 'bash --version' Python3 3.12.3 'python3 --version')
require_line "$inventory" 'bash --version'
[[ $inventory == *"$expected_rows"* && $inventory != *'Missing'* ]]
grep -E '^(COMPONENT|Bash|Python3|Total components)' <<< "$inventory"

# Supply sample version strings without calling any installed services.
ssh() { echo 'OpenSSH_9.6p1, example'; }
sshd() { :; }
systemctl() { echo 'systemd 255 (255.4)'; }
get_ssh_version >/dev/null
get_systemd_version >/dev/null
[[ ${VERSION_INVENTORY["OpenSSH Client"]} == '9.6p|ssh -V' ]]
[[ ${VERSION_INVENTORY[systemd]} == $'255\n255\n4|systemctl --version' ]]
printf '\nReproduced: OpenSSH 9.6p1 became 9.6p and one systemd value spans three lines.\n'

# These assertions document defects in a specific revision. If the renderer
# changes, review the observations before updating the expected output.
for scenario in pipeline status; do
    summary=$(privilege_escalation_summary)
    summary=$(sed -E 's/\x1B\[[0-9;]*m//g' <<< "$summary")
    if [[ $scenario == pipeline ]]; then
        require_line "$summary" '[CRITICAL] Sample A'
        require_line "$summary" 'Total findings: 0'
        [[ $summary != *'Supporting detail A'* ]]
        printf '\nReproduced: lost count and missing detail\n'
        grep -E 'Sample A|Total findings:' <<< "$summary"
    else
        require_line "$summary" '[HIGH] Sample B'
        require_line "$summary" 'No high priority findings'
        require_line "$summary" 'Total findings: 1'
        printf '\nReproduced: contradictory section status\n'
        grep -E 'Sample B|No high priority findings|Total findings:' <<< "$summary"
    fi
done
