<p align="center">
  <img src="assets/linspector.svg" width="100%" alt="LinSpector — Linux host reports and software inventory in Bash">
</p>

<p align="center">
  <a href="#offline-demo">Offline demo</a> &nbsp; · &nbsp;
  <a href="#inside-the-report">Inside the report</a> &nbsp; · &nbsp;
  <a href="docs/review.md">Code review</a> &nbsp; · &nbsp;
  <a href="LICENSE">MIT license</a>
</p>

# LinSpector

LinSpector is a single Bash script for reviewing a Linux host in an authorized lab. It brings account permissions, running services, scheduled jobs, network settings and file metadata into one report. An optional inventory pairs each software version with the command used to identify it.

Built on [LinEnum by rebootuser](https://github.com/rebootuser/LinEnum), LinSpector checks access to selected files before reading them, limits some filesystem searches and reuses observations in a severity summary.

> [!IMPORTANT]
> **Keep reports private.** They can contain usernames, network settings, policy details and sensitive file paths. LinSpector omits password fields, shadow and htpasswd contents, full process arguments and environment dumps. It no longer attempts MySQL logins or tests sudo authorization.

## Offline demo

Run the regression tests from the repository root. They use synthetic data and temporary files, without scanning the host.

```bash
bash tests/demo.sh
```

The demo checks the real inventory formatter against sample version banners. Each component occupies one row, even when a command reports several numbers.

```text
COMPONENT            | VERSION         | SOURCE
Bash                 | 5.2.21          | bash --version
OpenSSH Client       | 9.6p1           | ssh -V
OpenSSH Server       | 9.7p12          | sshd -V
Python3              | 3.12.3          | python3 --version
systemd              | 255             | systemctl --version
Total components found: 5
```

### One record, one count

In 1.7.0 a report could print a finding and still count zero. The [original demo](https://github.com/Muhammad-Hassan31144/LinSpector/blob/3c5f8b8/tests/demo.sh) reproduced the bug. The current script groups complete records in Bash arrays. Section counts and the final total come from those same arrays.

The example below deliberately puts `[HIGH]` in a detail line. It stays part of Sample A and contributes no extra finding.

```text
### CRITICAL (1) ###
[CRITICAL] Sample A
    Supporting detail A
    Second line [HIGH]

### HIGH (2) ###
[HIGH] Sample B
[HIGH] Sample D

### MEDIUM (1) ###
[MEDIUM] Sample C

Total findings: 4
```

**Severity indicates review priority.** Counts cover the observations displayed. A zero total cannot establish that a host is secure. The report omits exploit commands and leaves patch status unverified. See the [engineering review](docs/review.md) for the original failure cases and remaining limits.

## Inside the report

| Section | What a reviewer can learn | Coverage limits |
| --- | --- | --- |
| Host and accounts | Which release, user and groups provided the context | Only selected permission failures have explicit skip messages |
| Services and schedules | Which processes, timers and jobs were visible | Missing utilities can leave gaps without warnings |
| Networking | Which interfaces, routes and listening sockets were visible | Output varies with the utilities installed |
| File permissions | Which paths appeared in sampled permission checks | Search depth and result limits vary by check |
| Software inventory | Which selected tools returned version strings | Client versions can differ from server versions and package builds |

<details>
<summary><strong>Command-line behavior and report handling</strong></summary>

Use <code>bash Linspector.sh -h</code> to inspect the help text without starting collection. The current flags have a few important caveats.

| Option | Behavior |
| --- | --- |
| `-i` | Adds the version inventory to a full run. There is no inventory-only mode. |
| `-r` | Creates an owner-only report with a `-DD-MM-YY` suffix. Choose a new name for each run. Existing files, symlinks and unavailable directories are refused. |
| `-q` | Requires a report name. Suppresses standard output. Errors can still reach the terminal. |
| `-t`, `-k` | Expand file inspection and can expose additional sensitive paths. |
| `-f` | Sets the configurable delays to zero. |

The former `-s` and `-e` options now exit with an error before collection. Report creation uses `mktemp`, `tee` and `ln -T`. Choose a private directory on a filesystem that supports hard links. The final report appears only after the output pipeline succeeds.

Use only disposable lab data. Keep raw reports out of commits, issue attachments and screenshots.

</details>

## Development

The [offline demo](tests/demo.sh) was exercised with Bash 5.3.9, GNU sed 4.9, GNU grep 3.12 and uutils coreutils 0.10.0 on Linux. To check syntax separately, run `bash -n Linspector.sh`.

For a reporting bug, include a fictional input, the expected row and the actual row. The [review priorities](docs/review.md#release-priorities) cover safe defaults, test coverage and repeatable performance measurements.
