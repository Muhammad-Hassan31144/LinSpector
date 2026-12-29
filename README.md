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

> [!WARNING]
> **Keep live reports private.** Version 1.7.0 can record environment values, process arguments and readable password hashes. A normal run also invokes sudo and tries MySQL logins. The offline demo below skips host collection and authentication.

## Offline demo

From the repository root, run the demo with Bash and standard Linux text utilities.

```bash
bash tests/demo.sh
```

The demo loads the report functions from [Linspector.sh](Linspector.sh) and supplies fictional data. It checks that the inventory sorts the rows, keeps the source beside each version and omits components with no version.

```text
COMPONENT            | VERSION         | SOURCE
Bash                 | 5.2.21          | bash --version
Python3              | 3.12.3          | python3 --version
Total components found: 2
```

### Why can a report show a finding and count zero?

When the demo passes one synthetic observation through the v1.7.0 summary, the report contains both of these lines.

```text
[CRITICAL] Sample A
[✓] Total findings: 0 - No obvious privilege escalation vectors
```

The summary filters a function's output through a Bash pipeline. The heading survives the filter, but the counter changes in a subshell. The parent still sees zero.

**Treat the totals and severity labels as unreliable.** A successful demo reproduces the known defects. The [engineering review](docs/review.md) traces a separate exit-status bug and two version parsing errors to specific source lines.

## Inside the report

| Section | What a reviewer can learn | Limit in v1.7.0 |
| --- | --- | --- |
| Host and accounts | Which release, user and groups provided the context | Only selected permission failures have explicit skip messages |
| Services and schedules | Which processes, timers and jobs were visible | Missing utilities can leave gaps without warnings |
| Networking | Which interfaces, routes and listening sockets were visible | Output varies with the utilities installed |
| File permissions | Which paths appeared in sampled permission checks | Search depth and result limits vary by check |
| Software inventory | Which selected tools returned version strings | Client versions can differ from server versions, and some suffixes are lost |

<details>
<summary><strong>Command-line behavior and report handling</strong></summary>

Use <code>bash Linspector.sh -h</code> to inspect the help text without starting collection. The current flags have a few important caveats.

| Option | Behavior |
| --- | --- |
| `-i` | Adds the version inventory to a full run. There is no inventory-only mode. |
| `-r` | Adds a date suffix to the supplied name. Reusing the same name on the same day normally appends to the file. An unwritable directory can redirect the report to the home directory. |
| `-q` | Requires a report name. Replaces the file on reuse and suppresses some diagnostics. Authentication attempts still occur. |
| `-t`, `-k` | Expand file inspection and can expose additional sensitive data. |
| `-f` | Removes configurable delays. The normal startup pause remains. |
| `-s`, `-e` | Incomplete. Do not enter a password. The export option does not populate its directory. |

Use only disposable lab data. Keep raw reports out of commits, issue attachments and screenshots.

</details>

## Development

The [offline demo](tests/demo.sh) was exercised with Bash 5.3.9, GNU sed 4.9, GNU grep 3.12 and uutils coreutils 0.10.0 on Linux. To check syntax separately, run `bash -n Linspector.sh`.

For a reporting bug, include a fictional input, the expected row and the actual row. The [review priorities](docs/review.md#release-priorities) cover safe defaults, test coverage and repeatable performance measurements.
