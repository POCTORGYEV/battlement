# battlement 🛡️

**One command. One prioritized security report.**

Small teams don't fail because they lack tools — they fail because their tools
don't talk to each other. You buy a secret scanner, *then* a config linter,
*then* an AI-workflow audit, and the gaps live **between** them.

`battlement` closes that gap: it scans your repository for hardcoded secrets,
insecure infrastructure & CI configuration, and the new AI-agent attack
surface (Trojan Source, hidden Unicode, prompt injection) — and hands you a
single report with severities, evidence and concrete fixes.

- ⚡ **Zero runtime dependencies** — pure Python 3.9+, stdlib only
- 📦 **Offline & deterministic** — no telemetry, no network, reproducible results
- 🔌 **CI-ready** — exit codes for gating + SARIF 2.1.0 for GitHub code scanning
- 🤖 **AI-era checks** — repos are now read by LLM agents; battlement sees what they see

```console
$ pip install battlement        # or: uv tool install battlement
$ battlement . --fail-on high   # exit 0 = clean, 1 = findings at/above threshold
```

## Why this exists (2026 context)

Research on small-team security gaps keeps landing on the same point: security
is purchased **one risk at a time**, and nobody watches the seams. Meanwhile
the attack surface moved — AI coding agents now read your code, comments, PRs
and commit history, which opens Trojan Source–style locale tricks, invisible
Unicode and prompt-injection vectors that classic SAST never looked for.

`battlement` is deliberately small: a handful of high-signal rules with low
false-positive rates, each paired with a remediation you can act on today.

## Quick start

```bash
# install (no dependencies pulled in)
pip install battlement

# scan the current repo
battlement .

# gate CI at "high" or worse (default), emit SARIF for code scanning
battlement . --format sarif > out.sarif
```

### Example output

```
battlement — security posture report
Files scanned: 4   Findings: 9   Risk score: 67 (D)
0 critical  4 high  3 medium  2 low  0 info

[HIGH    ] SG-CFG-006  .github/workflows/ci.yml:12
           Untrusted event data in shell context
           evidence: echo "Thanks for ${{ github.event.pull_request.title }}"
           Attacker-controlled `github.event.pull_request.*` reaches a shell; crafted PRs/issues can inject commands.
           fix: Pass event data via `env:` and reference it as `$FOO`; never interpolate into `run:` shells unquoted.

[HIGH    ] SG-SEC-001  app.py:5
           AWS access key ID
           evidence: AKIA…LE
           Possible hardcoded credential: AWS access key ID.
           fix: Move the value to a secret manager or environment variable and rotate it.
```

## CLI reference

| Flag | Description | Default |
|---|---|---|
| `path` | File or directory to scan | `.` |
| `--format {text,json,sarif}` | Report format | `text` |
| `--fail-on {info,low,medium,high,critical}` | Exit 1 when findings at/above this severity exist | `high` |
| `-q, --quiet` | Suppress report; only set exit code | off |
| `--version` | Print version | — |

**Exit codes:** `0` clean · `1` gated findings · `2` usage error.

## Rules

| ID | Severity | What it catches |
|---|---|---|
| **Secrets** | | |
| `SG-SEC-001` | high | AWS access key IDs (AKIA/ASIA/…) |
| `SG-SEC-002` | critical | GitHub tokens (`ghp_`, `github_pat_`, …) |
| `SG-SEC-003` | critical | OpenAI API keys (`sk-…`, `sk-proj-…`) |
| `SG-SEC-004` | high | Slack tokens (`xox*`) |
| `SG-SEC-005` | high | Google API keys (`AIza…`) |
| `SG-SEC-006` | critical | Private key blocks (RSA/EC/OpenSSH) |
| `SG-SEC-007` | medium | JWTs committed in source |
| `SG-SEC-008` | medium | Long literals assigned to credential-looking names |
| **Infrastructure & CI** | | |
| `SG-CFG-001` | high | Privileged containers (Docker Compose) |
| `SG-CFG-002` | medium | Docker socket mounted into a container |
| `SG-CFG-003` | medium | Pods sharing host PID/network/IPC namespaces |
| `SG-CFG-004` | medium | `allowPrivilegeEscalation: true` in k8s manifests |
| `SG-CFG-005` | high | Legacy TLS (TLSv1 / 1.1) in nginx configs |
| `SG-CFG-006` | high | Untrusted `github.event.*` data interpolated into workflow shells |
| `SG-CFG-007` | high | `pull_request_target` + untrusted ref checkout (supply chain) |
| `SG-CFG-008` | low | GitHub Actions pinned to mutable tags (`@v4`, `@main`) |
| **AI-agent attack surface** | | |
| `SG-AI-001` | high | Invisible Unicode: zero-width chars, bidi overrides (obfuscation) |
| `SG-AI-002` | medium | Locale-dependent ordering — Trojan Source vector |
| `SG-AI-003` | low | Prompt-injection-like instructions in repo content |
| `SG-AI-004` | medium | Dynamic execution sinks: `eval`, `exec`, `pickle.loads`, unsafe `yaml.load` |
| **Hygiene** | | |
| `SG-HYG-001` | low | Unpinned Python dependencies in requirements files |
| `SG-HYG-002` | medium | Debug mode enabled in settings/config |
| `SG-HYG-003` | info | Hardcoded internal IP addresses (topology leak) |
| `SG-HYG-004` | info | Security-relevant TODOs left open |

## CI integration

**GitHub Actions** (with code scanning upload):

```yaml
name: security-posture
on: [push, pull_request]
jobs:
  battlement:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install battlement
      - name: Scan (gate at high)
        run: battlement . --fail-on high
      - name: SARIF report
        if: always()
        run: |
          battlement . --format sarif > battlement.sarif || true
          echo "::group::battlement findings"
          cat battlement.sarif
          echo "::endgroup::"
```

**GitLab CI:**

```yaml
security-posture:
  image: python:3.12-slim
  script:
    - pip install --no-cache-dir battlement
    - battlement . --fail-on high
```

## Design notes & threat model

- **Heuristics, not a proof.** Rules are tuned for low false positives; a clean
  scan is good hygiene, not a guarantee. Pair with your SAST/SCA of choice —
  battlement covers the seams they miss.
- **Evidence is masked** (first/last chars only) so reports don't re-leak secrets.
- **Deterministic:** sorted file walk, stable rule order, no network access.
- **Extensible:** each check module self-registers in `battlement.checks`; add a
  rule by adding a `Check` — the runner isolates crashes so one bad rule can't kill a scan.

## Development

```bash
git clone <this-repo> && cd battlement
pip install -e .
python -m unittest discover -s tests -v   # stdlib test suite, no pytest needed
battlement examples/sample-repo           # see it catch 9 planted issues
```

Contributions welcome — new rules, languages, report formats. See `CONTRIBUTING` notes in the README of your fork and open an issue first for big changes.

## License

[MIT](LICENSE) — use it, ship it, profit from it.
