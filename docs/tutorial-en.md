# php2SFScan — Laboratory Testing Tutorial

**English** · [فارسی](tutorial-fa.md) · [Русский](tutorial-ru.md)

> ## Laboratory use only
>
> php2SFScan is a **laboratory verification tool**. It was written to check
> owned test benches — a local VM, a Docker container, a staging copy of a site
> you operate — against three specific CVEs:
>
> - **CVE-2026-109618** and **CVE-2026-109619** — PHP memory/state corruption
>   (`php2shell`), fixed in PHP 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12;
> - **CVE-2026-64638** — WordPress pre-auth reflected XSS on `wp-login.php`
>   (`XSS2Shell` stage 1), fixed in WordPress 7.0.3.
>
> Using it against any system you do not own or do not have **written
> permission** to test is illegal in most countries and is not a supported use
> of this project. The scanner refuses most of what an unauthorized user would
> want to do, but no technical gate replaces authorization.

---

## 1. What the tool is, and what it is not

It **is** an evidence collector. It resolves a name, validates the address
against the authorized scope, pins that address, makes a minimal number of
requests, fingerprints the technology with explicit provenance, and reports a
verdict together with the evidence that produced it.

It **is not** an exploitation framework. It never uploads a plugin, never
authenticates, never runs a shell, and never claims a verified exploit chain —
`exploit_chain_verified` is always `false`.

| It does | It never does |
|---|---|
| Passive fingerprinting (headers, cookies, body markers) | Exploit a vulnerability |
| One bounded control + two parser-differential login `POST`s | Brute force or log in |
| Optional, opt-in bounded PHP probe (max 8 MiB) | Denial of service, resource exhaustion loops |
| TLS metadata and CDN/WAF context | Origin discovery or CDN bypass |
| Writes a JSON report with limitations | Certify that a site is safe |

---

## 2. Authorized use — the complete rule

### 2.1 What "authorized testing" means

Authorized testing means **all four** of these are true:

1. **Ownership or written permission.** You own the system, or you hold a
   signed scope/authorization from the party that does. A verbal "sure, go
   ahead" from a colleague is not authorization for a third-party host.
2. **Defined scope.** You know exactly which hostnames and IP addresses are in
   scope, and which are out of scope. Put them in a scope file.
3. **Bounded activity.** Your testing stays inside the rate, request budget and
   time window agreed with the owner.
4. **Handling of results.** Findings, reports and screenshots of another
   party's system are confidential unless the owner agrees otherwise.

### 2.2 Permitted

- Your own laptop, VM, container or CI runner (loopback fixtures).
- A lab you built to reproduce a CVE, including deliberately vulnerable images.
- A staging or pre-production environment you operate.
- A client/production system **with written authorization** and an agreed scope.
- CTF or training environments that explicitly allow scanning.

### 2.3 Not permitted

- Any host you do not own and have no written permission for.
- Production systems "just to check quickly" without approval.
- Mass or internet-wide scanning.
- Denial of service, load testing, fuzzing loops or `--active-probes` against
  systems that did not agree to it.
- Origin discovery, CDN bypass, hidden-origin probing — the source and this
  tool do not implement it, and doing it manually with the output is also out
  of scope.
- Using results to access data, accounts or systems you are not entitled to.

### 2.4 How the tool enforces the rule

Every gate below is implemented, not documentation-only:

| Gate | Behaviour |
|---|---|
| `--authorized` | Required for `--active-probes` and `--origin-ip`. A passive scan without it prints a warning and records the missing attestation in the report. |
| `--allow-private` | Loopback and private addresses are refused with an explicit error. Needed only for your own fixtures. |
| Address policy | Link-local (169.254.0.0/16, fe80::/10), multicast, reserved and unspecified addresses are **always** refused, even with `--allow-private`. |
| `--active-probes` + `--yes` | The only request that can affect server resources. Needs both the attestation and an explicit confirmation; its verdict is capped at `LIKELY_VULNERABLE`. |
| `--scope-file` | Exact hosts, `*.wildcard`, IPs and CIDRs. The target and every redirect hop are re-validated against it. |
| Redirect policy | Same scheme + host + port only. Cross-host, cross-port, protocol-changing, credential-bearing, malformed and looping redirects are refused **before** the destination is contacted. |
| Pinning | The validated address is pinned for HTTP and TLS, so a DNS answer cannot change under the scan. |
| Budget | `--max-requests` (default 60) is a hard cap; the rate limiter is a token bucket with a bounded burst. |
| Redaction | Sensitive headers and credential patterns are redacted before terminal or JSON output. |

### 2.5 Checklist before you scan

```
[ ] I own the target, or I hold written authorization that names it
[ ] A scope file lists exactly what is in scope
[ ] The owner agreed to rate, request budget and time window
[ ] I am not sending --active-probes to anything that did not agree to it
[ ] I know where the report will be stored and who may read it
[ ] I have a contact to notify if something unexpected happens
```

---

## 3. Requirements and installation

| Build | Requirement |
|---|---|
| Python | Python 3.9+ (tested on 3.14), no mandatory third-party package |
| Go | Go 1.22+, no third-party dependency |

```bash
git clone https://github.com/hunt0x110/php2SFScan.git
cd php2SFScan

# Python build
cd python
python3 -m pip install -e .      # optional; ./php2SFScan works without it
./php2SFScan --version

# Go build
cd ../go
go build -o php2SFScan ./cmd/php2sfscan
./php2SFScan --version
```

Both binaries accept the same commands, the same options, the same verdicts and
the same JSON schema (2.0), so a report from one can be compared with a report
from the other.

![Version and usage of the Python build](images/01-python-help.png)

![Version and options of the Go build](images/02-go-help.png)

---

## 4. Your first scan: the built-in lab

Nothing in this tutorial touches the internet. The repository ships synthetic
lab fixtures — local HTTP servers that imitate a specific condition, marked
`SYNTHETIC LAB FIXTURE — not a real vulnerability`.

```bash
# terminal 1 — start a lab target
python3 tools/lab_server.py --list
python3 tools/lab_server.py --scenario wordpress_vulnerable
#   scenario: wordpress_vulnerable
#   target:   http://127.0.0.1:43217/

# terminal 2 — scan it
./php2SFScan http://127.0.0.1:43217/ --authorized --allow-private
```

Available fixtures include `clean`, `php_vulnerable`, `php_patched`,
`php_eol`, `wordpress_vulnerable`, `wordpress_patched`, `wordpress_waf_block`
and `cdn_cloudflare`. Each one is described in `docs/testing.md`.

### 4.1 The interactive menu

```bash
./php2SFScan --menu
```

The menu asks for the target, asks you to confirm authorization, and reuses the
same engine as the command line.

![Interactive menu](images/03-menu.png)

### 4.2 A clean target

```bash
./php2SFScan http://127.0.0.1:PORT/ --authorized --allow-private
```

On a target with no PHP and no WordPress, every vulnerability-specific test is
`NOT_APPLICABLE`: the scanner does not invent a finding when the prerequisite
technology is absent.

![Clean lab target — every test NOT_APPLICABLE](images/06-clean.png)

---

## 5. Reading the output

### 5.1 Verdicts

| Verdict | Meaning |
|---|---|
| `CONFIRMED_VULNERABLE` | The CVE-specific behavioural policy was satisfied by reproduced evidence (for WordPress: the reflection was reproduced while a benign control was not). It does **not** mean the RCE chain was verified. |
| `LIKELY_VULNERABLE` | Strong but incomplete behavioural evidence, or a vulnerability-specific signal that cannot be confirmed safely. The bounded probe is capped here. |
| `POTENTIALLY_VULNERABLE` | Version/configuration suspicion or weak behavioural evidence. Exploitability is **not** established. |
| `NOT_DETECTED` | The implemented test did not observe its criteria. This is **not** proof of safety. |
| `INCONCLUSIVE` | Evidence was contradictory, incomplete, or the test could not complete reliably. |
| `MITIGATED_OR_BLOCKED` | A security control prevented the test. The origin's state stays unknown. |
| `NOT_APPLICABLE` | The prerequisite technology was not established, so the test was not executed. |

### 5.2 A confirmed finding

![WordPress 6.9.4 — CONFIRMED_VULNERABLE with evidence](images/07-wp-findings.png)

Read it in this order:

1. **Confidence** and **evidence type** (`behavioral+version`, `HIGH (0.90)`).
2. **Evidence** — the raw observations, including `payload_escaped=False` and
   `probe_successes=2/2`. This is what the verdict rests on.
3. **Validation rationale** — one sentence stating the rule that was satisfied.
4. **Limitations** — what was *not* tested (browser execution, the RCE chain).
5. **Exploit chain verified: no** — the tool never claims more than it saw.

### 5.3 Exploitability assessment

Every finding carries an `exploitability` block that lists the documented
preconditions of the exploit chain and the state of each one:

| State | Meaning |
|---|---|
| `MET` | The collected evidence satisfies it. |
| `PARTIAL` | The evidence supports it in part (for example the reflection is HTTP-observable, but JavaScript execution was not exercised). |
| `NOT_MET` | The evidence contradicts it. |
| `NOT_VERIFIED` | The scanner cannot observe it safely (for example an admin clicking a link). |

`stage_reached` names the furthest stage the evidence supports
(`version_only`, `reflected_xss`, …). It is an assessment, not an exploit.

### 5.4 The summary block

![Summary, limitations and verdict note](images/08-wp-summary.png)

The final `Summary` repeats the counters, the request statistics, the global
limitations and the verdict note. `NOT_DETECTED is not proof of safety` is
printed on every run, including clean ones.

### 5.5 A patched target

![Patched WordPress 7.0.3 — NOT_DETECTED](images/09-wp-patched.png)

On 7.0.3 the payload is entity-escaped, so the parser-differential marker is not
reproduced and the verdict drops to `NOT_DETECTED`. The evidence lines still
show what was observed, which is what makes a negative report reviewable.

---

## 6. Options reference

### Commands

| Command | Purpose |
|---|---|
| `./php2SFScan <target>` | Single authorized target (host or URL). |
| `./php2SFScan scan-domain <host>` | Domain scan (Go build; the Python build accepts the bare target). |
| `./php2SFScan scan-ip <ip>` | IP scan. |
| `./php2SFScan scan-both <host> <ip>` | Two targets, scanned separately. The IP is never assumed to be the origin. |
| `./php2SFScan -l targets.txt` | One target per line, `#` starts a comment. |
| `./php2SFScan -u <target>` | Additional target, repeatable. |
| `./php2SFScan --menu` | Interactive menu. |

### Authorization and scope

| Option | Meaning |
|---|---|
| `--authorized` | Attest that you may test the targets. |
| `--scope-file FILE` | Hosts, `*.wildcard`, IPs, CIDRs. |
| `--allow-private` | Permit loopback/private targets (own fixtures only). |
| `--origin-ip IP` | Explicit owner-supplied origin; requires `--authorized`; never discovered automatically. |

### Active testing (opt-in)

| Option | Meaning |
|---|---|
| `--active-probes` / `--probe` | Send the single bounded multipart probe. |
| `--probe-size-mib 1..8` | Probe body size (default 1). |
| `--yes` | Non-interactive confirmation. |
| `--safe-validation` | Run the additional read-only validation pass without asking. |

### Depth

| Option | Meaning |
|---|---|
| `--deep-fingerprint` | Merge up to two extra same-origin observations (`/index.php`, `/wp-json/`). |
| `--cdn-aware` | Record explicit CDN/WAF edge observations. |
| `--force-php`, `--force-wp` | Run a detector without its positive signal. |

### Network controls

| Option | Default | Meaning |
|---|---|---|
| `--timeout` | 10 | Per-request read timeout (s). |
| `--connect-timeout` | 5 | Connection timeout (s). |
| `--rate` | 2 | Requests per second, shared across targets. |
| `--max-requests` | 60 | Hard request budget per target. |
| `--retries` | 1 | Bounded retries for idempotent requests (0–3). |
| `--threads` | 2 | Targets scanned concurrently (1–16). |
| `--follow-redirects` / `--no-follow-redirects` | on | Bounded same-origin redirects. |
| `--insecure` | off | Disable TLS verification (owned lab only). |

### Output

| Option | Meaning |
|---|---|
| `--json` | JSON report to stdout. |
| `-o FILE` | JSON report to a file (`-` = stdout). |
| `--report` | Write `php2SFScan-report.json`. |
| `--report-path FILE` | Custom report path. |
| `--verbose`, `--quiet`, `--no-color` | Verbosity and colour. |
| `--version`, `--help` | Version and full help. |

---

## 7. Deeper checks, and what they cost

### 7.1 The bounded active probe

```bash
./php2SFScan http://127.0.0.1:PORT/ --authorized --allow-private \
  --active-probes --probe-size-mib 1 --yes
```

![Bounded active probe — verdict capped at LIKELY](images/10-php-probe.png)

- Exactly one control request plus one probe, then it stops.
- Requires `--authorized` and `--yes`.
- The verdict is capped at `LIKELY_VULNERABLE`: a crash or an empty response has
  many possible causes and never proves RCE.
- Never send it to a system whose owner did not agree to a load test.

### 7.2 `--deep-fingerprint`

```bash
./php2SFScan http://127.0.0.1:PORT/ --authorized --allow-private --deep-fingerprint
```

Two extra same-origin `GET`s (`/index.php`, `/wp-json/`) are merged into the
fingerprint, so a version hidden on `/` but disclosed elsewhere is still
classified. The cost is visible in the report: six requests instead of four.

![--deep-fingerprint — extra observations, 6 requests](images/11-deep-fingerprint.png)

Note `signals` now contains both `header:...` and `deep:header:...`, while
`version_sources` stays the authoritative list of what disclosed the version.

### 7.3 Version confidence

Every version observation is recorded with its source. Two agreeing sources
raise `version_confidence` to `HIGH`; disagreeing sources produce an explicit
entry in `conflicts` instead of a silent first-match.

---

## 8. Machine-readable output and CI use

```bash
./php2SFScan https://staging.example.com --authorized --json > report.json
echo "exit=$?"
```

![JSON report](images/12-json.png)

| Exit code | Meaning |
|---|---|
| `0` | Completed, no finding in `CONFIRMED`, `LIKELY` or `POTENTIALLY`. |
| `1` | At least one `CONFIRMED`, `LIKELY` or `POTENTIALLY` finding. |
| `2` | Usage, scope, authorization or output error. |
| `130` | Cancelled (Ctrl-C). |

A minimal gate for a staging pipeline:

```bash
#!/usr/bin/env bash
set -euo pipefail
./php2SFScan "$STAGING_URL" --authorized --scope-file scope.txt \
  --json -o staging-report.json
status=$?
if [ "$status" -eq 1 ]; then
  echo "php2SFScan found a confirmed or potential issue; review staging-report.json"
  exit 1
fi
[ "$status" -eq 0 ] || { echo "scan failed (exit $status)"; exit 2; }
echo "no confirmed finding; NOT_DETECTED is not proof of safety"
```

Store reports carefully: they contain internal hostnames, versions and header
values.

---

## 9. Safety gates in action

![Loopback refused without --allow-private](images/04-refuse-private.png)

![Active probe refused without --authorized](images/05-refuse-probe.png)

Both refusals happen before any request is sent to the target. If you see
`refusing non-public address` while you *do* own the fixture, you forgot
`--allow-private`; if you see `--active-probes requires --authorized`, you have
not attested authorization.

---

## 10. Verification

```bash
python3 -m pytest -q                      # Python build: 380 tests
cd ../go && go vet ./... && go test ./...
```

![Both test suites](images/13-tests.png)

Every test runs against local fixtures; no test contacts a public target. The
suites cover the verdict policies including negative cases (missing control,
patched banner with reflection, generic HTTP 500, unsubstantiated block,
detector-supplied verdicts), version consensus, redirect refusal, scope
handling, the rate limiter and the JSON schema.

---

## 11. Python and Go builds

| | Python | Go |
|---|---|---|
| Entry point | `./php2SFScan` | `php2SFScan` (single binary) |
| Runtime | Python 3.9+ | none (statically linked) |
| JSON schema | 2.0 | 2.0 |
| Verdict rules | identical | identical |
| Requests per fixture | identical | identical |

Both builds were verified against the same fixtures: identical verdicts, the
same request counts and the same validation rationale. Use the Go build for
locked-down machines, containers and large target lists; use the Python build
if you want to read or extend the code quickly.

---

## 12. Troubleshooting

| Symptom | Fix |
|---|---|
| `refusing non-public address 127.0.0.1` | Add `--allow-private` (lab fixtures only). |
| `--active-probes requires --authorized` | Add `--authorized` only if you really are. |
| `--active-probes requires --yes` in a script | Add `--yes`; never in an interactive shell you are not watching. |
| `target is outside the authorized scope` | Fix the scope file, or stop — the target may not be yours. |
| `INCONCLUSIVE` with `timeout` | Raise `--timeout`, or check the host from your network. |
| Everything `NOT_DETECTED` behind a CDN | Edge responses mask the origin; use `--cdn-aware` and a staging target you own. |
| `MITIGATED_OR_BLOCKED` | A WAF or security control answered; that is not proof of patching. |
| Go: `flag provided but not defined` | Options may precede or follow the target; check `--help`. |

---

## 13. Limitations

- Only the three listed CVEs are checked. This is not a complete PHP or
  WordPress audit.
- Version banners can be hidden, stale, spoofed or backported. A clean version
  string does not prove a patch is installed.
- The WordPress detector does not execute JavaScript, authenticate, upload a
  plugin or run a shell. It reports the reflected XSS stage at most.
- The PHP probe is a bounded instability check, not an exploit.
- `NOT_DETECTED` means "the implemented test did not observe its criteria". It
  is never proof of safety.

## 14. Responsible disclosure

If you find a real vulnerability in a system you are authorized to test, report
it to the owner through their security contact, with the minimum evidence needed
to reproduce it. Do not publish, do not sell, and do not escalate beyond the
agreed scope.

---

Created by **Rez Hunting** — <https://github.com/hunt0x110>
