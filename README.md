# php2SFScan

[![CI](https://github.com/hunt0x110/php2SFScan/actions/workflows/ci.yml/badge.svg)](https://github.com/hunt0x110/php2SFScan/actions/workflows/ci.yml)

**Evidence-driven PHP / WordPress vulnerability scanner — lab and authorized testing only.**

> [!WARNING]
> Run `php2SFScan` only against systems you own or have explicit written authorization
> to assess. The default scan is non-destructive. `NOT_DETECTED` is **not** proof of safety.

`php2SFScan` is a small, dependency-light scanner for three specific published issues:

| Research area | CVE | Component |
|---|---|---|
| PHP2Shell | `CVE-2026-109618` | PHP core request shutdown / out-of-memory handling |
| PHP2Shell | `CVE-2026-109619` | PHP stale global state handling |
| XSS2Shell (stage 1) | `CVE-2026-64638` | WordPress `wp-login.php` reflected XSS |

It reports **evidence**, not guesses: every verdict is tied to observed signals, a
stated reproducibility level and an explicit list of limitations. It never claims a
shell, remote command execution, plugin upload or a verified exploit chain.

## Two builds, one contract

| Build | Entry point | Requirements | Tests |
|---|---|---|---|
| Python | `python/` — `python3 -m php2sfscan` | Python 3.9+ (tested on 3.14), no mandatory third-party package | 380 `pytest` tests |
| Go | `go/` — `go run ./cmd/php2sfscan` | Go 1.22+, no third-party dependency | `go vet` + `go test ./...` |

Both builds accept the same commands, the same options, the same verdict values and
the same JSON schema (2.0), so a report from one can be compared with a report from
the other.

## Screenshots from a real run

Every image below was captured from the actual binaries running against the
repository's own synthetic lab fixtures on loopback.

### The operator console

```text
[1] Scan a domain          RECON
[2] Scan an IP address      NODE
[3] Scan domain + IP        DUAL
[4] CDN-aware domain scan   EDGE
[5] View configuration     INTEL
[6] Exit                    SIGN OFF
```

![Interactive operator console: framed banner, session scope line and recon-tagged options](docs/images/03-menu.png)

### A confirmed WordPress finding with evidence

![WordPress 6.9.4 — CONFIRMED_VULNERABLE with behavioral evidence](docs/images/07-wp-findings.png)

### A patched target is not reported as vulnerable

![Patched WordPress 7.0.3 — NOT_DETECTED](docs/images/09-wp-patched.png)

### Everything else

| Image | What it shows |
|---|---|
| ![Python build help](docs/images/01-python-help.png) | `--help` of the Python build: commands, safety options, active-testing switches |
| ![Go build help](docs/images/02-go-help.png) | `--help` of the Go build: identical option surface |
| ![Refused private address](docs/images/04-refuse-private.png) | A loopback target refused without `--allow-private` |
| ![Refused active probe](docs/images/05-refuse-probe.png) | The bounded active probe refused without a typed `yes` |
| ![Clean target](docs/images/06-clean.png) | A clean fixture: every test `NOT_APPLICABLE`, no finding invented |
| ![Summary](docs/images/08-wp-summary.png) | Verdict counts, the lab reminder and the `NOT_DETECTED` caveat |
| ![Bounded PHP probe](docs/images/10-php-probe.png) | The opt-in bounded probe on a lab PHP fixture |
| ![Deep fingerprint](docs/images/11-deep-fingerprint.png) | `--deep-fingerprint`: extra same-origin observations in the fingerprint |
| ![JSON report](docs/images/12-json.png) | The machine-readable report (schema 2.0) |
| ![Test suites](docs/images/13-tests.png) | The Python suite: `380 passed` |

## Quick start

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

Both entry points share the same behaviour:

```bash
python3 -m php2sfscan --version              # php2SFScan 2.1.0 (schema 2.0)
go run ./cmd/php2sfscan --version             # php2SFScan 2.1.0 (schema 2.0)
```

## Try it against the built-in lab first

The repository ships synthetic loopback fixtures (see `docs/testing.md`). They are
ordinary HTTP servers that imitate a specific condition and print
`SYNTHETIC LAB FIXTURE — not a real vulnerability`. No public target is contacted.

```bash
# terminal 1 — start a lab target
cd python
python3 tools/lab_server.py --scenario wordpress_vulnerable
#   scenario: wordpress_vulnerable
#   target:   http://127.0.0.1:43217/

# terminal 2 — scan it (authorization and private-address flags are explicit)
cd python
./php2SFScan http://127.0.0.1:43217/ --authorized --allow-private
```

The Go build ships the same fixture server:

```bash
cd go
go run ./cmd/labserver --scenario wordpress_vulnerable
```

## What the verdicts mean

| Verdict | Meaning |
|---|---|
| `CONFIRMED_VULNERABLE` | Behavioral evidence satisfied the vulnerability-specific policy (for XSS: the reflected injection itself; the RCE chain was not tested) |
| `LIKELY_VULNERABLE` | Strong but incomplete behavioral evidence |
| `POTENTIALLY_VULNERABLE` | Version/configuration suspicion or weak behavioral evidence only |
| `NOT_DETECTED` | The implemented test did not observe its criteria — **not** proof of safety |
| `INCONCLUSIVE` | Evidence insufficient, contradictory or the test could not complete |
| `MITIGATED_OR_BLOCKED` | A control prevented the test; the origin status stays unknown |
| `NOT_APPLICABLE` | The prerequisite component was not established |

## Safety model

- The default scan is non-destructive and deliberately conservative.
- The bounded PHP probe (`--active-probes`) is opt-in, requires `--authorized` and an
  explicit `--yes` (or typed `yes`), sends **one** bounded multipart request and is
  capped at 8 MiB.
- Private and loopback addresses are refused unless `--allow-private` is supplied for
  an owned fixture; scope files (`--scope-file`) bound everything else.
- Request rate, retries, concurrency and a per-target request budget are enforced.
- Headers such as `Authorization`, `Cookie` and `X-Api-Key` are redacted in reports.

## Repository layout

```text
php2SFScan/
├── README.md · README.fa.md · README.ru.md
├── docs/
│   ├── tutorial-en.md · tutorial-fa.md · tutorial-ru.md
│   ├── architecture.md · testing.md · performance.md · upstream_audit.md
│   └── images/                     # 13 screenshots from real runs
├── python/                         # Python build, tests, tools, fixtures
└── go/                             # Go build, tests, lab server
```

## Documentation

- **Tutorial:** [English](docs/tutorial-en.md) · [فارسی](docs/tutorial-fa.md) · [Русский](docs/tutorial-ru.md)
- [Architecture](docs/architecture.md) — modules, data flow and verdict policy
- [Testing](docs/testing.md) — 380 tests, fixtures, TLS/DNS lab coverage
- [Performance](docs/performance.md) — keep-alive pooling, rate limiting and measured results
- [Upstream audit](docs/upstream_audit.md) — what was reviewed and how

## Limitations

- Only the three CVEs above are checked; this is not a complete PHP or WordPress audit.
- Version banners can be hidden, stale, spoofed or backported; a clean version string
  does not prove a patch is present or absent.
- CDN/WAF responses can mask or alter the origin; observations reduce uncertainty but
  cannot establish origin state without an explicit origin test.
- The PHP probe is a bounded instability check, not an exploit; a crash or empty
  response can have unrelated causes.
- The WordPress detector does not execute JavaScript, authenticate, create an
  application password, upload a plugin or run a shell.
- Live DNS/TLS behaviour depends on the environment resolver and certificate chain.

## License

MIT © 2026 Rez Hunting — see [LICENSE](LICENSE). You may use, modify and redistribute
the code, including commercially, as long as the copyright notice and permission notice
are kept. The software is provided "as is", without warranty of any kind; staying inside
an authorized testing scope remains your responsibility.

## Credits

Created by **Rez Hunting** — <https://github.com/hunt0x110>. Attribution and the
no-code-copy statement are in [`NOTICE`](python/NOTICE) (Python build) and
[`NOTICE`](go/NOTICE) (Go build).
