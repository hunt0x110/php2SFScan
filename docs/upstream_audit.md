# Upstream Audit — php2SFScan Integration

Audit date: **2026-10-24** (initial audit 2026-10-23, licensing and revisions rechecked)
Method: repositories cloned over HTTPS; source, READMEs, Dockerfiles, requirements and
GitHub metadata inspected; CVE facts cross-checked against the NVD 2.0 API, the
php-src GitHub Security Advisories, and the WordPress 7.0.3 release notice.

Cloned revisions:

| Repository | Commit | Branch | Cloned to |
|---|---|---|---|
| https://github.com/assetnote/php2shell-scanner | `052b56ef4f9bf674aa31ac645068144747bade3d` | `master` | `/tmp/opencode/upstream/assetnote_php2shell-scanner` |
| https://github.com/JoasASantos/php2shell-scanner | `5394f449ec574f2519deeaefe7c50ee0890367a7` | `main` | `/tmp/opencode/upstream/JoasASantos_php2shell-scanner` |
| https://github.com/Boreas37/CVE-2026-64638-PoC-XSS2Shell- | `348323df940cafc7da86b9f56c5c5a702da79fd8` | `main` | `/tmp/opencode/upstream/Boreas37_CVE-2026-64638-PoC-XSS2Shell-` |

The Assetnote repository appeared twice in the original requirements. It is one
project and is treated once here. No local copy of any upstream project existed
before this audit; the repositories were fetched during the audit.

## 0. Licensing summary (read before copying)

| Upstream | README license statement | LICENSE file | GitHub license API | Decision |
|---|---|---|---|---|
| Assetnote | MIT | present, MIT (Copyright (c) 2026 Assetnote) | MIT | **No code copied.** Current revision is MIT licensed; this project remains an independent reimplementation and records attribution. |
| JoasASantos | "MIT" | absent | `null` | **No code copied.** A README claim without license text is ambiguous; treated as reference only. |
| Boreas37 | "MIT License — see LICENSE" | absent | `null` | **No code copied.** The referenced LICENSE file is missing from the cloned revision and the GitHub API reports no license. Treated as reference only. |

Attribution is retained in this document, in `docs/architecture.md`, and in the
project `NOTICE`. No upstream source file, comment block, license header, or
payload file was copied into php2SFScan. Detection behavior was independently
reimplemented from the publicly documented techniques and verified advisories.
The Assetnote MIT grant permits reuse; this project still chooses independent
implementation so that the safety limits and evidence model remain auditable. If
the JoasASantos or Boreas37 licenses are later clarified, re-review the
integration before copying any code.

## 1. assetnote/php2shell-scanner

### Project purpose
Command-line scanner for CVE-2026-109618 and CVE-2026-109619 in PHP applications.
It sends a minimal multipart control request followed by up to three crafted
multipart probes and decides whether the target exhibits a crash/differential
signal or advertises an unpatched PHP version.

### Supported CVEs and technologies
- CVE-2026-109618 — RCE via OOM corruption.
- CVE-2026-109619 — RCE via stale global state.
- Technology: PHP applications reachable over HTTP/HTTPS; a special retest for
  phpMyAdmin (`/show_config_errors.php`).

### Detection techniques (verified in `scanner.py`)
- Default path `/index.php`; URL paths preserved; `--path` / `--path-file`.
- Control request: 42-byte multipart body, boundary `x`.
- Probe bodies: 62 nested array keys, parts/sizes `(1 MiB, 4000)`, `(8 MiB, 1020)`,
  `(20 MiB, 1020)`; boundary empty; ~29 MiB total per tested path. Probing stops
  when the verdict settles.
- Verdict signals: in-band PHP fatal error
  (`Allowed memory size of ... bytes exhausted ... Unknown`), differential empty
  HTTP 500 after a non-empty control response, PHP-FPM 502/503/504, differential
  empty HTTP 200, and version banner comparison.
- Rejected statuses `{400, 403, 411, 413, 414, 417, 422, 429, 431}` are treated as
  "not parsed by PHP" and lead to INCONCLUSIVE, not vulnerable.
- `X-Powered-By` is used for version verdict; fixed table
  `8.2.35 / 8.3.36 / 8.4.27 / 8.5.12`.
- SAPI modes `auto`, `mod_php`, `fpm`; auto applies both rule sets.
- Redirects not followed by default; 10-hop limit when enabled.
- Custom headers; sensitive headers redacted in evidence dumps.
- Terminal output plus JSON; JSON contains only vulnerable hosts unless
  `--all-results`.

### Required dependencies
Python 3.9+, `h11>=0.14.0`, `tqdm>=4.64.0`. Docker image based on
`python:3.13-slim`.

### Entry points / public interfaces
`scanner.py` CLI (`-u/-l`, `-t`, `--timeout`, `-H`, `--sapi`, `--path`,
`--follow-redirects`, `-o`, `--all-results`). No importable public API is
documented; internal functions include `check_url`, `check_vulnerability`,
`crash_signal`, `version_verdict`, `build_probe_body`, `send_post`.

### Test coverage
No automated tests, fixtures, or CI configuration were present in the cloned
revision.

### License and redistribution requirements
The current revision contains a valid MIT `LICENSE` file (Copyright (c) 2026
Assetnote). Reuse is permitted; this project nevertheless keeps an independent
implementation and only uses documented behavior. Attribution is retained in
`NOTICE` and this audit.

### Potentially disruptive operations
The multipart probes are resource-exhaustion tests. The README itself warns of
false positives when the probe exceeds `memory_limit` and documents reproductions
on patched PHP 8.4.27 with `memory_limit` 2M–32M and PHP 8.3.36 at 128M with a
high `max_multipart_body_parts`. They can kill PHP-FPM workers.
**Classification: opt-in only. Never part of the default scan.**

### Output formats
Terminal human-readable output; JSON when `-o` is supplied (vulnerable-only by
default).

### Useful implementation details
- Explicit distinction between "probe rejected before PHP parsed it" and a crash
  signal.
- Differential control-vs-probe logic.
- Bounded response reads, gzip handling, sensitive-header redaction.
- Documented false-positive conditions, which are important uncertainty inputs.

### Duplicated or conflicting capabilities
- Duplicates JoasASantos's version table and CVE scope.
- Its "VULNERABLE" verdict conflates version-only suspicion with a crash signal;
  php2SFScan separates these.
- No CDN/WAF assessment; a request that reaches an edge may be misread.

### Integration risks
Heavy request bodies, worker disruption, false positives on low memory limits,
and single-banner conclusions. php2SFScan implements only a bounded, opt-in
instability check at 1 MiB maximum by default; it is capped at LIKELY and is
never used to claim RCE.

## 2. JoasASantos/php2shell-scanner

### Project purpose
Non-destructive-by-default scanner with an opt-in load probe for CVE-2026-109618
and CVE-2026-109619, plus reconnaissance, banner grabbing, version enrichment,
and an optional origin/WAF bypass mode.

### Supported CVEs and technologies
- CVE-2026-109618, CVE-2026-109619.
- PHP over HTTP/HTTPS; local PHP CLI (`--local`); phpinfo pages; WordPress and
  Drupal are used only as PHP-presence indicators.

### Detection techniques (verified in `php2shell_scan.py`)
- Version classification table matching both advisories
  (`< 8.2.35`, `< 8.3.36`, `< 8.4.27`, `< 8.5.12`; `< 8.2` = EOL).
- Version sources: `X-Powered-By`, `Server`, `X-PHP-Version`, exposed `phpinfo()`,
  robust raw-socket banner grab, PHP easter eggs, leak files
  (`composer.json`, `.env`, …).
- Presence: `PHPSESSID`, PHP headers, `.php` references, redirects, WordPress
  markers.
- Passive enrichment: SAPI / persistent worker inference, CDN/WAF/proxy markers,
  distro build markers, phpinfo `memory_limit` / `post_max_size` /
  `max_input_vars` / `disable_functions`.
- Confidence grading with explicit caveats for distro backports, proxies, and
  no-version inference.
- Opt-in load probe: 1500 parts × 4096 bytes (~6 MiB) × 5 requests, 1 req/s,
  classifies worker instability as SUSPECTED, not RCE.
- Recon: crt.sh, optional subfinder.
- Origin scan: resolves apex/www/common prefixes, filters known edge CIDRs, then
  sends direct-to-IP requests with the real Host and SNI.
- Optional Shodan/Censys enrichment.

### Required dependencies
Python standard library. Optional `subfinder`; optional Shodan/Censys credentials.

### Entry points / public interfaces
`php2shell_scan.py` CLI (`--local`, `--recon`, `--banner`, `--phpinfo-paths`,
`--deep-version`, `--origin-scan`, `--shodan-key`, `--censys-id`,
`--censys-secret`, `--probe`, `--probe-count`, `-f/--file`, `--threads`,
`--timeout`, `-o`, `--csv`). Internal `scan_target`, `classify`, `banner_grab`,
`run_probe`, `try_origin_bypass`.

### Test coverage
No automated tests, fixtures, or CI configuration were present in the cloned
revision.

### License and redistribution requirements
README states "MIT", but no LICENSE file exists in the cloned revision and the
GitHub API reports no license. Treated as reference only; no code copied.

### Potentially disruptive operations
- `--probe`: five ~6 MiB multipart requests, documented DoS risk.
- `--recon`: queries third-party certificate-transparency services and fans out
  to discovered subdomains.
- `--origin-scan`: discovers and directly contacts candidate origin IPs; this is
  exactly the hidden-origin scanning that php2SFScan must not perform
  automatically.
- Credentialed Shodan/Censys lookups disclose the target name to third parties.

**All three are excluded from php2SFScan's default scan.** php2SFScan only
supports an origin address explicitly supplied by the owner.

### Output formats
Terminal summary, JSON, CSV.

### Useful implementation details
- Per-CVE version classification and EOL handling.
- SAPI/persistent-worker relevance for CVE-2026-109619.
- Distro backport and proxy caveats as explicit confidence reducers.
- phpinfo parsing for exposure context without exploitation.
- Control/differential instability probe that explicitly says "SUSPECTED".

### Duplicated or conflicting capabilities
- Same PHP CVEs and fixed-version table as Assetnote.
- CDN/WAF markers overlap with php2SFScan's infrastructure detection and with
  Assetnote's implicit assumptions; infrastructure detection is kept in one
  module and never used as vulnerability evidence.
- Its version-only "VULNERABLE" status conflicts with evidence-based validation;
  php2SFScan maps it to POTENTIALLY/LIKELY, never CONFIRMED.

### Integration risks
Origin discovery/bypass is out of scope and unsafe without explicit owner input;
recon contacts unrelated hosts; load probes can disrupt workers; proxy banners can
be mistaken for origin versions; distro backports can make version comparisons
wrong.

## 3. Boreas37/CVE-2026-64638-PoC-XSS2Shell-

### Project purpose
PoC and defensive audit for the WordPress pre-auth reflected XSS on `wp-login.php`
(CVE-2026-64638) and the documented XSS2Shell escalation chain. Modes: `check`,
`audit`, `exploit`, `shell`, `zip`.

### Supported CVEs and technologies
- CVE-2026-64638 — WordPress core reflected XSS, CVSS 4.0 8.9, patched in 7.0.3.
- WordPress core; `wp-login.php`; REST API; application passwords; plugin upload
  for the lab-only RCE stages.

### Detection techniques (verified in `xss2shell.py`)
- `check`: POST `log=< area id=ajaxurl href=/?rest_route=/>&pwd=x&wp-submit=Log+In`
  to `/wp-login.php`; asserts reflection of `area id=ajaxurl` or `ajaxurl`.
- Version fingerprint from `<meta name="generator" content="WordPress X.Y.Z">`.
- `audit`: version check (`< 7.0.3`), reflection check, sensitive file probes,
  security headers, REST user enumeration, letter grade.
- Nuclei template: two parser-differential payloads; matchers require
  `id="ajaxurl"`, `<area`, `Error:` and a `text/html` response.
- Full chain (`exploit`, `shell`, `zip`): trigger form, OAuth application
  password, REST page creation, plugin zip/webshell upload, command execution.

### Required dependencies
Python 3.8+ standard library. Nuclei is optional for the template.

### Entry points / public interfaces
`xss2shell.py {check,audit,exploit,shell,zip}` CLI; `nuclei-CVE-2026-64638.yaml`.

### Test coverage
No automated tests, fixtures, or CI configuration were present. The README claims
the Nuclei template was verified against vulnerable 6.9.4 and patched 7.0.3+
installations; this audit did not reproduce that claim.

### License and redistribution requirements
README and source state MIT and point to a LICENSE file, but no LICENSE file exists
in the cloned revision and the GitHub API reports no license. Treated as reference
only; no code or payload file copied.

### Potentially disruptive operations
`exploit`/`shell`/`zip` perform the RCE chain, including plugin upload and remote
command execution. They are **excluded**. The `audit` mode requests sensitive
paths (`wp-config.php.bak`, `.git/config`, debug logs) and enumerates REST users;
php2SFScan does not run these by default.

### Output formats
Terminal output only; Nuclei template emits standard Nuclei results.

### Useful implementation details
- The parser-differential payload and response markers.
- Control-vs-probe thinking for reflection.
- Recognition that the XSS is only the first stage and the RCE chain requires a
  logged-in administrator and social engineering.
- Authoritative remediation: WordPress 7.0.3, backported through 4.7.

### Duplicated or conflicting capabilities
- Its `check` marks any response containing the substring `ajaxurl` as
  "likely vulnerable"; normal WordPress pages can contain that identifier.
  php2SFScan requires a control request, the exact live-element marker, an HTML
  content type, and reproducibility.
- Version-only conclusions overlap php2SFScan's WordPress version assessment.
- The audit's sensitive-file checks overlap generic hardening checks and are not
  evidence for this CVE; they are not integrated as vulnerability findings.

### Integration risks
XSS indicator ≠ RCE; payload reflection can be blocked/transformed by a CDN/WAF;
version meta tags are often removed; the full chain must never run automatically.

## 4. Authoritative vulnerability facts used

These facts were re-verified on **2026-10-24** against the NVD 2.0 API and the
php-src/WordPress GitHub Security Advisories. The machine-readable record is
`CVE_VERIFICATION` in `php2sfscan/knowledge.py`; it is not taken from a scanner's
hard-coded claim.

### CVE-2026-109618 / CVE-2026-109619 (PHP)
- NVD published 2026-10-21; both have NVD status "Analyzed" as of 2026-10-24.
  Both are critical (CVSS 4.0 9.2; NVD CVSS 3.1 9.8 for 109618, 8.1 for 109619).
- Affected ranges are branch-specific and differ in their first affected release:
  - 109618: 7.3.0–<8.2.35, 8.3.0–<8.3.36, 8.4.0–<8.4.27, 8.5.0–<8.5.12.
  - 109619: 5.4.0–<8.2.35, 8.3.0–<8.3.36, 8.4.0–<8.4.27, 8.5.0–<8.5.12.
  - PHP 7.2 and earlier are outside the 109618 range; no upstream fix exists for
    affected EOL branches.
- Advisories: GHSA-w8hw-w9fx-j79w (109618), GHSA-6wmf-4rv5-p3rp (109619).
- 109618: OOM `longjmp()` leaves request memory uninitialized; cleanup may read or
  branch on it. 109619: stale global state points into freed request memory across
  persistent-worker requests. 109619 is primarily relevant to persistent-worker
  SAPIs; per-request CGI is materially less exposed.
- Both require request-level preconditions; a version banner alone cannot prove
  exploitability, and a crash/500 cannot prove RCE. Distribution backports require
  independent package verification.

### CVE-2026-64638 (WordPress)
- NVD published 2026-08-07; status "Awaiting Analysis" as of 2026-10-24; CVSS 4.0
  8.9. The vendor advisory and release notice are the authoritative sources used.
- Pre-auth reflected XSS on the login screen; escalation to RCE requires a
  logged-in administrator, social engineering and explicit user interaction.
- **7.0.3** contains the fix. The vendor backported it to every branch from 4.7
  through 6.9; the branch fixed versions are recorded in
  `WORDPRESS_FIXED_BRANCHES` (for example 6.9.6, 6.8.7, 5.9.14 and 4.7.34).
  WordPress release notice:
  https://wordpress.org/news/2026/08/wordpress-7-0-3-release/
- GitHub advisory: GHSA-52p2-r8wf-jcrf. NVD: CVE-2026-64638.
- An XSS reflection is not proof of RCE. A version below its branch fixed version
  is suspicion unless behavior is observed; even observed reflection does not
  demonstrate the full chain.

## 5. Integration decisions

1. **Reimplement, do not copy.** Assetnote now has a valid MIT license, but
   php2SFScan still implements the documented behavior independently so the
   safety limits and evidence model remain auditable. JoasASantos and Boreas37
   have no confirmed license grant in the audited revisions. Attribution is
   preserved in `NOTICE` and this audit.
2. **Default scan stays non-destructive.** No multipart resource-exhaustion probe,
   no origin discovery, no recon fan-out, no exploit stages, no shell/plugin upload.
3. **PHP active check is opt-in.** `--active-probes` plus `--authorized` plus an
   explicit confirmation (or `--yes`) enables a bounded, single 1 MiB instability
   probe (configurable up to 8 MiB). It can only reach LIKELY_VULNERABLE.
4. **Version-only results are suspicion.** The central engine maps them to
   POTENTIALLY/LIKELY, never CONFIRMED.
5. **WordPress detection is safe and separate from exploitation.** Control POST +
   parser-differential POST; exact live-element marker; HTML content type;
   reproducibility; no shell, OAuth, REST write, or plugin upload.
6. **CDN and WAF are infrastructure, not vulnerability evidence.** They are
   detected in dedicated modules and only influence origin-attribution confidence
   and limitations.
7. **Origin testing only with explicit input.** `--origin-ip` is the only way to
   contact a separate origin; the owner must supply it and attest authorization.
   No discovery, CIDR guessing, or hidden-origin bypass.
8. **Central validation is mandatory.** Detectors emit `Evidence`; only
   `EvidenceValidationEngine` produces a verdict. Detectors cannot set or override
   verdicts.
9. **Excluded upstream features** (documented as unimplemented): crt.sh/subfinder
   recon, Shodan/Censys, automatic origin discovery/bypass, `.env`/leak-file
   probing, full XSS2Shell RCE chain, plugin upload/webshell, resource-exhaustion
   probes at upstream sizes, local `php -r` scanning.
10. **One entry point, one coordinator.** `php2SFScan` exposes domain, IP,
    combined and CDN-aware modes through one launcher, one orchestrator and one
    validation/reporting pipeline. No separate component scanners exist.
11. **CDN-aware observation is explicit.** `--cdn-aware` records DNS/HTTP/TLS
    edge observations and keeps CDN and WAF detection separate. It never
    discovers an origin.
12. **Safe validation is bounded and optional.** WordPress repeats the benign
    control and two parser-differential POSTs; PHP repeats only passive
    version/SAPI collection. Scope is revalidated and requests are counted.
13. **Verification limitation.** No upstream automated tests existed to import.
    The facts above were verified from source and authoritative advisories; the
    integration has its own tests (see `docs/testing.md`).
