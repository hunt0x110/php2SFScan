# Architecture

`php2SFScan` is intentionally layered so that infrastructure discovery,
vulnerability testing and verdict generation cannot silently influence each
other.

## Data flow

```
CLI (cli.py) / interactive menu (ui.py)
  -> command mode: scan-domain | scan-ip | scan-both | bare target
  -> scope normalization/authorization (scope.py)
  -> DNS resolution + address policy (dns.py, scope.py)
  -> bounded HTTP client with pinning/budget/redaction (http.py)
  -> infrastructure assessment
       CDN (cdn.py) | WAF (waf.py) | reverse proxy (cdn.py) | origin attribution (origin.py)
  -> CDN-aware enrichment (cdn.py: CDNDetector.enrich)
  -> technology fingerprinting (fingerprint.py, knowledge.py)
  -> detectors
       PHPDetector (php_detector.py)        -> Evidence
       WordPressDetector (wp_detector.py)   -> Evidence
  -> false-positive annotation (false_positive.py)
  -> CENTRAL VALIDATION (evidence.py)       -> ValidationDecision
  -> finding assembly (findings.py)          -> Finding
  -> reporting (reporting.py)                -> terminal / JSON
  -> optional safe validation (safe_validation.py) -> second observation pass
```

The launcher `php2SFScan` and the packaged console script both call
`php2sfscan.cli:main`. There is one entry point. `scan-domain`, `scan-ip`,
`scan-both`, the CDN-aware domain scan and the interactive menu all use the same
coordinator, detectors, validation engine and reporting code.

The orchestrator (`orchestrator.py`) owns the sequence. Detectors receive the
shared `HTTPClient`, infrastructure results and fingerprints, and return a list
of `Evidence`. They never build a `Finding` and never produce a verdict.

## Security invariants

1. **One verdict authority.** `EvidenceValidationEngine.validate()` is the only
   code path that returns a verdict. Unknown vulnerability IDs, unknown policy
   handlers, unregistered evidence shapes and detector-supplied
   `claimed_verdict`/`override` fields cannot be confirmed.
2. **Evidence is observations, not conclusions.** `Evidence` contains what was
   observed, expected signals, reproducibility, failure flags, limitations and
   contradictions. The engine applies a registered policy and records every
   check.
3. **Infrastructure is not vulnerability evidence.** CDN/WAF/origin results
   influence confidence and limitations only. A CDN or WAF response alone
   produces `INCONCLUSIVE`, not a vulnerability finding.
4. **Network failures are not vulnerabilities.** Timeouts, DNS failures and
   connection errors produce `INCONCLUSIVE`. A generic HTTP 500 is not proof.
5. **No implicit exploitation.** A crash, worker instability or XSS reflection
   never becomes an RCE claim. `Finding.exploit_chain_verified` is always
   `false`; attack-path types distinguish `theoretical`, `inferred`,
   `demonstrated` and `verified` (the last is never claimed by this scanner).
6. **Scope is enforced before traffic.** Hosts/URLs/wildcards/IPs/CIDRs are
   loaded explicitly. Resolved addresses are validated, then pinned. Every
   redirect hop is revalidated and must keep the same scheme, host and port.
   Malformed, missing-`Location`, credential-bearing, cross-host, cross-port,
   protocol-changing and looping redirects are refused before contact; the final
   endpoint/status is recorded.
7. **Resource bounds are universal.** Every request consumes a shared budget and
   rate limiter. Connect/read timeouts, retry caps, response-size caps and a
   cancellation token bound every operation.
8. **Redaction is applied at assembly.** Sensitive request/response headers and
   common credential patterns are redacted before serialization. Explicit origin
   response headers are redacted too.

## Request accounting

`RequestStats` records actual network activity. The counters are not inferred
from stage outcomes:

| Counter | Definition |
|---|---|
| `attempts` | Each budgeted HTTP request attempt, including retries and every followed redirect hop. A budget refusal is not counted as an attempt. |
| `responses` | HTTP responses actually received, including redirect and error statuses. |
| `failures` | Completed attempts that failed at the transport/protocol/TLS layer (timeout, DNS, handshake, protocol error, connection error). Redirect and scope refusals are recorded separately. |
| `redirects_refused` | Redirect responses refused by policy before the next hop was contacted (cross-origin, scheme/port change, loop, malformed, credentials, limit). |
| `bytes_sent` | Request body bytes actually written; header bytes are excluded. |
| `bytes_received` | Response body bytes actually read, after the configured response-size cap; header bytes are excluded. |
| `tls_attempts` | TLS inspection connections attempted by the separate TLS stage (0 or 1 per scan). These are not HTTP attempts. |
| `tls_failures` | TLS inspection connections that failed, including verification, handshake, timeout, DNS and refusal failures. |
| `budget_exceeded` | Set when an attempt or redirect hop was denied because the shared request budget was exhausted. No phantom attempt is added. |

Stage request counts are derived from the same counters. The active-probe stage
subtracts its own requests from the passive PHP stage so the two stages do not
double-report them.

## Modules

| Module | Responsibility |
|---|---|
| `models.py` | Dataclasses for signals, infrastructure, evidence, decisions, findings, tests and reports. |
| `errors.py` | Scope, authorization, cancellation and budget exceptions. |
| `scope.py` | Target normalization, scope files, private/forbidden address policy, rate limiter and cancellation token. |
| `dns.py` | Bounded resolver with optional dnspython CNAME-chain support and a stdlib fallback. |
| `http.py` | Pinned HTTP/HTTPS client, redirect policy, budgets, retries, TLS metadata, redaction. |
| `cdn.py` | Multi-source CDN detection (Cloudflare, Akamai, Fastly, CloudFront, Azure Front Door, Sucuri, Imperva, Bunny) and reverse-proxy detection. Signals are correlated by source so a single header cannot produce `DETECTED`. |
| `waf.py` | Heuristic WAF identification and control/test interference assessment. |
| `origin.py` | Origin attribution confidence (edge vs direct); never discovers an origin. An explicit `--origin-ip` response is stored separately and does not relabel edge-derived vulnerability evidence. |
| `fingerprint.py` | PHP/WordPress technology and version observations, evidence-based PHP SAPI detection with source/confidence, conflicts and unknown states. |
| `knowledge.py` | Verified CVE facts, fixed versions, branch backports, references, preconditions, impact, remediation, verification metadata and the policy registry. |
| `php_detector.py` | Passive PHP version/SAPI analysis and the opt-in bounded multipart probe. |
| `wp_detector.py` | Benign control + two parser-differential `wp-login.php` POSTs; exact live-element marker checks. |
| `evidence.py` | Central validation policies for `php_oom`, `php_stale_state` and `wordpress_xss`. |
| `false_positive.py` | Annotation-only quality checks; cannot create or change verdicts. |
| `findings.py` | Central finding construction from evidence + a validated decision. |
| `orchestrator.py` | End-to-end pipeline, target kind/mode metadata, CDN-aware enrichment, test outcomes, report assembly. |
| `reporting.py` | Terminal and JSON rendering, safe-validation sections, attribution. |
| `safe_validation.py` | Bounded second observation pass for eligible findings; revalidates scope and records its own requests. |
| `ui.py` | Compact banner, six-option menu, configuration display, verdict summary and safe-validation display. |
| `cli.py` | Single entry point, command modes, interactive menu, authorization/confirmation gates, concurrency, signals, report saving, exit codes. |

## TLS inspection

`fetch_tls_info()` runs in its own stage for HTTPS targets before HTTP
discovery. It flattens nested certificate RDN tuples and accepts DNS/IP SAN
entries. Verification failures (expired, hostname mismatch, untrusted), timeouts,
refusals and handshake errors set an explicit error and `metadata_complete:
false`; no subject, issuer, SAN or serial values are fabricated. A TLS failure is
recorded as `failed` but does not abort later CDN/WAF/detection stages. Attempts
and failures are counted separately from HTTP attempts.

## CDN detection

Independent source groups are DNS CNAME chains, HTTP headers and TLS
certificate issuer/subject. Multiple signals from one group are correlated and
count once. The state machine:

- `DETECTED` — at least two independent source groups with a strong
  provider-specific header and a sufficient score, or multiple strong
  correlated provider headers (MEDIUM confidence, with an explicit limitation).
- `SUSPECTED` — a single source/header, ambiguity between providers, or
  insufficient signal.
- `NOT_DETECTED` — HTTP collection succeeded and no provider indicators were
  observed. This does **not** prove direct origin access.
- `UNKNOWN` — collection failed so no conclusion is possible.

`CDNDetector.enrich()` is called after WAF and origin assessment. It records
DNS, HTTP and TLS observations, reverse-proxy context, WAF interference and
origin attribution on the `CDNResult` and sets `cdn_aware`. The report and every
finding carry that context. CDN-aware mode adds an explicit limitation when an
edge is detected because the origin's PHP/WordPress state can differ. An IP scan
cannot use `--cdn-aware`; a combined scan must run the domain and IP separately.

## Target modes

`scan-domain` requires hostnames, `scan-ip` requires IP literals, and `scan-both`
requires a domain followed by an IP. The combined scan treats them as two
authorized targets; it does not infer that the IP is the domain's origin. A bare
target remains accepted for backward compatibility. Each report records
`target_kind`, `mode`, and `cdn_aware`.

## Safe validation

The optional pass in `safe_validation.py` revalidates scope and DNS before any
traffic. WordPress findings repeat the benign control and two parser-differential
login POSTs. PHP findings re-fetch the passive version/SAPI surface and recheck
per-CVE classification without resending the active probe. The pass records its
real request/byte counts and returns `REPRODUCED`, `CONSISTENT`,
`NOT_REPRODUCED`, `BLOCKED`, `INCONCLUSIVE` or `UNAVAILABLE`. The overall status
distinguishes `completed`, `partial`, `failed`, `timeout`, `cancelled` and
`unavailable`; failures and cancellation are never reported as success. Each
eligible finding stores its own fresh result. The pass never changes a version
signal into proof of exploitation.

The interactive menu asks before this pass; answering `no` records that nothing
was re-run and returns to the menu. Selecting `[6] Exit` prints exactly
`Good bye hunter` and exits. Non-interactive mode never prompts.
`--safe-validation` runs it automatically.

## PHP active probe

`build_bounded_probe_body()` creates one multipart body (default 1 MiB, hard
maximum 8 MiB), far below the upstream resource-exhaustion sizes. It is sent
once, after a successful benign control, only when both authorization and
confirmation are present. Recognized signatures are limited to:

- a PHP `Allowed memory size ... bytes exhausted ... Unknown` signature;
- a differential empty 500 after a non-empty control;
- PHP-FPM 502/503/504;
- a differential empty 200.

Only the first can reach `LIKELY_VULNERABLE`, and only with a successful control
and a vulnerability-consistent version/SAPI. Generic worker differentials are
`POTENTIALLY_VULNERABLE`; patched versions plus a differential are
`INCONCLUSIVE` with a recorded contradiction. RCE is never claimed.

## WordPress XSS detector

The detector posts a benign username control and two parser-differential
payloads (`< area id=ajaxurl ...>`) to `wp-login.php`. Confirmation requires:

- a successful benign control;
- the exact live-element marker (`<area` plus `id=ajaxurl`) in an HTML response;
- the control not being reflected the same way;
- two successful, reproducible probes;
- no entity-escaping of the live element.

A patched version plus a reproduced marker becomes `LIKELY` with a contradiction.
The detector never authenticates, calls the REST API, uploads a plugin, creates
an application password, or executes a shell.

## Excluded features

Based on the upstream audit, the following are deliberately not implemented:
crt.sh/subfinder recon, Shodan/Censys, automatic origin discovery/bypass,
hidden-origin scanning, `.env`/leak-file probing, the XSS2Shell OAuth/REST/plugin
upload/shell chain, upstream-size resource-exhaustion probes, and local
`php -r` scanning.

See `docs/upstream_audit.md` for the evidence behind these decisions.
