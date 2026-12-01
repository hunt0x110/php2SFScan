# Testing

All automated tests run against **local loopback fixtures**. No test contacts a
public target, certificate-transparency service, search engine or third-party
API. The fixture servers (`tests/fixture_server.py` and `tests/tls_fixture.py`)
are synthetic lab targets and are never described as real vulnerable systems.

## Running

```bash
python3 -m pytest -q
```

The suite has no mandatory third-party dependency beyond `pytest` itself.
`dnspython` is optional; the standard-library DNS fallback is exercised
implicitly by the resolver code path.

## Fixtures

`tests/fixture_server.py` starts a `ThreadingHTTPServer` on `127.0.0.1:0` with
per-scenario handlers and a request log used to assert actual network activity:

| Scenario | Purpose |
|---|---|
| `clean` | No PHP/WordPress indicators; all tests not applicable. |
| `wordpress_vulnerable` | WordPress 6.9.4; `wp-login.php` reflects the exact live element. |
| `wordpress_patched` | WordPress 7.0.3; payload is entity-escaped. |
| `wordpress_reflect_all` | Both control and payload are reflected; contradiction path. |
| `wordpress_waf_block` | Benign control succeeds, payload gets a Sucuri-style 406. |
| `php_vulnerable` | PHP 8.3.14, mod_php/persistent worker; control succeeds and the bounded probe gets the memory-exhaustion signature. |
| `php_patched` | PHP 8.4.27; probe returns a normal response. |
| `php_patched_oom` | PHP 8.4.27 plus a probe differential; contradiction path. |
| `php_eol` | PHP 7.4.33; EOL version-only path. |
| `php_rejecting_probe` | Probe is rejected with HTTP 413 before parsing; no conclusion. |
| `php_control_failure` | Control returns HTTP 500; probe must not be sent. |
| `ambiguous_php` | Body-only `.php` reference; `POSSIBLE`, not `DETECTED`. |
| `php_no_version` | PHP marker without a version; detector runs and stays inconclusive. |
| `error_page` | HTTP 500 with no body; `INSUFFICIENT_EVIDENCE`. |
| `empty_response` | Empty successful response; `INSUFFICIENT_EVIDENCE`. |
| `misleading_headers` | Non-PHP `X-Powered-By` plus a PHP server marker; conflict recorded. |
| `conflicting_wordpress` | WordPress markers coexist with a different CMS generator. |
| `cdn_cloudflare` | Multiple correlated Cloudflare headers. |
| `redirect_same_host` | Same-origin relative redirect to a WordPress surface. |
| `redirect_absolute` | Same-origin absolute redirect. |
| `redirect_chain` | Two-hop bounded redirect chain. |
| `redirect_loop` | Self-referential redirect; loop must be refused. |
| `redirect_malformed` | Malformed `Location` value. |
| `redirect_no_location` | Redirect status without `Location`. |
| `redirect_credentials` | `Location` containing credentials; must be refused/redacted. |
| `redirect_cross_host` | Cross-host redirect; must be refused before contact. |
| `redirect_disallowed_ip` | Link-local metadata address; must be refused before contact. |
| `redirect_protocol` | HTTPS-to-HTTP/HTTP-to-HTTPS scheme change; refused. |
| `redirect_timeout` | Redirect destination stalls; timeout reported truthfully. |
| `technology_redirect` | WordPress/PHP surface reached only through a redirect. |
| `large_body` | 500 KB response for bounded-read tests. |

`tests/tls_fixture.py` starts an HTTPS server using the certificates in
`tests/certs/` and supports these modes:

| Mode | Purpose |
|---|---|
| `valid` | Certificate chains to the local test CA; complete metadata. |
| `expired` | Expired certificate; verification fails with no fabricated metadata. |
| `wrong_host` | Certificate is not valid for `localhost`; hostname mismatch. |
| `untrusted` | Self-signed certificate; untrusted-issuer failure. |
| `fail_first_connection` | Resets the first TLS connection, then serves later HTTP requests; proves a failed TLS stage does not stop unrelated stages. |
| `close_after_responses` | Optional bounded-lifecycle mode for listener-close tests. |

Every fixture finding is marked `SYNTHETIC LAB FIXTURE — not a real
vulnerability` when the `synthetic` option is enabled in tests.

## Coverage summary

| Area | What is verified |
|---|---|
| Scope (`test_scope.py`) | URL normalization/rejection, private and forbidden addresses, scope-file hosts/URLs/wildcards/CIDRs, explicit-origin authorization, cancellation, rate limiter. |
| Knowledge (`test_knowledge.py`) | Every fixed-version boundary for PHP 8.2/8.3/8.4/8.5, EOL handling, PHP affected-range starts, WordPress 7.0.3 and per-branch backport boundaries, branch-only unknown handling, distro backport risk, verification metadata/sources/dates, policy/reference presence. |
| Validation (`test_evidence.py`) | Unknown CVE refusal, detector-claim ignoring, generic 500/timeout/DNS/connection handling, blocked-control rules, CDN/WAF non-evidence, PHP version-only and behavioral policies, persistent-worker cap, all WordPress XSS branches, `NOT_APPLICABLE` versus `INCONCLUSIVE`, confidence ordering. |
| Fingerprinting (`test_fingerprint.py`) | PHP headers/cookies/body-only, evidence-based SAPI/provenance, nginx/Apache/LiteSpeed non-inference, explicit FPM/FastCGI/CGI/mod_php/phpinfo cases, contradictory and missing SAPI evidence, WordPress generator/asset/header markers. |
| Technology (`test_technology.py`) | `DETECTED`/`POSSIBLE`/`NOT_DETECTED`/`INSUFFICIENT_EVIDENCE`, conflict recording, forced PHP/WordPress behavior, forced runs without a signal remaining `INCONCLUSIVE`, authorization/private-scope controls preserved. |
| CDN (`test_cdn.py`) | Cloudflare, Akamai, Fastly and CloudFront detection, single-header suspicion, correlated-header MEDIUM, ambiguity, HTTP-failure `UNKNOWN`, TLS source, reverse proxy. |
| WAF (`test_waf.py`) | Provider markers, control/test differential, bare 403 non-attribution, CDN-only non-attribution, disabled/failed control. |
| HTTP (`test_http.py`) | Header/text redaction, header parsing rejection, budget enforcement, response-size cap, cross-host redirect refusal, validator refusal, pinning, insecure-TLS plumbing. |
| TLS (`test_tls.py`) | Nested-RDN/SAN parsing, valid metadata, expired/wrong-host/untrusted failures, timeout/refusal diagnostics, explicit incomplete metadata, isolated TLS failure with continuing HTTP/detection, TLS attempt/failure counters. |
| Redirects (`test_redirects.py`) | No-redirect baseline, relative/absolute/chain following, final URL/status, loop detection, malformed/missing/credential `Location` rejection, cross-host/link-local/scheme refusal before contact, timeout truthfulness, redirect limit, per-hop scope revalidation. |
| Detectors (`test_detectors.py`) | Probe size bounds, signature classification, mod_php exclusion, differential cases, login URL construction. |
| Active probe (`test_active_probe.py`) | `skipped`/`not_applicable`/`completed`/`failed`/`blocked` statuses, exact request counts, forced-PHP execution, rejection without a conclusion, control failure, budget exhaustion, LIKELY cap, probe-size metadata. |
| Orchestrator (`test_orchestrator.py`) | Clean/vulnerable/patched/WAF/contradiction flows, active-probe authorization and LIKELY cap, budget exhaustion, cancellation, private-scope refusal, unreachable target, redirect refusal treated as `INCONCLUSIVE`, single error entry per failure, no origin discovery, synthetic labels, schema/version/verdict metadata. |
| Reporting (`test_reporting.py`, `test_report_schema.py`) | JSON integrity, schema consistency, summary counters recomputed from final findings, `NOT_APPLICABLE` accounting, failed/blocked stage truthfulness, terminal/JSON agreement, technology assessment text, required terminal sections, credential redaction, ANSI/control-character handling, atomic write failure and preservation of unrelated report files. |
| CLI (`test_cli.py`, `test_cli_commands.py`, `test_cli_options.py`) | Help/version, missing/invalid/unauthorized arguments, active-probe confirmation, JSON/terminal/file/stdout output, quiet mode, multi-target envelope, scope error, authorization warning, exit codes, `scan-domain`, `scan-ip`, `scan-both`, every option and alias with observable effects, numeric bounds, `--cdn-aware`, redirect toggle, TLS insecure toggle, force flags, `--report`, `--report-path`, `--list`, `--url`, `--output`, `--safe-validation`, `--no-color`, interactive yes/no and no-procedure paths. |
| Menu/UI (`test_cli_menu.py`, `test_ui.py`) | Compact banner identity and line count, options 1-6, configuration fields and secret absence, all scan actions, domain/IP validation, authorization refusal, invalid/empty input, report uniqueness, EOF termination, exact `Good bye hunter` farewell, non-TTY help behavior. |
| Safe validation (`test_safe_validation.py`) | No-eligible path, WordPress reproduction without RCE stages, passive PHP recheck without active probe, fresh per-finding results, scope revalidation, cancellation/timeout/DNS/network failure distinctions, mixed targets storing an explicit per-report `unavailable`, ineligible findings not offered. |
| Origin/false positives (`test_origin.py`, `test_false_positive.py`) | Origin confidence branches and annotation-only false-positive review. |
| 2.1 upgrades (`test_upgrades.py`) | Rate-limiter burst ceiling and prompt cancellation, connection reuse across requests with `Connection: close` respected, multi-source version consensus (agreement raises confidence, disagreement records a conflict), bare `X-PHP-Version` parsing, deep-fingerprint merge order, and exploitability requirement states for each CVE policy. |

## End-to-end verification

The automated suite exercises the modules in-process. A separate local E2E pass
runs the real `./php2SFScan` executable in subprocesses against the fixtures and
independently parses the emitted JSON. It verifies:

- clean, PHP, WordPress, redirect, error, CDN and active-probe scans;
- JSON schema keys, verdict validity, and summary/test counters;
- TLS valid, expired, wrong-host, untrusted, insecure and isolated-failure modes;
- safe-validation available/unavailable paths and report-file writes;
- the PTY-driven interactive menu (exit, scan, report creation, EOF).

The E2E harness is local-only and is not part of the unit-test count below. No
public target is contacted. Run it explicitly:

```bash
python3 tests/e2e_local.py
```

The current revision records 226 passing E2E checks and zero failures on this
machine.

## Recorded result

Environment: Python 3.14.4, pytest 9.1.1, dnspython 2.8.0, Linux.

```
$ python3 -m pytest -q
380 passed in 77.70s
```

The exact duration varies by machine. The count above is the count observed for
this revision; re-run the command to confirm it in your environment.

## Known testing limitations

- No real vulnerable PHP/WordPress installation was scanned. Findings are
  synthetic fixture behavior only.
- TLS fixtures cover a local CA, expired, wrong-host and untrusted certificates.
  Real-world certificate chains, client-certificate requirements, proxies and
  middlebox interception can differ and are not simulated.
- DNS CNAME detection is unit-tested with synthetic `DNSInfo`; live CNAME
  behavior depends on the environment resolver and is not contacted in tests.
- Concurrency is tested with two local clean targets; race/cancellation behavior
  under sustained external load is not simulated.
- The active probe is tested at the minimum 1 MiB size to keep the suite fast; the
  8 MiB maximum is tested only for body-construction bounds.
- The scanner intentionally does not reproduce the XSS2Shell RCE chain, so there
  is no end-to-end exploit-chain test. That is a scope decision, not missing
  coverage.
- Live target testing against a real authorized domain or IP has not been
  performed. It requires an explicit target and authorization from the owner.
