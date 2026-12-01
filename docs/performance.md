# Performance

The 2.1 release changes two things on the request path. Both are measured, and
both keep the existing guarantees (pinned DNS answers, same-origin redirects, a
hard request budget and a shared rate limit).

## 1. Rate limiter: token bucket with a bounded burst

Before 2.1, `RateLimiter.acquire()` slept `1 / rate` seconds before **every**
request. A stage that legitimately sends a control request followed by two
probes therefore paid the full interval three times even when the budget allowed
those requests to go out back to back.

2.1 uses a token bucket:

- `burst = ceil(rate)`, so `--rate 2` permits at most two immediately
  consecutive requests;
- tokens refill at exactly `rate` per second, so the long-run average is
  unchanged;
- cancellation is still checked before waiting and while waiting.

Measured on the local fixture suite: the full test suite dropped from
**80.55 s to 71.44 s** without changing any test outcome.

## 2. HTTP keep-alive connection reuse

Before 2.1 every request opened a new TCP connection and, for HTTPS, a new TLS
handshake (`Connection: close`). A WordPress stage sends a discovery request, a
control request and two probes — four handshakes to the same pinned endpoint.

2.1 pools idle connections per `(scheme, host, port, pin, SNI)` key, sets
`TCP_NODELAY` on every socket, reuses a pooled connection when the response did
not ask to close, and transparently retries once on a fresh connection if a
pooled socket turned out to be stale. Servers that answer `Connection: close`
(Apache without keep-alive, many PHP-FPM front ends, the bundled fixtures) are
handled exactly as before: the connection is closed and nothing is pooled.

### Measurement

Reproduce from the project root:

```bash
python3 tools/bench_keepalive.py
```

Two recorded runs on a local Linux machine (Python 3.14, loopback, server with
`TCP_NODELAY` on, which is how nginx/Apache behave), 12 requests, median of 5:

```
requests=12 median-of-5 (server TCP_NODELAY on)
no keep-alive :     77.9 ms  (  6.49 ms/request)
keep-alive    :     10.6 ms  (  0.89 ms/request)
speedup       :     7.33x
```

```
requests=12 median-of-5 (server TCP_NODELAY on)
no keep-alive :    163.0 ms  ( 13.58 ms/request)
keep-alive    :     17.9 ms  (  1.49 ms/request)
speedup       :     9.11x
```

Loopback timings vary with scheduler load, so the reported range is **7.3x to
9.1x**; the per-request difference (roughly 6–14 ms saved) is the stable part.

### Caveat

Loopback has a near-zero handshake cost, so the real-world gain on a remote
target is larger, not smaller: a fresh TCP+TLS handshake to a remote host costs
one or more round trips. The gain applies only to servers that allow connection
reuse; against a server that sends `Connection: close` the scanner behaves as it
did in 2.0 and the measurement would show no change.

The pool is bounded (`2` idle connections per key, `15 s` idle timeout) and is
closed explicitly when a scan finishes.

## 3. Detection work that costs requests stays opt-in

Deeper evidence costs requests, so it is not enabled by default:

- `--active-probes` still sends exactly one bounded control request and one
  bounded probe (2 requests), unchanged from 2.0;
- `--deep-fingerprint` adds at most 2 same-origin `GET` requests and merges the
  observations into the fingerprint;
- `--safe-validation` repeats the read-only observation pass.

Version consensus, conflict detection and the exploitability assessment add no
network traffic; they only interpret evidence the scanner already collected.
