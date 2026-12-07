# TLS certificate fixtures — tests only

The keys and certificates in this directory are deterministic fixtures used by
`python/tests/tls_fixture.py` and the local TLS tests. They exist only to test
valid, expired, self-signed, and wrong-host certificate handling.

- **Never** deploy these private keys or certificates to a real server.
- Do not reuse them for staging or production endpoints.
- They are not credentials and must not be treated as secure private keys.
- Tests must bind only to local loopback fixtures; they must not contact a public target.
- If the fixture format is changed, update the TLS tests and keep the certificate
  validity/hostname cases explicit.

Where practical, future test refactors may generate ephemeral fixtures at runtime;
the current files are retained to preserve the existing tested cases.
