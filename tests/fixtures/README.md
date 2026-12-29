# Byngonet TLS Test Fixtures

These fixtures are test-only credentials and certificates used by the
Byngonet TLS 1.3 connector and secure-connection tests.

## Runtime fixtures

The Rust tests load these DER files directly using `include_bytes!`.

| File | Purpose |
|---|---|
| tls-test-ca.der | Trusted test certificate authority |
| tls-test-cert.der | Trusted server certificate |
| tls-test-key.der | Trusted server PKCS#8 private key |
| tls-test-wrong-san-cert.der | Server certificate with mismatched IP SAN |
| tls-test-wrong-san-key.der | Corresponding server PKCS#8 private key |
| tls-untrusted/server-cert.der | Server certificate signed by an untrusted CA |
| tls-untrusted/server-key.der | Corresponding server PKCS#8 private key |

## Test identities

### Trusted server

- CA: Byngonet Test CA
- Server subject: CN=127.0.0.1
- Subject Alternative Name: IP 127.0.0.1
- Server key: ECDSA P-256

### Wrong-SAN server

- Signed by: Byngonet Test CA
- Server subject: CN=127.0.0.1
- Subject Alternative Name: IP 127.0.0.2
- Server key: RSA 2048

This certificate exercises endpoint IP SAN verification failure.

### Untrusted server

- CA: Byngonet Untrusted Test CA
- Server subject: CN=127.0.0.1
- Subject Alternative Name: IP 127.0.0.1
- Server key: RSA 2048

This certificate exercises trust-chain verification failure.

## Local generation materials

Additional PEM certificates, private keys, CSRs, extension configuration
files, and serial-number files may exist locally alongside the runtime
fixtures. They are generation materials, not runtime dependencies.

The exact original OpenSSL generation commands have not been established.
Do not assume that regenerating certificates will preserve their existing
DER bytes.

## Security handling

All credentials in this directory are test-only.

- Never reuse these private keys for production identity or authentication.
- Keep private-key files restricted to the local test environment.
- Do not commit local private-key generation materials.
- Do not weaken production certificate verification to accommodate tests.

Regenerating certificates requires validating their key pairs, trust chains,
SANs, validity periods, and corresponding DER files.
