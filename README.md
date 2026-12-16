# hanzo.ai/tls

Post-quantum-first, zero-P256 TLS 1.3 library for Hanzo services.

## Overview

`hanzo.ai/tls` enforces:

- **TLS 1.3 minimum** with post-quantum hybrid key exchange (`X25519MLKEM768`, `SecP384r1MLKEM1024`) by default.
- **Zero NIST P-256 (`secp256r1`)** in curve preferences, certificates, private keys, and verified chains.
- **Public edge fallback profile** (`WithPublicEdge()`) leading with `X25519MLKEM768` and `SecP384r1MLKEM1024`, falling back to `X25519` and `CurveP384` for browser compatibility without P-256.
- **Non-P256 local certificate generation** (Ed25519 default, P-384 optional) plus the `Authority` interface for Trusty CA (`ML-DSA-65`, `ML-DSA-87`, `SLH-DSA`) issuance.

## Usage

```go
import htls "hanzo.ai/tls"

// Strict PQ internal mTLS server (X25519MLKEM768 / SecP384r1MLKEM1024 only)
srvCfg := htls.ServerConfig(
    htls.WithCertificates(cert),
    htls.WithClientCAs(caPool),
    htls.WithRequireClientCert(),
)

// Public edge server (PQ hybrids first, X25519 / CurveP384 fallback, zero P-256)
edgeCfg := htls.ServerConfig(
    htls.WithPublicEdge(),
    htls.WithCertificates(cert),
)

// Strict PQ client with fail-closed zero-P256 peer chain enforcement
cliCfg := htls.ClientConfig(
    htls.WithRootCAs(caPool),
    htls.WithServerName("api.hanzo.ai"),
)
```

## License

BSD-3-Clause. See [LICENSE](LICENSE).
