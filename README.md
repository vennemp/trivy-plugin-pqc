# trivy-plugin-pqc

Agentless post-quantum cryptography (PQC) readiness and **CycloneDX 1.6 CBOM** scanner for OCI container images, packaged as a standalone Go binary and Trivy CLI plugin (`trivy pqc`).

## Why This Exists

SBOM-only scanners miss unpackaged runtimes (e.g., `COPY --from=amazoncorretto:17` OpenJDK `<JAVA_HOME>/release` images, distroless/copied Node.js `node_version.h` & ELF `.rodata`, vendored Python wheel `libcrypto.so`, static Go binaries) as well as static crypto configurations (`openssl.cnf`, `java.security`, `nginx.conf`, `sshd_config`), embedded certificates/keystores, and OCI `ENV` flags (`GODEBUG=tlsmlkem=0`, `NODE_OPTIONS=--tls-max-v1.2`).

`trivy-plugin-pqc` walks OCI container image layers once—top-to-bottom with whiteout and layer-provenance tracking—to correlate all five signal sources and evaluate readiness against:
* **Executive Order 14412** (Key Establishment by **Dec 31, 2030**; Digital Signatures by **Dec 31, 2031**; operationally accelerated by Dec 2, 2026 ONCD/NSA/CISA joint guidance & NSA Advisory PP-26-4956).
* **NSA CNSA 2.0 / CNSSP 15** (new NSS acquisitions **Jan 1, 2027**; legacy phase-out **Dec 31, 2030**).

## Build & Install as a Trivy Plugin

```bash
make build
make install-plugin
```

## Usage

```bash
# Scan a remote OCI image directly (agentless, no Docker daemon required)
trivy pqc nginx:alpine
trivy pqc eclipse-temurin:24-jre
trivy pqc amazoncorretto:17 --format cyclonedx --output cbom.json

# Scan a local Docker/OCI tarball
pqc --input ./image.tar --format table
pqc --input ./image.tar --format json

# Optional CI gate (exits 2 if verdict meets or exceeds threshold)
trivy pqc myregistry/app:v1 --fail-on classical-only
```

## Output Formats
* `--format table` (default): Human-readable readiness summary with policy status, detected engines/runtimes (with `os-pkg`, `unpackaged`, `vendored`, `go-binary` badges and layer provenance), application certs vs. summarized system trust store, config/`ENV` blockers, remediations, and explicit static blind spots.
* `--format json`: Native structured `ScanReport` JSON (`v1alpha1`).
* `--format cyclonedx`: CycloneDX 1.6 CBOM JSON (`cryptographic-asset` components with `cryptoProperties`, `pkg:generic/openjdk@...` PURLs, and `dependencies`), suitable for downstream evaluators such as `cbomctl`.

## Static Scope & Blind Spots

Static container image inspection measures **PQC capability and embedded artifacts**, not live runtime behavior. Every report explicitly notes blind spots requiring runtime verification:
* Runtime-mounted secrets/certificates/configs (Kubernetes Secrets, ConfigMaps, CSI drivers, cert-manager/Vault).
* Active wire negotiation (live TLS 1.3 hybrid `X25519MLKEM768` handshakes).
* External TLS/crypto offloading (Cloud Load Balancers, Ingress/API Gateways, Istio/Envoy sidecars, KMS/HSMs).
* Locked keystores or stripped static non-Go binaries (surfaced as `OpaqueAsset` records).
