# trivy-plugin-pqc Design Specification

**Date:** 2026-12-09  
**Repository:** `/Users/matthewvenne/github/trivy-plugin-pqc` (`github.com/stackArmor/trivy-plugin-pqc`)  
**Plugin Name:** `pqc` (`trivy pqc <image>` or standalone `pqc <image>`)  
**Status:** Draft for Review

---

## 1. Purpose & Motivation

Organizations operating containerized workloads face concrete federal post-quantum cryptography (PQC) transition requirements:

* **Executive Order 14412 (June 22, 2026):** Mandates federal High Value Assets (HVAs) and high-impact systems to transition to NIST-approved PQC for **key establishment (FIPS 203 / ML-KEM) by December 31, 2030** (alongside FAR contractor compliance by the same date) and **digital signatures (FIPS 204/205) by December 31, 2031**.
* **ONCD / NSA / CISA Joint Statement & NSA Advisory PP-26-4956 (December 2, 2026):** Accelerated operational guidance urging immediate cryptographic inventorying (CBOM) and transition to TLS 1.3 + hybrid PQC key exchange in response to frontier AI mathematical advances.
* **NSA CNSA 2.0 / CNSSP 15:** Requires CNSA 2.0 support in all new National Security System acquisitions starting **January 1, 2027**, with legacy phase-out by **December 31, 2030** (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512).

Current open-source tooling leaves a gap for **agentless, black-box container images** (especially COTS and third-party vendor images without source code):

1. **SBOM scanners (Trivy, Syft, Grype)** rely primarily on OS and language package databases. They systematically miss unpackaged runtimes copied via multi-stage builds (e.g., OpenJDK `<JAVA_HOME>/release`, as tracked in `aquasecurity/trivy#11678`), vendored `.so` libraries inside wheels/addons, and—by design—all cryptographic configurations, certificates, keystores, and OCI `ENV` flags.
2. **`cbomkit-theia`** walks container filesystems directly (no SBOM), but only inspects X.509 certificates, secrets, `openssl.cnf`, and `java.security` (designed to enrich a source-code CBOM). It does not inventory OS/language crypto packages, unpackaged runtimes, Go binaries, or vendored shared libraries.
3. **`cbomctl`** evaluates PQC policies on an already-generated CycloneDX CBOM and performs no container discovery itself.

`trivy-plugin-pqc` is a **self-contained, agentless, single-pass OCI container image scanner** (packaged as a standalone Go binary and Trivy CLI plugin) that closes this gap by combining OS package databases, unpackaged runtime/binary detection, embedded certificates/keystores, static crypto configurations, and OCI image `ENV` overrides into a single correlated **PQC readiness report** and **CycloneDX 1.6 CBOM**.

---

## 2. Scope & Non-Goals

### In Scope (PoC)
* Single container image scanning from remote OCI registries (agentless, no Docker daemon required), local Docker/OCI `.tar` archives, or an optional local Docker daemon.
* Single-pass top-to-bottom OCI layer traversal with whiteout handling and per-file layer provenance (`base` vs. `app` tier).
* Discovery across five signal families: OS crypto packages, unpackaged runtimes/binaries, embedded certificates/keys/keystores, static crypto configurations, and OCI image `ENV`/`CMD`/`ENTRYPOINT`.
* Cross-layer correlation (detecting when static configs or `ENV` variables disable PQC on an otherwise PQC-capable runtime).
* Policy evaluation against **EO 14412** (2030 Key Establishment & 2031 Digital Signatures) and **CNSA 2.0** (2027/2030).
* Three output formats: terminal `table`, native `json`, and **CycloneDX 1.6 CBOM** (`cyclonedx`).
* Explicit reporting of static analysis blind spots requiring runtime verification.

### Explicit Non-Goals (PoC)
* Live cluster / fleet discovery (Kubernetes, ECS, Cloud Run — deferred to post-PoC).
* Runtime TLS handshake probing or Kubernetes Secret/ConfigMap mounting inspection.
* Source-code AST analysis (`sonar-cryptography` territory).
* Universal full-package SBOM generation (OS package parsers intentionally filter to crypto-relevant packages and runtimes).
* Heuristic brute-force disassembly or constant-scanning of stripped native C/C++ binaries (flagged instead as `OpaqueAsset` / static blind spot).
* Exposing or printing private key material (only metadata—algorithm, key size, path, layer—is ever recorded).

---

## 3. Repository Structure & CLI Contract

### Directory Layout
```text
trivy-plugin-pqc/
├── cmd/pqc/
│   └── main.go                 # CLI entrypoint, flag parsing, exit codes
├── internal/
│   ├── model/                  # Normalized domain types (ScanReport, CryptoEngine, Cert, etc.)
│   ├── oci/                    # Image loader (remote/tar/daemon) & top-to-bottom layer walker
│   ├── analyzer/
│   │   ├── analyzer.go         # FileAnalyzer, ConfigAnalyzer interfaces & registry
│   │   ├── ospkg/              # dpkg (incl. status.d), apk, rpm SQLite crypto-pkg parsers
│   │   ├── runtime/            # OpenJDK release, Go buildinfo, ELF/.so, Python dist-info, BC JARs
│   │   ├── cert/               # PEM/DER X.509, PKCS#12, JKS, key presence, trust-store separation
│   │   ├── config/             # openssl.cnf, java.security, nginx.conf, sshd_config
│   │   └── env/                # OCI ENV / CMD / ENTRYPOINT crypto override analyzer
│   ├── catalog/
│   │   ├── catalog.yaml        # Embedded PQC capability catalog (//go:embed)
│   │   ├── catalog.go          # Loader, matcher, semver + JEP 322 version comparers
│   │   └── jep322.go           # OpenJDK JEP 322 + legacy 1.8.0_xxx normalizer/comparer
│   ├── policy/                 # Deduplication, config/ENV correlation, EO 14412 & CNSA 2.0 scoring
│   ├── report/
│   │   ├── table.go            # Terminal human-readable summary renderer
│   │   ├── json.go             # Native ScanReport JSON renderer
│   │   └── cyclonedx.go        # CycloneDX 1.6 CBOM JSON renderer
│   └── testutil/               # Synthetic OCI tarball builder for hermetic tests
├── docs/superpowers/specs/
├── Makefile
├── plugin.yaml                 # Trivy CLI plugin manifest (name: pqc)
├── go.mod
└── README.md
```

### CLI Usage & Flags
```text
trivy pqc [scan] <image-ref> [flags]
pqc [scan] <image-ref> [flags]
```

If the first positional argument is `scan`, it is treated as an optional subcommand alias and skipped; otherwise the positional argument is the image reference.

| Flag | Type / Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `--input`, `-i` | path | `""` | Read container image from a local Docker or OCI `.tar` archive instead of a registry. |
| `--daemon` | bool | `false` | Load `<image-ref>` from the local Docker daemon instead of a remote registry. |
| `--platform` | `os/arch` | `linux/amd64` | Target platform when resolving multi-arch manifests from remote registries. |
| `--insecure` | bool | `false` | Allow insecure TLS / HTTP connections to private registries. |
| `--format`, `-f` | `table\|json\|cyclonedx` | `table` | Output format. |
| `--output`, `-o` | path | `""` (stdout) | Write report to file instead of stdout. |
| `--policy` | comma-list (`eo14412,cnsa20`) | `eo14412,cnsa20` | Policy profiles to evaluate. |
| `--catalog` | path | `""` (embedded) | Optional path to a custom YAML PQC capability catalog overriding or extending defaults. |
| `--include-system-certs` | bool | `false` | Include individual system trust-store CAs in table/CBOM detail instead of summarizing them. |
| `--fail-on` | `classical-only\|config-blocked\|partial\|unknown-opaque` | `""` (disabled) | Return exit code `2` if the overall verdict is at or worse than this threshold. |
| `--version` | bool | `false` | Print plugin version and exit. |

### Exit Codes
* `0`: Scan completed successfully (and did not trip `--fail-on`).
* `1`: Fatal runtime/usage error (invalid flags, unreachable image/auth error, unwritable output file).
* `2`: Scan completed, and `--fail-on` threshold was triggered.

---

## 4. Domain Data Model (`internal/model`)

Core normalized types shared across analyzers, policy engine, and report renderers:

* **`Verdict`** (ranked from most severe to best for `--fail-on` threshold comparison: `CLASSICAL_ONLY` > `CONFIG_BLOCKED` > `PARTIAL` > `UNKNOWN_OPAQUE` > `PQC_CAPABLE`):
  * `CLASSICAL_ONLY` — Detected engines/certs lack PQC support.
  * `CONFIG_BLOCKED` — PQC-capable engine is present, but a static config or OCI `ENV` restricts or disables PQC.
  * `PARTIAL` — Mixed readiness (e.g., FIPS 203 key establishment supported for 2030, but FIPS 204/205 digital signatures unsupported for 2031; or one PQC-capable engine alongside a classical-only runtime/vendored library).
  * `UNKNOWN_OPAQUE` — No inspectable cryptographic engines or artifacts could be resolved (e.g., stripped static binary or locked keystore only).
  * `PQC_CAPABLE` — All detected primary crypto engines support required PQC capabilities and no static config/ENV blocks them *(runtime verification still required)*.
* **`Provenance`**: `Path string`, `LayerIndex int`, `LayerDigest string`, `CreatedBy string`, `LayerTier string` (`"base"` or `"app"`), `Analyzer string`, `Confidence string` (`"high"`, `"medium"`, `"low"`).
* **`SourceKind`**: `"os-pkg"`, `"unpackaged"`, `"vendored"`, `"go-binary"`, `"jar"`, `"python-pkg"`.
* **`CryptoEngine`**: `ID`, `Name` (canonical catalog key, e.g., `openssl`, `openjdk`, `go-stdlib`, `bouncycastle`, `aws-lc`, `openssh`, `oqsprovider`), `RawVersion`, `NormalizedVersion`, `PURL` (e.g., `pkg:generic/openjdk@17.0.13%2B11`), `SourceKind`, `Provenance`, `Capabilities` (`KeyEstablishment`, `DigitalSignature`, `CNSA20Params`, `Algorithms []string`), `EffectiveVerdict`, `BlockedBy []string`, `UpgradeHint`.
* **`CertificateAsset`**: `ID`, `Subject`, `Issuer`, `PublicKeyAlgo` (`RSA`, `ECDSA`, `Ed25519`, `ML-DSA`, etc.), `KeySizeBits`, `Curve`, `SignatureAlgo`, `NotBefore`, `NotAfter`, `IsCA`, `IsSystemTrustStore`, `IsSelfSigned`, `QuantumVulnerable`, `ExpiresAfter2030`, `ExpiresAfter2031`, `BelowCNSATransitional`, `Provenance`.
* **`KeyAsset`**: `ID`, `Kind` (`"private-key"`, `"public-key"`, `"ssh-key"`), `Algorithm`, `KeySizeBits`, `Encrypted`, `Provenance`. (Never stores key bytes.)
* **`ConfigDirective`**: `ID`, `SourceType` (`"openssl.cnf"`, `"java.security"`, `"nginx.conf"`, `"sshd_config"`, `"oci-env"`), `TargetEngine` (e.g., `"openssl"`, `"openjdk"`, `"go-stdlib"`, `"openssh"`, `"nginx"`), `Key`, `Value`, `Effect` (`"enables-pqc"`, `"blocks-pqc"`, `"weak-classical"`, `"informational"`), `Detail`, `Provenance`.
* **`OpaqueAsset`**: `ID`, `Kind` (`"locked-keystore"`, `"stripped-binary"`, `"unparseable-file"`, `"oversized-binary"`), `Reason`, `Provenance`.
* **`PolicyEvaluation`**: `Profile` (`"eo14412"` or `"cnsa20"`), `Name`, `ReferenceDate` (e.g., `"2030-12-31"` / `"2031-12-31"` / `"2027-01-01"`), `Category` (`"key-establishment"`, `"digital-signatures"`, `"overall"`), `Status` (`PASS`, `PARTIAL`, `FAIL`, `UNKNOWN`), `AdvisoryNote`, `Findings []string`.
* **`ScanReport`**: `SchemaVersion`, `Scanner` (`Name`, `Version`, `ScannedAt`), `Image` (`Reference`, `Digest`, `Platform`, `LayerCount`, `Layers []LayerInfo`), `OverallVerdict`, `Policies []PolicyEvaluation`, `Engines []CryptoEngine`, `Certificates []CertificateAsset`, `SystemTrustStoreSummary`, `Keys []KeyAsset`, `Configs []ConfigDirective`, `OpaqueAssets []OpaqueAsset`, `Remediations []string`, `StaticBlindSpots []string`, `Warnings []string`.

---

## 5. Single-Pass OCI Layer Walker (`internal/oci`)

### Image Resolution
* **Remote registry:** `crane` / `go-containerregistry/pkg/v1/remote` with `remote.WithAuthFromKeychain(authn.DefaultKeychain)` and `remote.WithPlatform(platform)` (plus custom transport if `--insecure`).
* **Local tarball (`--input`):** Tries OCI layout tarball (`layout.FromPath` / OCI archive) and falls back to Docker save tarball (`tarball.ImageFromPath`), supporting both `docker save` and `skopeo`/`buildx` OCI archives.
* **Local Docker daemon (`--daemon`):** `daemon.Image(ref)`.

### Layer Provenance & Base vs. App Heuristic
* Reads `img.ConfigFile()` for `History`, `Config.Env`, `Config.Cmd`, `Config.Entrypoint`.
* Maps non-empty history entries (`!h.EmptyLayer`) 1:1 to `layers[0..N-1]` so each layer gets `LayerIndex`, `LayerDigest`, and `CreatedBy`.
* **LayerTier (`base` vs. `app`):** Marks layer `0` (and any contiguous leading layers whose `CreatedBy` matches base-image bootstrap patterns or up to the first `COPY`/`ADD`/`WORKDIR`/`RUN` after base setup when `len(layers) > 1`) as `"base"`, and upper application layers as `"app"`. For single-layer images (e.g., `scratch` or squashed images), marks layer `0` as `"app"` unless OS package DBs exist.

### Top-to-Bottom Whiteout-Safe Traversal
Walking layers from `i = len(layers)-1` down to `0`:
1. Maintain `seenPaths map[string]struct{}`, `whiteouts map[string]struct{}`, `opaqueDirs map[string]int` (mapping directory path → highest layer index where `.wh..wh..opq` appeared).
2. Normalize every tar entry path with `path.Clean("/" + name)` and strip leading `/`; reject entries containing `..` after clean.
3. For `.wh..wh..opq`: record `opaqueDirs[dir] = i` (blocking all entries under `dir` from layers `< i`).
4. For `.wh.<target>`: record `whiteouts[path.Join(dir, target)]` (blocking `<target>` and any descendants under it from layers `< i`).
5. For regular files:
   * Skip if already in `seenPaths`, matched by `whiteouts`, or under an `opaqueDirs` recorded at layer `> i`.
   * Record in `seenPaths`.
   * Check registered `FileAnalyzer` matchers (`Match(relPath string, header *tar.Header) bool` + optional 4-byte magic sniff for ELF files when executable or `.so`).
   * **Size safety:** Text/config/cert/metadata files are read via `io.LimitReader(tr, 2<<20)` (2 MiB). Matched ELF files (and JAR/keystore files up to 128 MiB) are spooled to a temp file in `os.MkdirTemp("", "trivy-pqc-*")`, inspected via `io.ReaderAt`, and removed immediately after the file's analyzers finish. Oversized matched files emit an `OpaqueAsset` (`oversized-binary`) rather than exhausting memory.
   * For symlinks: record `linkPath -> target` in a symlink map (without emitting duplicate findings for symlinked certs in `/etc/ssl/certs/`).

---

## 6. Modular Analyzers (`internal/analyzer`)

```go
type FileContext struct {
    Path       string
    Size       int64
    Mode       int64
    Provenance model.Provenance
    Open       func() (io.ReadCloser, error) // bounded reader or temp-file reader
    ReaderAt   func() (io.ReaderAt, int64, func(), error) // for ELF/ZIP/keystore
}

type FileAnalyzer interface {
    Name() string
    Match(path string, size int64, mode int64) bool
    Analyze(ctx context.Context, fc *FileContext, out *Result) error
}

type ImageConfigAnalyzer interface {
    Name() string
    AnalyzeConfig(ctx context.Context, cfg *v1.ConfigFile, out *Result) error
}
```

### 6.1 `ospkg` — Crypto-Relevant OS Package Databases
* **Debian / Ubuntu / Distroless:** Parses `/var/lib/dpkg/status` and `/var/lib/dpkg/status.d/*` (RFC 822 stanza format: `Package`, `Version`, `Status`).
* **Alpine:** Parses `/lib/apk/db/installed` (`P:`, `V:` stanza records).
* **RHEL / Rocky / Fedora / Amazon Linux:** Parses `/var/lib/rpm/rpmdb.sqlite`, `/usr/lib/sysimage/rpm/rpmdb.sqlite`, and legacy `/var/lib/rpm/Packages` using `github.com/knqyf263/go-rpmdb` paired with pure-Go `modernc.org/sqlite` (zero CGO for clean cross-compilation).
* **Allowlist filter:** Emits `CryptoEngine` entries (with `SourceKind: "os-pkg"`) for recognized crypto packages: `openssl`, `libssl*`, `libcrypto*`, `gnutls*`, `libgnutls*`, `libnss*`, `nss`, `wolfssl*`, `aws-lc*`, `oqsprovider*`, `openjdk*`, `java-*-openjdk*`, `golang*`, `python3-cryptography`, `openssh*`, `nginx*`, `boringssl*`.

### 6.2 `runtime` — Unpackaged Runtimes, Libraries & Compiled Binaries
1. **Unpackaged OpenJDK (`<JAVA_HOME>/release`):**
   * Matches any file named `release` (case-sensitive, size < 64 KiB).
   * Parses `KEY="VALUE"` lines; requires `JAVA_VERSION` **and** at least one JDK marker (`IMPLEMENTOR`, `JAVA_RUNTIME_VERSION`, or `MODULES`) to prevent false positives on generic OS/app `release` files.
   * Normalizes JEP 322 (`17.0.13+11-LTS` → `17.0.13+11`, `24.0.1+9` → `24.0.1+9`) and legacy JDK 8 (`1.8.0_432-b06` → `8.0.432+6`), emitting `pkg:generic/openjdk@<normalized>` with `SourceKind: "unpackaged"`.
2. **Go Binaries (`debug/buildinfo`):**
   * Matches executable ELF files (`mode & 0111 != 0`, non-`.so`, non-directory).
   * Calls Go stdlib `debug/buildinfo.Read(r)`. If valid Go buildinfo is present, emits `CryptoEngine` for `go-stdlib` (toolchain version `bi.GoVersion`, e.g., `1.24.2`, `SourceKind: "go-binary"`) plus `CryptoEngine` entries for recognized Go crypto modules in `bi.Deps` (`github.com/cloudflare/circl`, `golang.org/x/crypto`, `github.com/go-jose/go-jose`, `filippo.io/mlkem768`).
   * If an executable ELF is *not* a Go binary, inspects `debug/elf` dynamic section (`DT_NEEDED`): records linkage to `libcrypto.so*`, `libssl.so*`, `libgnutls.so*`, `libnss3.so`, `libwolfssl.so*`. If an application-layer executable ELF has no `DT_NEEDED` (fully static non-Go binary) and no symbol table, emits an `OpaqueAsset` (`stripped-binary`, confidence `low`) so the blind spot is visible.
3. **Shared & Vendored Crypto `.so` Libraries:**
   * Matches `libcrypto.so*`, `libssl.so*`, `libaws-lc*.so*`, `libwolfssl.so*`, `oqsprovider.so` anywhere in the filesystem (explicitly catching Python wheel directories like `site-packages/cryptography.libs/libcrypto-*.so*` and `/usr/local/lib/`).
   * Extracts embedded version markers from `.rodata`/binary strings (e.g., `OpenSSL 3.5.0`, `AWS-LC`, `BoringSSL`, `wolfSSL`) with bounded streaming regex scanning.
   * Sets `SourceKind: "vendored"` if path contains `site-packages`, `node_modules`, `.libs`, `vendor`, or `opt/`; otherwise `"unpackaged"` (later reconciled against `ospkg` in `internal/policy`).
4. **Python & Java Crypto Libraries:**
   * `*.dist-info/METADATA`: extracts `Name` and `Version` for `cryptography`, `pyOpenSSL`, `pycryptodome`, `pycryptodomex`, `liboqs-python` (`SourceKind: "python-pkg"`).
   * `bcprov-*.jar`, `bcpkix-*.jar`, `bc-fips-*.jar`: parses `META-INF/MANIFEST.MF` (`Implementation-Version` / `Bundle-Version`, falling back to JAR filename semver) (`SourceKind: "jar"`).

### 6.3 `cert` — Certificates, Keys & Keystores
* **Path matching:** `.crt`, `.pem`, `.cer`, `.der`, `.key`, `.pub`, `.p12`, `.pfx`, `.jks`, and `cacerts` / `ca-certificates.crt` / `ca-bundle.crt`.
* **System Trust Store classification:** Files under `/etc/ssl/certs/`, `/etc/pki/tls/certs/`, `/usr/share/ca-certificates/`, or named `cacerts` / `ca-certificates.crt` / `ca-bundle.crt` are tagged `IsSystemTrustStore: true`. By default they are aggregated into `SystemTrustStoreSummary` (`Total`, `ByAlgorithm`, `ExpiringAfter2030`, `PQCReadyCount`) instead of cluttering application findings (unless `--include-system-certs` is passed).
* **X.509 parsing (PEM multi-block & raw DER):** Uses Go stdlib `encoding/pem` + `crypto/x509` to extract subject, issuer, public key algorithm (`RSA`, `ECDSA`, `Ed25519`), bit length / curve, signature algorithm, validity window, and CA flag. Also detects standard PEM-encoded private/public keys (`PRIVATE KEY`, `RSA PRIVATE KEY`, `EC PRIVATE KEY`, `ENCRYPTED PRIVATE KEY`, `OPENSSH PRIVATE KEY`) and records metadata only (zero key material retained).
* **PKCS#12 (`.p12`, `.pfx`):** Attempts decode with empty password and `"changeit"` using `software.sslmate.com/src/go-pkcs12`; if password-protected, records an `OpaqueAsset` (`locked-keystore`).
* **Java JKS (`.jks`, `cacerts`):** Uses `github.com/pavlo-v-chernykh/keystore-go/v4` with `"changeit"` and empty password; if locked or unreadable, records an `OpaqueAsset` (`locked-keystore`).

### 6.4 `config` — Static Cryptographic Configurations
* **`openssl.cnf`** (paths ending in `openssl.cnf` or `/etc/ssl/*.cnf`): INI-style parser checking `[provider_sect]` (`default`, `fips`, `oqsprovider`), `MinProtocol`, `MaxProtocol`, `CipherString`, `Ciphersuites`, and `Groups`/`Curves`. Flags `MaxProtocol < TLSv1.3` or classical-only `Groups`/`Curves` as `blocks-pqc`; flags `oqsprovider` activation as `enables-pqc`.
* **`java.security`** (paths ending in `java.security`): properties parser extracting `jdk.tls.disabledAlgorithms`, `jdk.certpath.disabledAlgorithms`, `jdk.tls.namedGroups`, and `security.provider.*`. Flags explicit ML-KEM/ML-DSA disablement or classical-only `jdk.tls.namedGroups` as `blocks-pqc`; flags BouncyCastle/PQC provider registration as `informational` / `enables-pqc`.
* **`nginx.conf` & `/etc/nginx/**/*.conf`:** Line/directive parser for `ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve`, and `ssl_conf_command Groups`. Flags `ssl_protocols` missing `TLSv1.3` or classical-only `ssl_ecdh_curve`/`Groups` as `blocks-pqc`; flags TLS 1.0/1.1 as `weak-classical`.
* **`sshd_config` & `/etc/ssh/sshd_config.d/*.conf`:** Directive parser for `KexAlgorithms`, `HostKeyAlgorithms`, `Ciphers`, `MACs`. Flags explicit `KexAlgorithms` that include `mlkem768x25519-sha256` or `sntrup761x25519-sha512` as `enables-pqc`, and explicit `KexAlgorithms` excluding hybrid PQC KEX as `blocks-pqc`.

### 6.5 `env` — OCI Image Config Analyzer
Inspects `Config.Env`, `Config.Cmd`, and `Config.Entrypoint`:
* `GODEBUG`: flags `tlsmlkem=0` or `tlskyber=0` as `blocks-pqc` targeting `go-stdlib`; notes `fips140=on`/`only`.
* `OPENSSL_CONF` / `OPENSSL_MODULES`: records active config/provider paths (helping correlate non-default `openssl.cnf` paths).
* `JAVA_TOOL_OPTIONS` / `JAVA_OPTS`: flags `-Djdk.tls.namedGroups=...` (classical-only) or `-Djdk.tls.client.protocols=TLSv1.2` as `blocks-pqc` targeting `openjdk`.
* `NODE_OPTIONS`: flags `--tls-min-v1.0`/`v1.1` or `--openssl-config=...`.

---

## 7. PQC Capability Catalog (`internal/catalog`)

Embedded via `//go:embed catalog.yaml` (and extendable/overrideable with `--catalog`). Each entry defines canonical name, package aliases, version scheme (`semver` or `jep322`), minimum versions for capabilities, and remediation hint:

| Engine | Version Scheme | FIPS 203 Key Est (ML-KEM) | FIPS 204/205 Signatures (ML-DSA / SLH-DSA) | CNSA 2.0 Params (ML-KEM-1024 / ML-DSA-87) | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `openssl` | `semver` | `>= 3.5.0` (or `oqsprovider` present) | `>= 3.5.0` (or `oqsprovider` present) | `>= 3.5.0` | OpenSSL 3.5 added native FIPS 203/204/205. |
| `openjdk` | `jep322` | `>= 24.0.0` | `>= 24.0.0` | `>= 24.0.0` | JEP 496 (ML-KEM) & JEP 497 (ML-DSA). |
| `go-stdlib` | `semver` | `>= 1.24.0` | Not in stdlib (requires PQC lib e.g. `circl`) | Key Est only (`>= 1.24.0` supports ML-KEM-1024) | Go 1.24+ enables hybrid `X25519MLKEM768` by default in `crypto/tls`. |
| `cloudflare-circl` | `semver` | `>= 1.5.0` | `>= 1.5.0` | `>= 1.5.0` | Go PQC library covering FIPS 203/204. |
| `bouncycastle` | `semver` | `>= 1.79.0` | `>= 1.79.0` | `>= 1.79.0` | Java JCE provider with FIPS 203/204/205. |
| `aws-lc` | `semver` | `>= 1.38.0` | `>= 1.44.0` | `>= 1.44.0` | AWS LibCrypto FIPS/PQC implementation. |
| `openssh` | `semver` | `>= 9.9.0` | Classical host keys | Partial (ML-KEM-768 hybrid) | OpenSSH 9.9+ defaults to `mlkem768x25519-sha256`. |
| `gnutls` | `semver` | `>= 3.8.9` | Classical | Partial | Hybrid ML-KEM support in 3.8.9+. |
| `nss` | `semver` | `>= 3.105.0` | Classical | Partial | Hybrid `X25519MLKEM768` TLS support. |
| `wolfssl` | `semver` | `>= 5.7.2` | `>= 5.7.2` | `>= 5.7.2` | Native ML-KEM / ML-DSA build support. |
| `python-cryptography` | `semver` | Depends on linked OpenSSL (`>= 3.5`) | Depends on linked OpenSSL (`>= 3.5`) | Depends on linked OpenSSL | Correlated with bundled/system `libcrypto.so`. |
| `oqsprovider` | `semver` | Any (`>= 0.6.0`) | Any (`>= 0.6.0`) | `>= 0.7.0` | Elevates OpenSSL 3.x when enabled in `openssl.cnf`. |

---

## 8. Correlation & Policy Engine (`internal/policy`)

### Step 1: Reconciliation & Deduplication
* If `ospkg` detects `openssl` (e.g., `3.0.15`) and `runtime` detects `/usr/lib/libcrypto.so.3` at the same version, merge them into a single `CryptoEngine` preserving `SourceKind: "os-pkg"` and attaching the binary path.
* If `runtime` detects a `.so` whose version differs from the OS package or lives in a vendored/non-standard path (`site-packages/*.libs`, `/usr/local/lib`, `/opt/`), keep it as a **separate** `CryptoEngine` badged `vendored` or `unpackaged`.
* If `oqsprovider` is installed *and* activated in `openssl.cnf`, upgrade the image's OpenSSL engine capability accordingly; if `oqsprovider` is present on disk but not enabled in `openssl.cnf`, emit an informational finding noting it is inactive.
* If `python-cryptography` is detected, correlate it with its vendored `cryptography.libs/libcrypto*.so` (if present) or the system OpenSSL engine.

### Step 2: Cross-Layer Config & `ENV` Correlation
For each `ConfigDirective` with `Effect == "blocks-pqc"`:
* Match against `TargetEngine` (or all TLS engines for `nginx.conf`).
* If a matched engine would otherwise be `PQC_CAPABLE` or `PARTIAL`, downgrade its `EffectiveVerdict` to `CONFIG_BLOCKED` and append the directive's file path, key/value, and layer provenance to `BlockedBy`.

### Step 3: Policy Evaluation
1. **EO 14412 (`eo14412`)** — includes advisory note citing the Dec 2, 2026 ONCD/NSA/CISA accelerated guidance:
   * **Key Establishment (`2030-12-31`):** `PASS` if all primary TLS/crypto engines support FIPS 203 (ML-KEM) and none are `CONFIG_BLOCKED`; `PARTIAL` if some do and some don't; `FAIL` if none support it or any primary engine is `CONFIG_BLOCKED`; `UNKNOWN` if no engines detected.
   * **Digital Signatures (`2031-12-31`):** `PASS` if primary engines support FIPS 204/205 (ML-DSA/SLH-DSA), no app cert with classical algorithms expires after `2031-12-31`, and no config blocks PQC signatures; `PARTIAL` or `FAIL` otherwise.
2. **CNSA 2.0 (`cnsa20`):**
   * Evaluates readiness for **January 1, 2027** (new acquisitions) / **December 31, 2030** (legacy phase-out): requires `CNSA20Params` (ML-KEM-1024 / ML-DSA-87), flags TLS < 1.3 configurations, and flags application certificates using RSA < 3072, ECC < P-384, or SHA-1 signatures.

### Step 4: Overall Verdict & Static Blind Spots
Overall verdict precedence across engines, app certs, and policies:
1. If no engines, app certs, or crypto configs are discovered: `UNKNOWN_OPAQUE`.
2. If any engine is `CONFIG_BLOCKED` (a PQC-capable engine is explicitly disabled/restricted by static config or `ENV`): `CONFIG_BLOCKED`.
3. If no engines support PQC key establishment (all detected engines are classical-only): `CLASSICAL_ONLY`.
4. If all engines support both Key Establishment and Digital Signatures and no app certs expire past 2030/2031 with classical algorithms: `PQC_CAPABLE`.
5. Otherwise (e.g., Go 1.25 supporting ML-KEM key exchange but not ML-DSA signatures, or mixed ready/unready engines, or PQC-capable runtime with classical app certs): `PARTIAL`.

Every `ScanReport` populates `StaticBlindSpots` with baseline static-analysis boundaries (runtime-mounted Secrets/ConfigMaps, negotiated wire TLS groups/ciphers, external Ingress/Gateway/Mesh/KMS termination) plus any image-specific `OpaqueAssets` (locked keystores, stripped static binaries, oversized binaries).

---

## 9. Output Formats (`internal/report`)

### 1. Terminal Table (`--format table`, default)
Structured into compact, scannable sections:
1. **Header:** Image reference, digest, platform, layer count, Overall Verdict.
2. **Policy Readiness:** Table showing `EO 14412 (Key Est — Dec 31, 2030)`, `EO 14412 (Digital Sig — Dec 31, 2031)`, and `CNSA 2.0 (Acquisitions Jan 1, 2027 / Phase-Out 2030)` with status and brief reason.
3. **Detected Crypto Engines & Runtimes:** Name, version, source badge (`os-pkg`, `unpackaged`, `vendored`, `go-binary`, `jar`, `python-pkg`), layer (`L0 base` / `L3 app`), ML-KEM, ML-DSA, Verdict, Upgrade Hint.
4. **Application Certificates, Keys & Keystores:** Path, layer, algorithm/size, expiry (flagging `>2030`/`>2031`), quantum status; followed by a 1-line **System Trust Store Summary** (e.g., `System trust store (/etc/ssl/certs/ca-certificates.crt): 142 CAs — 98 RSA, 44 ECDSA, 0 PQC`).
5. **Config & OCI ENV Findings:** File/ENV source, directive, effect (`BLOCKS PQC` / `WEAK` / `ENABLES PQC`).
6. **Static Blind Spots & Next Steps:** Concise bullets reminding operators what must still be verified at runtime.

### 2. Native JSON (`--format json`)
Pretty-printed JSON serialization of `model.ScanReport` with stable field names and `schemaVersion: "v1alpha1"`.

### 3. CycloneDX 1.6 CBOM (`--format cyclonedx`)
Valid CycloneDX 1.6 JSON (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`, `serialNumber: "urn:uuid:..."`, `version: 1`):
* `metadata.component`: `type: "container"`, image name/version/digest.
* `components`:
  * **Software engines/runtimes** (`type: "library"` or `"framework"`): includes PURL (`pkg:generic/openjdk@<ver>`, `pkg:apk/...`, `pkg:deb/...`, `pkg:golang/...`), plus `properties` (`pqc:source-kind`, `pqc:layer-index`, `pqc:layer-tier`, `pqc:readiness`, `pqc:eo14412-key-est`, `pqc:eo14412-sig`, `pqc:cnsa20`).
  * **Cryptographic assets** (`type: "cryptographic-asset"` with `cryptoProperties`):
    * `assetType: "algorithm"` for detected algorithms/primitives (`algorithmProperties`: `primitive`, `parameterSetIdentifier`, `classicalSecurityLevel`, `nistQuantumSecurityLevel`).
    * `assetType: "certificate"` for application X.509 certificates (`certificateProperties`: `subjectName`, `issuerName`, `notValidBefore`, `notValidAfter`, `signatureAlgorithmRef`, `subjectPublicKeyRef`).
    * `assetType: "related-crypto-material"` for detected keys/keystores (`relatedCryptoMaterialProperties`: `type`, `size`, `algorithmRef`).
    * `assetType: "protocol"` for TLS/SSH protocol configs (`protocolProperties`: `type`, `version`, `cipherSuites`).
* `dependencies`: Links container component → engines/configs → cryptographic assets.

---

## 10. Error Handling & Security Guardrails

* **Best-effort per-file scanning:** Corrupt PEM/DER files, password-protected JKS/PKCS#12 keystores, malformed `nginx.conf`/`openssl.cnf`, or truncated ELF files never abort the image scan. They record either an `OpaqueAsset` or a structured `Warning` in `ScanReport`.
* **No private key leakage:** `cert` analyzer parses headers/public parameters only and never stores or outputs raw private key PEM/DER bytes or passphrases.
* **Bounded resources:** Strict `io.LimitReader` bounds on file reads (2 MiB text/certs, 128 MiB spooled ELF/JAR/keystore), temp directory cleanup via `defer os.RemoveAll`, and tar path sanitization against ZipSlip / traversal.
* **No silent failures on fatal inputs:** Invalid CLI arguments, unreadable `--input` tarballs, registry auth/network failures, and unwritable `--output` paths return descriptive errors with exit code `1`.

---

## 11. Testing & Verification Strategy

### Unit & Integration Tests (`go test ./...`)
All automated tests run hermetically with **zero network or Docker daemon dependency**:
* **`internal/testutil`**: Programmatically constructs real OCI/Docker tarballs using `go-containerregistry/pkg/v1/empty` + `mutate.AppendLayers` + `mutate.ConfigFile` + `tarball.WriteToFile`.
* **Analyzer unit tests:** Dedicated tests for `dpkg`/`dpkg/status.d`, `apk`, `rpm`, OpenJDK `<JAVA_HOME>/release` (JEP 322 + legacy 8 + false-positive generic `release` rejection), Go `debug/buildinfo`, ELF `DT_NEEDED` & `libcrypto` version extraction, PEM/DER/PKCS#12/JKS certs + locked JKS + system trust store separation, `openssl.cnf`, `java.security`, `nginx.conf`, `sshd_config`, and OCI `ENV`.
* **End-to-end synthetic OCI fixture matrix:**
  1. Unpackaged OpenJDK 17 vs. OpenJDK 24 (`COPY --from` style with no OS pkg DB) → `CLASSICAL_ONLY` vs. `PQC_CAPABLE`.
  2. Go 1.22 vs. Go 1.25 binary → `CLASSICAL_ONLY` vs. `PARTIAL` (ML-KEM ready, no stdlib ML-DSA); plus Go 1.25 + `ENV GODEBUG=tlsmlkem=0` → `CONFIG_BLOCKED`.
  3. Alpine OpenSSL 3.0 vs. 3.5; plus OpenSSL 3.5 + classical-pinned `openssl.cnf` → `CONFIG_BLOCKED`.
  4. Vendored Python `cryptography.libs/libcrypto.so.3` (older OpenSSL 3.0 vendored inside an OpenSSL 3.5 base image) → `PARTIAL` with `[vendored]` badge.
  5. App RSA-2048 cert expiring 2033 alongside `/etc/ssl/certs/ca-certificates.crt` → app cert flagged separately; system CA bundle summarized.
  6. Password-protected `.jks` keystore → `OpaqueAsset` warning, scan succeeds.
  7. `nginx.conf` (`ssl_protocols TLSv1.2`) and `sshd_config` (`mlkem768x25519-sha256` vs. classical KEX).
  8. OCI whiteout (`.wh.legacy.crt` in upper layer deleting a legacy cert from base layer) → deleted cert is NOT reported.
  9. Output contract tests verifying `table`, `json`, and **CycloneDX 1.6 CBOM** structure (`bomFormat`, `specVersion: "1.6"`, `cryptoProperties`, `dependencies`).

### Live Smoke Verification (Post-Implementation)
Run the compiled `pqc` binary (and `trivy pqc` after local plugin install) against real public images (e.g., `nginx:alpine`, `amazoncorretto:17`, `eclipse-temurin:24`, `golang:1.25-alpine`) and inspect the rendered `table`, `json`, and `cyclonedx` outputs.
