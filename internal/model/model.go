package model

import (
	"fmt"
	"strings"
	"time"
)

const SchemaVersion = "v1alpha1"

// Verdict represents the static PQC readiness posture of an engine or container image.
type Verdict string

const (
	VerdictClassicalOnly Verdict = "CLASSICAL_ONLY"
	VerdictConfigBlocked Verdict = "CONFIG_BLOCKED"
	VerdictPartial       Verdict = "PARTIAL"
	VerdictUnknownOpaque Verdict = "UNKNOWN_OPAQUE"
	VerdictPQCCapable    Verdict = "PQC_CAPABLE"
)

// Severity returns an integer rank where higher values are more severe (used for --fail-on).
func (v Verdict) Severity() int {
	switch v {
	case VerdictClassicalOnly:
		return 4
	case VerdictConfigBlocked:
		return 3
	case VerdictPartial:
		return 2
	case VerdictUnknownOpaque:
		return 1
	case VerdictPQCCapable:
		return 0
	default:
		return -1
	}
}

// ParseVerdict parses CLI-friendly verdict strings (e.g., "classical-only" or "CLASSICAL_ONLY").
func ParseVerdict(raw string) (Verdict, error) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(raw), "-", "_"))
	switch Verdict(norm) {
	case VerdictClassicalOnly, VerdictConfigBlocked, VerdictPartial, VerdictUnknownOpaque, VerdictPQCCapable:
		return Verdict(norm), nil
	default:
		return "", fmt.Errorf("invalid verdict %q (valid: classical-only, config-blocked, partial, unknown-opaque, pqc-capable)", raw)
	}
}

// MeetsOrExceeds returns true if v is at least as severe as threshold.
func (v Verdict) MeetsOrExceeds(threshold Verdict) bool {
	return v.Severity() >= threshold.Severity() && threshold.Severity() >= 0
}

type PolicyStatus string

const (
	PolicyPass    PolicyStatus = "PASS"
	PolicyPartial PolicyStatus = "PARTIAL"
	PolicyFail    PolicyStatus = "FAIL"
	PolicyUnknown PolicyStatus = "UNKNOWN"
)

type SourceKind string

const (
	SourceOSPackage  SourceKind = "os-pkg"
	SourceUnpackaged SourceKind = "unpackaged"
	SourceVendored   SourceKind = "vendored"
	SourceGoBinary   SourceKind = "go-binary"
	SourceJAR        SourceKind = "jar"
	SourcePythonPkg  SourceKind = "python-pkg"
)

type LayerInfo struct {
	Index     int    `json:"index"`
	Digest    string `json:"digest"`
	CreatedBy string `json:"createdBy,omitempty"`
	Tier      string `json:"tier"` // "base" or "app"
}

type Provenance struct {
	Path        string `json:"path,omitempty"`
	LayerIndex  int    `json:"layerIndex"`
	LayerDigest string `json:"layerDigest,omitempty"`
	CreatedBy   string `json:"createdBy,omitempty"`
	LayerTier   string `json:"layerTier,omitempty"` // "base", "app", or "config"
	Analyzer    string `json:"analyzer"`
	Confidence  string `json:"confidence"` // "high", "medium", "low"
}

type Capabilities struct {
	KeyEstablishment bool     `json:"keyEstablishment"` // FIPS 203 (ML-KEM)
	DigitalSignature bool     `json:"digitalSignature"` // FIPS 204/205 (ML-DSA / SLH-DSA)
	CNSA20Params     bool     `json:"cnsa20Params"`     // ML-KEM-1024 / ML-DSA-87 / AES-256 / SHA-384+
	Algorithms       []string `json:"algorithms,omitempty"`
}

type CryptoEngine struct {
	ID                string       `json:"id"`
	Name              string       `json:"name"`
	DisplayName       string       `json:"displayName,omitempty"`
	RawVersion        string       `json:"rawVersion"`
	NormalizedVersion string       `json:"normalizedVersion"`
	PURL              string       `json:"purl,omitempty"`
	SourceKind        SourceKind   `json:"sourceKind"`
	BinaryPath        string       `json:"binaryPath,omitempty"`
	LinkedLibraries   []string     `json:"linkedLibraries,omitempty"`
	Provenance        Provenance   `json:"provenance"`
	Capabilities      Capabilities `json:"capabilities"`
	EffectiveVerdict  Verdict      `json:"effectiveVerdict"`
	BlockedBy         []string     `json:"blockedBy,omitempty"`
	UpgradeHint       string       `json:"upgradeHint,omitempty"`
	Notes             []string     `json:"notes,omitempty"`
}

type CertificateAsset struct {
	ID                    string     `json:"id"`
	FingerprintSHA256     string     `json:"fingerprintSha256,omitempty"`
	Subject               string     `json:"subject"`
	Issuer                string     `json:"issuer"`
	PublicKeyAlgo         string     `json:"publicKeyAlgo"`
	KeySizeBits           int        `json:"keySizeBits,omitempty"`
	Curve                 string     `json:"curve,omitempty"`
	SignatureAlgo         string     `json:"signatureAlgo"`
	NotBefore             time.Time  `json:"notBefore"`
	NotAfter              time.Time  `json:"notAfter"`
	IsCA                  bool       `json:"isCA"`
	IsSystemTrustStore    bool       `json:"isSystemTrustStore"`
	IsSelfSigned          bool       `json:"isSelfSigned"`
	QuantumVulnerable     bool       `json:"quantumVulnerable"`
	ExpiresAfter2030      bool       `json:"expiresAfter2030"`
	ExpiresAfter2031      bool       `json:"expiresAfter2031"`
	BelowCNSATransitional bool       `json:"belowCNSATransitional"`
	StoreType             string     `json:"storeType,omitempty"` // "pem", "der", "pkcs12", "jks"
	Alias                 string     `json:"alias,omitempty"`
	Provenance            Provenance `json:"provenance"`
}

type SystemTrustStoreSummary struct {
	Total              int            `json:"total"`
	ByAlgorithm        map[string]int `json:"byAlgorithm,omitempty"`
	ExpiringAfter2030  int            `json:"expiringAfter2030"`
	ExpiringAfter2031  int            `json:"expiringAfter2031"`
	PQCReadyCount      int            `json:"pqcReadyCount"`
	Sources            []string       `json:"sources,omitempty"`
}

type KeyAsset struct {
	ID          string     `json:"id"`
	Kind        string     `json:"kind"` // "private-key", "public-key", "ssh-key"
	Algorithm          string     `json:"algorithm"`
	KeySizeBits        int        `json:"keySizeBits,omitempty"`
	Encrypted          bool       `json:"encrypted"`
	IsDistroSigningKey bool       `json:"isDistroSigningKey,omitempty"`
	Provenance         Provenance `json:"provenance"`
}

type DirectiveEffect string

const (
	EffectEnablesPQC    DirectiveEffect = "enables-pqc"
	EffectBlocksPQC     DirectiveEffect = "blocks-pqc"
	EffectWeakClassical DirectiveEffect = "weak-classical"
	EffectInformational DirectiveEffect = "informational"
)

type ConfigDirective struct {
	ID           string          `json:"id"`
	SourceType   string          `json:"sourceType"`   // "openssl.cnf", "java.security", "nginx.conf", "sshd_config", "oci-env"
	TargetEngine string          `json:"targetEngine"` // "openssl", "openjdk", "go-stdlib", "openssh", "nginx", "all"
	Key          string          `json:"key"`
	Value        string          `json:"value"`
	Effect       DirectiveEffect `json:"effect"`
	Detail       string          `json:"detail"`
	Provenance   Provenance      `json:"provenance"`
}

type OpaqueAsset struct {
	ID         string     `json:"id"`
	Kind       string     `json:"kind"` // "locked-keystore", "stripped-binary", "unparseable-file", "oversized-binary"
	Reason     string     `json:"reason"`
	Provenance Provenance `json:"provenance"`
}

type PolicyEvaluation struct {
	Profile       string       `json:"profile"` // "eo14412" or "cnsa20"
	Name          string       `json:"name"`
	ReferenceDate string       `json:"referenceDate"`
	Category      string       `json:"category"` // "key-establishment", "digital-signatures", "overall"
	Status        PolicyStatus `json:"status"`
	AdvisoryNote  string       `json:"advisoryNote,omitempty"`
	Findings      []string     `json:"findings,omitempty"`
}

type ScannerMetadata struct {
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	ScannedAt time.Time `json:"scannedAt"`
}

type ImageMetadata struct {
	Reference  string      `json:"reference"`
	Digest     string      `json:"digest,omitempty"`
	Platform   string      `json:"platform,omitempty"`
	LayerCount int         `json:"layerCount"`
	Layers     []LayerInfo `json:"layers,omitempty"`
}

type ScanReport struct {
	SchemaVersion           string                  `json:"schemaVersion"`
	Scanner                 ScannerMetadata         `json:"scanner"`
	Image                   ImageMetadata           `json:"image"`
	OverallVerdict          Verdict                 `json:"overallVerdict"`
	Policies                []PolicyEvaluation      `json:"policies"`
	Engines                 []CryptoEngine          `json:"engines"`
	Certificates            []CertificateAsset      `json:"certificates,omitempty"`
	SystemCertificates      []CertificateAsset      `json:"systemCertificates,omitempty"`
	SystemTrustStoreSummary SystemTrustStoreSummary `json:"systemTrustStoreSummary"`
	Keys                    []KeyAsset              `json:"keys,omitempty"`
	Configs                 []ConfigDirective       `json:"configs,omitempty"`
	OpaqueAssets            []OpaqueAsset           `json:"opaqueAssets,omitempty"`
	Remediations            []string                `json:"remediations,omitempty"`
	StaticBlindSpots        []string                `json:"staticBlindSpots"`
	Warnings                []string                `json:"warnings,omitempty"`
}
