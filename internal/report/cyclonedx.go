package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
)

// CycloneDX 1.6 CBOM data structures (RFC-compliant subset focused on cryptographic-asset & software components).

type cdxBOM struct {
	Schema       string          `json:"$schema"`
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     cdxMetadata     `json:"metadata"`
	Components   []cdxComponent  `json:"components"`
	Dependencies []cdxDependency `json:"dependencies,omitempty"`
}

type cdxMetadata struct {
	Timestamp string        `json:"timestamp"`
	Tools     cdxTools      `json:"tools"`
	Component *cdxComponent `json:"component,omitempty"`
}

type cdxTools struct {
	Components []cdxComponent `json:"components"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxComponent struct {
	BOMRef           string               `json:"bom-ref,omitempty"`
	Type             string               `json:"type"`
	Name             string               `json:"name"`
	Version          string               `json:"version,omitempty"`
	PURL             string               `json:"purl,omitempty"`
	Description      string               `json:"description,omitempty"`
	Properties       []cdxProperty        `json:"properties,omitempty"`
	CryptoProperties *cdxCryptoProperties `json:"cryptoProperties,omitempty"`
}

type cdxCryptoProperties struct {
	AssetType                       string                       `json:"assetType"`
	AlgorithmProperties             *cdxAlgorithmProperties      `json:"algorithmProperties,omitempty"`
	CertificateProperties           *cdxCertificateProperties    `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterialProperties *cdxRelatedCryptoMaterial    `json:"relatedCryptoMaterialProperties,omitempty"`
	ProtocolProperties              *cdxProtocolProperties       `json:"protocolProperties,omitempty"`
}

type cdxAlgorithmProperties struct {
	Primitive                string `json:"primitive"`
	ParameterSetIdentifier   string `json:"parameterSetIdentifier,omitempty"`
	ClassicalSecurityLevel   int    `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumSecurityLevel int    `json:"nistQuantumSecurityLevel"`
}

type cdxCertificateProperties struct {
	SubjectName           string `json:"subjectName,omitempty"`
	IssuerName            string `json:"issuerName,omitempty"`
	NotValidBefore        string `json:"notValidBefore,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
}

type cdxRelatedCryptoMaterial struct {
	Type         string `json:"type"`
	Size         int    `json:"size,omitempty"`
	AlgorithmRef string `json:"algorithmRef,omitempty"`
}

type cdxProtocolProperties struct {
	Type    string `json:"type"`
	Version string `json:"version,omitempty"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// WriteCycloneDX renders a valid CycloneDX 1.6 CBOM JSON document from a ScanReport.
func WriteCycloneDX(w io.Writer, rep *model.ScanReport) error {
	rootRef := "container:root"

	bom := cdxBOM{
		Schema:       "http://cyclonedx.org/schema/bom-1.6.schema.json",
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: "urn:uuid:" + uuid.NewString(),
		Version:      1,
		Metadata: cdxMetadata{
			Timestamp: rep.Scanner.ScannedAt.UTC().Format(time.RFC3339),
			Tools: cdxTools{
				Components: []cdxComponent{
					{
						Type:    "application",
						Name:    rep.Scanner.Name,
						Version: rep.Scanner.Version,
					},
				},
			},
			Component: &cdxComponent{
				BOMRef:  rootRef,
				Type:    "container",
				Name:    rep.Image.Reference,
				Version: rep.Image.Digest,
				Properties: []cdxProperty{
					{Name: "pqc:overall-verdict", Value: string(rep.OverallVerdict)},
					{Name: "pqc:layer-count", Value: strconv.Itoa(rep.Image.LayerCount)},
					{Name: "pqc:platform", Value: rep.Image.Platform},
				},
			},
		},
	}

	var rootDeps []string
	var deps []cdxDependency
	algoRefs := make(map[string]string) // normalized algo key -> bom-ref

	ensureAlgorithm := func(name, primitive, paramSet string, classicalBits, quantumLevel int) string {
		key := strings.ToUpper(name + "|" + paramSet)
		if ref, exists := algoRefs[key]; exists {
			return ref
		}
		ref := fmt.Sprintf("crypto:alg:%s", sanitizeRef(strings.ToLower(name)))
		if paramSet != "" && !strings.HasSuffix(strings.ToLower(name), "-"+strings.ToLower(paramSet)) {
			ref += "-" + sanitizeRef(strings.ToLower(paramSet))
		}
		algoRefs[key] = ref
		bom.Components = append(bom.Components, cdxComponent{
			BOMRef: ref,
			Type:   "cryptographic-asset",
			Name:   name,
			CryptoProperties: &cdxCryptoProperties{
				AssetType: "algorithm",
				AlgorithmProperties: &cdxAlgorithmProperties{
					Primitive:                primitive,
					ParameterSetIdentifier:   paramSet,
					ClassicalSecurityLevel:   classicalBits,
					NISTQuantumSecurityLevel: quantumLevel,
				},
			},
		})
		return ref
	}

	// 1. Crypto engines & runtimes
	for idx, e := range rep.Engines {
		compType := "library"
		if e.Name == "openjdk" || e.Name == "go-stdlib" {
			compType = "framework"
		}
		ref := fmt.Sprintf("engine:%d:%s", idx, sanitizeRef(e.Name))
		props := []cdxProperty{
			{Name: "pqc:source-kind", Value: string(e.SourceKind)},
			{Name: "pqc:layer-index", Value: strconv.Itoa(e.Provenance.LayerIndex)},
			{Name: "pqc:layer-tier", Value: e.Provenance.LayerTier},
			{Name: "pqc:path", Value: e.Provenance.Path},
			{Name: "pqc:verdict", Value: string(e.EffectiveVerdict)},
			{Name: "pqc:key-establishment", Value: strconv.FormatBool(e.Capabilities.KeyEstablishment)},
			{Name: "pqc:digital-signature", Value: strconv.FormatBool(e.Capabilities.DigitalSignature)},
			{Name: "pqc:cnsa20", Value: strconv.FormatBool(e.Capabilities.CNSA20Params)},
		}
		if e.BinaryPath != "" {
			props = append(props, cdxProperty{Name: "pqc:binary-path", Value: e.BinaryPath})
		}
		for _, b := range e.BlockedBy {
			props = append(props, cdxProperty{Name: "pqc:blocked-by", Value: b})
		}

		bom.Components = append(bom.Components, cdxComponent{
			BOMRef:     ref,
			Type:       compType,
			Name:       e.Name,
			Version:    e.NormalizedVersion,
			PURL:       e.PURL,
			Properties: props,
		})
		rootDeps = append(rootDeps, ref)

		var engineDeps []string
		for _, alg := range e.Capabilities.Algorithms {
			prim, param, cBits, qLevel := classifyNamedPQCAlgo(alg)
			algRef := ensureAlgorithm(alg, prim, param, cBits, qLevel)
			engineDeps = append(engineDeps, algRef)
		}
		if len(engineDeps) > 0 {
			deps = append(deps, cdxDependency{Ref: ref, DependsOn: engineDeps})
		}
	}

	// 2. Application certificates (plus system certs if user opted in)
	allCerts := append([]model.CertificateAsset(nil), rep.Certificates...)
	allCerts = append(allCerts, rep.SystemCertificates...)
	for idx, c := range allCerts {
		sigRef := ensureAlgorithm(c.SignatureAlgo, "signature", "", classicalLevelForCert(c.PublicKeyAlgo, c.KeySizeBits), 0)
		pubParam := ""
		if c.KeySizeBits > 0 {
			pubParam = strconv.Itoa(c.KeySizeBits)
		}
		pubAlgRef := ensureAlgorithm(c.PublicKeyAlgo, "pke", pubParam, classicalLevelForCert(c.PublicKeyAlgo, c.KeySizeBits), 0)

		pubKeyRef := fmt.Sprintf("crypto:pubkey:cert:%d", idx)
		bom.Components = append(bom.Components, cdxComponent{
			BOMRef: pubKeyRef,
			Type:   "cryptographic-asset",
			Name:   fmt.Sprintf("%s-%d public key (%s)", c.PublicKeyAlgo, c.KeySizeBits, c.Provenance.Path),
			CryptoProperties: &cdxCryptoProperties{
				AssetType: "related-crypto-material",
				RelatedCryptoMaterialProperties: &cdxRelatedCryptoMaterial{
					Type:         "public-key",
					Size:         c.KeySizeBits,
					AlgorithmRef: pubAlgRef,
				},
			},
		})

		certRef := fmt.Sprintf("crypto:cert:%d", idx)
		bom.Components = append(bom.Components, cdxComponent{
			BOMRef: certRef,
			Type:   "cryptographic-asset",
			Name:   fmt.Sprintf("X.509 %s (%s)", c.Subject, c.Provenance.Path),
			Properties: []cdxProperty{
				{Name: "pqc:path", Value: c.Provenance.Path},
				{Name: "pqc:layer-index", Value: strconv.Itoa(c.Provenance.LayerIndex)},
				{Name: "pqc:layer-tier", Value: c.Provenance.LayerTier},
				{Name: "pqc:quantum-vulnerable", Value: strconv.FormatBool(c.QuantumVulnerable)},
				{Name: "pqc:expires-after-2030", Value: strconv.FormatBool(c.ExpiresAfter2030)},
				{Name: "pqc:expires-after-2031", Value: strconv.FormatBool(c.ExpiresAfter2031)},
				{Name: "pqc:system-trust-store", Value: strconv.FormatBool(c.IsSystemTrustStore)},
			},
			CryptoProperties: &cdxCryptoProperties{
				AssetType: "certificate",
				CertificateProperties: &cdxCertificateProperties{
					SubjectName:           c.Subject,
					IssuerName:            c.Issuer,
					NotValidBefore:        c.NotBefore.UTC().Format(time.RFC3339),
					NotValidAfter:         c.NotAfter.UTC().Format(time.RFC3339),
					SignatureAlgorithmRef: sigRef,
					SubjectPublicKeyRef:   pubKeyRef,
				},
			},
		})
		rootDeps = append(rootDeps, certRef)
		deps = append(deps, cdxDependency{Ref: certRef, DependsOn: []string{sigRef, pubKeyRef}})
	}

	// 3. Embedded key material metadata (zero raw bytes)
	for idx, k := range rep.Keys {
		algRef := ensureAlgorithm(k.Algorithm, "pke", "", classicalLevelForCert(k.Algorithm, k.KeySizeBits), 0)
		keyRef := fmt.Sprintf("crypto:key:%d", idx)
		matType := "private-key"
		if k.Kind == "public-key" || k.Kind == "ssh-key" {
			matType = "public-key"
		}
		bom.Components = append(bom.Components, cdxComponent{
			BOMRef: keyRef,
			Type:   "cryptographic-asset",
			Name:   fmt.Sprintf("%s (%s)", k.Kind, k.Provenance.Path),
			Properties: []cdxProperty{
				{Name: "pqc:path", Value: k.Provenance.Path},
				{Name: "pqc:layer-index", Value: strconv.Itoa(k.Provenance.LayerIndex)},
				{Name: "pqc:encrypted", Value: strconv.FormatBool(k.Encrypted)},
			},
			CryptoProperties: &cdxCryptoProperties{
				AssetType: "related-crypto-material",
				RelatedCryptoMaterialProperties: &cdxRelatedCryptoMaterial{
					Type:         matType,
					Size:         k.KeySizeBits,
					AlgorithmRef: algRef,
				},
			},
		})
		rootDeps = append(rootDeps, keyRef)
	}

	// 4. Protocol directives (TLS / SSH configs)
	for idx, d := range rep.Configs {
		protoType := "tls"
		if d.SourceType == "sshd_config" {
			protoType = "ssh"
		}
		protoRef := fmt.Sprintf("crypto:protocol:%d", idx)
		bom.Components = append(bom.Components, cdxComponent{
			BOMRef:      protoRef,
			Type:        "cryptographic-asset",
			Name:        fmt.Sprintf("%s:%s", d.SourceType, d.Key),
			Description: d.Detail,
			Properties: []cdxProperty{
				{Name: "pqc:path", Value: d.Provenance.Path},
				{Name: "pqc:target-engine", Value: d.TargetEngine},
				{Name: "pqc:directive-key", Value: d.Key},
				{Name: "pqc:directive-value", Value: d.Value},
				{Name: "pqc:effect", Value: string(d.Effect)},
			},
			CryptoProperties: &cdxCryptoProperties{
				AssetType: "protocol",
				ProtocolProperties: &cdxProtocolProperties{
					Type: protoType,
				},
			},
		})
		rootDeps = append(rootDeps, protoRef)
	}

	bom.Dependencies = append([]cdxDependency{{Ref: rootRef, DependsOn: rootDeps}}, deps...)

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(bom)
}

func classifyNamedPQCAlgo(name string) (primitive, paramSet string, classicalBits, nistQuantumLevel int) {
	upper := strings.ToUpper(name)
	switch {
	case strings.Contains(upper, "ML-KEM-1024") || strings.Contains(upper, "MLKEM1024"):
		return "kem", "1024", 256, 5
	case strings.Contains(upper, "ML-KEM-768") || strings.Contains(upper, "MLKEM768"):
		return "kem", "768", 192, 3
	case strings.Contains(upper, "ML-KEM") || strings.Contains(upper, "SNTRUP"):
		return "kem", "", 192, 3
	case strings.Contains(upper, "ML-DSA-87"):
		return "signature", "87", 256, 5
	case strings.Contains(upper, "ML-DSA-65"):
		return "signature", "65", 192, 3
	case strings.Contains(upper, "ML-DSA") || strings.Contains(upper, "SLH-DSA"):
		return "signature", "", 192, 3
	default:
		return "other", "", 0, 0
	}
}

func classicalLevelForCert(algo string, bits int) int {
	switch strings.ToUpper(algo) {
	case "RSA":
		switch {
		case bits >= 4096:
			return 152
		case bits >= 3072:
			return 128
		case bits >= 2048:
			return 112
		default:
			return 80
		}
	case "ECDSA":
		if bits >= 384 {
			return 192
		}
		return 128
	case "ED25519":
		return 128
	default:
		return 0
	}
}

func sanitizeRef(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '.' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}
