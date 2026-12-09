package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
)

func sampleReport() *model.ScanReport {
	return &model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Scanner: model.ScannerMetadata{
			Name:      "trivy-plugin-pqc",
			Version:   "0.1.0",
			ScannedAt: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
		},
		Image: model.ImageMetadata{
			Reference:  "example.local/app:1.0",
			Digest:     "sha256:deadbeef",
			Platform:   "linux/amd64",
			LayerCount: 2,
		},
		OverallVerdict: model.VerdictPartial,
		Policies: []model.PolicyEvaluation{
			{Profile: "eo14412", Name: "EO 14412 — Key Establishment", ReferenceDate: "2030-12-31", Category: "key-establishment", Status: model.PolicyPass, Findings: []string{"ML-KEM ready"}},
			{Profile: "eo14412", Name: "EO 14412 — Digital Signatures", ReferenceDate: "2031-12-31", Category: "digital-signatures", Status: model.PolicyFail, Findings: []string{"No ML-DSA"}},
		},
		Engines: []model.CryptoEngine{
			{
				ID:                "e1",
				Name:              "openjdk",
				DisplayName:       "OpenJDK",
				RawVersion:        "24.0.1+9",
				NormalizedVersion: "24.0.1+9",
				PURL:              "pkg:generic/openjdk@24.0.1%2B9",
				SourceKind:        model.SourceUnpackaged,
				Provenance:        model.Provenance{Path: "/opt/java/release", LayerIndex: 1, LayerTier: "app"},
				Capabilities:      model.Capabilities{KeyEstablishment: true, DigitalSignature: true, CNSA20Params: true, Algorithms: []string{"ML-KEM-1024", "ML-DSA-87"}},
				EffectiveVerdict:  model.VerdictPQCCapable,
			},
		},
		Certificates: []model.CertificateAsset{
			{
				ID:                    "c1",
				Subject:               "CN=app.internal",
				Issuer:                "CN=app.internal",
				PublicKeyAlgo:         "RSA",
				KeySizeBits:           2048,
				SignatureAlgo:         "SHA256-RSA",
				NotBefore:             time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
				NotAfter:              time.Date(2033, 1, 1, 0, 0, 0, 0, time.UTC),
				QuantumVulnerable:     true,
				ExpiresAfter2030:      true,
				ExpiresAfter2031:      true,
				BelowCNSATransitional: true,
				Provenance:            model.Provenance{Path: "/app/server.crt", LayerIndex: 1, LayerTier: "app"},
			},
		},
		SystemTrustStoreSummary: model.SystemTrustStoreSummary{
			Total:             142,
			ByAlgorithm:       map[string]int{"RSA": 98, "ECDSA": 44},
			ExpiringAfter2030: 110,
			PQCReadyCount:     0,
			Sources:           []string{"/etc/ssl/certs/ca-certificates.crt"},
		},
		StaticBlindSpots: []string{"Runtime-mounted secrets not in static image"},
	}
}

func TestRenderTableJSONAndCycloneDX(t *testing.T) {
	rep := sampleReport()

	var tableBuf bytes.Buffer
	if err := WriteTable(&tableBuf, rep); err != nil {
		t.Fatalf("WriteTable: %v", err)
	}
	tableStr := tableBuf.String()
	for _, want := range []string{"PQC Container Readiness Report", "EO 14412", "OpenJDK", "unpackaged", "142 unique CAs", "STATIC BLIND SPOTS"} {
		if !strings.Contains(tableStr, want) {
			t.Fatalf("table output missing %q:\n%s", want, tableStr)
		}
	}

	var jsonBuf bytes.Buffer
	if err := WriteJSON(&jsonBuf, rep); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var decoded model.ScanReport
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid native JSON: %v", err)
	}
	if decoded.OverallVerdict != model.VerdictPartial {
		t.Fatalf("expected PARTIAL verdict in JSON, got %s", decoded.OverallVerdict)
	}

	var cdxBuf bytes.Buffer
	if err := WriteCycloneDX(&cdxBuf, rep); err != nil {
		t.Fatalf("WriteCycloneDX: %v", err)
	}
	var cdx map[string]any
	if err := json.Unmarshal(cdxBuf.Bytes(), &cdx); err != nil {
		t.Fatalf("invalid CycloneDX JSON: %v", err)
	}
	if cdx["bomFormat"] != "CycloneDX" || cdx["specVersion"] != "1.6" {
		t.Fatalf("unexpected CycloneDX header: bomFormat=%v specVersion=%v", cdx["bomFormat"], cdx["specVersion"])
	}
	cdxStr := cdxBuf.String()
	for _, want := range []string{`"cryptographic-asset"`, `"cryptoProperties"`, `"ML-KEM-1024"`, `"pkg:generic/openjdk@24.0.1%2B9"`, `"certificateProperties"`} {
		if !strings.Contains(cdxStr, want) {
			t.Fatalf("CycloneDX CBOM missing %s:\n%s", want, cdxStr)
		}
	}
}
