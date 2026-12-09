package policy

import (
	"testing"
	"time"

	"github.com/stackArmor/trivy-plugin-pqc/internal/analyzer"
	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
)

func TestCrossLayerConfigBlockedDowngradesPQCEngine(t *testing.T) {
	raw := analyzer.Result{
		Engines: []model.CryptoEngine{
			{
				ID:                "go1",
				Name:              "go-stdlib",
				DisplayName:       "Go crypto stdlib",
				RawVersion:        "go1.25.1",
				NormalizedVersion: "1.25.1",
				SourceKind:        model.SourceGoBinary,
				Provenance:        model.Provenance{Path: "/app/server", LayerIndex: 1, LayerTier: "app"},
				Capabilities:      model.Capabilities{KeyEstablishment: true, DigitalSignature: false},
			},
		},
		Configs: []model.ConfigDirective{
			{
				ID:           "env1",
				SourceType:   "oci-env",
				TargetEngine: "go-stdlib",
				Key:          "GODEBUG",
				Value:        "tlsmlkem=0",
				Effect:       model.EffectBlocksPQC,
				Detail:       "Disables Go ML-KEM",
				Provenance:   model.Provenance{Path: "oci://config/env", LayerIndex: -1, LayerTier: "config"},
			},
		},
	}

	rep := Evaluate(model.ImageMetadata{Reference: "go-blocked:test", LayerCount: 2}, raw, EvaluateOptions{ScannerVersion: "0.1.0"})
	if rep.OverallVerdict != model.VerdictConfigBlocked {
		t.Fatalf("expected CONFIG_BLOCKED overall verdict, got %s", rep.OverallVerdict)
	}
	if rep.Engines[0].EffectiveVerdict != model.VerdictConfigBlocked {
		t.Fatalf("expected engine CONFIG_BLOCKED, got %s", rep.Engines[0].EffectiveVerdict)
	}
	if len(rep.Engines[0].BlockedBy) == 0 {
		t.Fatal("expected BlockedBy evidence on engine")
	}
	if rep.Policies[0].Status != model.PolicyFail {
		t.Fatalf("expected EO 14412 Key Establishment FAIL when blocked, got %s", rep.Policies[0].Status)
	}
}

func TestVendoredLegacyOpenSSLProducesPartialVerdict(t *testing.T) {
	raw := analyzer.Result{
		Engines: []model.CryptoEngine{
			{
				ID:                "os-ssl",
				Name:              "openssl",
				DisplayName:       "OpenSSL",
				RawVersion:        "3.5.0-r0",
				NormalizedVersion: "3.5.0",
				SourceKind:        model.SourceOSPackage,
				Provenance:        model.Provenance{Path: "/lib/apk/db/installed", LayerIndex: 0, LayerTier: "base"},
				Capabilities:      model.Capabilities{KeyEstablishment: true, DigitalSignature: true, CNSA20Params: true},
			},
			{
				// Same version system libcrypto.so should merge cleanly into OS pkg
				ID:                "sys-so",
				Name:              "openssl",
				DisplayName:       "OpenSSL",
				RawVersion:        "3.5.0",
				NormalizedVersion: "3.5.0",
				SourceKind:        model.SourceUnpackaged,
				BinaryPath:        "/usr/lib/libcrypto.so.3",
				Provenance:        model.Provenance{Path: "/usr/lib/libcrypto.so.3", LayerIndex: 0, LayerTier: "base"},
				Capabilities:      model.Capabilities{KeyEstablishment: true, DigitalSignature: true, CNSA20Params: true},
			},
			{
				// Vendored older OpenSSL inside Python wheel must remain distinct!
				ID:                "vendored-ssl",
				Name:              "openssl",
				DisplayName:       "OpenSSL",
				RawVersion:        "3.0.14",
				NormalizedVersion: "3.0.14",
				SourceKind:        model.SourceVendored,
				BinaryPath:        "/usr/local/lib/python3.12/site-packages/cryptography.libs/libcrypto.so.3",
				Provenance:        model.Provenance{Path: "/usr/local/lib/python3.12/site-packages/cryptography.libs/libcrypto.so.3", LayerIndex: 2, LayerTier: "app"},
				Capabilities:      model.Capabilities{KeyEstablishment: false, DigitalSignature: false, CNSA20Params: false},
			},
		},
	}

	rep := Evaluate(model.ImageMetadata{Reference: "vendored:test", LayerCount: 3}, raw, EvaluateOptions{ScannerVersion: "0.1.0"})
	if len(rep.Engines) != 2 {
		t.Fatalf("expected 2 reconciled engines (os-pkg + vendored), got %d: %+v", len(rep.Engines), rep.Engines)
	}
	if rep.OverallVerdict != model.VerdictPartial {
		t.Fatalf("expected PARTIAL overall verdict when vendored legacy OpenSSL coexists with OpenSSL 3.5, got %s", rep.OverallVerdict)
	}
}

func TestAppCertExpiringPast2031DowngradesFullPQC(t *testing.T) {
	raw := analyzer.Result{
		Engines: []model.CryptoEngine{
			{
				ID:                "jdk24",
				Name:              "openjdk",
				DisplayName:       "OpenJDK",
				RawVersion:        "24.0.1+9",
				NormalizedVersion: "24.0.1+9",
				SourceKind:        model.SourceUnpackaged,
				Provenance:        model.Provenance{Path: "/opt/java/release", LayerIndex: 1, LayerTier: "app"},
				Capabilities:      model.Capabilities{KeyEstablishment: true, DigitalSignature: true, CNSA20Params: true},
			},
		},
		Certificates: []model.CertificateAsset{
			{
				ID:                    "app-cert",
				Subject:               "CN=api.internal",
				PublicKeyAlgo:         "RSA",
				KeySizeBits:           2048,
				NotAfter:              time.Date(2033, 1, 1, 0, 0, 0, 0, time.UTC),
				QuantumVulnerable:     true,
				ExpiresAfter2030:      true,
				ExpiresAfter2031:      true,
				BelowCNSATransitional: true,
				IsSystemTrustStore:    false,
				Provenance:            model.Provenance{Path: "/app/tls.crt", LayerIndex: 1, LayerTier: "app"},
			},
			{
				ID:                 "sys-ca",
				Subject:            "CN=System Root",
				PublicKeyAlgo:      "ECDSA",
				KeySizeBits:        384,
				NotAfter:           time.Date(2038, 1, 1, 0, 0, 0, 0, time.UTC),
				QuantumVulnerable:  true,
				ExpiresAfter2030:   true,
				ExpiresAfter2031:   true,
				IsSystemTrustStore: true,
				Provenance:         model.Provenance{Path: "/etc/ssl/certs/ca-certificates.crt", LayerIndex: 0, LayerTier: "base"},
			},
		},
	}

	rep := Evaluate(model.ImageMetadata{Reference: "jdk24-cert:test", LayerCount: 2}, raw, EvaluateOptions{ScannerVersion: "0.1.0"})
	if rep.OverallVerdict != model.VerdictPartial {
		t.Fatalf("expected PARTIAL due to app RSA-2048 cert expiring 2033, got %s", rep.OverallVerdict)
	}
	if len(rep.Certificates) != 1 || rep.SystemTrustStoreSummary.Total != 1 {
		t.Fatalf("expected 1 app cert and 1 summarized system CA; app=%d sys=%d", len(rep.Certificates), rep.SystemTrustStoreSummary.Total)
	}
}
