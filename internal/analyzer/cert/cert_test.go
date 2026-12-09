package cert

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"testing"
	"time"

	keystore "github.com/pavlo-v-chernykh/keystore-go/v4"
	"github.com/stackArmor/trivy-plugin-pqc/internal/analyzer"
	"github.com/stackArmor/trivy-plugin-pqc/internal/oci"
	"github.com/stackArmor/trivy-plugin-pqc/internal/testutil"
)

func TestCertPEMSystemSeparationAndJKS(t *testing.T) {
	appCertPEM, appKeyPEM, appCertDER, _ := testutil.GenerateSelfSignedRSACert(
		t, "app.internal", 2048, time.Date(2033, 6, 1, 0, 0, 0, 0, time.UTC), false,
	)
	sysCertPEM, _ := testutil.GenerateSelfSignedECDSACert(
		t, "Root CA", elliptic.P384(), time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC), true,
	)

	// Build an unlocked JKS (changeit) and a locked JKS (secret-password)
	ksOpen := keystore.New()
	if err := ksOpen.SetTrustedCertificateEntry("app-trust", keystore.TrustedCertificateEntry{
		CreationTime: time.Now(),
		Certificate:  keystore.Certificate{Type: "X509", Content: appCertDER},
	}); err != nil {
		t.Fatalf("SetTrustedCertificateEntry: %v", err)
	}
	var openJKSBuf bytes.Buffer
	if err := ksOpen.Store(&openJKSBuf, []byte("changeit")); err != nil {
		t.Fatalf("store open jks: %v", err)
	}

	var lockedJKSBuf bytes.Buffer
	if err := ksOpen.Store(&lockedJKSBuf, []byte("super-secret-pw")); err != nil {
		t.Fatalf("store locked jks: %v", err)
	}

	img := testutil.BuildImage(t, testutil.ImageSpec{
		Layers: []testutil.LayerSpec{
			{
				CreatedBy: "ADD rootfs /",
				Files: []testutil.TarFile{
					{Path: "etc/ssl/certs/ca-certificates.crt", Content: sysCertPEM},
				},
			},
			{
				CreatedBy: "COPY certs /app/certs",
				Files: []testutil.TarFile{
					{Path: "app/certs/server.crt", Content: appCertPEM},
					{Path: "app/certs/server.key", Content: appKeyPEM},
					{Path: "app/certs/trust.jks", Content: openJKSBuf.Bytes()},
					{Path: "app/certs/locked.jks", Content: lockedJKSBuf.Bytes()},
				},
			},
		},
	})

	out, err := oci.Walk(context.Background(), img, "cert:test", oci.WalkOptions{
		FileAnalyzers: []analyzer.FileAnalyzer{New()},
	})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}

	var appCerts, sysCerts int
	for _, c := range out.Result.Certificates {
		if c.IsSystemTrustStore {
			sysCerts++
		} else {
			appCerts++
			if !c.QuantumVulnerable || !c.ExpiresAfter2030 || !c.ExpiresAfter2031 || !c.BelowCNSATransitional {
				t.Fatalf("expected RSA-2048 cert expiring 2033 to be flagged, got %+v", c)
			}
		}
	}
	if sysCerts != 1 {
		t.Fatalf("expected 1 system trust store cert, got %d", sysCerts)
	}
	if appCerts != 2 {
		t.Fatalf("expected 2 app certs (server.crt + trust.jks), got %d", appCerts)
	}
	if len(out.Result.Keys) != 1 || out.Result.Keys[0].Algorithm != "RSA" || out.Result.Keys[0].KeySizeBits != 2048 {
		t.Fatalf("expected 1 RSA-2048 private key metadata entry, got %+v", out.Result.Keys)
	}
	if len(out.Result.OpaqueAssets) != 1 || out.Result.OpaqueAssets[0].Kind != "locked-keystore" {
		t.Fatalf("expected 1 locked-keystore opaque asset, got %+v", out.Result.OpaqueAssets)
	}
}
