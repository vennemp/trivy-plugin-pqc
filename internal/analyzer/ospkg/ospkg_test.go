package ospkg

import (
	"context"
	"testing"

	"github.com/stackArmor/trivy-plugin-pqc/internal/analyzer"
	"github.com/stackArmor/trivy-plugin-pqc/internal/catalog"
	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
	"github.com/stackArmor/trivy-plugin-pqc/internal/oci"
	"github.com/stackArmor/trivy-plugin-pqc/internal/testutil"
)

func TestOSPackageDPKGDistrolessAndAPK(t *testing.T) {
	cat, err := catalog.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}

	// Alpine image with OpenSSL 3.5.0 and OpenSSH 9.9p1
	alpineImg := testutil.BuildImage(t, testutil.ImageSpec{
		Layers: []testutil.LayerSpec{
			{
				CreatedBy: "ADD alpine-minirootfs.tar.gz /",
				Files: []testutil.TarFile{
					{
						Path: "lib/apk/db/installed",
						Content: []byte("P:musl\nV:1.2.5-r0\n\nP:libcrypto3\nV:3.5.0-r0\n\nP:openssh-server\nV:9.9_p1-r0\n\n"),
					},
				},
			},
		},
	})

	out, err := oci.Walk(context.Background(), alpineImg, "alpine:test", oci.WalkOptions{
		FileAnalyzers: []analyzer.FileAnalyzer{New(cat)},
	})
	if err != nil {
		t.Fatalf("Walk alpine: %v", err)
	}
	if len(out.Result.Engines) != 2 {
		t.Fatalf("expected 2 crypto engines from apk, got %d: %+v", len(out.Result.Engines), out.Result.Engines)
	}
	if out.Result.Engines[0].Name != "openssl" || !out.Result.Engines[0].Capabilities.KeyEstablishment || !out.Result.Engines[0].Capabilities.DigitalSignature {
		t.Fatalf("expected PQC-capable openssl 3.5.0, got %+v", out.Result.Engines[0])
	}
	if out.Result.Engines[1].Name != "openssh" || !out.Result.Engines[1].Capabilities.KeyEstablishment {
		t.Fatalf("expected ML-KEM-capable openssh 9.9, got %+v", out.Result.Engines[1])
	}

	// Distroless image using /var/lib/dpkg/status.d/
	distrolessImg := testutil.BuildImage(t, testutil.ImageSpec{
		Layers: []testutil.LayerSpec{
			{
				CreatedBy: "COPY base /",
				Files: []testutil.TarFile{
					{
						Path:    "var/lib/dpkg/status.d/libssl3",
						Content: []byte("Package: libssl3\nStatus: install ok installed\nVersion: 3.0.15-1~deb12u1\n"),
					},
				},
			},
		},
	})

	out2, err := oci.Walk(context.Background(), distrolessImg, "distroless:test", oci.WalkOptions{
		FileAnalyzers: []analyzer.FileAnalyzer{New(cat)},
	})
	if err != nil {
		t.Fatalf("Walk distroless: %v", err)
	}
	if len(out2.Result.Engines) != 1 || out2.Result.Engines[0].Name != "openssl" || out2.Result.Engines[0].SourceKind != model.SourceOSPackage {
		t.Fatalf("expected 1 dpkg status.d openssl engine, got %+v", out2.Result.Engines)
	}
	if out2.Result.Engines[0].Capabilities.KeyEstablishment {
		t.Fatalf("openssl 3.0.15 should not be ML-KEM capable")
	}
}
