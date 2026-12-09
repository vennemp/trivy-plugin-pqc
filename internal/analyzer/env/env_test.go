package env

import (
	"context"
	"testing"

	"github.com/stackArmor/trivy-plugin-pqc/internal/analyzer"
	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
	"github.com/stackArmor/trivy-plugin-pqc/internal/oci"
	"github.com/stackArmor/trivy-plugin-pqc/internal/testutil"
)

func TestOCIEnvCryptoOverrides(t *testing.T) {
	img := testutil.BuildImage(t, testutil.ImageSpec{
		Env: []string{
			"GODEBUG=tlsmlkem=0,http2debug=1",
			"OPENSSL_CONF=/app/custom-openssl.cnf",
			"JAVA_TOOL_OPTIONS=-Djdk.tls.namedGroups=secp256r1",
		},
		Layers: []testutil.LayerSpec{
			{CreatedBy: "COPY a /a", Files: []testutil.TarFile{{Path: "a", Content: []byte("x")}}},
		},
	})

	out, err := oci.Walk(context.Background(), img, "env:test", oci.WalkOptions{
		ConfigAnalyzers: []analyzer.ImageConfigAnalyzer{New()},
	})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}

	var goBlocked, javaBlocked, opensslInfo bool
	for _, d := range out.Result.Configs {
		if d.TargetEngine == "go-stdlib" && d.Effect == model.EffectBlocksPQC {
			goBlocked = true
		}
		if d.TargetEngine == "openjdk" && d.Effect == model.EffectBlocksPQC {
			javaBlocked = true
		}
		if d.TargetEngine == "openssl" && d.Key == "OPENSSL_CONF" {
			opensslInfo = true
		}
	}
	if !goBlocked || !javaBlocked || !opensslInfo {
		t.Fatalf("expected goBlocked=%v javaBlocked=%v opensslInfo=%v; got %+v", goBlocked, javaBlocked, opensslInfo, out.Result.Configs)
	}
}
