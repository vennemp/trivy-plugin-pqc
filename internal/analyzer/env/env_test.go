package env

import (
	"context"
	"testing"

	"github.com/vennemp/trivy-plugin-pqc/internal/analyzer"
	"github.com/vennemp/trivy-plugin-pqc/internal/model"
	"github.com/vennemp/trivy-plugin-pqc/internal/oci"
	"github.com/vennemp/trivy-plugin-pqc/internal/testutil"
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

func TestOCIEnvNodeOptionsOverrides(t *testing.T) {
	img := testutil.BuildImage(t, testutil.ImageSpec{
		Env: []string{
			"NODE_OPTIONS=--tls-max-v1.2 --tls-min-v1.0 --openssl-config=/app/openssl.cnf",
		},
		Layers: []testutil.LayerSpec{
			{CreatedBy: "COPY a /a", Files: []testutil.TarFile{{Path: "a", Content: []byte("x")}}},
		},
	})

	out, err := oci.Walk(context.Background(), img, "env-node:test", oci.WalkOptions{
		ConfigAnalyzers: []analyzer.ImageConfigAnalyzer{New()},
	})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}

	var nodeBlocked, nodeWeak, nodeConf bool
	for _, d := range out.Result.Configs {
		if d.TargetEngine != "nodejs" {
			continue
		}
		switch d.Effect {
		case model.EffectBlocksPQC:
			nodeBlocked = true
		case model.EffectWeakClassical:
			nodeWeak = true
		case model.EffectInformational:
			nodeConf = true
		}
	}
	if !nodeBlocked || !nodeWeak || !nodeConf {
		t.Fatalf("expected nodeBlocked=%v nodeWeak=%v nodeConf=%v; got %+v", nodeBlocked, nodeWeak, nodeConf, out.Result.Configs)
	}
}
