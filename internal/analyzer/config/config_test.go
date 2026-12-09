package config

import (
	"context"
	"testing"

	"github.com/stackArmor/trivy-plugin-pqc/internal/analyzer"
	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
	"github.com/stackArmor/trivy-plugin-pqc/internal/oci"
	"github.com/stackArmor/trivy-plugin-pqc/internal/testutil"
)

func TestConfigParsers(t *testing.T) {
	img := testutil.BuildImage(t, testutil.ImageSpec{
		Layers: []testutil.LayerSpec{
			{
				CreatedBy: "COPY configs /etc/",
				Files: []testutil.TarFile{
					{
						Path: "etc/ssl/openssl.cnf",
						Content: []byte(`
[provider_sect]
default = default_sect
oqsprovider = oqsprovider_sect

[system_default_sect]
MinProtocol = TLSv1.2
Groups = X25519:P-256
`),
					},
					{
						Path: "opt/java/conf/security/java.security",
						Content: []byte("jdk.tls.namedGroups=secp256r1, secp384r1\njdk.tls.disabledAlgorithms=SSLv3, \\\n  ML-KEM\n"),
					},
					{
						Path:    "etc/nginx/nginx.conf",
						Content: []byte("ssl_protocols TLSv1.2;\nssl_ecdh_curve secp384r1;\n"),
					},
					{
						Path:    "etc/ssh/sshd_config",
						Content: []byte("KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n"),
					},
				},
			},
		},
	})

	out, err := oci.Walk(context.Background(), img, "cfg:test", oci.WalkOptions{
		FileAnalyzers: []analyzer.FileAnalyzer{New()},
	})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}

	blocksBySource := map[string]int{}
	enablesOpenSSL := false
	for _, d := range out.Result.Configs {
		if d.Effect == model.EffectBlocksPQC {
			blocksBySource[d.SourceType]++
		}
		if d.SourceType == "openssl.cnf" && d.Effect == model.EffectEnablesPQC {
			enablesOpenSSL = true
		}
	}

	if !enablesOpenSSL {
		t.Fatal("expected oqsprovider activation directive in openssl.cnf")
	}
	for _, src := range []string{"openssl.cnf", "java.security", "nginx.conf", "sshd_config"} {
		if blocksBySource[src] == 0 {
			t.Fatalf("expected at least one blocks-pqc directive for %s; got %+v", src, out.Result.Configs)
		}
	}
}
