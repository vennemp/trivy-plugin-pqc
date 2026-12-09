package main

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	keystore "github.com/pavlo-v-chernykh/keystore-go/v4"
	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
	"github.com/stackArmor/trivy-plugin-pqc/internal/testutil"
)

func runJSON(t *testing.T, args ...string) (*model.ScanReport, int, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, &stdout, &stderr)
	if code == 1 {
		t.Fatalf("unexpected fatal exit code 1: stderr=%s", stderr.String())
	}
	var rep model.ScanReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("failed to parse JSON output: %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
	}
	return &rep, code, stderr.String()
}

func TestEndToEndSyntheticFixtureMatrix(t *testing.T) {
	t.Run("1_unpackaged_openjdk17_vs_openjdk24", func(t *testing.T) {
		tar17 := testutil.WriteTarball(t, testutil.ImageSpec{
			Tag: "local/jdk17:test",
			Layers: []testutil.LayerSpec{
				{
					CreatedBy: "COPY --from=amazoncorretto:17 /usr/lib/jvm/java-17 /opt/java",
					Files: []testutil.TarFile{
						{Path: "opt/java/release", Content: []byte("IMPLEMENTOR=\"Amazon.com Inc.\"\nJAVA_VERSION=\"17.0.13\"\nJAVA_RUNTIME_VERSION=\"17.0.13+11-LTS\"\n")},
					},
				},
			},
		})
		rep17, code, _ := runJSON(t, "--input", tar17, "--format", "json", "--fail-on", "classical-only")
		if rep17.OverallVerdict != model.VerdictClassicalOnly || code != 2 {
			t.Fatalf("expected CLASSICAL_ONLY + exit 2, got verdict=%s code=%d", rep17.OverallVerdict, code)
		}

		tar24 := testutil.WriteTarball(t, testutil.ImageSpec{
			Tag: "local/jdk24:test",
			Layers: []testutil.LayerSpec{
				{
					CreatedBy: "COPY --from=eclipse-temurin:24 /opt/java/openjdk /opt/java",
					Files: []testutil.TarFile{
						{Path: "opt/java/release", Content: []byte("IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"24.0.1\"\nJAVA_RUNTIME_VERSION=\"24.0.1+9\"\n")},
					},
				},
			},
		})
		rep24, code, _ := runJSON(t, "--input", tar24, "--format", "json", "--fail-on", "classical-only")
		if rep24.OverallVerdict != model.VerdictPQCCapable || code != 0 {
			t.Fatalf("expected PQC_CAPABLE + exit 0, got verdict=%s code=%d", rep24.OverallVerdict, code)
		}
	})

	t.Run("2_go_binary_and_godebug_config_blocked", func(t *testing.T) {
		srcDir := t.TempDir()
		_ = os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\nfunc main(){}\n"), 0o644)
		_ = os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module example.com/demo\n\ngo 1.24\n"), 0o644)
		binPath := filepath.Join(srcDir, "srv")
		cmd := exec.Command("go", "build", "-o", binPath, ".")
		cmd.Dir = srcDir
		cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build go binary: %v\n%s", err, string(out))
		}
		binBytes, _ := os.ReadFile(binPath)

		tarOK := testutil.WriteTarball(t, testutil.ImageSpec{
			Tag: "local/go-ok:test",
			Layers: []testutil.LayerSpec{
				{CreatedBy: "COPY srv /app/srv", Files: []testutil.TarFile{{Path: "app/srv", Content: binBytes, Mode: 0o755}}},
			},
		})
		repOK, _, _ := runJSON(t, "--input", tarOK, "--format", "json")
		if repOK.OverallVerdict != model.VerdictPartial {
			t.Fatalf("expected Go binary without ML-DSA library to be PARTIAL, got %s", repOK.OverallVerdict)
		}

		tarBlocked := testutil.WriteTarball(t, testutil.ImageSpec{
			Tag: "local/go-blocked:test",
			Env: []string{"GODEBUG=tlsmlkem=0"},
			Layers: []testutil.LayerSpec{
				{CreatedBy: "COPY srv /app/srv", Files: []testutil.TarFile{{Path: "app/srv", Content: binBytes, Mode: 0o755}}},
			},
		})
		repBlocked, _, _ := runJSON(t, "--input", tarBlocked, "--format", "json")
		if repBlocked.OverallVerdict != model.VerdictConfigBlocked {
			t.Fatalf("expected CONFIG_BLOCKED with GODEBUG=tlsmlkem=0, got %s", repBlocked.OverallVerdict)
		}
	})

	t.Run("3_alpine_openssl35_pinned_by_openssl_cnf", func(t *testing.T) {
		tarPath := testutil.WriteTarball(t, testutil.ImageSpec{
			Tag: "local/openssl-pinned:test",
			Layers: []testutil.LayerSpec{
				{
					CreatedBy: "ADD alpine-minirootfs /",
					Files: []testutil.TarFile{
						{Path: "lib/apk/db/installed", Content: []byte("P:libcrypto3\nV:3.5.0-r0\n\n")},
					},
				},
				{
					CreatedBy: "COPY openssl.cnf /etc/ssl/openssl.cnf",
					Files: []testutil.TarFile{
						{Path: "etc/ssl/openssl.cnf", Content: []byte("[system_default_sect]\nGroups = X25519:P-256\n")},
					},
				},
			},
		})
		rep, _, _ := runJSON(t, "--input", tarPath, "--format", "json")
		if rep.OverallVerdict != model.VerdictConfigBlocked {
			t.Fatalf("expected CONFIG_BLOCKED when openssl.cnf pins classical curves, got %s", rep.OverallVerdict)
		}
	})

	t.Run("4_vendored_python_libcrypto_inside_pqc_base", func(t *testing.T) {
		tarPath := testutil.WriteTarball(t, testutil.ImageSpec{
			Tag: "local/py-vendored:test",
			Layers: []testutil.LayerSpec{
				{
					CreatedBy: "ADD alpine-minirootfs /",
					Files: []testutil.TarFile{
						{Path: "lib/apk/db/installed", Content: []byte("P:libcrypto3\nV:3.5.0-r0\n\n")},
					},
				},
				{
					CreatedBy: "RUN pip install cryptography",
					Files: []testutil.TarFile{
						{Path: "usr/local/lib/python3.12/site-packages/cryptography.libs/libcrypto-3.so", Content: []byte("\x7fELFOpenSSL 3.0.13 30 Jan 2024")},
					},
				},
			},
		})
		rep, _, _ := runJSON(t, "--input", tarPath, "--format", "json")
		if rep.OverallVerdict != model.VerdictPartial || len(rep.Engines) != 2 {
			t.Fatalf("expected PARTIAL with 2 engines (os-pkg 3.5 + vendored 3.0.13), got verdict=%s engines=%d", rep.OverallVerdict, len(rep.Engines))
		}
	})

	t.Run("5_app_cert_2033_vs_system_ca_and_locked_jks", func(t *testing.T) {
		appPEM, _, appDER, _ := testutil.GenerateSelfSignedRSACert(t, "svc.local", 2048, time.Date(2033, 5, 1, 0, 0, 0, 0, time.UTC), false)
		sysPEM, _ := testutil.GenerateSelfSignedECDSACert(t, "Mozilla Root", elliptic.P384(), time.Date(2038, 1, 1, 0, 0, 0, 0, time.UTC), true)

		ks := keystore.New()
		_ = ks.SetTrustedCertificateEntry("a", keystore.TrustedCertificateEntry{
			CreationTime: time.Now(),
			Certificate:  keystore.Certificate{Type: "X509", Content: appDER},
		})
		var lockedBuf bytes.Buffer
		_ = ks.Store(&lockedBuf, []byte("private-pass"))

		tarPath := testutil.WriteTarball(t, testutil.ImageSpec{
			Tag: "local/certs:test",
			Layers: []testutil.LayerSpec{
				{
					CreatedBy: "ADD rootfs /",
					Files: []testutil.TarFile{
						{Path: "lib/apk/db/installed", Content: []byte("P:libcrypto3\nV:3.5.0-r0\n\n")},
						{Path: "etc/ssl/certs/ca-certificates.crt", Content: sysPEM},
					},
				},
				{
					CreatedBy: "COPY certs /app/certs",
					Files: []testutil.TarFile{
						{Path: "app/certs/svc.crt", Content: appPEM},
						{Path: "app/certs/locked.jks", Content: lockedBuf.Bytes()},
					},
				},
			},
		})
		rep, _, _ := runJSON(t, "--input", tarPath, "--format", "json")
		if rep.OverallVerdict != model.VerdictPartial {
			t.Fatalf("expected PARTIAL due to 2033 RSA-2048 app cert, got %s", rep.OverallVerdict)
		}
		if len(rep.Certificates) != 1 || rep.SystemTrustStoreSummary.Total != 1 || len(rep.OpaqueAssets) != 1 {
			t.Fatalf("unexpected cert/opaque counts: app=%d sys=%d opaque=%d", len(rep.Certificates), rep.SystemTrustStoreSummary.Total, len(rep.OpaqueAssets))
		}
	})

	t.Run("6_oci_whiteout_deletes_legacy_cert", func(t *testing.T) {
		legacyPEM, _, _, _ := testutil.GenerateSelfSignedRSACert(t, "legacy.local", 2048, time.Date(2034, 1, 1, 0, 0, 0, 0, time.UTC), false)
		tarPath := testutil.WriteTarball(t, testutil.ImageSpec{
			Tag: "local/whiteout:test",
			Layers: []testutil.LayerSpec{
				{
					CreatedBy: "ADD base /",
					Files: []testutil.TarFile{
						{Path: "lib/apk/db/installed", Content: []byte("P:libcrypto3\nV:3.5.0-r0\n\n")},
						{Path: "app/legacy.crt", Content: legacyPEM},
					},
				},
				{
					CreatedBy: "RUN rm /app/legacy.crt",
					Files: []testutil.TarFile{
						{Path: "app/.wh.legacy.crt"},
					},
				},
			},
		})
		rep, _, _ := runJSON(t, "--input", tarPath, "--format", "json")
		if len(rep.Certificates) != 0 || rep.OverallVerdict != model.VerdictPQCCapable {
			t.Fatalf("whited-out cert should not be reported; certs=%d verdict=%s", len(rep.Certificates), rep.OverallVerdict)
		}
	})

	t.Run("7_cyclonedx_and_table_cli_output", func(t *testing.T) {
		tarPath := testutil.WriteTarball(t, testutil.ImageSpec{
			Tag: "local/cdx:test",
			Layers: []testutil.LayerSpec{
				{
					CreatedBy: "COPY --from=eclipse-temurin:24 /opt/java /opt/java",
					Files: []testutil.TarFile{
						{Path: "opt/java/release", Content: []byte("IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"24.0.1\"\nJAVA_RUNTIME_VERSION=\"24.0.1+9\"\n")},
						{Path: "etc/ssh/sshd_config", Content: []byte("KexAlgorithms mlkem768x25519-sha256\n")},
					},
				},
			},
		})

		// Test interleaved positional + flags (`scan` alias + `-f cyclonedx`)
		var cdxOut, cdxErr bytes.Buffer
		code := run(context.Background(), []string{"scan", "--input", tarPath, "-f", "cyclonedx"}, &cdxOut, &cdxErr)
		if code != 0 {
			t.Fatalf("cyclonedx run failed: code=%d stderr=%s", code, cdxErr.String())
		}
		if !strings.Contains(cdxOut.String(), `"specVersion": "1.6"`) || !strings.Contains(cdxOut.String(), `"pkg:generic/openjdk@24.0.1%2B9"`) {
			t.Fatalf("unexpected CycloneDX output:\n%s", cdxOut.String())
		}

		// Test table output
		var tblOut, tblErr bytes.Buffer
		code = run(context.Background(), []string{"--input", tarPath, "--format", "table"}, &tblOut, &tblErr)
		if code != 0 || !strings.Contains(tblOut.String(), "PQC_CAPABLE") {
			t.Fatalf("table run failed: code=%d stderr=%s\n%s", code, tblErr.String(), tblOut.String())
		}
	})
}
