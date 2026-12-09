package runtime

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stackArmor/trivy-plugin-pqc/internal/analyzer"
	"github.com/stackArmor/trivy-plugin-pqc/internal/catalog"
	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
	"github.com/stackArmor/trivy-plugin-pqc/internal/oci"
	"github.com/stackArmor/trivy-plugin-pqc/internal/testutil"
)

func TestOpenJDKReleaseAndFalsePositiveRejection(t *testing.T) {
	cat, err := catalog.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}

	img := testutil.BuildImage(t, testutil.ImageSpec{
		Layers: []testutil.LayerSpec{
			{
				CreatedBy: "COPY --from=amazoncorretto:17 /usr/lib/jvm/java-17-amazon-corretto /opt/java",
				Files: []testutil.TarFile{
					{
						Path: "opt/java/release",
						Content: []byte(`IMPLEMENTOR="Amazon.com Inc."
JAVA_VERSION="17.0.13"
JAVA_RUNTIME_VERSION="17.0.13+11-LTS"
MODULES="java.base java.logging"
`),
					},
					{
						// Generic non-JDK release file (should NOT match!)
						Path:    "app/release",
						Content: []byte("JAVA_VERSION=17.0.13\nAPP_NAME=demo\n"),
					},
				},
			},
			{
				CreatedBy: "COPY --from=eclipse-temurin:24 /opt/java/openjdk /opt/java24",
				Files: []testutil.TarFile{
					{
						Path: "opt/java24/release",
						Content: []byte(`IMPLEMENTOR="Eclipse Adoptium"
JAVA_VERSION="24.0.1"
JAVA_RUNTIME_VERSION="24.0.1+9"
`),
					},
				},
			},
		},
	})

	out, err := oci.Walk(context.Background(), img, "jdk:test", oci.WalkOptions{
		FileAnalyzers: []analyzer.FileAnalyzer{New(cat)},
	})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if len(out.Result.Engines) != 2 {
		t.Fatalf("expected exactly 2 unpackaged OpenJDK engines (rejecting generic /app/release), got %d: %+v", len(out.Result.Engines), out.Result.Engines)
	}

	found17, found24 := false, false
	for _, e := range out.Result.Engines {
		if e.SourceKind != model.SourceUnpackaged {
			t.Fatalf("expected SourceUnpackaged, got %s", e.SourceKind)
		}
		if e.NormalizedVersion == "17.0.13+11" {
			found17 = true
			if e.Capabilities.KeyEstablishment || e.PURL != "pkg:generic/openjdk@17.0.13+11" && e.PURL != "pkg:generic/openjdk@17.0.13%2B11" {
				t.Fatalf("unexpected JDK 17 engine: %+v", e)
			}
		}
		if e.NormalizedVersion == "24.0.1+9" {
			found24 = true
			if !e.Capabilities.KeyEstablishment || !e.Capabilities.DigitalSignature {
				t.Fatalf("expected JDK 24 to be PQC capable: %+v", e)
			}
		}
	}
	if !found17 || !found24 {
		t.Fatalf("missing expected JDK versions: found17=%v found24=%v", found17, found24)
	}
}

func TestVendoredLibcryptoPythonAndBouncyCastleJAR(t *testing.T) {
	cat, err := catalog.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}

	// Build a minimal valid BouncyCastle JAR with MANIFEST.MF
	var jarBuf bytes.Buffer
	zw := zip.NewWriter(&jarBuf)
	mf, err := zw.Create("META-INF/MANIFEST.MF")
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	_, _ = mf.Write([]byte("Manifest-Version: 1.0\nImplementation-Version: 1.79.0\n"))
	_ = zw.Close()

	img := testutil.BuildImage(t, testutil.ImageSpec{
		Layers: []testutil.LayerSpec{
			{
				CreatedBy: "RUN pip install cryptography && cp bcprov.jar /app/lib/",
				Files: []testutil.TarFile{
					{
						Path:    "usr/local/lib/python3.12/site-packages/cryptography-43.0.1.dist-info/METADATA",
						Content: []byte("Metadata-Version: 2.1\nName: cryptography\nVersion: 43.0.1\n\nSummary: crypto\n"),
					},
					{
						Path:    "usr/local/lib/python3.12/site-packages/cryptography.libs/libcrypto-3-x64.so",
						Content: []byte("\x7fELF\x00\x00OpenSSL 3.0.14 4 Jun 2024\x00"),
					},
					{
						Path:    "app/lib/bcprov-jdk18on-1.79.jar",
						Content: jarBuf.Bytes(),
					},
				},
			},
		},
	})

	out, err := oci.Walk(context.Background(), img, "vendored:test", oci.WalkOptions{
		FileAnalyzers: []analyzer.FileAnalyzer{New(cat)},
	})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}

	foundPy, foundVendoredSSL, foundBC := false, false, false
	for _, e := range out.Result.Engines {
		switch {
		case e.Name == "python-cryptography" && e.SourceKind == model.SourcePythonPkg:
			foundPy = true
		case e.Name == "openssl" && e.SourceKind == model.SourceVendored && e.NormalizedVersion == "3.0.14":
			foundVendoredSSL = true
		case e.Name == "bouncycastle" && e.SourceKind == model.SourceJAR && e.Capabilities.KeyEstablishment && e.Capabilities.DigitalSignature:
			foundBC = true
		}
	}
	if !foundPy || !foundVendoredSSL || !foundBC {
		t.Fatalf("expected python=%v vendoredOpenSSL=%v bouncycastle=%v; engines=%+v", foundPy, foundVendoredSSL, foundBC, out.Result.Engines)
	}
}

func TestGoBinaryBuildInfoDetection(t *testing.T) {
	cat, err := catalog.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}

	// Cross-compile a tiny real Linux ELF Go binary to verify debug/buildinfo extraction end-to-end.
	srcDir := t.TempDir()
	mainGo := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(mainGo, []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module example.com/tiny\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	binPath := filepath.Join(srcDir, "tinyapp")
	cmd := exec.Command("go", "build", "-o", binPath, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if outBytes, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build tiny linux elf: %v\n%s", err, string(outBytes))
	}
	binBytes, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatalf("read tinyapp: %v", err)
	}

	img := testutil.BuildImage(t, testutil.ImageSpec{
		Layers: []testutil.LayerSpec{
			{
				CreatedBy: "COPY tinyapp /app/tinyapp",
				Files: []testutil.TarFile{
					{Path: "app/tinyapp", Content: binBytes, Mode: 0o755},
				},
			},
		},
	})

	out, err := oci.Walk(context.Background(), img, "gobin:test", oci.WalkOptions{
		FileAnalyzers: []analyzer.FileAnalyzer{New(cat)},
	})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if len(out.Result.Engines) != 1 {
		t.Fatalf("expected 1 go-stdlib engine, got %d: %+v", len(out.Result.Engines), out.Result.Engines)
	}
	e := out.Result.Engines[0]
	if e.Name != "go-stdlib" || e.SourceKind != model.SourceGoBinary || !e.Capabilities.KeyEstablishment {
		t.Fatalf("unexpected go binary engine: %+v", e)
	}
}
