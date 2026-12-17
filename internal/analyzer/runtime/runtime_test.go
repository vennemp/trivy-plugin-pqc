package runtime

import (
	"archive/zip"
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vennemp/trivy-plugin-pqc/internal/analyzer"
	"github.com/vennemp/trivy-plugin-pqc/internal/catalog"
	"github.com/vennemp/trivy-plugin-pqc/internal/model"
	"github.com/vennemp/trivy-plugin-pqc/internal/oci"
	"github.com/vennemp/trivy-plugin-pqc/internal/testutil"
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
			notesJoined := strings.Join(e.Notes, " | ")
			if !strings.Contains(notesJoined, "JPMS modules: 2") || !strings.Contains(notesJoined, "omits jdk.crypto.ec") {
				t.Fatalf("expected JPMS module notes for jlink JDK 17, got %v", e.Notes)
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

func buildMinimalELFWithRodata(rodata []byte) []byte {
	shstrtab := []byte("\x00.shstrtab\x00.rodata\x00")
	const ehdrSize = 64
	const shdrSize = 64
	rodataOff := uint64(ehdrSize)
	shstrtabOff := rodataOff + uint64(len(rodata))
	shoff := shstrtabOff + uint64(len(shstrtab))

	var buf bytes.Buffer
	ehdr := elf.Header64{
		Ident:     [elf.EI_NIDENT]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)},
		Type:      uint16(elf.ET_EXEC),
		Machine:   uint16(elf.EM_X86_64),
		Version:   uint32(elf.EV_CURRENT),
		Shoff:     shoff,
		Ehsize:    ehdrSize,
		Shentsize: shdrSize,
		Shnum:     3,
		Shstrndx:  1,
	}
	_ = binary.Write(&buf, binary.LittleEndian, ehdr)
	buf.Write(rodata)
	buf.Write(shstrtab)
	// Section 0: SHT_NULL
	_ = binary.Write(&buf, binary.LittleEndian, elf.Section64{})
	// Section 1: .shstrtab
	_ = binary.Write(&buf, binary.LittleEndian, elf.Section64{
		Name: 1,
		Type: uint32(elf.SHT_STRTAB),
		Off:  shstrtabOff,
		Size: uint64(len(shstrtab)),
	})
	// Section 2: .rodata
	_ = binary.Write(&buf, binary.LittleEndian, elf.Section64{
		Name: 11,
		Type: uint32(elf.SHT_PROGBITS),
		Off:  rodataOff,
		Size: uint64(len(rodata)),
	})
	return buf.Bytes()
}

func TestNodeJSHeaderAndELFRodataDetection(t *testing.T) {
	cat, err := catalog.LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}

	node24Bin := buildMinimalELFWithRodata([]byte("other\x00node.js/v24.7.0\x00trailing\x00"))
	conflictBin := buildMinimalELFWithRodata([]byte("node.js/v20.10.0\x00node.js/v22.0.0\x00"))

	img := testutil.BuildImage(t, testutil.ImageSpec{
		Layers: []testutil.LayerSpec{
			{
				CreatedBy: "COPY --from=node:22 /usr/local/include/node/node_version.h /usr/local/include/node/node_version.h",
				Files: []testutil.TarFile{
					{
						Path: "usr/local/include/node/node_version.h",
						Content: []byte(`#define NODE_MAJOR_VERSION 22
#define NODE_MINOR_VERSION 14
#define NODE_PATCH_VERSION 0
`),
					},
				},
			},
			{
				CreatedBy: "COPY --from=node:24 /usr/local/bin/node /nodejs/bin/node",
				Files: []testutil.TarFile{
					{Path: "nodejs/bin/node", Content: node24Bin, Mode: 0o755},
					{Path: "opt/conflict/bin/nodejs", Content: conflictBin, Mode: 0o755},
				},
			},
		},
	})

	out, err := oci.Walk(context.Background(), img, "node:test", oci.WalkOptions{
		FileAnalyzers: []analyzer.FileAnalyzer{New(cat)},
	})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}

	var found22, found24 bool
	for _, e := range out.Result.Engines {
		if e.Name != "nodejs" || e.SourceKind != model.SourceUnpackaged {
			t.Fatalf("unexpected engine: %+v", e)
		}
		switch e.NormalizedVersion {
		case "22.14.0":
			found22 = true
			if e.Capabilities.KeyEstablishment || e.Capabilities.DigitalSignature {
				t.Fatalf("expected Node 22.14.0 to be classical-only: %+v", e)
			}
			if e.PURL != "pkg:generic/node@22.14.0" {
				t.Fatalf("unexpected PURL: %s", e.PURL)
			}
		case "24.7.0":
			found24 = true
			if !e.Capabilities.KeyEstablishment || !e.Capabilities.DigitalSignature || !e.Capabilities.CNSA20Params {
				t.Fatalf("expected Node 24.7.0 to be PQC capable: %+v", e)
			}
			if e.BinaryPath != "/nodejs/bin/node" {
				t.Fatalf("expected BinaryPath /nodejs/bin/node, got %q", e.BinaryPath)
			}
		default:
			t.Fatalf("unexpected Node.js version (conflicting ELF should have been rejected): %+v", e)
		}
	}
	if !found22 || !found24 {
		t.Fatalf("expected both Node 22 and 24; found22=%v found24=%v engines=%+v", found22, found24, out.Result.Engines)
	}
	for _, oa := range out.Result.OpaqueAssets {
		if oa.Provenance.Path == "/nodejs/bin/node" {
			t.Fatalf("identified Node.js binary should not be flagged as OpaqueAsset: %+v", oa)
		}
	}
}
