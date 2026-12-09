package testutil

import (
	"archive/tar"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

type TarFile struct {
	Path    string
	Content []byte
	Mode    int64
	LinkTo  string // if non-empty, writes a symlink instead of regular file
}

type LayerSpec struct {
	CreatedBy string
	Files     []TarFile
}

type ImageSpec struct {
	Tag        string
	Env        []string
	Cmd        []string
	Entrypoint []string
	Layers     []LayerSpec
}

// BuildImage constructs an in-memory v1.Image from layers and OCI config metadata.
func BuildImage(t *testing.T, spec ImageSpec) v1.Image {
	t.Helper()
	img := empty.Image

	var addendums []mutate.Addendum
	for _, ls := range spec.Layers {
		layer := buildLayer(t, ls.Files)
		addendums = append(addendums, mutate.Addendum{
			Layer: layer,
			History: v1.History{
				CreatedBy: ls.CreatedBy,
			},
		})
	}
	var err error
	img, err = mutate.Append(img, addendums...)
	if err != nil {
		t.Fatalf("mutate.Append: %v", err)
	}

	cf, err := img.ConfigFile()
	if err != nil {
		t.Fatalf("img.ConfigFile: %v", err)
	}
	cf = cf.DeepCopy()
	cf.OS = "linux"
	cf.Architecture = "amd64"
	cf.Config.Env = append([]string(nil), spec.Env...)
	cf.Config.Cmd = append([]string(nil), spec.Cmd...)
	cf.Config.Entrypoint = append([]string(nil), spec.Entrypoint...)

	img, err = mutate.ConfigFile(img, cf)
	if err != nil {
		t.Fatalf("mutate.ConfigFile: %v", err)
	}
	return img
}

// WriteTarball writes a synthetic v1.Image to a Docker tarball inside t.TempDir().
func WriteTarball(t *testing.T, spec ImageSpec) string {
	t.Helper()
	img := BuildImage(t, spec)
	tagStr := spec.Tag
	if tagStr == "" {
		tagStr = "example.local/test:latest"
	}
	tag, err := name.NewTag(tagStr)
	if err != nil {
		t.Fatalf("name.NewTag(%q): %v", tagStr, err)
	}
	outPath := filepath.Join(t.TempDir(), "image.tar")
	if err := tarball.WriteToFile(outPath, tag, img); err != nil {
		t.Fatalf("tarball.WriteToFile: %v", err)
	}
	return outPath
}

func buildLayer(t *testing.T, files []TarFile) v1.Layer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		mode := f.Mode
		if mode == 0 {
			mode = 0o644
		}
		if f.LinkTo != "" {
			hdr := &tar.Header{
				Name:     f.Path,
				Typeflag: tar.TypeSymlink,
				Linkname: f.LinkTo,
				Mode:     0o777,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatalf("write symlink header %s: %v", f.Path, err)
			}
			continue
		}
		hdr := &tar.Header{
			Name:     f.Path,
			Typeflag: tar.TypeReg,
			Mode:     mode,
			Size:     int64(len(f.Content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write file header %s: %v", f.Path, err)
		}
		if _, err := tw.Write(f.Content); err != nil {
			t.Fatalf("write file content %s: %v", f.Path, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	raw := buf.Bytes()
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(raw)), nil
	})
	if err != nil {
		t.Fatalf("tarball.LayerFromOpener: %v", err)
	}
	return layer
}

// GenerateSelfSignedRSACert creates a PEM-encoded self-signed RSA certificate and key for testing.
func GenerateSelfSignedRSACert(t *testing.T, cn string, bits int, notAfter time.Time, isCA bool) (certPEM []byte, keyPEM []byte, certDER []byte, priv *rsa.PrivateKey) {
	t.Helper()
	var err error
	priv, err = rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              notAfter,
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	certDER, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	return certPEM, keyPEM, certDER, priv
}

// GenerateSelfSignedECDSACert creates a PEM-encoded self-signed ECDSA certificate for testing.
func GenerateSelfSignedECDSACert(t *testing.T, cn string, curve elliptic.Curve, notAfter time.Time, isCA bool) (certPEM []byte, certDER []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              notAfter,
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	certDER, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	return certPEM, certDER
}
