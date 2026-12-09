package analyzer

import (
	"context"
	"io"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
)

// FileContext provides bounded, safe access to a surviving file inside an OCI image layer.
type FileContext struct {
	Path       string
	Size       int64
	Mode       int64
	Provenance model.Provenance

	// Open returns a fresh reader positioned at offset 0. Caller must close it.
	Open func() (io.ReadCloser, error)

	// ReaderAt returns a random-access reader + size + cleanup func (for ELF, ZIP/JAR, SQLite, keystores).
	ReaderAt func() (io.ReaderAt, int64, func(), error)

	// TempFile materializes the file onto disk (reusing an existing spool file if already on disk)
	// for libraries that require a filesystem path (such as go-rpmdb / SQLite).
	TempFile func() (string, func(), error)
}

// Result collects raw findings emitted by analyzers during a single OCI walk.
type Result struct {
	Engines      []model.CryptoEngine
	Certificates []model.CertificateAsset
	Keys         []model.KeyAsset
	Configs      []model.ConfigDirective
	OpaqueAssets []model.OpaqueAsset
	Warnings     []string
}

// FileAnalyzer inspects surviving files in an OCI image.
type FileAnalyzer interface {
	Name() string
	Match(path string, size int64, mode int64) bool
	Analyze(ctx context.Context, fc *FileContext, out *Result) error
}

// ImageConfigAnalyzer inspects OCI image config metadata (ENV, CMD, Entrypoint, Labels).
type ImageConfigAnalyzer interface {
	Name() string
	AnalyzeConfig(ctx context.Context, cfg *v1.ConfigFile, out *Result) error
}
