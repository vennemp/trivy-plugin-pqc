package oci

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/stackArmor/trivy-plugin-pqc/internal/analyzer"
	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
	"github.com/stackArmor/trivy-plugin-pqc/internal/testutil"
)

type recordingAnalyzer struct {
	seen map[string]struct {
		content string
		layer   int
		tier    string
	}
}

func (r *recordingAnalyzer) Name() string { return "recording" }
func (r *recordingAnalyzer) Match(p string, _ int64, _ int64) bool {
	return strings.HasSuffix(p, ".txt")
}
func (r *recordingAnalyzer) Analyze(_ context.Context, fc *analyzer.FileContext, _ *analyzer.Result) error {
	rc, err := fc.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		return err
	}
	r.seen[fc.Path] = struct {
		content string
		layer   int
		tier    string
	}{
		content: string(b),
		layer:   fc.Provenance.LayerIndex,
		tier:    fc.Provenance.LayerTier,
	}
	return nil
}

func TestWalkWhiteoutsOpaqueAndLayerShadowing(t *testing.T) {
	img := testutil.BuildImage(t, testutil.ImageSpec{
		Layers: []testutil.LayerSpec{
			{
				CreatedBy: "ADD alpine-minirootfs.tar.gz /",
				Files: []testutil.TarFile{
					{Path: "etc/keep.txt", Content: []byte("base-keep")},
					{Path: "etc/override.txt", Content: []byte("old-version")},
					{Path: "etc/deleted.txt", Content: []byte("should-disappear")},
					{Path: "opt/legacy/old.txt", Content: []byte("opaque-wiped")},
				},
			},
			{
				CreatedBy: "COPY app /app",
				Files: []testutil.TarFile{
					{Path: "etc/override.txt", Content: []byte("new-version")},
					{Path: "etc/.wh.deleted.txt"},
					{Path: "opt/legacy/.wh..wh..opq"},
					{Path: "opt/legacy/fresh.txt", Content: []byte("fresh-in-opaque")},
				},
			},
		},
	})

	rec := &recordingAnalyzer{
		seen: make(map[string]struct {
			content string
			layer   int
			tier    string
		}),
	}

	out, err := Walk(context.Background(), img, "test:whiteout", WalkOptions{
		FileAnalyzers: []analyzer.FileAnalyzer{rec},
	})
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}
	if out.ImageMeta.LayerCount != 2 {
		t.Fatalf("expected 2 layers, got %d", out.ImageMeta.LayerCount)
	}

	// Deleted file must not be seen.
	if _, ok := rec.seen["/etc/deleted.txt"]; ok {
		t.Fatal("whited-out file /etc/deleted.txt should not have been analyzed")
	}
	// Opaque-wiped file from lower layer must not be seen.
	if _, ok := rec.seen["/opt/legacy/old.txt"]; ok {
		t.Fatal("opaque-masked file /opt/legacy/old.txt should not have been analyzed")
	}
	// Fresh file in same layer as opaque marker MUST be seen.
	if got, ok := rec.seen["/opt/legacy/fresh.txt"]; !ok || got.content != "fresh-in-opaque" || got.layer != 1 || got.tier != "app" {
		t.Fatalf("unexpected /opt/legacy/fresh.txt: ok=%v got=%+v", ok, got)
	}
	// Overridden file must have top-layer content and layer index 1.
	if got, ok := rec.seen["/etc/override.txt"]; !ok || got.content != "new-version" || got.layer != 1 {
		t.Fatalf("unexpected /etc/override.txt: ok=%v got=%+v", ok, got)
	}
	// Base file must come from layer 0 with base tier.
	if got, ok := rec.seen["/etc/keep.txt"]; !ok || got.content != "base-keep" || got.layer != 0 || got.tier != "base" {
		t.Fatalf("unexpected /etc/keep.txt: ok=%v got=%+v", ok, got)
	}
}

func TestLoadFromTarball(t *testing.T) {
	tarPath := testutil.WriteTarball(t, testutil.ImageSpec{
		Tag: "example.local/demo:v1",
		Env: []string{"GODEBUG=tlsmlkem=0"},
		Layers: []testutil.LayerSpec{
			{
				CreatedBy: "COPY hello.txt /hello.txt",
				Files:     []testutil.TarFile{{Path: "hello.txt", Content: []byte("hi")}},
			},
		},
	})

	loaded, err := Load(context.Background(), LoadOptions{InputTar: tarPath})
	if err != nil {
		t.Fatalf("Load from tarball failed: %v", err)
	}
	defer loaded.Close()

	if loaded.Digest == "" {
		t.Fatal("expected non-empty digest from loaded tarball")
	}
	out, err := Walk(context.Background(), loaded.Image, loaded.Reference, WalkOptions{})
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}
	if out.ImageMeta.LayerCount != 1 {
		t.Fatalf("expected 1 layer, got %d", out.ImageMeta.LayerCount)
	}
	var _ model.ImageMetadata = out.ImageMeta
}
