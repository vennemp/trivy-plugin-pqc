package oci

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/stackArmor/trivy-plugin-pqc/internal/analyzer"
	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
)

const (
	// SmallFileMemoryLimit caps files buffered directly in memory (text, configs, certs, small libs).
	SmallFileMemoryLimit = 2 << 20 // 2 MiB
	// LargeFileSpoolLimit caps large matched files (ELF binaries, JARs, RPM SQLite DBs) spooled to temp disk.
	LargeFileSpoolLimit = 128 << 20 // 128 MiB
)

type WalkOptions struct {
	FileAnalyzers   []analyzer.FileAnalyzer
	ConfigAnalyzers []analyzer.ImageConfigAnalyzer
}

type WalkOutput struct {
	ImageMeta model.ImageMetadata
	Result    analyzer.Result
}

// Walk runs config analyzers on the OCI config and traverses layers top-to-bottom in a single pass,
// honoring OCI whiteouts and opaque directories while tracking layer provenance.
func Walk(ctx context.Context, img v1.Image, ref string, opts WalkOptions) (*WalkOutput, error) {
	cf, err := img.ConfigFile()
	if err != nil {
		return nil, fmt.Errorf("read image config: %w", err)
	}
	layers, err := img.Layers()
	if err != nil {
		return nil, fmt.Errorf("read image layers: %w", err)
	}

	layerInfos := buildLayerInfos(layers, cf)

	digestStr := ""
	if d, err := img.Digest(); err == nil {
		digestStr = d.String()
	}
	platformStr := ""
	if cf != nil && (cf.OS != "" || cf.Architecture != "") {
		platformStr = cf.OS + "/" + cf.Architecture
	}

	out := &WalkOutput{
		ImageMeta: model.ImageMetadata{
			Reference:  ref,
			Digest:     digestStr,
			Platform:   platformStr,
			LayerCount: len(layers),
			Layers:     layerInfos,
		},
	}

	// Run OCI image config analyzers (ENV, CMD, Entrypoint).
	if cf != nil {
		for _, ca := range opts.ConfigAnalyzers {
			if err := ca.AnalyzeConfig(ctx, cf, &out.Result); err != nil {
				out.Result.Warnings = append(out.Result.Warnings, fmt.Sprintf("%s config analysis warning: %v", ca.Name(), err))
			}
		}
	}

	tmpDir, err := os.MkdirTemp("", "trivy-pqc-walk-*")
	if err != nil {
		return nil, fmt.Errorf("create temp workspace: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	seenPaths := make(map[string]struct{})
	whiteouts := make(map[string]int)  // normalized path -> highest layer index that whited it out
	opaqueDirs := make(map[string]int) // normalized dir -> highest layer index where .wh..wh..opq appeared

	// Traverse layers from top (newest) to bottom (base).
	for idx := len(layers) - 1; idx >= 0; idx-- {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		layerInfo := layerInfos[idx]
		rc, err := layers[idx].Uncompressed()
		if err != nil {
			out.Result.Warnings = append(out.Result.Warnings, fmt.Sprintf("layer %d (%s) unreadable: %v", idx, layerInfo.Digest, err))
			continue
		}

		if err := walkLayerTar(ctx, rc, layerInfo, opts.FileAnalyzers, tmpDir, seenPaths, whiteouts, opaqueDirs, &out.Result); err != nil {
			_ = rc.Close()
			out.Result.Warnings = append(out.Result.Warnings, fmt.Sprintf("layer %d (%s) tar warning: %v", idx, layerInfo.Digest, err))
			continue
		}
		_ = rc.Close()
	}

	return out, nil
}

func walkLayerTar(
	ctx context.Context,
	r io.Reader,
	layer model.LayerInfo,
	analyzers []analyzer.FileAnalyzer,
	tmpDir string,
	seenPaths map[string]struct{},
	whiteouts map[string]int,
	opaqueDirs map[string]int,
	result *analyzer.Result,
) error {
	tr := tar.NewReader(r)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		cleanPath, ok := normalizeTarPath(hdr.Name)
		if !ok {
			continue
		}
		base := path.Base(cleanPath)
		dir := path.Dir(cleanPath)
		if dir == "." {
			dir = ""
		}

		// Handle OCI opaque directory whiteout: blocks lower layers (< layer.Index) under dir.
		if base == ".wh..wh..opq" {
			if prev, exists := opaqueDirs[dir]; !exists || layer.Index > prev {
				opaqueDirs[dir] = layer.Index
			}
			continue
		}

		// Handle OCI entry whiteout: .wh.<name> blocks target & descendants in lower layers (< layer.Index).
		if strings.HasPrefix(base, ".wh.") {
			targetName := strings.TrimPrefix(base, ".wh.")
			targetPath := targetName
			if dir != "" {
				targetPath = dir + "/" + targetName
			}
			if prev, exists := whiteouts[targetPath]; !exists || layer.Index > prev {
				whiteouts[targetPath] = layer.Index
			}
			continue
		}

		// Skip files masked by higher layers' whiteouts or opaque directories.
		if isMasked(cleanPath, layer.Index, whiteouts, opaqueDirs) {
			continue
		}

		// Record symlinks in seenPaths so lower-layer files with the same path are shadowed,
		// without duplicating scans on symlink targets.
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			seenPaths[cleanPath] = struct{}{}
			continue
		}

		if hdr.Typeflag != tar.TypeReg {
			continue
		}

		if _, alreadySeen := seenPaths[cleanPath]; alreadySeen {
			continue
		}
		seenPaths[cleanPath] = struct{}{}

		// Fast path: find matching analyzers before reading any bytes.
		var matched []analyzer.FileAnalyzer
		for _, a := range analyzers {
			if a.Match(cleanPath, hdr.Size, hdr.Mode) {
				matched = append(matched, a)
			}
		}
		if len(matched) == 0 {
			continue
		}

		prov := model.Provenance{
			Path:        "/" + cleanPath,
			LayerIndex:  layer.Index,
			LayerDigest: layer.Digest,
			CreatedBy:   layer.CreatedBy,
			LayerTier:   layer.Tier,
			Confidence:  "high",
		}

		if hdr.Size > LargeFileSpoolLimit {
			result.OpaqueAssets = append(result.OpaqueAssets, model.OpaqueAsset{
				ID:         fmt.Sprintf("opaque:oversized:%s", cleanPath),
				Kind:       "oversized-binary",
				Reason:     fmt.Sprintf("file size %d bytes exceeds %d byte static scan limit", hdr.Size, LargeFileSpoolLimit),
				Provenance: prov,
			})
			continue
		}

		fc, cleanup, err := materializeFileContext(tr, cleanPath, hdr.Size, hdr.Mode, prov, tmpDir)
		if err != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("read /%s: %v", cleanPath, err))
			continue
		}

		for _, a := range matched {
			fcCopy := *fc
			fcCopy.Provenance.Analyzer = a.Name()
			if err := a.Analyze(ctx, &fcCopy, result); err != nil {
				result.Warnings = append(result.Warnings, fmt.Sprintf("%s on /%s: %v", a.Name(), cleanPath, err))
			}
		}
		cleanup()
	}
}

func materializeFileContext(tr io.Reader, cleanPath string, size, mode int64, prov model.Provenance, tmpDir string) (*analyzer.FileContext, func(), error) {
	if size <= SmallFileMemoryLimit {
		data, err := io.ReadAll(io.LimitReader(tr, SmallFileMemoryLimit+1))
		if err != nil {
			return nil, func() {}, err
		}
		if int64(len(data)) <= SmallFileMemoryLimit {
			actualSize := int64(len(data))
			var createdTmp string
			fc := &analyzer.FileContext{
				Path:       "/" + cleanPath,
				Size:       actualSize,
				Mode:       mode,
				Provenance: prov,
				Open: func() (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(data)), nil
				},
				ReaderAt: func() (io.ReaderAt, int64, func(), error) {
					return bytes.NewReader(data), actualSize, func() {}, nil
				},
				TempFile: func() (string, func(), error) {
					if createdTmp != "" {
						return createdTmp, func() {}, nil
					}
					f, err := os.CreateTemp(tmpDir, "file-*")
					if err != nil {
						return "", func() {}, err
					}
					if _, err := f.Write(data); err != nil {
						_ = f.Close()
						_ = os.Remove(f.Name())
						return "", func() {}, err
					}
					if err := f.Close(); err != nil {
						_ = os.Remove(f.Name())
						return "", func() {}, err
					}
					createdTmp = f.Name()
					return createdTmp, func() {}, nil
				},
			}
			cleanup := func() {
				if createdTmp != "" {
					_ = os.Remove(createdTmp)
				}
			}
			return fc, cleanup, nil
		}
		// File was slightly larger than declared header; spool the rest to temp file.
		f, err := os.CreateTemp(tmpDir, "spool-*")
		if err != nil {
			return nil, func() {}, err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return nil, func() {}, err
		}
		n, err := io.Copy(f, io.LimitReader(tr, LargeFileSpoolLimit-int64(len(data))))
		closeErr := f.Close()
		if err != nil {
			_ = os.Remove(f.Name())
			return nil, func() {}, err
		}
		if closeErr != nil {
			_ = os.Remove(f.Name())
			return nil, func() {}, closeErr
		}
		return spooledFileContext(f.Name(), cleanPath, int64(len(data))+n, mode, prov), func() { _ = os.Remove(f.Name()) }, nil
	}

	// Larger file (2 MiB < size <= 128 MiB): stream straight to a temporary file.
	f, err := os.CreateTemp(tmpDir, "spool-*")
	if err != nil {
		return nil, func() {}, err
	}
	n, err := io.Copy(f, io.LimitReader(tr, LargeFileSpoolLimit))
	closeErr := f.Close()
	if err != nil {
		_ = os.Remove(f.Name())
		return nil, func() {}, err
	}
	if closeErr != nil {
		_ = os.Remove(f.Name())
		return nil, func() {}, closeErr
	}
	return spooledFileContext(f.Name(), cleanPath, n, mode, prov), func() { _ = os.Remove(f.Name()) }, nil
}

func spooledFileContext(filePath, cleanPath string, size, mode int64, prov model.Provenance) *analyzer.FileContext {
	return &analyzer.FileContext{
		Path:       "/" + cleanPath,
		Size:       size,
		Mode:       mode,
		Provenance: prov,
		Open: func() (io.ReadCloser, error) {
			return os.Open(filePath)
		},
		ReaderAt: func() (io.ReaderAt, int64, func(), error) {
			f, err := os.Open(filePath)
			if err != nil {
				return nil, 0, func() {}, err
			}
			return f, size, func() { _ = f.Close() }, nil
		},
		TempFile: func() (string, func(), error) {
			return filePath, func() {}, nil
		},
	}
}

func normalizeTarPath(raw string) (string, bool) {
	cleaned := path.Clean("/" + strings.TrimSpace(raw))
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "" || cleaned == "." || strings.HasPrefix(cleaned, "..") {
		return "", false
	}
	return cleaned, true
}

func isMasked(cleanPath string, layerIdx int, whiteouts, opaqueDirs map[string]int) bool {
	if whIdx, ok := whiteouts[cleanPath]; ok && whIdx > layerIdx {
		return true
	}
	// Check all ancestor directories for whiteouts or opaque markers from higher layers.
	cur := cleanPath
	for {
		dir := path.Dir(cur)
		if dir == "." || dir == "/" || dir == cur {
			if opqIdx, ok := opaqueDirs[""]; ok && opqIdx > layerIdx {
				return true
			}
			break
		}
		if whIdx, ok := whiteouts[dir]; ok && whIdx > layerIdx {
			return true
		}
		if opqIdx, ok := opaqueDirs[dir]; ok && opqIdx > layerIdx {
			return true
		}
		cur = dir
	}
	return false
}

func buildLayerInfos(layers []v1.Layer, cf *v1.ConfigFile) []model.LayerInfo {
	// Extract non-empty history entries that map 1:1 to diff layers.
	var nonEmptyHistory []v1.History
	if cf != nil {
		for _, h := range cf.History {
			if !h.EmptyLayer {
				nonEmptyHistory = append(nonEmptyHistory, h)
			}
		}
	}

	infos := make([]model.LayerInfo, len(layers))
	for i, l := range layers {
		digest := ""
		if d, err := l.Digest(); err == nil {
			digest = d.String()
		}
		createdBy := ""
		if i < len(nonEmptyHistory) {
			createdBy = strings.TrimSpace(nonEmptyHistory[i].CreatedBy)
		}
		tier := "app"
		if len(layers) > 1 && i == 0 {
			tier = "base"
		} else if len(layers) > 2 && i == 1 && isBaseBootstrapHistory(createdBy) {
			tier = "base"
		}
		infos[i] = model.LayerInfo{
			Index:     i,
			Digest:    digest,
			CreatedBy: createdBy,
			Tier:      tier,
		}
	}
	return infos
}

func isBaseBootstrapHistory(createdBy string) bool {
	lower := strings.ToLower(createdBy)
	return strings.Contains(lower, "add file:") ||
		strings.Contains(lower, "rootfs") ||
		strings.Contains(lower, "debian") ||
		strings.Contains(lower, "alpine") ||
		strings.Contains(lower, "ubuntu") ||
		strings.Contains(lower, "ubi")
}
