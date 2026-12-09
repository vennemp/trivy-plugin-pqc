package oci

import (
	"archive/tar"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/daemon"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

type LoadOptions struct {
	Reference string
	InputTar  string
	Daemon    bool
	Platform  string // e.g. "linux/amd64"
	Insecure  bool
}

type LoadedImage struct {
	Image     v1.Image
	Reference string
	Digest    string
	Platform  string
	cleanup   func()
}

func (l *LoadedImage) Close() {
	if l != nil && l.cleanup != nil {
		l.cleanup()
	}
}

// Load resolves a container image from a local tarball, local Docker daemon, or remote OCI registry.
func Load(ctx context.Context, opts LoadOptions) (*LoadedImage, error) {
	if opts.InputTar != "" {
		return loadFromTar(opts.InputTar, opts.Reference)
	}
	if strings.TrimSpace(opts.Reference) == "" {
		return nil, fmt.Errorf("image reference is required (or pass --input <tarball>)")
	}

	var nameOpts []name.Option
	if opts.Insecure {
		nameOpts = append(nameOpts, name.Insecure)
	}
	ref, err := name.ParseReference(opts.Reference, nameOpts...)
	if err != nil {
		return nil, fmt.Errorf("parse image reference %q: %w", opts.Reference, err)
	}

	if opts.Daemon {
		img, err := daemon.Image(ref, daemon.WithContext(ctx))
		if err != nil {
			return nil, fmt.Errorf("load image %q from local docker daemon: %w", opts.Reference, err)
		}
		return finalizeLoaded(img, opts.Reference, nil)
	}

	remoteOpts := []remote.Option{
		remote.WithContext(ctx),
		remote.WithAuthFromKeychain(authn.DefaultKeychain),
	}
	if opts.Platform != "" {
		p, err := v1.ParsePlatform(opts.Platform)
		if err != nil {
			return nil, fmt.Errorf("parse platform %q: %w", opts.Platform, err)
		}
		remoteOpts = append(remoteOpts, remote.WithPlatform(*p))
	}
	if opts.Insecure {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // user-requested --insecure
		remoteOpts = append(remoteOpts, remote.WithTransport(tr))
	}

	img, err := remote.Image(ref, remoteOpts...)
	if err != nil {
		return nil, fmt.Errorf("fetch image %q from registry: %w", opts.Reference, err)
	}
	return finalizeLoaded(img, opts.Reference, nil)
}

func loadFromTar(tarPath, refHint string) (*LoadedImage, error) {
	// First try Docker save tarball directly.
	var tag *name.Tag
	if refHint != "" {
		if t, err := name.NewTag(refHint); err == nil {
			tag = &t
		}
	}
	if img, err := tarball.ImageFromPath(tarPath, tag); err == nil {
		ref := refHint
		if ref == "" {
			ref = filepath.Base(tarPath)
		}
		return finalizeLoaded(img, ref, nil)
	}

	// Fallback: check if it is an OCI image layout directory or OCI archive tarball.
	if info, err := os.Stat(tarPath); err == nil && info.IsDir() {
		return loadOCILayoutDir(tarPath, refHint, nil)
	}

	tmpDir, err := os.MkdirTemp("", "trivy-pqc-oci-layout-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir for OCI archive: %w", err)
	}
	if err := extractTarToDir(tarPath, tmpDir); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, fmt.Errorf("read image archive %q (neither Docker nor OCI archive): %w", tarPath, err)
	}
	loaded, err := loadOCILayoutDir(tmpDir, refHint, func() { _ = os.RemoveAll(tmpDir) })
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, fmt.Errorf("load OCI archive %q: %w", tarPath, err)
	}
	if loaded.Reference == "" {
		loaded.Reference = filepath.Base(tarPath)
	}
	return loaded, nil
}

func loadOCILayoutDir(dir, refHint string, cleanup func()) (*LoadedImage, error) {
	lp, err := layout.FromPath(dir)
	if err != nil {
		return nil, err
	}
	idx, err := lp.ImageIndex()
	if err != nil {
		return nil, err
	}
	im, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	for _, desc := range im.Manifests {
		img, err := idx.Image(desc.Digest)
		if err == nil {
			ref := refHint
			if ref == "" {
				ref = desc.Annotations["org.opencontainers.image.ref.name"]
			}
			return finalizeLoaded(img, ref, cleanup)
		}
	}
	return nil, fmt.Errorf("no image manifest found in OCI layout")
}

func extractTarToDir(tarPath, dstDir string) error {
	f, err := os.Open(tarPath)
	if err != nil {
		return err
	}
	defer f.Close()

	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		clean := filepath.Clean(hdr.Name)
		if strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
			continue
		}
		target := filepath.Join(dstDir, clean)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(out, io.LimitReader(tr, 512<<20))
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		}
	}
}

func finalizeLoaded(img v1.Image, ref string, cleanup func()) (*LoadedImage, error) {
	digestStr := ""
	if d, err := img.Digest(); err == nil {
		digestStr = d.String()
	}
	platformStr := ""
	if cf, err := img.ConfigFile(); err == nil && cf != nil {
		if cf.OS != "" || cf.Architecture != "" {
			platformStr = cf.OS + "/" + cf.Architecture
		}
	}
	return &LoadedImage{
		Image:     img,
		Reference: ref,
		Digest:    digestStr,
		Platform:  platformStr,
		cleanup:   cleanup,
	}, nil
}
