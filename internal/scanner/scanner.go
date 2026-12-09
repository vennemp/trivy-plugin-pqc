package scanner

import (
	"context"
	"fmt"

	"github.com/stackArmor/trivy-plugin-pqc/internal/analyzer"
	certan "github.com/stackArmor/trivy-plugin-pqc/internal/analyzer/cert"
	cfgan "github.com/stackArmor/trivy-plugin-pqc/internal/analyzer/config"
	envan "github.com/stackArmor/trivy-plugin-pqc/internal/analyzer/env"
	ospkgan "github.com/stackArmor/trivy-plugin-pqc/internal/analyzer/ospkg"
	rtan "github.com/stackArmor/trivy-plugin-pqc/internal/analyzer/runtime"
	"github.com/stackArmor/trivy-plugin-pqc/internal/catalog"
	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
	"github.com/stackArmor/trivy-plugin-pqc/internal/oci"
	"github.com/stackArmor/trivy-plugin-pqc/internal/policy"
)

type Options struct {
	Reference          string
	InputTar           string
	Daemon             bool
	Platform           string
	Insecure           bool
	Policies           []string
	CatalogPath        string
	IncludeSystemCerts bool
	ScannerVersion     string
}

// Scan loads the OCI image, runs all analyzers in a single top-to-bottom pass,
// and returns the correlated & policy-scored ScanReport.
func Scan(ctx context.Context, opts Options) (*model.ScanReport, error) {
	cat, err := catalog.LoadWithOverride(opts.CatalogPath)
	if err != nil {
		return nil, fmt.Errorf("load PQC capability catalog: %w", err)
	}

	loaded, err := oci.Load(ctx, oci.LoadOptions{
		Reference: opts.Reference,
		InputTar:  opts.InputTar,
		Daemon:    opts.Daemon,
		Platform:  opts.Platform,
		Insecure:  opts.Insecure,
	})
	if err != nil {
		return nil, err
	}
	defer loaded.Close()

	walkOut, err := oci.Walk(ctx, loaded.Image, loaded.Reference, oci.WalkOptions{
		FileAnalyzers: []analyzer.FileAnalyzer{
			ospkgan.New(cat),
			rtan.New(cat),
			certan.New(),
			cfgan.New(),
		},
		ConfigAnalyzers: []analyzer.ImageConfigAnalyzer{
			envan.New(),
		},
	})
	if err != nil {
		return nil, fmt.Errorf("walk OCI image layers: %w", err)
	}

	return policy.Evaluate(walkOut.ImageMeta, walkOut.Result, policy.EvaluateOptions{
		ScannerVersion:     opts.ScannerVersion,
		Policies:           opts.Policies,
		IncludeSystemCerts: opts.IncludeSystemCerts,
	}), nil
}
