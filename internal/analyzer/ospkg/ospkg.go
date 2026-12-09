package ospkg

import (
	"bufio"
	"context"
	"fmt"
	"net/url"
	"path"
	"strings"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
	"github.com/stackArmor/trivy-plugin-pqc/internal/analyzer"
	"github.com/stackArmor/trivy-plugin-pqc/internal/catalog"
	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
	_ "modernc.org/sqlite"
)

// Analyzer parses OS package databases (dpkg, dpkg/status.d, apk, rpm) for crypto-relevant packages.
type Analyzer struct {
	Catalog *catalog.Catalog
}

func New(cat *catalog.Catalog) *Analyzer {
	return &Analyzer{Catalog: cat}
}

func (a *Analyzer) Name() string { return "ospkg" }

func (a *Analyzer) Match(p string, size int64, _ int64) bool {
	if size <= 0 {
		return false
	}
	switch p {
	case "var/lib/dpkg/status",
		"lib/apk/db/installed",
		"var/lib/rpm/rpmdb.sqlite",
		"usr/lib/sysimage/rpm/rpmdb.sqlite",
		"var/lib/rpm/Packages":
		return true
	}
	// Distroless images store individual package status files under var/lib/dpkg/status.d/
	if strings.HasPrefix(p, "var/lib/dpkg/status.d/") && !strings.HasSuffix(p, ".md5sums") && !strings.HasSuffix(p, ".list") {
		return true
	}
	return false
}

func (a *Analyzer) Analyze(_ context.Context, fc *analyzer.FileContext, out *analyzer.Result) error {
	clean := strings.TrimPrefix(fc.Path, "/")
	switch {
	case clean == "var/lib/dpkg/status" || strings.HasPrefix(clean, "var/lib/dpkg/status.d/"):
		return a.parseDPKG(fc, out)
	case clean == "lib/apk/db/installed":
		return a.parseAPK(fc, out)
	case strings.HasPrefix(clean, "var/lib/rpm/") || strings.HasPrefix(clean, "usr/lib/sysimage/rpm/"):
		return a.parseRPM(fc, out)
	default:
		return nil
	}
}

func (a *Analyzer) parseDPKG(fc *analyzer.FileContext, out *analyzer.Result) error {
	rc, err := fc.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	var pkgName, version, status string
	flush := func() {
		if pkgName != "" && version != "" && (status == "" || strings.Contains(status, "installed")) {
			a.emitPackage("deb", pkgName, version, fc.Provenance, out)
		}
		pkgName, version, status = "", "", ""
	}

	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		switch {
		case strings.HasPrefix(line, "Package:"):
			pkgName = strings.TrimSpace(strings.TrimPrefix(line, "Package:"))
		case strings.HasPrefix(line, "Version:"):
			version = strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
		case strings.HasPrefix(line, "Status:"):
			status = strings.TrimSpace(strings.TrimPrefix(line, "Status:"))
		}
	}
	flush()
	return sc.Err()
}

func (a *Analyzer) parseAPK(fc *analyzer.FileContext, out *analyzer.Result) error {
	rc, err := fc.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	var pkgName, version string
	flush := func() {
		if pkgName != "" && version != "" {
			a.emitPackage("apk", pkgName, version, fc.Provenance, out)
		}
		pkgName, version = "", ""
	}

	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "P:") {
			pkgName = strings.TrimSpace(strings.TrimPrefix(line, "P:"))
		} else if strings.HasPrefix(line, "V:") {
			version = strings.TrimSpace(strings.TrimPrefix(line, "V:"))
		}
	}
	flush()
	return sc.Err()
}

func (a *Analyzer) parseRPM(fc *analyzer.FileContext, out *analyzer.Result) error {
	tmpPath, cleanup, err := fc.TempFile()
	if err != nil {
		return err
	}
	defer cleanup()

	db, err := rpmdb.Open(tmpPath)
	if err != nil {
		return fmt.Errorf("open rpmdb %s: %w", path.Base(fc.Path), err)
	}
	defer db.Close()

	pkgs, err := db.ListPackages()
	if err != nil {
		return fmt.Errorf("list rpm packages: %w", err)
	}
	for _, p := range pkgs {
		if p == nil || p.Name == "" {
			continue
		}
		ver := p.Version
		if p.Release != "" {
			ver = fmt.Sprintf("%s-%s", p.Version, p.Release)
		}
		a.emitPackage("rpm", p.Name, ver, fc.Provenance, out)
	}
	return nil
}

func (a *Analyzer) emitPackage(eco, pkgName, rawVersion string, prov model.Provenance, out *analyzer.Result) {
	entry, normVer, caps, ok := a.Catalog.Evaluate(pkgName, rawVersion)
	if !ok {
		return
	}

	purl := fmt.Sprintf("pkg:%s/%s@%s", eco, url.PathEscape(pkgName), url.PathEscape(rawVersion))
	out.Engines = append(out.Engines, model.CryptoEngine{
		ID:                fmt.Sprintf("engine:ospkg:%s:%s:%s", eco, entry.Name, normVer),
		Name:              entry.Name,
		DisplayName:       entry.DisplayName,
		RawVersion:        rawVersion,
		NormalizedVersion: normVer,
		PURL:              purl,
		SourceKind:        model.SourceOSPackage,
		Provenance:        prov,
		Capabilities:      caps,
		UpgradeHint:       entry.UpgradeHint,
		Notes:             []string{fmt.Sprintf("OS package %s (%s)", pkgName, eco)},
	})
}
