package runtime

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"debug/elf"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/vennemp/trivy-plugin-pqc/internal/analyzer"
	"github.com/vennemp/trivy-plugin-pqc/internal/catalog"
	"github.com/vennemp/trivy-plugin-pqc/internal/model"
)

var (
	elfMagic = []byte{0x7f, 'E', 'L', 'F'}

	opensslVerRe  = regexp.MustCompile(`OpenSSL\s+(\d+\.\d+\.\d+[a-z]?)`)
	awslcVerRe    = regexp.MustCompile(`AWS-LC[ -]?(\d+\.\d+\.\d+)`)
	wolfsslVerRe  = regexp.MustCompile(`wolfSSL\s+(\d+\.\d+\.\d+)`)
	oqsVerRe      = regexp.MustCompile(`oqsprovider[ /_-]?(\d+\.\d+\.\d+)`)
	bcJarNameRe   = regexp.MustCompile(`^(bcprov|bcpkix|bc-fips)[a-zA-Z0-9_-]*?-(\d+\.\d+(?:\.\d+)?).*\.jar$`)
	trackedGoDeps = map[string]string{
		"github.com/cloudflare/circl": "cloudflare-circl",
		"golang.org/x/crypto":         "golang-x-crypto",
	}
	trackedPyPkgs = map[string]string{
		"cryptography": "python-cryptography",
		"pyopenssl":    "pyopenssl",
	}
)

// Analyzer detects unpackaged OpenJDK and Node.js runtimes, Go binaries (debug/buildinfo),
// ELF shared/vendored crypto .so libraries, Python crypto packages, and BouncyCastle JARs.
type Analyzer struct {
	Catalog *catalog.Catalog
}

func New(cat *catalog.Catalog) *Analyzer {
	return &Analyzer{Catalog: cat}
}

func (a *Analyzer) Name() string { return "runtime" }

func (a *Analyzer) Match(p string, size int64, mode int64) bool {
	if size <= 0 {
		return false
	}
	base := path.Base(p)
	lowerBase := strings.ToLower(base)

	// 1. Unpackaged OpenJDK <JAVA_HOME>/release
	if base == "release" && size <= 64<<10 {
		return true
	}
	// 1b. Unpackaged Node.js include/node/node_version.h
	if isNodeVersionHeader(p) && size <= maxNodeHeaderBytes {
		return true
	}
	// 2. Python dist-info METADATA
	if base == "METADATA" && strings.Contains(p, ".dist-info/") && size <= 256<<10 {
		return true
	}
	// 3. BouncyCastle JARs
	if strings.HasSuffix(lowerBase, ".jar") &&
		(strings.HasPrefix(lowerBase, "bcprov") || strings.HasPrefix(lowerBase, "bcpkix") || strings.HasPrefix(lowerBase, "bc-fips")) {
		return true
	}
	// 4. Crypto shared libraries (.so) anywhere (including Python wheel .libs and /usr/local/lib)
	if isCryptoSharedLib(lowerBase) {
		return true
	}
	// 5. Executable binaries (Go buildinfo / ELF DT_NEEDED / stripped static check)
	if mode&0o111 != 0 && !isIgnoredExecutablePath(p, lowerBase) {
		return true
	}
	return false
}

func isCryptoSharedLib(lowerBase string) bool {
	if !strings.Contains(lowerBase, ".so") {
		return false
	}
	prefixes := []string{
		"libcrypto",
		"libssl",
		"libaws-lc",
		"libboringssl",
		"libwolfssl",
		"oqsprovider",
	}
	for _, pref := range prefixes {
		if strings.HasPrefix(lowerBase, pref) {
			return true
		}
	}
	return false
}

func isIgnoredExecutablePath(p, lowerBase string) bool {
	if strings.Contains(lowerBase, ".so.") || strings.HasSuffix(lowerBase, ".so") {
		return true
	}
	exts := []string{".sh", ".py", ".rb", ".pl", ".js", ".ts", ".txt", ".md", ".json", ".yaml", ".yml", ".conf"}
	for _, ext := range exts {
		if strings.HasSuffix(lowerBase, ext) {
			return true
		}
	}
	// Skip standard system data dirs where app executables aren't expected.
	if strings.HasPrefix(p, "usr/share/") || strings.HasPrefix(p, "var/lib/dpkg/") {
		return true
	}
	return false
}

func (a *Analyzer) Analyze(_ context.Context, fc *analyzer.FileContext, out *analyzer.Result) error {
	clean := strings.TrimPrefix(fc.Path, "/")
	base := path.Base(clean)
	lowerBase := strings.ToLower(base)

	switch {
	case base == "release":
		return a.analyzeOpenJDKRelease(fc, out)
	case isNodeVersionHeader(clean):
		return a.analyzeNodeHeader(fc, out)
	case base == "METADATA" && strings.Contains(clean, ".dist-info/"):
		return a.analyzePythonMetadata(fc, out)
	case strings.HasSuffix(lowerBase, ".jar"):
		return a.analyzeBouncyCastleJAR(fc, out)
	case isCryptoSharedLib(lowerBase):
		return a.analyzeSharedCryptoLib(fc, out)
	default:
		return a.analyzeExecutableELF(fc, out)
	}
}

// analyzeOpenJDKRelease implements unpackaged OpenJDK detection via <JAVA_HOME>/release
// (requiring JAVA_VERSION plus a JDK marker key to prevent false positives on generic release files).
func (a *Analyzer) analyzeOpenJDKRelease(fc *analyzer.FileContext, out *analyzer.Result) error {
	rc, err := fc.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	kv := make(map[string]string)
	sc := bufio.NewScanner(rc)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		kv[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	if err := sc.Err(); err != nil {
		return err
	}

	javaVer := kv["JAVA_VERSION"]
	if javaVer == "" {
		return nil
	}
	// Require at least one JDK-specific marker to prevent false positives.
	if kv["IMPLEMENTOR"] == "" && kv["IMPLEMENTOR_VERSION"] == "" && kv["JAVA_RUNTIME_VERSION"] == "" && kv["MODULES"] == "" {
		return nil
	}

	rawVer := javaVer
	if rv := kv["JAVA_RUNTIME_VERSION"]; rv != "" {
		rawVer = rv
	}

	entry, normVer, caps, ok := a.Catalog.Evaluate("openjdk", rawVer)
	if !ok {
		return nil
	}

	var notes []string
	if impl := kv["IMPLEMENTOR"]; impl != "" {
		notes = append(notes, "Implementor: "+impl)
	}
	if implVer := kv["IMPLEMENTOR_VERSION"]; implVer != "" {
		notes = append(notes, "Implementor version: "+implVer)
	}
	if modsRaw := kv["MODULES"]; modsRaw != "" {
		mods := strings.Fields(modsRaw)
		modSet := make(map[string]bool, len(mods))
		for _, m := range mods {
			modSet[m] = true
		}
		notes = append(notes, fmt.Sprintf("JPMS modules: %d", len(mods)))
		if !modSet["jdk.crypto.ec"] {
			notes = append(notes, "Custom jlink image omits jdk.crypto.ec")
		}
	}
	notes = append(notes, "Detected via unpackaged <JAVA_HOME>/release metadata")

	out.Engines = append(out.Engines, model.CryptoEngine{
		ID:                fmt.Sprintf("engine:unpackaged:openjdk:%s:%s", normVer, fc.Path),
		Name:              entry.Name,
		DisplayName:       entry.DisplayName,
		RawVersion:        rawVer,
		NormalizedVersion: normVer,
		PURL:              fmt.Sprintf("pkg:generic/openjdk@%s", strings.ReplaceAll(url.PathEscape(normVer), "+", "%2B")),
		SourceKind:        model.SourceUnpackaged,
		BinaryPath:        fc.Path,
		Provenance:        fc.Provenance,
		Capabilities:      caps,
		UpgradeHint:       entry.UpgradeHint,
		Notes:             notes,
	})
	return nil
}

func (a *Analyzer) analyzeNodeHeader(fc *analyzer.FileContext, out *analyzer.Result) error {
	rc, err := fc.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	ver, err := parseNodeVersionHeader(rc)
	if err != nil || ver == "" {
		return err
	}
	a.emitNodeEngine(ver, "", []string{"Detected via unpackaged include/node/node_version.h"}, fc, out)
	return nil
}

func (a *Analyzer) emitNodeEngine(rawVer, binaryPath string, notes []string, fc *analyzer.FileContext, out *analyzer.Result) {
	entry, normVer, caps, ok := a.Catalog.Evaluate("nodejs", rawVer)
	if !ok {
		return
	}
	out.Engines = append(out.Engines, model.CryptoEngine{
		ID:                fmt.Sprintf("engine:unpackaged:nodejs:%s:%s", normVer, fc.Path),
		Name:              entry.Name,
		DisplayName:       entry.DisplayName,
		RawVersion:        rawVer,
		NormalizedVersion: normVer,
		PURL:              fmt.Sprintf("pkg:generic/node@%s", url.PathEscape(normVer)),
		SourceKind:        model.SourceUnpackaged,
		BinaryPath:        binaryPath,
		Provenance:        fc.Provenance,
		Capabilities:      caps,
		UpgradeHint:       entry.UpgradeHint,
		Notes:             notes,
	})
}

func (a *Analyzer) analyzePythonMetadata(fc *analyzer.FileContext, out *analyzer.Result) error {
	rc, err := fc.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	var pkgName, version string
	sc := bufio.NewScanner(rc)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			break // headers end at first blank line
		}
		if strings.HasPrefix(line, "Name:") {
			pkgName = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
		} else if strings.HasPrefix(line, "Version:") {
			version = strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
		}
	}
	if pkgName == "" || version == "" {
		return nil
	}
	canonical, tracked := trackedPyPkgs[strings.ToLower(pkgName)]
	if !tracked {
		return nil
	}
	entry, normVer, caps, ok := a.Catalog.Evaluate(canonical, version)
	if !ok {
		return nil
	}
	out.Engines = append(out.Engines, model.CryptoEngine{
		ID:                fmt.Sprintf("engine:python:%s:%s:%s", entry.Name, normVer, fc.Path),
		Name:              entry.Name,
		DisplayName:       entry.DisplayName,
		RawVersion:        version,
		NormalizedVersion: normVer,
		PURL:              fmt.Sprintf("pkg:pypi/%s@%s", strings.ToLower(pkgName), url.PathEscape(version)),
		SourceKind:        model.SourcePythonPkg,
		Provenance:        fc.Provenance,
		Capabilities:      caps,
		UpgradeHint:       entry.UpgradeHint,
	})
	return nil
}

func (a *Analyzer) analyzeBouncyCastleJAR(fc *analyzer.FileContext, out *analyzer.Result) error {
	ra, size, cleanup, err := fc.ReaderAt()
	if err != nil {
		return err
	}
	defer cleanup()

	base := path.Base(fc.Path)
	rawVersion := ""

	if zr, err := zip.NewReader(ra, size); err == nil {
		for _, f := range zr.File {
			if strings.EqualFold(f.Name, "META-INF/MANIFEST.MF") {
				if rc, err := f.Open(); err == nil {
					sc := bufio.NewScanner(rc)
					for sc.Scan() {
						line := sc.Text()
						if strings.HasPrefix(line, "Implementation-Version:") {
							rawVersion = strings.TrimSpace(strings.TrimPrefix(line, "Implementation-Version:"))
							break
						}
						if strings.HasPrefix(line, "Bundle-Version:") && rawVersion == "" {
							rawVersion = strings.TrimSpace(strings.TrimPrefix(line, "Bundle-Version:"))
						}
					}
					_ = rc.Close()
				}
				break
			}
		}
	}

	if rawVersion == "" {
		if m := bcJarNameRe.FindStringSubmatch(strings.ToLower(base)); m != nil {
			rawVersion = m[2]
		}
	}
	if rawVersion == "" {
		return nil
	}

	entry, normVer, caps, ok := a.Catalog.Evaluate("bouncycastle", rawVersion)
	if !ok {
		return nil
	}
	artifact := strings.TrimSuffix(base, ".jar")
	out.Engines = append(out.Engines, model.CryptoEngine{
		ID:                fmt.Sprintf("engine:jar:bouncycastle:%s:%s", normVer, fc.Path),
		Name:              entry.Name,
		DisplayName:       entry.DisplayName,
		RawVersion:        rawVersion,
		NormalizedVersion: normVer,
		PURL:              fmt.Sprintf("pkg:maven/org.bouncycastle/%s@%s", url.PathEscape(artifact), url.PathEscape(normVer)),
		SourceKind:        model.SourceJAR,
		BinaryPath:        fc.Path,
		Provenance:        fc.Provenance,
		Capabilities:      caps,
		UpgradeHint:       entry.UpgradeHint,
	})
	return nil
}

func (a *Analyzer) analyzeSharedCryptoLib(fc *analyzer.FileContext, out *analyzer.Result) error {
	rc, err := fc.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	// Read up to 16 MiB for version marker string inspection.
	data, err := io.ReadAll(io.LimitReader(rc, 16<<20))
	if err != nil {
		return err
	}

	lowerPath := strings.ToLower(fc.Path)
	lowerBase := path.Base(lowerPath)
	sourceKind := model.SourceUnpackaged
	if strings.Contains(lowerPath, "site-packages") ||
		strings.Contains(lowerPath, ".libs/") ||
		strings.Contains(lowerPath, "node_modules") ||
		strings.Contains(lowerPath, "/vendor/") ||
		strings.HasPrefix(lowerPath, "/opt/") ||
		strings.HasPrefix(lowerPath, "/app/") {
		sourceKind = model.SourceVendored
	}

	var canonical, rawVer string
	switch {
	case strings.HasPrefix(lowerBase, "oqsprovider"):
		canonical = "oqsprovider"
		if m := oqsVerRe.FindSubmatch(data); m != nil {
			rawVer = string(m[1])
		} else {
			rawVer = "0.7.0" // present on disk; version marker stripped
		}
	case strings.HasPrefix(lowerBase, "libaws-lc") || bytes.Contains(data, []byte("AWS-LC")):
		canonical = "aws-lc"
		if m := awslcVerRe.FindSubmatch(data); m != nil {
			rawVer = string(m[1])
		} else {
			rawVer = "unknown"
		}
	case strings.HasPrefix(lowerBase, "libboringssl") || bytes.Contains(data, []byte("BoringSSL")):
		canonical = "boringssl"
		rawVer = "unknown"
	case strings.HasPrefix(lowerBase, "libwolfssl"):
		canonical = "wolfssl"
		if m := wolfsslVerRe.FindSubmatch(data); m != nil {
			rawVer = string(m[1])
		} else {
			rawVer = "unknown"
		}
	default:
		// OpenSSL libcrypto / libssl
		if m := opensslVerRe.FindSubmatch(data); m != nil {
			canonical = "openssl"
			rawVer = string(m[1])
		} else {
			return nil // Avoid emitting noisy versionless libssl stubs if no version marker exists
		}
	}

	entry, normVer, caps, ok := a.Catalog.Evaluate(canonical, rawVer)
	if !ok {
		return nil
	}

	prov := fc.Provenance
	if rawVer == "unknown" {
		prov.Confidence = "medium"
	}

	out.Engines = append(out.Engines, model.CryptoEngine{
		ID:                fmt.Sprintf("engine:%s:%s:%s:%s", sourceKind, entry.Name, normVer, fc.Path),
		Name:              entry.Name,
		DisplayName:       entry.DisplayName,
		RawVersion:        rawVer,
		NormalizedVersion: normVer,
		SourceKind:        sourceKind,
		BinaryPath:        fc.Path,
		Provenance:        prov,
		Capabilities:      caps,
		UpgradeHint:       entry.UpgradeHint,
		Notes:             []string{fmt.Sprintf("Shared library at %s", fc.Path)},
	})
	return nil
}

func (a *Analyzer) analyzeExecutableELF(fc *analyzer.FileContext, out *analyzer.Result) error {
	// Quick 4-byte magic check to skip shell scripts and non-ELF executables.
	rc, err := fc.Open()
	if err != nil {
		return err
	}
	magic := make([]byte, 4)
	n, _ := io.ReadFull(rc, magic)
	_ = rc.Close()
	if n < 4 || !bytes.Equal(magic, elfMagic) {
		return nil
	}

	ra, _, cleanup, err := fc.ReaderAt()
	if err != nil {
		return err
	}
	defer cleanup()

	// 1. Check for Go buildinfo (works even on stripped static Go binaries!).
	if bi, err := buildinfo.Read(ra); err == nil && bi != nil && bi.GoVersion != "" {
		a.emitGoBinary(bi, fc, out)
		return nil
	}

	// 2. Non-Go ELF: inspect dynamic libraries (DT_NEEDED) and detect stripped static app binaries.
	ef, err := elf.NewFile(ra)
	if err != nil {
		return nil
	}
	defer ef.Close()

	libs, _ := ef.ImportedLibraries()
	var cryptoLibs []string
	for _, lib := range libs {
		lower := strings.ToLower(lib)
		if isCryptoSharedLib(lower) || strings.HasPrefix(lower, "libgnutls") || strings.HasPrefix(lower, "libnss") {
			cryptoLibs = append(cryptoLibs, lib)
		}
	}

	// 2a. Unpackaged Node.js ELF binary (.rodata inspector product string).
	if isNodeBinaryName(strings.ToLower(path.Base(fc.Path))) {
		if nodeVer, nodeErr := parseNodeELFBinary(ef); nodeErr == nil && nodeVer != "" {
			notes := []string{fmt.Sprintf("Detected via ELF .rodata in %s", fc.Path)}
			if len(cryptoLibs) > 0 {
				notes = append(notes, fmt.Sprintf("Dynamically links system crypto libraries: %s", strings.Join(cryptoLibs, ", ")))
			} else {
				notes = append(notes, "Uses bundled OpenSSL (statically linked)")
			}
			a.emitNodeEngine(nodeVer, fc.Path, notes, fc, out)
			if len(cryptoLibs) > 0 {
				out.Configs = append(out.Configs, model.ConfigDirective{
					ID:           fmt.Sprintf("directive:elf-link:%s", fc.Path),
					SourceType:   "elf-binary",
					TargetEngine: "openssl",
					Key:          "DT_NEEDED",
					Value:        strings.Join(cryptoLibs, ", "),
					Effect:       model.EffectInformational,
					Detail:       fmt.Sprintf("Executable %s dynamically links crypto libraries: %s", fc.Path, strings.Join(cryptoLibs, ", ")),
					Provenance:   fc.Provenance,
				})
			}
			return nil
		}
	}

	if len(cryptoLibs) > 0 {
		out.Configs = append(out.Configs, model.ConfigDirective{
			ID:           fmt.Sprintf("directive:elf-link:%s", fc.Path),
			SourceType:   "elf-binary",
			TargetEngine: "openssl",
			Key:          "DT_NEEDED",
			Value:        strings.Join(cryptoLibs, ", "),
			Effect:       model.EffectInformational,
			Detail:       fmt.Sprintf("Executable %s dynamically links crypto libraries: %s", fc.Path, strings.Join(cryptoLibs, ", ")),
			Provenance:   fc.Provenance,
		})
		return nil
	}

	// Flag stripped, statically linked non-Go binaries in app layers as an explicit static blind spot.
	if fc.Provenance.LayerTier == "app" && len(libs) == 0 {
		syms, symErr := ef.Symbols()
		if symErr != nil || len(syms) == 0 {
			prov := fc.Provenance
			prov.Confidence = "low"
			out.OpaqueAssets = append(out.OpaqueAssets, model.OpaqueAsset{
				ID:         fmt.Sprintf("opaque:stripped-elf:%s", fc.Path),
				Kind:       "stripped-binary",
				Reason:     "statically linked, stripped non-Go ELF binary in app layer; embedded crypto cannot be reliably determined statically",
				Provenance: prov,
			})
		}
	}
	return nil
}

func (a *Analyzer) emitGoBinary(bi *buildinfo.BuildInfo, fc *analyzer.FileContext, out *analyzer.Result) {
	entry, normVer, caps, ok := a.Catalog.Evaluate("go-stdlib", bi.GoVersion)
	if ok {
		notes := []string{fmt.Sprintf("Go binary at %s", fc.Path)}
		if bi.Main.Path != "" {
			notes = append(notes, "Main module: "+bi.Main.Path)
		}
		out.Engines = append(out.Engines, model.CryptoEngine{
			ID:                fmt.Sprintf("engine:go-binary:%s:%s", normVer, fc.Path),
			Name:              entry.Name,
			DisplayName:       entry.DisplayName,
			RawVersion:        bi.GoVersion,
			NormalizedVersion: normVer,
			PURL:              fmt.Sprintf("pkg:golang/stdlib@%s", url.PathEscape(normVer)),
			SourceKind:        model.SourceGoBinary,
			BinaryPath:        fc.Path,
			Provenance:        fc.Provenance,
			Capabilities:      caps,
			UpgradeHint:       entry.UpgradeHint,
			Notes:             notes,
		})
	}

	// Record PQC-relevant Go module dependencies embedded in buildinfo.
	for _, dep := range bi.Deps {
		if dep == nil {
			continue
		}
		if canonical, tracked := trackedGoDeps[dep.Path]; tracked {
			depEntry, depNorm, depCaps, depOK := a.Catalog.Evaluate(canonical, dep.Version)
			if !depOK {
				continue
			}
			out.Engines = append(out.Engines, model.CryptoEngine{
				ID:                fmt.Sprintf("engine:go-dep:%s:%s:%s", depEntry.Name, depNorm, fc.Path),
				Name:              depEntry.Name,
				DisplayName:       depEntry.DisplayName,
				RawVersion:        dep.Version,
				NormalizedVersion: depNorm,
				PURL:              fmt.Sprintf("pkg:golang/%s@%s", dep.Path, url.PathEscape(dep.Version)),
				SourceKind:        model.SourceGoBinary,
				BinaryPath:        fc.Path,
				Provenance:        fc.Provenance,
				Capabilities:      depCaps,
				UpgradeHint:       depEntry.UpgradeHint,
				Notes:             []string{fmt.Sprintf("Linked Go module in %s", fc.Path)},
			})
		}
	}
}
