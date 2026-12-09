package catalog

import (
	_ "embed"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
	"gopkg.in/yaml.v3"
)

//go:embed catalog.yaml
var embeddedCatalogYAML []byte

type Entry struct {
	Name                string   `yaml:"name"`
	DisplayName         string   `yaml:"display_name"`
	VersionScheme       string   `yaml:"version_scheme"` // "semver" or "jep322"
	Aliases             []string `yaml:"aliases"`
	KeyEstablishmentMin string   `yaml:"key_establishment_min"`
	DigitalSignatureMin string   `yaml:"digital_signature_min"`
	CNSA20Min           string   `yaml:"cnsa20_min"`
	PQCAlgorithms       []string `yaml:"pqc_algorithms"`
	UpgradeHint         string   `yaml:"upgrade_hint"`
}

type File struct {
	Version string  `yaml:"version"`
	Engines []Entry `yaml:"engines"`
}

type Catalog struct {
	Version string
	byName  map[string]Entry
	byAlias map[string]Entry
}

func LoadDefault() (*Catalog, error) {
	return Parse(embeddedCatalogYAML)
}

func LoadWithOverride(path string) (*Catalog, error) {
	cat, err := LoadDefault()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(path) == "" {
		return cat, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read catalog override %q: %w", path, err)
	}
	override, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("parse catalog override %q: %w", path, err)
	}
	for k, v := range override.byName {
		cat.byName[k] = v
		cat.byAlias[strings.ToLower(k)] = v
		for _, a := range v.Aliases {
			cat.byAlias[strings.ToLower(a)] = v
		}
	}
	if override.Version != "" {
		cat.Version = override.Version
	}
	return cat, nil
}

func Parse(data []byte) (*Catalog, error) {
	var f File
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	c := &Catalog{
		Version: f.Version,
		byName:  make(map[string]Entry, len(f.Engines)),
		byAlias: make(map[string]Entry, len(f.Engines)*4),
	}
	for _, e := range f.Engines {
		key := strings.ToLower(strings.TrimSpace(e.Name))
		if key == "" {
			continue
		}
		c.byName[key] = e
		c.byAlias[key] = e
		for _, alias := range e.Aliases {
			c.byAlias[strings.ToLower(strings.TrimSpace(alias))] = e
		}
	}
	return c, nil
}

// Lookup finds a catalog entry by canonical name, alias, or prefix pattern (e.g., "openjdk-21-jre-headless").
func (c *Catalog) Lookup(name string) (Entry, bool) {
	norm := strings.ToLower(strings.TrimSpace(name))
	if e, ok := c.byAlias[norm]; ok {
		return e, true
	}
	// Pattern fallbacks for distro package naming variations (e.g., java-24-amazon-corretto, libssl3.5)
	switch {
	case strings.Contains(norm, "oqsprovider") || strings.Contains(norm, "oqs-provider"):
		return c.byName["oqsprovider"], true
	case strings.HasPrefix(norm, "openssl") || strings.HasPrefix(norm, "libssl") || strings.HasPrefix(norm, "libcrypto"):
		return c.byName["openssl"], true
	case strings.Contains(norm, "openjdk") || strings.Contains(norm, "corretto") || strings.Contains(norm, "temurin") || strings.Contains(norm, "zulu"):
		return c.byName["openjdk"], true
	case strings.HasPrefix(norm, "openssh"):
		return c.byName["openssh"], true
	case strings.HasPrefix(norm, "gnutls") || strings.HasPrefix(norm, "libgnutls"):
		return c.byName["gnutls"], true
	case strings.HasPrefix(norm, "libnss") || norm == "nss":
		return c.byName["nss"], true
	case strings.HasPrefix(norm, "wolfssl") || strings.HasPrefix(norm, "libwolfssl"):
		return c.byName["wolfssl"], true
	case strings.HasPrefix(norm, "aws-lc") || strings.HasPrefix(norm, "libaws-lc"):
		return c.byName["aws-lc"], true
	case strings.HasPrefix(norm, "bcprov") || strings.HasPrefix(norm, "bcpkix") || strings.HasPrefix(norm, "bc-fips"):
		return c.byName["bouncycastle"], true
	case norm == "golang" || strings.HasPrefix(norm, "golang-1.") || norm == "go-stdlib":
		return c.byName["go-stdlib"], true
	}
	return Entry{}, false
}

// Evaluate determines the static PQC capabilities of an engine at a given version.
func (c *Catalog) Evaluate(name, rawVersion string) (Entry, string, model.Capabilities, bool) {
	entry, ok := c.Lookup(name)
	if !ok {
		return Entry{}, rawVersion, model.Capabilities{}, false
	}

	var normVer string
	var cmp func(ver, minVer string) (int, error)

	if entry.VersionScheme == "jep322" {
		nv, _, err := NormalizeJDKVersion(rawVersion)
		if err == nil {
			normVer = nv
		} else {
			normVer = rawVersion
		}
		cmp = compareJEP322Strings
	} else {
		normVer = NormalizeSemver(rawVersion)
		cmp = compareSemverStrings
	}

	caps := model.Capabilities{}
	if entry.KeyEstablishmentMin != "" {
		if res, err := cmp(normVer, entry.KeyEstablishmentMin); err == nil && res >= 0 {
			caps.KeyEstablishment = true
		}
	}
	if entry.DigitalSignatureMin != "" {
		if res, err := cmp(normVer, entry.DigitalSignatureMin); err == nil && res >= 0 {
			caps.DigitalSignature = true
		}
	}
	if entry.CNSA20Min != "" {
		if res, err := cmp(normVer, entry.CNSA20Min); err == nil && res >= 0 {
			caps.CNSA20Params = true
		}
	}
	if caps.KeyEstablishment || caps.DigitalSignature {
		caps.Algorithms = append([]string(nil), entry.PQCAlgorithms...)
	}

	return entry, normVer, caps, true
}

var semverExtractRe = regexp.MustCompile(`(\d+)(?:\.(\d+))?(?:\.(\d+))?`)

// NormalizeSemver strips distro epochs ("1:3.0.13-0ubuntu3.4"), leading "v"/"go", and OpenSSH "p1" suffixes.
func NormalizeSemver(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, ":"); idx >= 0 {
		// Strip Debian/RPM epoch prefix like "1:9.9p1-1"
		if _, err := strconv.Atoi(s[:idx]); err == nil {
			s = s[idx+1:]
		}
	}
	s = strings.TrimPrefix(s, "go")
	s = strings.TrimPrefix(s, "v")
	m := semverExtractRe.FindStringSubmatch(s)
	if m == nil {
		return raw
	}
	major := m[1]
	minor := m[2]
	patch := m[3]
	if minor == "" {
		minor = "0"
	}
	if patch == "" {
		patch = "0"
	}
	return fmt.Sprintf("%s.%s.%s", major, minor, patch)
}

func parseSemverTuple(s string) ([3]int, error) {
	norm := NormalizeSemver(s)
	parts := strings.Split(norm, ".")
	if len(parts) != 3 {
		return [3]int{}, fmt.Errorf("invalid semver %q", s)
	}
	var out [3]int
	for i := 0; i < 3; i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return [3]int{}, fmt.Errorf("invalid semver component %q in %q", parts[i], s)
		}
		out[i] = n
	}
	return out, nil
}

func compareSemverStrings(a, b string) (int, error) {
	ta, err := parseSemverTuple(a)
	if err != nil {
		return 0, err
	}
	tb, err := parseSemverTuple(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 3; i++ {
		if ta[i] < tb[i] {
			return -1, nil
		}
		if ta[i] > tb[i] {
			return 1, nil
		}
	}
	return 0, nil
}

func compareJEP322Strings(a, b string) (int, error) {
	_, va, err := NormalizeJDKVersion(a)
	if err != nil {
		return 0, err
	}
	_, vb, err := NormalizeJDKVersion(b)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}
