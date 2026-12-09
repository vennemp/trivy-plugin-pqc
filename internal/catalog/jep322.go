package catalog

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// JEP322Version represents a normalized OpenJDK version per JEP 322 (plus legacy 1.8.0_u-bN).
type JEP322Version struct {
	Parts []int // e.g., [17, 0, 13] or [17, 0, 21, 1]
	Build int   // numeric build after '+' (0 if absent)
}

var (
	legacyJDKRe = regexp.MustCompile(`^1\.(\d+)\.0(?:_(\d+))?(?:-b(\d+))?`)
	jep322Re    = regexp.MustCompile(`^(\d+(?:\.\d+)*)(?:\+(\d+))?`)
)

// NormalizeJDKVersion converts raw OpenJDK release strings such as "17.0.13+11-LTS",
// "24.0.1+9", "24", or legacy "1.8.0_432-b06" into canonical JEP 322 form ("17.0.13+11", "8.0.432+6").
func NormalizeJDKVersion(raw string) (string, JEP322Version, error) {
	s := strings.TrimSpace(strings.Trim(raw, `"'`))
	if s == "" {
		return "", JEP322Version{}, fmt.Errorf("empty JDK version")
	}

	// Handle legacy 1.8.0_432-b06 / 1.8.0_432
	if m := legacyJDKRe.FindStringSubmatch(s); m != nil {
		feature, _ := strconv.Atoi(m[1])
		update := 0
		if m[2] != "" {
			update, _ = strconv.Atoi(m[2])
		}
		build := 0
		if m[3] != "" {
			build, _ = strconv.Atoi(m[3])
		}
		v := JEP322Version{Parts: []int{feature, 0, update}, Build: build}
		return v.String(), v, nil
	}

	// Strip optional pre-release suffixes like "-ea", "-LTS", "-beta" before '+' if present
	clean := s
	if plusIdx := strings.Index(clean, "+"); plusIdx >= 0 {
		prefix := clean[:plusIdx]
		suffix := clean[plusIdx+1:]
		if dashIdx := strings.IndexAny(prefix, "-_"); dashIdx >= 0 {
			prefix = prefix[:dashIdx]
		}
		if dashIdx := strings.IndexAny(suffix, "-_"); dashIdx >= 0 {
			suffix = suffix[:dashIdx]
		}
		clean = prefix + "+" + suffix
	} else if dashIdx := strings.IndexAny(clean, "-_"); dashIdx >= 0 {
		clean = clean[:dashIdx]
	}

	m := jep322Re.FindStringSubmatch(clean)
	if m == nil {
		return "", JEP322Version{}, fmt.Errorf("unrecognized JDK version %q", raw)
	}

	partStrs := strings.Split(m[1], ".")
	parts := make([]int, 0, len(partStrs))
	for _, ps := range partStrs {
		n, err := strconv.Atoi(ps)
		if err != nil {
			return "", JEP322Version{}, fmt.Errorf("invalid JDK version segment %q in %q", ps, raw)
		}
		parts = append(parts, n)
	}
	build := 0
	if m[2] != "" {
		build, _ = strconv.Atoi(m[2])
	}
	v := JEP322Version{Parts: parts, Build: build}
	return v.String(), v, nil
}

func (v JEP322Version) String() string {
	strs := make([]string, len(v.Parts))
	for i, p := range v.Parts {
		strs[i] = strconv.Itoa(p)
	}
	base := strings.Join(strs, ".")
	if v.Build > 0 {
		return fmt.Sprintf("%s+%d", base, v.Build)
	}
	return base
}

// Compare returns -1 if v < other, 0 if equal, +1 if v > other.
func (v JEP322Version) Compare(other JEP322Version) int {
	maxLen := len(v.Parts)
	if len(other.Parts) > maxLen {
		maxLen = len(other.Parts)
	}
	for i := 0; i < maxLen; i++ {
		a, b := 0, 0
		if i < len(v.Parts) {
			a = v.Parts[i]
		}
		if i < len(other.Parts) {
			b = other.Parts[i]
		}
		if a < b {
			return -1
		}
		if a > b {
			return 1
		}
	}
	if v.Build < other.Build {
		return -1
	}
	if v.Build > other.Build {
		return 1
	}
	return 0
}
