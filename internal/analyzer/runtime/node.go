package runtime

import (
	"bufio"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const maxNodeHeaderBytes = 64 * 1024

func isNodeVersionHeader(cleanPath string) bool {
	return cleanPath == "include/node/node_version.h" || strings.HasSuffix(cleanPath, "/include/node/node_version.h")
}

func isNodeBinaryName(lowerBase string) bool {
	return lowerBase == "node" || lowerBase == "nodejs"
}

// parseNodeVersionHeader parses NODE_MAJOR_VERSION, NODE_MINOR_VERSION, and
// NODE_PATCH_VERSION macros from include/node/node_version.h.
func parseNodeVersionHeader(r io.Reader) (string, error) {
	var versions [3]int
	var found [3]bool

	limited := io.LimitReader(r, maxNodeHeaderBytes)
	sc := bufio.NewScanner(limited)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 3 || fields[0] != "#define" {
			continue
		}
		var i int
		switch fields[1] {
		case "NODE_MAJOR_VERSION":
			i = 0
		case "NODE_MINOR_VERSION":
			i = 1
		case "NODE_PATCH_VERSION":
			i = 2
		default:
			continue
		}
		v, err := strconv.Atoi(fields[2])
		if err != nil || v < 0 {
			return "", fmt.Errorf("invalid %s value %q", fields[1], fields[2])
		}
		versions[i], found[i] = v, true
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if !found[0] || !found[1] || !found[2] {
		return "", nil
	}
	return fmt.Sprintf("%d.%d.%d", versions[0], versions[1], versions[2]), nil
}

// parseNodeELFBinary extracts Node's inspector product string ("node.js/v<semver>")
// from an ELF binary's .rodata section without executing image code.
func parseNodeELFBinary(ef *elf.File) (string, error) {
	if ef == nil {
		return "", nil
	}
	section := ef.Section(".rodata")
	if section == nil {
		return "", nil
	}

	reader := bufio.NewReaderSize(section.Open(), 64*1024)
	var version string
	var continued bool
	var bytesRead uint64
	for {
		value, err := reader.ReadSlice(0)
		bytesRead += uint64(len(value))
		if err == nil && !continued {
			if candidate, ok := extractNodeProductVersion(value[:len(value)-1]); ok {
				// Conflicting product strings are not reliable version evidence.
				if version != "" && version != candidate {
					return "", nil
				}
				version = candidate
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continued = true
			continue
		}
		continued = false
		if errors.Is(err, io.EOF) {
			if bytesRead != section.Size {
				return "", io.ErrUnexpectedEOF
			}
			break
		}
		if err != nil {
			return "", err
		}
	}
	return version, nil
}

// extractNodeProductVersion matches exact "node.js/vX.Y.Z(-prerelease)?" strings.
func extractNodeProductVersion(b []byte) (string, bool) {
	const prefix = "node.js/v"
	if len(b) <= len(prefix) || len(b) > 80 {
		return "", false
	}
	if string(b[:len(prefix)]) != prefix {
		return "", false
	}
	ver := string(b[len(prefix):])
	core, pre, hasDash := strings.Cut(ver, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return "", false
	}
	for _, p := range parts {
		if !isAllDigits(p) {
			return "", false
		}
	}
	if hasDash {
		if pre == "" {
			return "", false
		}
		for i := range len(pre) {
			c := pre[i]
			ok := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '.' || c == '-'
			if !ok {
				return "", false
			}
		}
	}
	return ver, true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
