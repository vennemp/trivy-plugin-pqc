package config

import (
	"bufio"
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/stackArmor/trivy-plugin-pqc/internal/analyzer"
	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
)

// Analyzer parses static crypto configuration files baked into container images:
// openssl.cnf, java.security, nginx.conf, and sshd_config.
type Analyzer struct{}

func New() *Analyzer { return &Analyzer{} }

func (a *Analyzer) Name() string { return "config" }

func (a *Analyzer) Match(p string, size int64, _ int64) bool {
	if size <= 0 || size > 2<<20 {
		return false
	}
	lower := strings.ToLower(p)
	base := path.Base(lower)
	switch {
	case base == "openssl.cnf" || (strings.HasPrefix(lower, "etc/ssl/") && strings.HasSuffix(lower, ".cnf")):
		return true
	case base == "java.security":
		return true
	case base == "nginx.conf" || (strings.HasPrefix(lower, "etc/nginx/") && strings.HasSuffix(lower, ".conf")):
		return true
	case base == "sshd_config" || (strings.HasPrefix(lower, "etc/ssh/sshd_config.d/") && strings.HasSuffix(lower, ".conf")):
		return true
	}
	return false
}

func (a *Analyzer) Analyze(_ context.Context, fc *analyzer.FileContext, out *analyzer.Result) error {
	clean := strings.ToLower(strings.TrimPrefix(fc.Path, "/"))
	base := path.Base(clean)

	switch {
	case base == "openssl.cnf" || strings.HasSuffix(base, ".cnf"):
		return a.parseOpenSSLConf(fc, out)
	case base == "java.security":
		return a.parseJavaSecurity(fc, out)
	case base == "nginx.conf" || strings.HasPrefix(clean, "etc/nginx/"):
		return a.parseNginxConf(fc, out)
	case base == "sshd_config" || strings.HasPrefix(clean, "etc/ssh/sshd_config.d/"):
		return a.parseSSHDConfig(fc, out)
	default:
		return nil
	}
}

func hasPQCGroupToken(val string) bool {
	upper := strings.ToUpper(val)
	return strings.Contains(upper, "MLKEM") ||
		strings.Contains(upper, "ML-KEM") ||
		strings.Contains(upper, "ML_KEM") ||
		strings.Contains(upper, "KYBER") ||
		strings.Contains(upper, "SNTRUP") ||
		strings.Contains(upper, "X25519MLKEM768")
}

func (a *Analyzer) parseOpenSSLConf(fc *analyzer.FileContext, out *analyzer.Result) error {
	rc, err := fc.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	section := ""
	idx := 0
	sc := bufio.NewScanner(rc)
	for sc.Scan() {
		line := stripComment(sc.Text(), "#")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		lowerKey := strings.ToLower(key)
		lowerVal := strings.ToLower(val)

		// Detect oqsprovider activation in [provider_sect]
		if strings.Contains(section, "provider") && (strings.Contains(lowerKey, "oqsprovider") || strings.Contains(lowerVal, "oqsprovider")) {
			out.Configs = append(out.Configs, model.ConfigDirective{
				ID:           fmt.Sprintf("cfg:openssl:%s:%d", fc.Path, idx),
				SourceType:   "openssl.cnf",
				TargetEngine: "openssl",
				Key:          key,
				Value:        val,
				Effect:       model.EffectEnablesPQC,
				Detail:       "OpenSSL configuration registers oqsprovider for PQC algorithms",
				Provenance:   fc.Provenance,
			})
			idx++
			continue
		}

		switch lowerKey {
		case "groups", "curves":
			effect := model.EffectEnablesPQC
			detail := "OpenSSL Groups/Curves includes post-quantum key exchange group"
			if !hasPQCGroupToken(val) {
				effect = model.EffectBlocksPQC
				detail = "OpenSSL Groups/Curves pins classical-only curves, blocking PQC hybrid key exchange"
			}
			out.Configs = append(out.Configs, model.ConfigDirective{
				ID:           fmt.Sprintf("cfg:openssl:%s:%d", fc.Path, idx),
				SourceType:   "openssl.cnf",
				TargetEngine: "openssl",
				Key:          key,
				Value:        val,
				Effect:       effect,
				Detail:       detail,
				Provenance:   fc.Provenance,
			})
			idx++
		case "maxprotocol":
			if strings.Contains(lowerVal, "1.2") || strings.Contains(lowerVal, "1.1") || strings.Contains(lowerVal, "1.0") {
				out.Configs = append(out.Configs, model.ConfigDirective{
					ID:           fmt.Sprintf("cfg:openssl:%s:%d", fc.Path, idx),
					SourceType:   "openssl.cnf",
					TargetEngine: "openssl",
					Key:          key,
					Value:        val,
					Effect:       model.EffectBlocksPQC,
					Detail:       "OpenSSL MaxProtocol caps TLS below 1.3, preventing hybrid PQC key exchange",
					Provenance:   fc.Provenance,
				})
				idx++
			}
		case "minprotocol":
			effect := model.EffectInformational
			detail := fmt.Sprintf("OpenSSL MinProtocol set to %s", val)
			if strings.Contains(lowerVal, "1.0") || strings.Contains(lowerVal, "1.1") || strings.Contains(lowerVal, "ssl") {
				effect = model.EffectWeakClassical
				detail = fmt.Sprintf("OpenSSL MinProtocol permits deprecated protocol %s", val)
			}
			out.Configs = append(out.Configs, model.ConfigDirective{
				ID:           fmt.Sprintf("cfg:openssl:%s:%d", fc.Path, idx),
				SourceType:   "openssl.cnf",
				TargetEngine: "openssl",
				Key:          key,
				Value:        val,
				Effect:       effect,
				Detail:       detail,
				Provenance:   fc.Provenance,
			})
			idx++
		}
	}
	return sc.Err()
}

func (a *Analyzer) parseJavaSecurity(fc *analyzer.FileContext, out *analyzer.Result) error {
	rc, err := fc.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	// Java .properties supports backslash line continuation.
	props := parseJavaProperties(rc)
	idx := 0

	if v, ok := props["jdk.tls.namedGroups"]; ok && strings.TrimSpace(v) != "" {
		effect := model.EffectEnablesPQC
		detail := "Java jdk.tls.namedGroups includes post-quantum key exchange group"
		if !hasPQCGroupToken(v) {
			effect = model.EffectBlocksPQC
			detail = "Java jdk.tls.namedGroups restricts TLS key exchange to classical-only groups"
		}
		out.Configs = append(out.Configs, model.ConfigDirective{
			ID:           fmt.Sprintf("cfg:javasec:%s:%d", fc.Path, idx),
			SourceType:   "java.security",
			TargetEngine: "openjdk",
			Key:          "jdk.tls.namedGroups",
			Value:        v,
			Effect:       effect,
			Detail:       detail,
			Provenance:   fc.Provenance,
		})
		idx++
	}

	for _, disKey := range []string{"jdk.tls.disabledAlgorithms", "jdk.certpath.disabledAlgorithms"} {
		v, ok := props[disKey]
		if !ok {
			continue
		}
		upper := strings.ToUpper(v)
		if strings.Contains(upper, "ML-KEM") || strings.Contains(upper, "MLKEM") || strings.Contains(upper, "ML-DSA") || strings.Contains(upper, "MLDSA") {
			out.Configs = append(out.Configs, model.ConfigDirective{
				ID:           fmt.Sprintf("cfg:javasec:%s:%d", fc.Path, idx),
				SourceType:   "java.security",
				TargetEngine: "openjdk",
				Key:          disKey,
				Value:        v,
				Effect:       model.EffectBlocksPQC,
				Detail:       fmt.Sprintf("%s explicitly disables PQC algorithms", disKey),
				Provenance:   fc.Provenance,
			})
			idx++
		}
	}

	for k, v := range props {
		if strings.HasPrefix(k, "security.provider.") && strings.Contains(strings.ToLower(v), "bouncycastle") {
			out.Configs = append(out.Configs, model.ConfigDirective{
				ID:           fmt.Sprintf("cfg:javasec:%s:%d", fc.Path, idx),
				SourceType:   "java.security",
				TargetEngine: "openjdk",
				Key:          k,
				Value:        v,
				Effect:       model.EffectInformational,
				Detail:       "BouncyCastle JCE provider registered in java.security",
				Provenance:   fc.Provenance,
			})
			idx++
		}
	}
	return nil
}

func (a *Analyzer) parseNginxConf(fc *analyzer.FileContext, out *analyzer.Result) error {
	rc, err := fc.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	idx := 0
	sc := bufio.NewScanner(rc)
	for sc.Scan() {
		line := stripComment(sc.Text(), "#")
		line = strings.TrimSuffix(line, ";")
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		directive := strings.ToLower(fields[0])
		val := strings.Join(fields[1:], " ")
		lowerVal := strings.ToLower(val)

		switch directive {
		case "ssl_protocols":
			hasTLS13 := strings.Contains(lowerVal, "tlsv1.3")
			hasWeak := strings.Contains(lowerVal, "tlsv1 ") || strings.HasSuffix(lowerVal, "tlsv1") ||
				strings.Contains(lowerVal, "tlsv1.0") || strings.Contains(lowerVal, "tlsv1.1") || strings.Contains(lowerVal, "sslv")
			if !hasTLS13 {
				out.Configs = append(out.Configs, model.ConfigDirective{
					ID:           fmt.Sprintf("cfg:nginx:%s:%d", fc.Path, idx),
					SourceType:   "nginx.conf",
					TargetEngine: "openssl",
					Key:          "ssl_protocols",
					Value:        val,
					Effect:       model.EffectBlocksPQC,
					Detail:       "NGINX ssl_protocols excludes TLSv1.3, preventing hybrid PQC key exchange",
					Provenance:   fc.Provenance,
				})
				idx++
			} else if hasWeak {
				out.Configs = append(out.Configs, model.ConfigDirective{
					ID:           fmt.Sprintf("cfg:nginx:%s:%d", fc.Path, idx),
					SourceType:   "nginx.conf",
					TargetEngine: "openssl",
					Key:          "ssl_protocols",
					Value:        val,
					Effect:       model.EffectWeakClassical,
					Detail:       "NGINX ssl_protocols still allows legacy TLS < 1.2 protocols",
					Provenance:   fc.Provenance,
				})
				idx++
			}
		case "ssl_ecdh_curve":
			effect := model.EffectEnablesPQC
			detail := "NGINX ssl_ecdh_curve includes PQC hybrid group"
			if !hasPQCGroupToken(val) {
				effect = model.EffectBlocksPQC
				detail = "NGINX ssl_ecdh_curve restricts key exchange to classical curves only"
			}
			out.Configs = append(out.Configs, model.ConfigDirective{
				ID:           fmt.Sprintf("cfg:nginx:%s:%d", fc.Path, idx),
				SourceType:   "nginx.conf",
				TargetEngine: "openssl",
				Key:          "ssl_ecdh_curve",
				Value:        val,
				Effect:       effect,
				Detail:       detail,
				Provenance:   fc.Provenance,
			})
			idx++
		case "ssl_conf_command":
			if len(fields) >= 3 && strings.EqualFold(fields[1], "Groups") {
				groupVal := strings.Join(fields[2:], " ")
				effect := model.EffectEnablesPQC
				detail := "NGINX ssl_conf_command Groups includes PQC hybrid group"
				if !hasPQCGroupToken(groupVal) {
					effect = model.EffectBlocksPQC
					detail = "NGINX ssl_conf_command Groups pins classical-only curves"
				}
				out.Configs = append(out.Configs, model.ConfigDirective{
					ID:           fmt.Sprintf("cfg:nginx:%s:%d", fc.Path, idx),
					SourceType:   "nginx.conf",
					TargetEngine: "openssl",
					Key:          "ssl_conf_command Groups",
					Value:        groupVal,
					Effect:       effect,
					Detail:       detail,
					Provenance:   fc.Provenance,
				})
				idx++
			}
		}
	}
	return sc.Err()
}

func (a *Analyzer) parseSSHDConfig(fc *analyzer.FileContext, out *analyzer.Result) error {
	rc, err := fc.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	idx := 0
	sc := bufio.NewScanner(rc)
	for sc.Scan() {
		line := stripComment(sc.Text(), "#")
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := fields[0]
		val := strings.Join(fields[1:], " ")
		if strings.EqualFold(key, "KexAlgorithms") {
			effect := model.EffectEnablesPQC
			detail := "OpenSSH KexAlgorithms includes hybrid PQC key exchange"
			// Leading '+' appends to defaults rather than replacing them.
			if !strings.HasPrefix(val, "+") && !hasPQCGroupToken(val) {
				effect = model.EffectBlocksPQC
				detail = "OpenSSH KexAlgorithms pins classical-only algorithms, excluding mlkem768x25519-sha256 / sntrup761x25519-sha512"
			}
			out.Configs = append(out.Configs, model.ConfigDirective{
				ID:           fmt.Sprintf("cfg:sshd:%s:%d", fc.Path, idx),
				SourceType:   "sshd_config",
				TargetEngine: "openssh",
				Key:          "KexAlgorithms",
				Value:        val,
				Effect:       effect,
				Detail:       detail,
				Provenance:   fc.Provenance,
			})
			idx++
		}
	}
	return sc.Err()
}

func stripComment(line, marker string) string {
	if idx := strings.Index(line, marker); idx >= 0 {
		line = line[:idx]
	}
	return strings.TrimSpace(line)
}

func parseJavaProperties(r interface{ Read([]byte) (int, error) }) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	var acc strings.Builder
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if acc.Len() == 0 && (line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!")) {
			continue
		}
		if strings.HasSuffix(line, `\`) {
			acc.WriteString(strings.TrimSuffix(line, `\`))
			continue
		}
		acc.WriteString(line)
		full := acc.String()
		acc.Reset()
		k, v, ok := strings.Cut(full, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}
