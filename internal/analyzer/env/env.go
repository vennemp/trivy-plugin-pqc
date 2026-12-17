package env

import (
	"context"
	"fmt"
	"strings"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/vennemp/trivy-plugin-pqc/internal/analyzer"
	"github.com/vennemp/trivy-plugin-pqc/internal/model"
)

// Analyzer inspects OCI image Config.Env, Config.Cmd, and Config.Entrypoint for PQC/crypto overrides.
type Analyzer struct{}

func New() *Analyzer { return &Analyzer{} }

func (a *Analyzer) Name() string { return "env" }

func (a *Analyzer) AnalyzeConfig(_ context.Context, cfg *v1.ConfigFile, out *analyzer.Result) error {
	if cfg == nil {
		return nil
	}
	prov := model.Provenance{
		Path:       "oci://config/env",
		LayerIndex: -1,
		LayerTier:  "config",
		Analyzer:   a.Name(),
		Confidence: "high",
	}

	idx := 0
	for _, kv := range cfg.Config.Env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		lowerVal := strings.ToLower(val)

		switch key {
		case "GODEBUG":
			if strings.Contains(lowerVal, "tlsmlkem=0") || strings.Contains(lowerVal, "tlskyber=0") {
				out.Configs = append(out.Configs, model.ConfigDirective{
					ID:           fmt.Sprintf("env:godebug:%d", idx),
					SourceType:   "oci-env",
					TargetEngine: "go-stdlib",
					Key:          "GODEBUG",
					Value:        val,
					Effect:       model.EffectBlocksPQC,
					Detail:       "OCI ENV GODEBUG explicitly disables Go hybrid ML-KEM TLS key exchange",
					Provenance:   prov,
				})
				idx++
			} else if strings.Contains(lowerVal, "fips140=") {
				out.Configs = append(out.Configs, model.ConfigDirective{
					ID:           fmt.Sprintf("env:godebug:%d", idx),
					SourceType:   "oci-env",
					TargetEngine: "go-stdlib",
					Key:          "GODEBUG",
					Value:        val,
					Effect:       model.EffectInformational,
					Detail:       "OCI ENV GODEBUG configures Go FIPS 140 mode",
					Provenance:   prov,
				})
				idx++
			}
		case "OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_FORCE_FIPS_MODE":
			out.Configs = append(out.Configs, model.ConfigDirective{
				ID:           fmt.Sprintf("env:openssl:%d", idx),
				SourceType:   "oci-env",
				TargetEngine: "openssl",
				Key:          key,
				Value:        val,
				Effect:       model.EffectInformational,
				Detail:       fmt.Sprintf("OCI ENV overrides OpenSSL setting %s=%s", key, val),
				Provenance:   prov,
			})
			idx++
		case "JAVA_TOOL_OPTIONS", "JAVA_OPTS", "_JAVA_OPTIONS":
			a.inspectJavaFlags(key, val, prov, &idx, out)
		case "NODE_OPTIONS":
			if strings.Contains(lowerVal, "--tls-max-v1.2") {
				out.Configs = append(out.Configs, model.ConfigDirective{
					ID:           fmt.Sprintf("env:node:%d", idx),
					SourceType:   "oci-env",
					TargetEngine: "nodejs",
					Key:          key,
					Value:        val,
					Effect:       model.EffectBlocksPQC,
					Detail:       "OCI ENV NODE_OPTIONS caps TLS at 1.2 (--tls-max-v1.2), blocking TLS 1.3 hybrid ML-KEM key exchange",
					Provenance:   prov,
				})
				idx++
			}
			if strings.Contains(lowerVal, "--tls-min-v1.0") || strings.Contains(lowerVal, "--tls-min-v1.1") {
				out.Configs = append(out.Configs, model.ConfigDirective{
					ID:           fmt.Sprintf("env:node:%d", idx),
					SourceType:   "oci-env",
					TargetEngine: "nodejs",
					Key:          key,
					Value:        val,
					Effect:       model.EffectWeakClassical,
					Detail:       "OCI ENV NODE_OPTIONS permits legacy TLS < 1.2",
					Provenance:   prov,
				})
				idx++
			}
			if strings.Contains(lowerVal, "--openssl-config") {
				out.Configs = append(out.Configs, model.ConfigDirective{
					ID:           fmt.Sprintf("env:node:%d", idx),
					SourceType:   "oci-env",
					TargetEngine: "nodejs",
					Key:          key,
					Value:        val,
					Effect:       model.EffectInformational,
					Detail:       "OCI ENV NODE_OPTIONS sets custom OpenSSL configuration",
					Provenance:   prov,
				})
				idx++
			}
		}
	}

	// Also inspect Entrypoint/Cmd arguments for Java -Djdk.tls.* flags.
	cmdLine := strings.Join(append(append([]string(nil), cfg.Config.Entrypoint...), cfg.Config.Cmd...), " ")
	if strings.Contains(cmdLine, "-Djdk.tls.") {
		cmdProv := prov
		cmdProv.Path = "oci://config/cmd"
		a.inspectJavaFlags("CMD/ENTRYPOINT", cmdLine, cmdProv, &idx, out)
	}

	return nil
}

func (a *Analyzer) inspectJavaFlags(key, val string, prov model.Provenance, idx *int, out *analyzer.Result) {
	for _, tok := range strings.Fields(val) {
		if strings.HasPrefix(tok, "-Djdk.tls.namedGroups=") {
			groups := strings.TrimPrefix(tok, "-Djdk.tls.namedGroups=")
			upper := strings.ToUpper(groups)
			if !strings.Contains(upper, "MLKEM") && !strings.Contains(upper, "ML-KEM") && !strings.Contains(upper, "X25519MLKEM768") {
				out.Configs = append(out.Configs, model.ConfigDirective{
					ID:           fmt.Sprintf("env:java:%d", *idx),
					SourceType:   "oci-env",
					TargetEngine: "openjdk",
					Key:          key,
					Value:        tok,
					Effect:       model.EffectBlocksPQC,
					Detail:       "Java TLS namedGroups restricts key exchange to classical-only groups",
					Provenance:   prov,
				})
				*idx++
			}
		}
		if strings.HasPrefix(tok, "-Djdk.tls.client.protocols=") || strings.HasPrefix(tok, "-Djdk.tls.server.protocols=") {
			if !strings.Contains(strings.ToLower(tok), "tlsv1.3") {
				out.Configs = append(out.Configs, model.ConfigDirective{
					ID:           fmt.Sprintf("env:java:%d", *idx),
					SourceType:   "oci-env",
					TargetEngine: "openjdk",
					Key:          key,
					Value:        tok,
					Effect:       model.EffectBlocksPQC,
					Detail:       "Java TLS protocol override excludes TLSv1.3",
					Provenance:   prov,
				})
				*idx++
			}
		}
	}
}
