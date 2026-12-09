package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
)

// WriteTable renders a concise executive + engineering terminal summary of a ScanReport.
func WriteTable(w io.Writer, rep *model.ScanReport) error {
	fmt.Fprintf(w, "PQC Container Readiness Report (trivy-plugin-pqc %s)\n", rep.Scanner.Version)
	fmt.Fprintln(w, strings.Repeat("=", 76))
	fmt.Fprintf(w, "Image:           %s\n", rep.Image.Reference)
	if rep.Image.Digest != "" {
		fmt.Fprintf(w, "Digest:          %s\n", rep.Image.Digest)
	}
	if rep.Image.Platform != "" {
		fmt.Fprintf(w, "Platform:        %s\n", rep.Image.Platform)
	}
	fmt.Fprintf(w, "Layers:          %d\n", rep.Image.LayerCount)
	fmt.Fprintf(w, "Overall Verdict: %s\n\n", formatVerdict(rep.OverallVerdict))

	// 1. Policy Readiness
	if len(rep.Policies) > 0 {
		fmt.Fprintln(w, "POLICY READINESS")
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "POLICY\tDEADLINE\tSTATUS\tSUMMARY")
		for _, p := range rep.Policies {
			summary := ""
			if len(p.Findings) > 0 {
				summary = p.Findings[0]
				if len(p.Findings) > 1 {
					summary += fmt.Sprintf(" (+%d more)", len(p.Findings)-1)
				}
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.Name, p.ReferenceDate, p.Status, summary)
		}
		_ = tw.Flush()
		fmt.Fprintln(w, "  Note: EO 14412 deadlines (2030/2031) & CNSA 2.0 (2027/2030) are operationally accelerated by Dec 2, 2026 ONCD/NSA/CISA guidance (NSA PP-26-4956).")
		fmt.Fprintln(w)
	}

	// 2. Detected Crypto Engines & Runtimes
	fmt.Fprintln(w, "CRYPTOGRAPHIC ENGINES & RUNTIMES")
	if len(rep.Engines) == 0 {
		fmt.Fprintln(w, "  (none detected)")
	} else {
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ENGINE\tVERSION\tSOURCE\tLAYER\tML-KEM\tML-DSA\tVERDICT\tPATH")
		for _, e := range rep.Engines {
			name := e.DisplayName
			if name == "" {
				name = e.Name
			}
			layerLabel := fmt.Sprintf("L%d %s", e.Provenance.LayerIndex, e.Provenance.LayerTier)
			p := e.BinaryPath
			if p == "" {
				p = e.Provenance.Path
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				name,
				e.NormalizedVersion,
				e.SourceKind,
				layerLabel,
				yesNo(e.Capabilities.KeyEstablishment),
				yesNo(e.Capabilities.DigitalSignature),
				e.EffectiveVerdict,
				p,
			)
		}
		_ = tw.Flush()
	}
	fmt.Fprintln(w)

	// 3. Application Certificates, Keys & System Trust Store
	fmt.Fprintln(w, "CERTIFICATES, KEYS & TRUST STORES")
	if len(rep.Certificates) == 0 {
		fmt.Fprintln(w, "  Application certificates: none baked into image layers")
	} else {
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "PATH\tLAYER\tALGO\tEXPIRES\tFLAGS\tSUBJECT")
		for _, c := range rep.Certificates {
			algoStr := c.PublicKeyAlgo
			if c.KeySizeBits > 0 {
				algoStr = fmt.Sprintf("%s-%d", c.PublicKeyAlgo, c.KeySizeBits)
			}
			var flags []string
			if c.QuantumVulnerable {
				flags = append(flags, "QUANTUM-VULN")
			}
			if c.ExpiresAfter2031 {
				flags = append(flags, ">2031")
			} else if c.ExpiresAfter2030 {
				flags = append(flags, ">2030")
			}
			if c.BelowCNSATransitional {
				flags = append(flags, "<CNSA-FLOOR")
			}
			fmt.Fprintf(tw, "%s\tL%d %s\t%s\t%s\t%s\t%s\n",
				c.Provenance.Path,
				c.Provenance.LayerIndex,
				c.Provenance.LayerTier,
				algoStr,
				c.NotAfter.Format("2006-01-02"),
				strings.Join(flags, ","),
				c.Subject,
			)
		}
		_ = tw.Flush()
	}

	if rep.SystemTrustStoreSummary.Total > 0 {
		algos := make([]string, 0, len(rep.SystemTrustStoreSummary.ByAlgorithm))
		for k, v := range rep.SystemTrustStoreSummary.ByAlgorithm {
			algos = append(algos, fmt.Sprintf("%d %s", v, k))
		}
		sort.Strings(algos)
		srcLabel := formatSourceList(rep.SystemTrustStoreSummary.Sources, 2)
		fmt.Fprintf(w, "  System trust store (%s): %d unique CAs (%s), %d PQC-ready, %d expiring >2030\n",
			srcLabel,
			rep.SystemTrustStoreSummary.Total,
			strings.Join(algos, ", "),
			rep.SystemTrustStoreSummary.PQCReadyCount,
			rep.SystemTrustStoreSummary.ExpiringAfter2030,
		)
	}
	var appKeys []model.KeyAsset
	distroKeyCount := 0
	for _, k := range rep.Keys {
		if k.IsDistroSigningKey {
			distroKeyCount++
		} else {
			appKeys = append(appKeys, k)
		}
	}
	if len(appKeys) > 0 {
		fmt.Fprintf(w, "  Application key files detected: %d (metadata only; key material never printed)\n", len(appKeys))
		for _, k := range appKeys {
			sizeStr := ""
			if k.KeySizeBits > 0 {
				sizeStr = fmt.Sprintf("-%d", k.KeySizeBits)
			}
			fmt.Fprintf(w, "    - %s (%s: %s%s, L%d %s)\n", k.Provenance.Path, k.Kind, k.Algorithm, sizeStr, k.Provenance.LayerIndex, k.Provenance.LayerTier)
		}
	}
	if distroKeyCount > 0 {
		fmt.Fprintf(w, "  Distro package-signing public keys: %d (e.g., /etc/apk/keys, /etc/pki/rpm-gpg)\n", distroKeyCount)
	}
	fmt.Fprintln(w)

	// 4. Static Config & OCI ENV Findings
	if len(rep.Configs) > 0 {
		fmt.Fprintln(w, "CRYPTO CONFIG & OCI ENV DIRECTIVES")
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "SOURCE\tTARGET\tEFFECT\tDIRECTIVE\tDETAIL")
		for _, d := range rep.Configs {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s=%s\t%s\n",
				d.Provenance.Path,
				d.TargetEngine,
				strings.ToUpper(string(d.Effect)),
				d.Key,
				truncate(d.Value, 40),
				d.Detail,
			)
		}
		_ = tw.Flush()
		fmt.Fprintln(w)
	}

	// 5. Actionable Remediations
	if len(rep.Remediations) > 0 {
		fmt.Fprintln(w, "ACTIONABLE REMEDIATIONS")
		for _, r := range rep.Remediations {
			fmt.Fprintf(w, "  - %s\n", r)
		}
		fmt.Fprintln(w)
	}

	// 6. Static Blind Spots
	fmt.Fprintln(w, "STATIC BLIND SPOTS (REQUIRES RUNTIME VERIFICATION)")
	for _, b := range rep.StaticBlindSpots {
		fmt.Fprintf(w, "  - %s\n", b)
	}

	if len(rep.Warnings) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "WARNINGS")
		for _, warn := range rep.Warnings {
			fmt.Fprintf(w, "  ! %s\n", warn)
		}
	}

	return nil
}

func formatVerdict(v model.Verdict) string {
	switch v {
	case model.VerdictPQCCapable:
		return "PQC_CAPABLE (static; verify runtime negotiation)"
	case model.VerdictConfigBlocked:
		return "CONFIG_BLOCKED (PQC-capable engine restricted by static config/ENV)"
	case model.VerdictPartial:
		return "PARTIAL (incomplete PQC coverage across engines, signatures, or app certs)"
	case model.VerdictClassicalOnly:
		return "CLASSICAL_ONLY (no PQC-capable crypto engines detected)"
	case model.VerdictUnknownOpaque:
		return "UNKNOWN_OPAQUE (insufficient inspectable static crypto metadata)"
	default:
		return string(v)
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

func formatSourceList(sources []string, maxShow int) string {
	if len(sources) == 0 {
		return "system"
	}
	if len(sources) <= maxShow {
		return strings.Join(sources, ", ")
	}
	return fmt.Sprintf("%s (+%d more files)", strings.Join(sources[:maxShow], ", "), len(sources)-maxShow)
}
