package policy

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/vennemp/trivy-plugin-pqc/internal/analyzer"
	"github.com/vennemp/trivy-plugin-pqc/internal/model"
)

type EvaluateOptions struct {
	ScannerVersion     string
	Policies           []string // e.g., ["eo14412", "cnsa20"]
	IncludeSystemCerts bool
	Now                time.Time
}

// Evaluate reconciles raw analyzer findings, runs cross-layer config/ENV correlation,
// scores EO 14412 & CNSA 2.0 readiness, and returns a complete ScanReport.
func Evaluate(imageMeta model.ImageMetadata, raw analyzer.Result, opts EvaluateOptions) *model.ScanReport {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	policies := opts.Policies
	if len(policies) == 0 {
		policies = []string{"eo14412", "cnsa20"}
	}

	engines := reconcileEngines(raw.Engines, raw.Configs)
	applyConfigCorrelation(engines, raw.Configs)

	appCerts, sysCerts, sysSummary := splitCertificates(raw.Certificates)

	var policyEvals []model.PolicyEvaluation
	for _, p := range policies {
		switch strings.ToLower(strings.TrimSpace(p)) {
		case "eo14412":
			policyEvals = append(policyEvals, evaluateEO14412KeyEst(engines, raw.Configs))
			policyEvals = append(policyEvals, evaluateEO14412Signatures(engines, appCerts, raw.Configs))
		case "cnsa20":
			policyEvals = append(policyEvals, evaluateCNSA20(engines, appCerts, raw.Configs))
		}
	}

	overall := computeOverallVerdict(engines, appCerts, raw.Configs)
	remediations := buildRemediations(engines, appCerts, raw.Configs, raw.OpaqueAssets)
	blindSpots := buildStaticBlindSpots(raw.OpaqueAssets)

	report := &model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Scanner: model.ScannerMetadata{
			Name:      "trivy-plugin-pqc",
			Version:   opts.ScannerVersion,
			ScannedAt: now.UTC(),
		},
		Image:                   imageMeta,
		OverallVerdict:          overall,
		Policies:                policyEvals,
		Engines:                 engines,
		Certificates:            appCerts,
		SystemTrustStoreSummary: sysSummary,
		Keys:                    raw.Keys,
		Configs:                 raw.Configs,
		OpaqueAssets:            raw.OpaqueAssets,
		Remediations:            remediations,
		StaticBlindSpots:        blindSpots,
		Warnings:                raw.Warnings,
	}
	if opts.IncludeSystemCerts {
		report.SystemCertificates = sysCerts
	}
	return report
}

func reconcileEngines(raw []model.CryptoEngine, configs []model.ConfigDirective) []model.CryptoEngine {
	// 1. Deduplicate OS packages sharing canonical (Name, NormalizedVersion) — e.g. libcrypto3 + libssl3.
	osByKey := make(map[string]int)
	var out []model.CryptoEngine

	for _, e := range raw {
		if e.SourceKind == model.SourceOSPackage {
			key := e.Name + "@" + e.NormalizedVersion
			if idx, exists := osByKey[key]; exists {
				out[idx].Notes = appendUnique(out[idx].Notes, e.Notes...)
				continue
			}
			osByKey[key] = len(out)
			out = append(out, e)
		}
	}

	// 2. Add non-OS engines; merge unpackaged .so matching an OS package at the same (Name, NormalizedVersion),
	//    while ALWAYS keeping vendored copies and version-mismatched unpackaged libraries separate.
	seenNonOS := make(map[string]bool)
	for _, e := range raw {
		if e.SourceKind == model.SourceOSPackage {
			continue
		}
		if e.SourceKind == model.SourceUnpackaged && strings.Contains(strings.ToLower(e.BinaryPath), ".so") {
			key := e.Name + "@" + e.NormalizedVersion
			if idx, exists := osByKey[key]; exists {
				if out[idx].BinaryPath == "" {
					out[idx].BinaryPath = e.BinaryPath
				}
				out[idx].Notes = appendUnique(out[idx].Notes, fmt.Sprintf("Matched shared library %s", e.BinaryPath))
				continue
			}
		}
		// If OpenJDK <JAVA_HOME>/release matches an OS-packaged OpenJDK at the same base release (e.g. RPM 17.0.21.1.2 vs release 17.0.21.1+2),
		// keep the richer JEP 322 release entry and drop the duplicate OS-package row.
		if e.Name == "openjdk" && e.SourceKind == model.SourceUnpackaged {
			baseRel := strings.Split(e.NormalizedVersion, "+")[0]
			for i := range out {
				if out[i].Name == "openjdk" && out[i].SourceKind == model.SourceOSPackage && strings.HasPrefix(out[i].NormalizedVersion, baseRel) {
					out[i].NormalizedVersion = e.NormalizedVersion
					out[i].RawVersion = e.RawVersion
					out[i].PURL = e.PURL
					out[i].BinaryPath = e.BinaryPath
					out[i].Capabilities = e.Capabilities
					out[i].Notes = appendUnique(out[i].Notes, e.Notes...)
					seenNonOS["merged-jdk-"+e.Provenance.Path] = true
					break
				}
			}
			if seenNonOS["merged-jdk-"+e.Provenance.Path] {
				continue
			}
		}
		// If unpackaged Node.js (header or ELF binary) matches an OS-packaged or already-seen unpackaged
		// Node.js at the same NormalizedVersion, merge notes and prefer the executable BinaryPath.
		if e.Name == "nodejs" && e.SourceKind == model.SourceUnpackaged {
			mergedNode := false
			for i := range out {
				if out[i].Name == "nodejs" && out[i].NormalizedVersion == e.NormalizedVersion {
					if out[i].BinaryPath == "" && e.BinaryPath != "" {
						out[i].BinaryPath = e.BinaryPath
					}
					if out[i].PURL == "" {
						out[i].PURL = e.PURL
					}
					out[i].Notes = appendUnique(out[i].Notes, e.Notes...)
					mergedNode = true
					break
				}
			}
			if mergedNode {
				continue
			}
		}
		dedupeKey := fmt.Sprintf("%s|%s|%s|%s", e.Name, e.NormalizedVersion, e.SourceKind, e.Provenance.Path)
		if seenNonOS[dedupeKey] {
			continue
		}
		seenNonOS[dedupeKey] = true
		out = append(out, e)
	}

	// 3. Correlate oqsprovider with OpenSSL 3.x if activated in openssl.cnf.
	oqsActiveInConf := false
	for _, c := range configs {
		if c.SourceType == "openssl.cnf" && c.Effect == model.EffectEnablesPQC &&
			(strings.Contains(strings.ToLower(c.Key), "oqsprovider") || strings.Contains(strings.ToLower(c.Value), "oqsprovider")) {
			oqsActiveInConf = true
			break
		}
	}
	var oqsCaps *model.Capabilities
	for i := range out {
		if out[i].Name == "oqsprovider" {
			capsCopy := out[i].Capabilities
			oqsCaps = &capsCopy
			if !oqsActiveInConf {
				out[i].Notes = appendUnique(out[i].Notes, "oqsprovider found on disk, but not visibly activated in openssl.cnf")
			}
		}
	}
	if oqsCaps != nil && oqsActiveInConf {
		for i := range out {
			if out[i].Name == "openssl" && strings.HasPrefix(out[i].NormalizedVersion, "3.") {
				out[i].Capabilities.KeyEstablishment = out[i].Capabilities.KeyEstablishment || oqsCaps.KeyEstablishment
				out[i].Capabilities.DigitalSignature = out[i].Capabilities.DigitalSignature || oqsCaps.DigitalSignature
				out[i].Capabilities.CNSA20Params = out[i].Capabilities.CNSA20Params || oqsCaps.CNSA20Params
				out[i].Capabilities.Algorithms = appendUnique(out[i].Capabilities.Algorithms, oqsCaps.Algorithms...)
				out[i].Notes = appendUnique(out[i].Notes, "Elevated by active oqsprovider in openssl.cnf")
			}
		}
	}

	// 4. Correlate python-cryptography with vendored cryptography.libs/libcrypto*.so (if present).
	var vendoredPySSL *model.CryptoEngine
	for i := range out {
		if out[i].Name == "openssl" && out[i].SourceKind == model.SourceVendored && strings.Contains(strings.ToLower(out[i].BinaryPath), "cryptography") {
			vendoredPySSL = &out[i]
			break
		}
	}
	if vendoredPySSL != nil {
		for i := range out {
			if out[i].Name == "python-cryptography" {
				out[i].Notes = appendUnique(out[i].Notes, fmt.Sprintf("Uses vendored OpenSSL %s at %s", vendoredPySSL.NormalizedVersion, vendoredPySSL.BinaryPath))
				if !vendoredPySSL.Capabilities.KeyEstablishment {
					out[i].Capabilities.KeyEstablishment = false
					out[i].Capabilities.DigitalSignature = false
					out[i].Capabilities.CNSA20Params = false
				}
			}
		}
	}

	// 5. Correlate Go binary stdlib with cloudflare-circl linked into the same binary.
	circlByBinary := make(map[string]model.Capabilities)
	for _, e := range out {
		if e.Name == "cloudflare-circl" && e.BinaryPath != "" && e.Capabilities.DigitalSignature {
			circlByBinary[e.BinaryPath] = e.Capabilities
		}
	}
	for i := range out {
		if out[i].Name == "go-stdlib" {
			if circlCaps, ok := circlByBinary[out[i].BinaryPath]; ok {
				out[i].Capabilities.DigitalSignature = true
				out[i].Capabilities.CNSA20Params = out[i].Capabilities.CNSA20Params || circlCaps.CNSA20Params
				out[i].Capabilities.Algorithms = appendUnique(out[i].Capabilities.Algorithms, circlCaps.Algorithms...)
				out[i].Notes = appendUnique(out[i].Notes, "Digital signature PQC provided via linked github.com/cloudflare/circl")
			}
		}
	}

	// Stable deterministic ordering: layer index, then name, then path.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Provenance.LayerIndex != out[j].Provenance.LayerIndex {
			return out[i].Provenance.LayerIndex < out[j].Provenance.LayerIndex
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Provenance.Path < out[j].Provenance.Path
	})

	return out
}

func applyConfigCorrelation(engines []model.CryptoEngine, configs []model.ConfigDirective) {
	for i := range engines {
		e := &engines[i]
		// Base verdict from capabilities alone.
		switch {
		case e.Capabilities.KeyEstablishment && e.Capabilities.DigitalSignature:
			e.EffectiveVerdict = model.VerdictPQCCapable
		case e.Capabilities.KeyEstablishment || e.Capabilities.DigitalSignature:
			e.EffectiveVerdict = model.VerdictPartial
		default:
			e.EffectiveVerdict = model.VerdictClassicalOnly
		}

		// Apply blocking directives from static configs and OCI ENV.
		for _, d := range configs {
			if d.Effect != model.EffectBlocksPQC {
				continue
			}
			if !directiveTargetsEngine(d, e.Name) {
				continue
			}
			reason := fmt.Sprintf("%s (%s=%s): %s", d.Provenance.Path, d.Key, d.Value, d.Detail)
			e.BlockedBy = appendUnique(e.BlockedBy, reason)
			if e.EffectiveVerdict == model.VerdictPQCCapable || e.EffectiveVerdict == model.VerdictPartial {
				e.EffectiveVerdict = model.VerdictConfigBlocked
			}
		}
	}
}

func directiveTargetsEngine(d model.ConfigDirective, engineName string) bool {
	if d.TargetEngine == "all" || d.TargetEngine == engineName {
		return true
	}
	if d.SourceType == "nginx.conf" && (engineName == "openssl" || engineName == "aws-lc" || engineName == "boringssl") {
		return true
	}
	if d.SourceType == "openssl.cnf" && engineName == "nodejs" {
		return true
	}
	return false
}

func splitCertificates(raw []model.CertificateAsset) (appCerts []model.CertificateAsset, sysCerts []model.CertificateAsset, summary model.SystemTrustStoreSummary) {
	summary.ByAlgorithm = make(map[string]int)
	sourceSet := make(map[string]bool)
	seenSysFP := make(map[string]bool)

	for _, c := range raw {
		if c.IsSystemTrustStore {
			if c.Provenance.Path != "" && !sourceSet[c.Provenance.Path] {
				sourceSet[c.Provenance.Path] = true
				summary.Sources = append(summary.Sources, c.Provenance.Path)
			}
			// Deduplicate identical root CAs that appear both in ca-certificates.crt and individual /usr/share/ca-certificates/*.crt files.
			if c.FingerprintSHA256 != "" {
				if seenSysFP[c.FingerprintSHA256] {
					continue
				}
				seenSysFP[c.FingerprintSHA256] = true
			}
			sysCerts = append(sysCerts, c)
			summary.Total++
			summary.ByAlgorithm[c.PublicKeyAlgo]++
			if c.ExpiresAfter2030 {
				summary.ExpiringAfter2030++
			}
			if c.ExpiresAfter2031 {
				summary.ExpiringAfter2031++
			}
			if !c.QuantumVulnerable {
				summary.PQCReadyCount++
			}
		} else {
			appCerts = append(appCerts, c)
		}
	}
	sort.Strings(summary.Sources)
	return appCerts, sysCerts, summary
}

func primaryEngines(engines []model.CryptoEngine) []model.CryptoEngine {
	var out []model.CryptoEngine
	hasOpenSSL := false
	for _, e := range engines {
		if e.Name == "openssl" {
			hasOpenSSL = true
		}
	}
	for _, e := range engines {
		// oqsprovider is a plugin for OpenSSL rather than a standalone protocol engine when OpenSSL is present.
		if e.Name == "oqsprovider" && hasOpenSSL {
			continue
		}
		out = append(out, e)
	}
	return out
}

func evaluateEO14412KeyEst(engines []model.CryptoEngine, _ []model.ConfigDirective) model.PolicyEvaluation {
	eval := model.PolicyEvaluation{
		Profile:       "eo14412",
		Name:          "EO 14412 — Key Establishment (FIPS 203 / ML-KEM)",
		ReferenceDate: "2030-12-31",
		Category:      "key-establishment",
		AdvisoryNote:  "EO 14412 mandates PQC key establishment by Dec 31, 2030 (and FAR contractor compliance by Dec 31, 2030); Dec 2, 2026 ONCD/NSA/CISA joint statement & NSA PP-26-4956 urge immediate acceleration.",
	}
	prim := primaryEngines(engines)
	if len(prim) == 0 {
		eval.Status = model.PolicyUnknown
		eval.Findings = append(eval.Findings, "No inspectable cryptographic engines or runtimes detected")
		return eval
	}

	readyCount := 0
	blockedCount := 0
	for _, e := range prim {
		if e.EffectiveVerdict == model.VerdictConfigBlocked {
			blockedCount++
			eval.Findings = append(eval.Findings, fmt.Sprintf("%s %s (%s) is PQC-capable but blocked by config/ENV: %s",
				e.DisplayName, e.NormalizedVersion, e.SourceKind, strings.Join(e.BlockedBy, "; ")))
			continue
		}
		if e.Capabilities.KeyEstablishment {
			readyCount++
		} else {
			eval.Findings = append(eval.Findings, fmt.Sprintf("%s %s (%s, L%d %s) lacks FIPS 203 ML-KEM support",
				e.DisplayName, e.NormalizedVersion, e.SourceKind, e.Provenance.LayerIndex, e.Provenance.LayerTier))
		}
	}

	switch {
	case blockedCount > 0:
		eval.Status = model.PolicyFail
	case readyCount == len(prim):
		eval.Status = model.PolicyPass
		eval.Findings = append(eval.Findings, fmt.Sprintf("All %d detected engine(s) support FIPS 203 ML-KEM key establishment (runtime verification still required)", readyCount))
	case readyCount > 0:
		eval.Status = model.PolicyPartial
	default:
		eval.Status = model.PolicyFail
	}
	return eval
}

func evaluateEO14412Signatures(engines []model.CryptoEngine, appCerts []model.CertificateAsset, _ []model.ConfigDirective) model.PolicyEvaluation {
	eval := model.PolicyEvaluation{
		Profile:       "eo14412",
		Name:          "EO 14412 — Digital Signatures (FIPS 204/205)",
		ReferenceDate: "2031-12-31",
		Category:      "digital-signatures",
		AdvisoryNote:  "EO 14412 mandates PQC digital signatures for federal HVAs and high-impact systems by Dec 31, 2031.",
	}
	prim := primaryEngines(engines)
	if len(prim) == 0 && len(appCerts) == 0 {
		eval.Status = model.PolicyUnknown
		eval.Findings = append(eval.Findings, "No inspectable engines or application certificates detected")
		return eval
	}

	readyCount := 0
	blockedCount := 0
	for _, e := range prim {
		if e.EffectiveVerdict == model.VerdictConfigBlocked {
			blockedCount++
			eval.Findings = append(eval.Findings, fmt.Sprintf("%s %s blocked by static config/ENV", e.DisplayName, e.NormalizedVersion))
			continue
		}
		if e.Capabilities.DigitalSignature {
			readyCount++
		} else {
			eval.Findings = append(eval.Findings, fmt.Sprintf("%s %s (%s) lacks FIPS 204/205 ML-DSA/SLH-DSA support", e.DisplayName, e.NormalizedVersion, e.SourceKind))
		}
	}

	longLivedClassicalCerts := 0
	for _, c := range appCerts {
		if c.QuantumVulnerable && c.ExpiresAfter2031 {
			longLivedClassicalCerts++
			eval.Findings = append(eval.Findings, fmt.Sprintf("Application cert %s (%s-%d) expires %s (past 2031-12-31 deadline)",
				c.Provenance.Path, c.PublicKeyAlgo, c.KeySizeBits, c.NotAfter.Format("2006-01-02")))
		}
	}

	switch {
	case blockedCount > 0:
		eval.Status = model.PolicyFail
	case len(prim) > 0 && readyCount == len(prim) && longLivedClassicalCerts == 0:
		eval.Status = model.PolicyPass
		eval.Findings = append(eval.Findings, fmt.Sprintf("All %d detected engine(s) support PQC digital signatures with no classical app certs expiring after 2031", readyCount))
	case readyCount > 0:
		eval.Status = model.PolicyPartial
	default:
		eval.Status = model.PolicyFail
	}
	return eval
}

func evaluateCNSA20(engines []model.CryptoEngine, appCerts []model.CertificateAsset, configs []model.ConfigDirective) model.PolicyEvaluation {
	eval := model.PolicyEvaluation{
		Profile:       "cnsa20",
		Name:          "NSA CNSA 2.0 (ML-KEM-1024 / ML-DSA-87 / TLS 1.3)",
		ReferenceDate: "2027-01-01 / 2030-12-31",
		Category:      "overall",
		AdvisoryNote:  "CNSA 2.0 requires PQC support for new NSS acquisitions starting Jan 1, 2027 and legacy phase-out by Dec 31, 2030 (NSA PP-26-4956, Dec 2, 2026).",
	}
	prim := primaryEngines(engines)
	if len(prim) == 0 && len(appCerts) == 0 && len(configs) == 0 {
		eval.Status = model.PolicyUnknown
		eval.Findings = append(eval.Findings, "No inspectable engines, certificates, or crypto configs detected")
		return eval
	}

	cnsaReady := 0
	blocked := 0
	for _, e := range prim {
		if e.EffectiveVerdict == model.VerdictConfigBlocked {
			blocked++
			eval.Findings = append(eval.Findings, fmt.Sprintf("%s %s blocked by static config/ENV", e.DisplayName, e.NormalizedVersion))
			continue
		}
		if e.Capabilities.CNSA20Params {
			cnsaReady++
		} else {
			eval.Findings = append(eval.Findings, fmt.Sprintf("%s %s (%s) does not meet full CNSA 2.0 parameter set (ML-KEM-1024 + ML-DSA-87)", e.DisplayName, e.NormalizedVersion, e.SourceKind))
		}
	}

	certOrConfigIssues := 0
	for _, c := range appCerts {
		if c.BelowCNSATransitional {
			certOrConfigIssues++
			eval.Findings = append(eval.Findings, fmt.Sprintf("App cert %s (%s-%d, sig %s) is below CNSA 2.0 transitional floor (RSA>=3072 / P-384 / SHA-384)",
				c.Provenance.Path, c.PublicKeyAlgo, c.KeySizeBits, c.SignatureAlgo))
		} else if c.QuantumVulnerable && c.ExpiresAfter2030 {
			certOrConfigIssues++
			eval.Findings = append(eval.Findings, fmt.Sprintf("Classical app cert %s expires %s (past 2030-12-31 CNSA 2.0 legacy phase-out)",
				c.Provenance.Path, c.NotAfter.Format("2006-01-02")))
		}
	}
	for _, d := range configs {
		if d.Effect == model.EffectWeakClassical {
			certOrConfigIssues++
			eval.Findings = append(eval.Findings, fmt.Sprintf("Weak classical config in %s (%s=%s): %s", d.Provenance.Path, d.Key, d.Value, d.Detail))
		}
	}

	switch {
	case blocked > 0:
		eval.Status = model.PolicyFail
	case len(prim) > 0 && cnsaReady == len(prim) && certOrConfigIssues == 0:
		eval.Status = model.PolicyPass
		eval.Findings = append(eval.Findings, "All detected engines support CNSA 2.0 PQC parameter sets with no static config or app cert violations")
	case cnsaReady > 0:
		eval.Status = model.PolicyPartial
	default:
		eval.Status = model.PolicyFail
	}
	return eval
}

func computeOverallVerdict(engines []model.CryptoEngine, appCerts []model.CertificateAsset, configs []model.ConfigDirective) model.Verdict {
	prim := primaryEngines(engines)
	if len(prim) == 0 && len(appCerts) == 0 && len(configs) == 0 {
		return model.VerdictUnknownOpaque
	}
	if len(prim) == 0 {
		// Only certs or configs found (no inspectable crypto engines).
		for _, d := range configs {
			if d.Effect == model.EffectBlocksPQC {
				return model.VerdictConfigBlocked
			}
		}
		for _, c := range appCerts {
			if c.QuantumVulnerable {
				return model.VerdictClassicalOnly
			}
		}
		return model.VerdictUnknownOpaque
	}

	anyBlocked := false
	anyKeyEst := false
	allFullPQC := true

	for _, e := range prim {
		if e.EffectiveVerdict == model.VerdictConfigBlocked {
			anyBlocked = true
		}
		if e.Capabilities.KeyEstablishment {
			anyKeyEst = true
		}
		if !(e.Capabilities.KeyEstablishment && e.Capabilities.DigitalSignature) {
			allFullPQC = false
		}
	}

	if anyBlocked {
		return model.VerdictConfigBlocked
	}
	if !anyKeyEst {
		return model.VerdictClassicalOnly
	}
	if allFullPQC {
		for _, c := range appCerts {
			if c.QuantumVulnerable && (c.ExpiresAfter2030 || c.ExpiresAfter2031) {
				return model.VerdictPartial
			}
		}
		return model.VerdictPQCCapable
	}
	return model.VerdictPartial
}

func buildRemediations(engines []model.CryptoEngine, appCerts []model.CertificateAsset, configs []model.ConfigDirective, opaques []model.OpaqueAsset) []string {
	var rems []string
	for _, e := range engines {
		if e.EffectiveVerdict == model.VerdictPQCCapable {
			continue
		}
		loc := fmt.Sprintf("L%d %s / %s", e.Provenance.LayerIndex, e.Provenance.LayerTier, e.SourceKind)
		if e.EffectiveVerdict == model.VerdictConfigBlocked {
			rems = appendUnique(rems, fmt.Sprintf("[%s] Unblock %s %s by removing PQC-restricting config/ENV directives (%s)",
				loc, e.DisplayName, e.NormalizedVersion, strings.Join(e.BlockedBy, "; ")))
		} else if e.UpgradeHint != "" {
			rems = appendUnique(rems, fmt.Sprintf("[%s] %s %s: %s", loc, e.DisplayName, e.NormalizedVersion, e.UpgradeHint))
		}
	}
	for _, c := range appCerts {
		if c.QuantumVulnerable && (c.ExpiresAfter2030 || c.BelowCNSATransitional) {
			rems = appendUnique(rems, fmt.Sprintf("[L%d %s] Rotate application certificate %s (%s-%d, expires %s) and avoid baking long-lived classical certs into container layers",
				c.Provenance.LayerIndex, c.Provenance.LayerTier, c.Provenance.Path, c.PublicKeyAlgo, c.KeySizeBits, c.NotAfter.Format("2006-01-02")))
		}
	}
	for _, d := range configs {
		if d.Effect == model.EffectWeakClassical {
			rems = appendUnique(rems, fmt.Sprintf("Harden %s (%s=%s): %s", d.Provenance.Path, d.Key, d.Value, d.Detail))
		}
	}
	for _, o := range opaques {
		if o.Kind == "locked-keystore" {
			rems = appendUnique(rems, fmt.Sprintf("Inspect password-protected keystore %s out-of-band to verify certificate algorithms and expiration dates", o.Provenance.Path))
		}
	}
	return rems
}

func buildStaticBlindSpots(opaques []model.OpaqueAsset) []string {
	spots := []string{
		"Runtime-mounted secrets, certificates, and configs (Kubernetes Secrets, ConfigMaps, CSI drivers, Vault/cert-manager) are not present inside the static image.",
		"Active wire negotiation (e.g., whether TLS 1.3 hybrid X25519MLKEM768 is actually negotiated in production) requires live TLS handshake or runtime probing.",
		"External TLS/crypto offloading (Cloud Load Balancers, Ingress/API Gateways, Istio/Envoy sidecars, Cloud KMS/HSMs) operates outside this container image.",
	}
	for _, o := range opaques {
		spots = append(spots, fmt.Sprintf("Opaque static artifact (%s) at %s: %s", o.Kind, o.Provenance.Path, o.Reason))
	}
	return spots
}

func appendUnique(dst []string, items ...string) []string {
	existing := make(map[string]bool, len(dst))
	for _, s := range dst {
		existing[s] = true
	}
	for _, item := range items {
		if item == "" || existing[item] {
			continue
		}
		existing[item] = true
		dst = append(dst, item)
	}
	return dst
}
