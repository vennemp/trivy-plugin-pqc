package cert

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	keystore "github.com/pavlo-v-chernykh/keystore-go/v4"
	"github.com/stackArmor/trivy-plugin-pqc/internal/analyzer"
	"github.com/stackArmor/trivy-plugin-pqc/internal/model"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

var (
	deadline2030 = time.Date(2030, 12, 31, 23, 59, 59, 0, time.UTC)
	deadline2031 = time.Date(2031, 12, 31, 23, 59, 59, 0, time.UTC)
)

// Analyzer parses PEM/DER X.509 certificates, PKCS#12 and JKS keystores, and detects key presence
// (without ever retaining raw private key bytes).
type Analyzer struct{}

func New() *Analyzer { return &Analyzer{} }

func (a *Analyzer) Name() string { return "cert" }

func (a *Analyzer) Match(p string, size int64, _ int64) bool {
	if size <= 0 || size > 32<<20 {
		return false
	}
	lower := strings.ToLower(p)
	if strings.Contains(lower, "/testdata/") || strings.HasPrefix(lower, "testdata/") {
		return false
	}
	base := path.Base(lower)
	switch base {
	case "cacerts", "ca-certificates.crt", "ca-bundle.crt", "cert.pem", "fullchain.pem", "privkey.pem":
		return true
	}
	ext := path.Ext(lower)
	switch ext {
	case ".crt", ".pem", ".cer", ".der", ".key", ".pub", ".p12", ".pfx", ".jks":
		return true
	}
	return false
}

func (a *Analyzer) Analyze(_ context.Context, fc *analyzer.FileContext, out *analyzer.Result) error {
	rc, err := fc.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	data, err := io.ReadAll(io.LimitReader(rc, 32<<20))
	if err != nil {
		return err
	}

	lowerPath := strings.ToLower(fc.Path)
	ext := path.Ext(lowerPath)
	base := path.Base(lowerPath)
	isSystem := isSystemTrustStorePath(lowerPath, base)

	switch {
	case ext == ".p12" || ext == ".pfx":
		a.analyzePKCS12(data, isSystem, fc.Provenance, out)
	case ext == ".jks" || base == "cacerts":
		if !a.tryAnalyzeJKS(data, isSystem, fc.Provenance, out) {
			// Modern OpenJDK (JDK 9+) stores cacerts in PKCS#12 format rather than legacy JKS.
			if !a.tryAnalyzePKCS12(data, isSystem, fc.Provenance, out) {
				out.OpaqueAssets = append(out.OpaqueAssets, model.OpaqueAsset{
					ID:         fmt.Sprintf("opaque:keystore:%s", fc.Provenance.Path),
					Kind:       "locked-keystore",
					Reason:     "Java keystore (JKS/PKCS#12) is password-protected (could not unlock with default/empty passwords)",
					Provenance: fc.Provenance,
				})
			}
		}
	case ext == ".pub" && isOpenSSHPublicKey(data):
		a.analyzeSSHPublicKey(data, fc.Provenance, out)
	default:
		if bytes.Contains(data, []byte("-----BEGIN ")) {
			a.analyzePEM(data, isSystem, fc.Provenance, out)
		} else if ext == ".der" || ext == ".cer" || ext == ".crt" {
			if c, err := x509.ParseCertificate(data); err == nil {
				out.Certificates = append(out.Certificates, buildCertAsset(c, isSystem, "der", "", 0, fc.Provenance))
			}
		}
	}
	return nil
}

func isSystemTrustStorePath(lowerPath, base string) bool {
	if base == "cacerts" || base == "ca-certificates.crt" || base == "ca-bundle.crt" {
		return true
	}
	systemPrefixes := []string{
		"/etc/ssl/certs/",
		"/etc/pki/tls/certs/",
		"/etc/pki/ca-trust/",
		"/usr/share/ca-certificates/",
		"/usr/local/share/ca-certificates/",
		"/etc/ca-certificates/",
	}
	for _, pref := range systemPrefixes {
		if strings.HasPrefix(lowerPath, pref) {
			return true
		}
	}
	return false
}

func (a *Analyzer) analyzePEM(data []byte, isSystem bool, prov model.Provenance, out *analyzer.Result) {
	rest := data
	certIdx := 0
	keyIdx := 0
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		t := strings.ToUpper(block.Type)
		switch {
		case t == "CERTIFICATE" || t == "TRUSTED CERTIFICATE":
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			out.Certificates = append(out.Certificates, buildCertAsset(c, isSystem, "pem", "", certIdx, prov))
			certIdx++
		case strings.Contains(t, "PRIVATE KEY"):
			algo, bits, encrypted := inspectPrivateKeyMetadata(t, block)
			out.Keys = append(out.Keys, model.KeyAsset{
				ID:          fmt.Sprintf("key:%s:%d", prov.Path, keyIdx),
				Kind:        "private-key",
				Algorithm:   algo,
				KeySizeBits: bits,
				Encrypted:   encrypted,
				Provenance:  prov,
			})
			keyIdx++
		case strings.Contains(t, "PUBLIC KEY"):
			algo, bits := inspectPublicKeyPEM(block.Bytes)
			out.Keys = append(out.Keys, model.KeyAsset{
				ID:                 fmt.Sprintf("pubkey:%s:%d", prov.Path, keyIdx),
				Kind:               "public-key",
				Algorithm:          algo,
				KeySizeBits:        bits,
				IsDistroSigningKey: isDistroSigningKeyPath(strings.ToLower(prov.Path)),
				Provenance:         prov,
			})
			keyIdx++
		}
	}
}

func (a *Analyzer) analyzePKCS12(data []byte, isSystem bool, prov model.Provenance, out *analyzer.Result) {
	if a.tryAnalyzePKCS12(data, isSystem, prov, out) {
		return
	}
	out.OpaqueAssets = append(out.OpaqueAssets, model.OpaqueAsset{
		ID:         fmt.Sprintf("opaque:p12:%s", prov.Path),
		Kind:       "locked-keystore",
		Reason:     "PKCS#12 keystore is password-protected (could not unlock with default/empty passwords)",
		Provenance: prov,
	})
}

func (a *Analyzer) tryAnalyzePKCS12(data []byte, isSystem bool, prov model.Provenance, out *analyzer.Result) bool {
	passwords := []string{"", "changeit"}
	for _, pw := range passwords {
		if priv, leaf, cas, err := pkcs12.DecodeChain(data, pw); err == nil {
			idx := 0
			if leaf != nil {
				out.Certificates = append(out.Certificates, buildCertAsset(leaf, isSystem, "pkcs12", "leaf", idx, prov))
				idx++
			}
			for _, c := range cas {
				if c != nil {
					out.Certificates = append(out.Certificates, buildCertAsset(c, isSystem, "pkcs12", "ca", idx, prov))
					idx++
				}
			}
			if priv != nil {
				algo, bits := keyMetadataFromAny(priv)
				out.Keys = append(out.Keys, model.KeyAsset{
					ID:          fmt.Sprintf("key:p12:%s", prov.Path),
					Kind:        "private-key",
					Algorithm:   algo,
					KeySizeBits: bits,
					Encrypted:   pw != "",
					Provenance:  prov,
				})
			}
			return true
		}
		if certs, err := pkcs12.DecodeTrustStore(data, pw); err == nil && len(certs) > 0 {
			for idx, c := range certs {
				out.Certificates = append(out.Certificates, buildCertAsset(c, isSystem, "pkcs12", "", idx, prov))
			}
			return true
		}
	}
	return false
}

func (a *Analyzer) tryAnalyzeJKS(data []byte, isSystem bool, prov model.Provenance, out *analyzer.Result) bool {
	passwords := [][]byte{[]byte("changeit"), []byte("")}
	var loaded keystore.KeyStore
	ok := false
	for _, pw := range passwords {
		ks := keystore.New()
		if err := ks.Load(bytes.NewReader(data), pw); err == nil {
			loaded = ks
			ok = true
			break
		}
	}
	if !ok {
		return false
	}

	idx := 0
	for _, alias := range loaded.Aliases() {
		if loaded.IsTrustedCertificateEntry(alias) {
			entry, err := loaded.GetTrustedCertificateEntry(alias)
			if err != nil {
				continue
			}
			if c, err := x509.ParseCertificate(entry.Certificate.Content); err == nil {
				out.Certificates = append(out.Certificates, buildCertAsset(c, isSystem, "jks", alias, idx, prov))
				idx++
			}
		} else if loaded.IsPrivateKeyEntry(alias) {
			chain, err := loaded.GetPrivateKeyEntryCertificateChain(alias)
			if err != nil {
				continue
			}
			for _, rawCert := range chain {
				if c, err := x509.ParseCertificate(rawCert.Content); err == nil {
					out.Certificates = append(out.Certificates, buildCertAsset(c, isSystem, "jks", alias, idx, prov))
					idx++
				}
			}
		}
	}
	return true
}

func isOpenSSHPublicKey(data []byte) bool {
	s := strings.TrimSpace(string(data))
	return strings.HasPrefix(s, "ssh-rsa ") ||
		strings.HasPrefix(s, "ssh-ed25519 ") ||
		strings.HasPrefix(s, "ecdsa-sha2-") ||
		strings.HasPrefix(s, "sk-ssh-") ||
		strings.HasPrefix(s, "sk-ecdsa-")
}

func (a *Analyzer) analyzeSSHPublicKey(data []byte, prov model.Provenance, out *analyzer.Result) {
	fields := strings.Fields(strings.TrimSpace(string(data)))
	if len(fields) == 0 {
		return
	}
	algo := fields[0]
	out.Keys = append(out.Keys, model.KeyAsset{
		ID:         fmt.Sprintf("sshkey:%s", prov.Path),
		Kind:       "ssh-key",
		Algorithm:  algo,
		Provenance: prov,
	})
}

func buildCertAsset(c *x509.Certificate, isSystem bool, storeType, alias string, idx int, prov model.Provenance) model.CertificateAsset {
	algo, bits, curve := publicKeyInfo(c.PublicKey)
	sigAlgo := c.SignatureAlgorithm.String()
	// All classical public-key algorithms (RSA, ECDSA, Ed25519, DSA) are quantum-vulnerable.
	quantumVuln := algo == "RSA" || algo == "ECDSA" || algo == "Ed25519" || algo == "DSA"

	belowCNSA := false
	switch algo {
	case "RSA":
		if bits > 0 && bits < 3072 {
			belowCNSA = true
		}
	case "ECDSA":
		if bits > 0 && bits < 384 {
			belowCNSA = true
		}
	case "DSA":
		belowCNSA = true
	}
	upperSig := strings.ToUpper(sigAlgo)
	if strings.Contains(upperSig, "SHA1") || strings.Contains(upperSig, "MD5") || strings.Contains(upperSig, "MD2") {
		belowCNSA = true
	}

	subject := c.Subject.String()
	issuer := c.Issuer.String()
	sum := sha256.Sum256(c.Raw)
	return model.CertificateAsset{
		ID:                    fmt.Sprintf("cert:%s:%d", prov.Path, idx),
		FingerprintSHA256:     hex.EncodeToString(sum[:]),
		Subject:               subject,
		Issuer:                issuer,
		PublicKeyAlgo:         algo,
		KeySizeBits:           bits,
		Curve:                 curve,
		SignatureAlgo:         sigAlgo,
		NotBefore:             c.NotBefore.UTC(),
		NotAfter:              c.NotAfter.UTC(),
		IsCA:                  c.IsCA,
		IsSystemTrustStore:    isSystem,
		IsSelfSigned:          subject != "" && subject == issuer,
		QuantumVulnerable:     quantumVuln,
		ExpiresAfter2030:      c.NotAfter.After(deadline2030),
		ExpiresAfter2031:      c.NotAfter.After(deadline2031),
		BelowCNSATransitional: belowCNSA,
		StoreType:             storeType,
		Alias:                 alias,
		Provenance:            prov,
	}
}

func publicKeyInfo(pub any) (algo string, bits int, curve string) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen(), ""
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize, k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519", 256, "Ed25519"
	default:
		return fmt.Sprintf("%T", pub), 0, ""
	}
}

func keyMetadataFromAny(priv any) (algo string, bits int) {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PrivateKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PrivateKey:
		return "Ed25519", 256
	default:
		return "unknown", 0
	}
}

func inspectPrivateKeyMetadata(blockType string, block *pem.Block) (algo string, bits int, encrypted bool) {
	if strings.Contains(blockType, "ENCRYPTED") || block.Headers["Proc-Type"] == "4,ENCRYPTED" {
		return inferAlgoFromPEMType(blockType), 0, true
	}
	if strings.Contains(blockType, "OPENSSH") {
		return "OpenSSH", 0, false
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return "RSA", k.N.BitLen(), false
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return "ECDSA", k.Curve.Params().BitSize, false
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		a, b := keyMetadataFromAny(k)
		return a, b, false
	}
	return inferAlgoFromPEMType(blockType), 0, false
}

func inspectPublicKeyPEM(der []byte) (string, int) {
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		a, b, _ := publicKeyInfo(pub)
		return a, b
	}
	if pub, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return "RSA", pub.N.BitLen()
	}
	return "unknown", 0
}

func inferAlgoFromPEMType(blockType string) string {
	switch {
	case strings.Contains(blockType, "RSA"):
		return "RSA"
	case strings.Contains(blockType, "EC"):
		return "ECDSA"
	case strings.Contains(blockType, "DSA"):
		return "DSA"
	default:
		return "PKCS8"
	}
}

func isDistroSigningKeyPath(lowerPath string) bool {
	prefixes := []string{
		"/etc/apk/keys/",
		"/usr/share/apk/keys/",
		"/etc/apt/trusted.gpg",
		"/usr/share/keyrings/",
		"/etc/pki/rpm-gpg/",
	}
	for _, pref := range prefixes {
		if strings.HasPrefix(lowerPath, pref) {
			return true
		}
	}
	return false
}
