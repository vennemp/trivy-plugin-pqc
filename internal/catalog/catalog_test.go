package catalog

import "testing"

func TestNormalizeJDKVersion(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"17.0.13+11-LTS", "17.0.13+11"},
		{"24.0.1+9", "24.0.1+9"},
		{"1.8.0_432-b06", "8.0.432+6"},
		{"17.0.21.1+2", "17.0.21.1+2"},
		{"24", "24"},
	}
	for _, tc := range cases {
		got, _, err := NormalizeJDKVersion(tc.in)
		if err != nil {
			t.Fatalf("NormalizeJDKVersion(%q) unexpected err: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizeJDKVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCatalogEvaluateCapabilities(t *testing.T) {
	cat, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault: %v", err)
	}

	// OpenSSL 3.0.13 -> classical only
	_, norm, caps, ok := cat.Evaluate("libssl3", "3.0.13-0ubuntu3.4")
	if !ok || norm != "3.0.13" || caps.KeyEstablishment || caps.DigitalSignature {
		t.Fatalf("OpenSSL 3.0.13 unexpected result: ok=%v norm=%q caps=%+v", ok, norm, caps)
	}

	// OpenSSL 3.5.0 -> full PQC + CNSA 2.0
	_, norm, caps, ok = cat.Evaluate("openssl", "3.5.0-r0")
	if !ok || norm != "3.5.0" || !caps.KeyEstablishment || !caps.DigitalSignature || !caps.CNSA20Params {
		t.Fatalf("OpenSSL 3.5.0 unexpected result: ok=%v norm=%q caps=%+v", ok, norm, caps)
	}

	// OpenJDK 17 vs 24
	_, norm, caps, ok = cat.Evaluate("openjdk", "17.0.13+11-LTS")
	if !ok || norm != "17.0.13+11" || caps.KeyEstablishment || caps.DigitalSignature {
		t.Fatalf("OpenJDK 17 unexpected result: ok=%v norm=%q caps=%+v", ok, norm, caps)
	}
	_, norm, caps, ok = cat.Evaluate("openjdk", "24.0.1+9")
	if !ok || norm != "24.0.1+9" || !caps.KeyEstablishment || !caps.DigitalSignature || !caps.CNSA20Params {
		t.Fatalf("OpenJDK 24 unexpected result: ok=%v norm=%q caps=%+v", ok, norm, caps)
	}

	// Go 1.25 -> ML-KEM yes, stdlib ML-DSA no
	_, norm, caps, ok = cat.Evaluate("go-stdlib", "go1.25.1")
	if !ok || norm != "1.25.1" || !caps.KeyEstablishment || caps.DigitalSignature {
		t.Fatalf("Go 1.25 unexpected result: ok=%v norm=%q caps=%+v", ok, norm, caps)
	}

	// OpenSSH 9.9p1 with Debian epoch
	_, norm, caps, ok = cat.Evaluate("openssh-server", "1:9.9p1-3")
	if !ok || norm != "9.9.0" || !caps.KeyEstablishment {
		t.Fatalf("OpenSSH 9.9p1 unexpected result: ok=%v norm=%q caps=%+v", ok, norm, caps)
	}
}
