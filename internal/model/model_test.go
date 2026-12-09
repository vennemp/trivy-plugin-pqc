package model

import "testing"

func TestParseVerdictAndSeverity(t *testing.T) {
	v, err := ParseVerdict("classical-only")
	if err != nil || v != VerdictClassicalOnly {
		t.Fatalf("expected CLASSICAL_ONLY, got %q err=%v", v, err)
	}
	v2, err := ParseVerdict("CONFIG_BLOCKED")
	if err != nil || v2 != VerdictConfigBlocked {
		t.Fatalf("expected CONFIG_BLOCKED, got %q err=%v", v2, err)
	}
	if _, err := ParseVerdict("bogus"); err == nil {
		t.Fatal("expected error for invalid verdict")
	}

	if !VerdictClassicalOnly.MeetsOrExceeds(VerdictConfigBlocked) {
		t.Fatal("CLASSICAL_ONLY should be more severe than CONFIG_BLOCKED")
	}
	if !VerdictConfigBlocked.MeetsOrExceeds(VerdictPartial) {
		t.Fatal("CONFIG_BLOCKED should be more severe than PARTIAL")
	}
	if VerdictPQCCapable.MeetsOrExceeds(VerdictPartial) {
		t.Fatal("PQC_CAPABLE should not meet PARTIAL threshold")
	}
}
