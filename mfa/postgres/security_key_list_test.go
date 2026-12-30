package mfapostgres

import (
	"strings"
	"testing"
)

// The security-key list extension needs its inventory and owner, applies
// once, keeps the shared statement's anchors and never selects a credential
// ID or public key.
func TestSecurityKeyListReaderExtendsOneStatement(t *testing.T) {
	for name, keys := range map[string]*SecurityKeyEnrollmentService{"no owner": nil, "zero owner": {}} {
		if reader, err := NewSecurityKeyListReader(&TOTPListReader{query: factorListSQL}, keys); err == nil || reader != nil {
			t.Fatal("an incomplete security-key list was composed:", name)
		}
	}
	if reader, err := NewSecurityKeyListReader(nil, &SecurityKeyEnrollmentService{}); err == nil || reader != nil {
		t.Fatal("a security-key list was composed without its inventory")
	}
	if reader, err := NewOTPSecurityKeyListReader(nil, &SecurityKeyEnrollmentService{}); err == nil || reader != nil {
		t.Fatal("a security-key list was composed without its OTP inventory")
	}
	for _, query := range []string{factorListSQL, otpFactorListSQL} {
		q, err := securityKeyListQuery(query)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(q, "base_factor_json AS (") != 1 || strings.Count(q, "), factor_json AS (") != 1 || strings.Count(q, "\nSELECT s.version::text") != 1 || !strings.Contains(q, "FROM scope s CROSS JOIN factor_json j CROSS JOIN recovery r") {
			t.Fatal("the extension broke the shared statement's anchors")
		}
		if strings.Contains(q, "credential_id") || strings.Contains(q, "public_key") || strings.Contains(q, "PublicKey") {
			t.Fatal("the list reads credential material")
		}
		if again, err := securityKeyListQuery(q); err == nil || again != "" {
			t.Fatal("the security-key rows were added twice")
		}
	}
	if q, err := securityKeyListQuery("SELECT 1"); err == nil || q != "" {
		t.Fatal("a statement without the shared anchors was extended")
	}
}
