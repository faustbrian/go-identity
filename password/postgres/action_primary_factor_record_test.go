package passwordpostgres

import (
	"bytes"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
)

// A factor owner profile's record of any native factor kind (TOTP, OTP or a
// security key) is accepted as multi-factor; another method is read as a
// password-owned record and must then be one.
func TestActionPrimaryRecordAcceptsEachFactorKind(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	record := func(method string) auth.SignedReauthenticationRecord {
		return auth.SignedReauthenticationRecord{Issuer: "reference", Environment: "test", KeyID: "k", ProofVersion: 1, CredentialID: "AQEBAQEBAQEBAQEBAQEBAQ", CredentialVersion: 2, Signature: bytes.Repeat([]byte{1}, 64),
			Proof: auth.ReauthenticationProof{Proof: auth.Proof{ID: "AgICAgICAgICAgICAgICAg", Tenant: "tenant-a", Subject: "user-a", Method: method, Assurance: auth.AssuranceMultiFactor, Purpose: "identity.organization.archive", Audience: "reference", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, SessionID: "session-a", SessionVersion: 1, Action: "identity.organization.archive"}}
	}
	for _, method := range []string{"totp", "otp", "security-key"} {
		if err := validActionPrimaryRecord(record(method)); err != nil {
			t.Fatal("factor-owned record refused", method, err)
		}
		single := record(method)
		single.Proof.Proof.Assurance = auth.AssuranceSingleFactor
		if validActionPrimaryRecord(single) == nil {
			t.Fatal("a single-factor record passed as factor-owned", method)
		}
	}
	if validActionPrimaryRecord(record("passkey")) == nil {
		t.Fatal("an unselected method passed as a factor-owned record")
	}
}
