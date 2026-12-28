package mfapostgres

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
)

func otpFactorVerificationFixture(t testing.TB) factorVerificationRecord {
	t.Helper()
	r := factorVerificationFixture(t)
	r.Schema = 2
	r.Original.Proof.Proof.Method = "otp"
	r.Original.Proof.Proof.Purpose = "identity.mfa.factor-update"
	r.Original.Proof.Action = string(r.Original.Proof.Proof.Purpose)
	frame, err := r.Original.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	r.Original.Signature = ed25519.Sign(key, frame)
	clear(key)
	clear(frame)
	return r
}

func TestOTPFactorVerificationKeepsOriginalSignedActionAndDistinctProfile(t *testing.T) {
	r := otpFactorVerificationFixture(t)
	wire, err := encodeOTPFactorVerificationRecord(r)
	if err != nil {
		t.Fatal("native OTP action evidence cannot be retained", err)
	}
	got, err := decodeOTPFactorVerificationRecord(r.Original.Proof.Proof.ID, "tenant-a", "user-a", wire)
	if err != nil || got.Original.Proof != r.Original.Proof || got.FactorAuthorityVersion != r.FactorAuthorityVersion || got.Original.CredentialID != r.Original.CredentialID || got.Original.CredentialVersion != r.Original.CredentialVersion || !bytes.Equal(got.Original.Signature, r.Original.Signature) {
		t.Fatal("OTP evidence changed original authentication or factor authority", err)
	}
	frame, err := got.Original.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), frame, got.Original.Signature) {
		t.Fatal("retention changed original signed evidence")
	}
	clear(frame)
	clear(key)
	if _, err := decodeFactorVerificationRecord(r.Original.Proof.Proof.ID, "tenant-a", "user-a", wire); err == nil {
		t.Fatal("OTP evidence silently reinterpreted as the existing TOTP profile")
	}
	if _, err := decodeOTPFactorVerificationRecord(r.Original.Proof.Proof.ID, "foreign", "user-a", wire); err == nil {
		t.Fatal("OTP evidence crossed tenant scope")
	}
	for _, change := range []func(*factorVerificationRecord){
		func(r *factorVerificationRecord) { r.Schema = 1 },
		func(r *factorVerificationRecord) { r.FactorAuthorityVersion = 0 },
		func(r *factorVerificationRecord) { r.Original.Proof.Proof.Method = "totp" },
		func(r *factorVerificationRecord) { r.Original.Proof.Proof.Method = "password" },
		func(r *factorVerificationRecord) { r.Original.Proof.Proof.Assurance = auth.AssuranceSingleFactor },
		func(r *factorVerificationRecord) {
			r.Original.Proof.Proof.Purpose = "identity.mfa.recovery-regenerate"
			r.Original.Proof.Action = "identity.mfa.recovery-regenerate"
		},
	} {
		bad := r
		change(&bad)
		if _, err := encodeOTPFactorVerificationRecord(bad); err == nil {
			t.Fatal("unselected action/method/authority encoded as OTP rename evidence")
		}
	}
}

func TestOTPFactorVerificationRetainsDistinctDisablePurpose(t *testing.T) {
	r := otpFactorVerificationFixture(t)
	r.Original.Proof.Proof.Purpose = "identity.mfa.disable"
	r.Original.Proof.Action = "identity.mfa.disable"
	wire, err := encodeOTPFactorVerificationRecord(r)
	if err != nil {
		t.Fatal("disable-purpose OTP evidence cannot be retained", err)
	}
	got, err := decodeOTPFactorVerificationRecord(r.Original.Proof.Proof.ID, "tenant-a", "user-a", wire)
	if err != nil || got.Original.Proof != r.Original.Proof {
		t.Fatal("disable-purpose OTP evidence changed action", err)
	}
}

func TestOTPFactorVerificationRetainsOrganizationActionPurposes(t *testing.T) {
	for _, action := range []auth.Purpose{"identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer"} {
		r := otpFactorVerificationFixture(t)
		r.Original.Proof.Proof.Purpose = action
		r.Original.Proof.Action = string(action)
		wire, err := encodeOTPFactorVerificationRecord(r)
		if err != nil {
			t.Fatal("organization action OTP evidence cannot be retained", action, err)
		}
		got, err := decodeOTPFactorVerificationRecord(r.Original.Proof.Proof.ID, "tenant-a", "user-a", wire)
		if err != nil || got.Schema != 2 || got.Original.Proof != r.Original.Proof {
			t.Fatal("organization action OTP evidence changed", action, err)
		}
	}
	r := otpFactorVerificationFixture(t)
	for _, foreign := range []string{"identity.organization.update", "identity.organization.deletion-plan"} {
		r.Original.Proof.Proof.Purpose, r.Original.Proof.Action = auth.Purpose(foreign), foreign
		if _, err := encodeOTPFactorVerificationRecord(r); err == nil {
			t.Fatal("a foreign organization purpose was retained as OTP evidence", foreign)
		}
	}
}

func FuzzOTPFactorVerificationRecord(f *testing.F) {
	r := otpFactorVerificationFixture(f)
	wire, err := encodeOTPFactorVerificationRecord(r)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(wire)
	disable := r
	disable.Original.Proof.Proof.Purpose = "identity.mfa.disable"
	disable.Original.Proof.Action = "identity.mfa.disable"
	disableWire, err := encodeOTPFactorVerificationRecord(disable)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(disableWire)
	recovery := r
	recovery.Schema = 3
	recovery.Original.Proof.Proof.Purpose = "identity.mfa.recovery-regenerate"
	recovery.Original.Proof.Action = "identity.mfa.recovery-regenerate"
	recoveryWire, err := encodeOTPFactorVerificationRecord(recovery)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(recoveryWire)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"Schema":2,"Schema":2}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := decodeOTPFactorVerificationRecord(r.Original.Proof.Proof.ID, "tenant-a", "user-a", data)
		if err != nil {
			return
		}
		canonical, err := encodeOTPFactorVerificationRecord(got)
		legacy := got.Schema == 2 && (got.Original.Proof.Action == "identity.mfa.factor-update" || got.Original.Proof.Action == "identity.mfa.disable" || otpOrganizationStepUpAction(auth.Purpose(got.Original.Proof.Action)))
		recovery := got.Schema == 3 && got.Original.Proof.Action == "identity.mfa.recovery-regenerate"
		if err != nil || !bytes.Equal(canonical, data) || !legacy && !recovery || got.Original.Proof.Proof.Method != "otp" || len(data) > maximumFactorVerificationRecordBytes {
			t.Fatal("OTP decoder accepted noncanonical or foreign-profile evidence")
		}
	})
}
