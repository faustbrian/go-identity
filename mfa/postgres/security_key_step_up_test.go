package mfapostgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func securityKeyFactorVerificationFixture(t testing.TB) factorVerificationRecord {
	t.Helper()
	r := factorVerificationFixture(t)
	r.Schema = 4
	r.OrganizationID = "organization-a"
	r.Original.Proof.Proof.Method = "security-key"
	r.Original.Proof.Proof.Purpose = "identity.organization.archive"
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

// A security-key step-up proof is its own schema 4 profile, bound to one
// organization owner action on one organization. No other profile decodes
// it, it decodes no other profile, and no other profile carries an
// organization.
func TestSecurityKeyFactorVerificationIsAnOrganizationBoundProfile(t *testing.T) {
	r := securityKeyFactorVerificationFixture(t)
	wire, err := encodeSecurityKeyFactorVerificationRecord(r)
	if err != nil {
		t.Fatal("security-key step-up evidence cannot be retained", err)
	}
	got, err := decodeSecurityKeyFactorVerificationRecord(r.Original.Proof.Proof.ID, "tenant-a", "user-a", wire)
	if err != nil || got.Original.Proof != r.Original.Proof || got.OrganizationID != "organization-a" || got.FactorAuthorityVersion != r.FactorAuthorityVersion || !bytes.Equal(got.Original.Signature, r.Original.Signature) {
		t.Fatal("security-key evidence changed its proof, organization or authority", err)
	}
	if _, err := decodeFactorVerificationRecord(r.Original.Proof.Proof.ID, "tenant-a", "user-a", wire); err == nil {
		t.Fatal("security-key evidence read as a TOTP record")
	}
	if _, err := decodeOTPFactorVerificationRecord(r.Original.Proof.Proof.ID, "tenant-a", "user-a", wire); err == nil {
		t.Fatal("security-key evidence read as an OTP record")
	}
	otp, err := encodeOTPFactorVerificationRecord(otpFactorVerificationFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeSecurityKeyFactorVerificationRecord(r.Original.Proof.Proof.ID, "tenant-a", "user-a", otp); err == nil {
		t.Fatal("an OTP record read as security-key evidence")
	}
	for name, change := range map[string]func(*factorVerificationRecord){
		"no organization":     func(r *factorVerificationRecord) { r.OrganizationID = "" },
		"long organization":   func(r *factorVerificationRecord) { r.OrganizationID = strings.Repeat("o", 129) },
		"spaced organization": func(r *factorVerificationRecord) { r.OrganizationID = "organization a" },
		"schema 2":            func(r *factorVerificationRecord) { r.Schema = 2 },
		"otp method":          func(r *factorVerificationRecord) { r.Original.Proof.Proof.Method = "otp" },
		"single factor":       func(r *factorVerificationRecord) { r.Original.Proof.Proof.Assurance = auth.AssuranceSingleFactor },
		"zero authority":      func(r *factorVerificationRecord) { r.FactorAuthorityVersion = 0 },
		"factor action": func(r *factorVerificationRecord) {
			r.Original.Proof.Proof.Purpose = "identity.mfa.factor-update"
			r.Original.Proof.Action = "identity.mfa.factor-update"
		},
	} {
		bad := r
		change(&bad)
		if _, err := encodeSecurityKeyFactorVerificationRecord(bad); err == nil {
			t.Fatal("invalid security-key evidence encoded", name)
		}
	}
	for _, action := range []auth.Purpose{"identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer"} {
		other := r
		other.Original.Proof.Proof.Purpose, other.Original.Proof.Action = action, string(action)
		if _, err := encodeSecurityKeyFactorVerificationRecord(other); err != nil {
			t.Fatal("organization owner action refused", action, err)
		}
	}
	totp := factorVerificationFixture(t)
	totp.OrganizationID = "organization-a"
	if _, err := encodeFactorVerificationRecord(totp); err == nil {
		t.Fatal("a TOTP record carried an organization")
	}
	withOrganization := otpFactorVerificationFixture(t)
	withOrganization.OrganizationID = "organization-a"
	if _, err := encodeOTPFactorVerificationRecord(withOrganization); err == nil {
		t.Fatal("an OTP record carried an organization")
	}
}

// Every proof kind names only its own storage, issuer, method and codec.
func TestFactorProofKindsAreDisjoint(t *testing.T) {
	seen := map[string]bool{}
	for _, kind := range []factorProofKind{factorProofTOTP, factorProofOTP, factorProofSecurityKey} {
		for _, value := range []string{kind.table(), kind.issuer(), kind.method()} {
			if value == "" || seen[value] {
				t.Fatal("proof kind shares or lacks a binding", kind, value)
			}
			seen[value] = true
		}
	}
	if factorProofKind(0).table() != "" || factorProofKind(9).issuer() != "" || factorProofKind(0).method() != "" {
		t.Fatal("an unknown proof kind selected storage")
	}
	if _, err := factorProofKind(0).encode(securityKeyFactorVerificationFixture(t)); err == nil {
		t.Fatal("an unknown proof kind encoded evidence")
	}
	if factorProofKindFor(true) != factorProofOTP || factorProofKindFor(false) != factorProofTOTP {
		t.Fatal("legacy TOTP/OTP selection changed")
	}
}

// Options moves no record and is record-free; verify names the factor. The
// operations are exactly the go-webauthn step-up stage's.
func TestSecurityKeyStepUpOperations(t *testing.T) {
	options, verify := securityKeyStepUpOperation(false), securityKeyStepUpOperation(true)
	if options != (identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.security-key-step-up-options", SchemaID: "mfa-security-key-step-up-options", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted}) {
		t.Fatal("options operation changed", options)
	}
	if verify != (identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.security-key-step-up-verify", SchemaID: "mfa-security-key-step-up-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}) {
		t.Fatal("verify operation changed", verify)
	}
	for _, op := range []identity.FeatureOperation{options, verify} {
		if err := op.Validate(); err != nil {
			t.Fatal("step-up operation invalid", op.OperationID, err)
		}
	}
}

// The step-up proof storage follows confirmed security-key storage only,
// creates one new table with no foreign key to the factor, and preserves the
// shipped history.
func TestSecurityKeyStepUpMigrationSourceRequiresConfirmedKeys(t *testing.T) {
	native := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	pending := SecurityKeyEnrollmentMigrationSource{Base: FactorReferenceMigrationSource{Base: native, Version: 5}, Version: 6}
	confirmed := SecurityKeyFactorMigrationSource{Base: pending, IndexVersion: 7, Version: 8}
	before, err := confirmed.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	after, err := (SecurityKeyStepUpMigrationSource{Base: confirmed, Version: 9}).Load(t.Context())
	if err != nil || len(after) != len(before)+1 {
		t.Fatal("step-up proof storage unavailable", err)
	}
	for i, old := range before {
		if after[i] != old {
			t.Fatal("shipped history changed")
		}
	}
	step := after[len(before)]
	if step.Name() != "identity_mfa_security_key_step_up_proofs" || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" || !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout") {
		t.Fatal("step-up storage is not one forward-only bounded step")
	}
	for _, want := range []string{"CREATE TABLE identity_mfa.security_key_factor_verifications", "organization_id", "purpose='identity.mfa.security-key-step-up-verify'", "'identity.organization.owner-transfer'"} {
		if !strings.Contains(step.UpSQL(), want) {
			t.Fatal("step-up storage lacks", want)
		}
	}
	if strings.Contains(step.UpSQL(), "REFERENCES identity_mfa.security_key_factors") || strings.Contains(step.UpSQL(), "ALTER TABLE") {
		t.Fatal("step-up storage blocks factor erasure or alters existing storage")
	}
	for _, source := range []SecurityKeyStepUpMigrationSource{{}, {Base: pending, Version: 9}, {Base: confirmed, Version: 8}, {Base: confirmed}} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid step-up history returned migrations")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := (SecurityKeyStepUpMigrationSource{Base: confirmed, Version: 9}).Load(ctx); err != context.Canceled || history != nil {
		t.Fatal("cancellation lost", err)
	}
}

// The public security-key proof source reads only its own kind's storage.
func TestSecurityKeyFactorVerificationSourceSelectsItsKind(t *testing.T) {
	if source, err := NewSecurityKeyFactorVerificationSource(nil, time.Second); err == nil || source != nil {
		t.Fatal("a source without a pool was constructed")
	}
	if (&FactorVerificationSource{kind: factorProofSecurityKey}).kind.table() != "identity_mfa.security_key_factor_verifications" {
		t.Fatal("the security-key source does not read its own storage")
	}
}

// The standalone proof eraser takes 1..32 well-formed verification keys and
// owns its copy, so a later change to the caller's map changes nothing.
func TestSecurityKeyStepUpProofEraserRequiresVerificationKeys(t *testing.T) {
	public := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	many := map[string]ed25519.PublicKey{}
	for i := range 33 {
		many["key-"+strings.Repeat("a", i+1)] = public
	}
	for name, keys := range map[string]map[string]ed25519.PublicKey{
		"none":       nil,
		"empty":      {},
		"too many":   many,
		"bad key ID": {"": public},
		"short key":  {"key-a": public[:31]},
	} {
		if eraser, err := NewSecurityKeyStepUpProofEraser(keys); err == nil || eraser != nil {
			t.Fatal("an eraser was built from invalid verification keys", name)
		}
	}
	keys := map[string]ed25519.PublicKey{"key-a": bytes.Clone(public)}
	eraser, err := NewSecurityKeyStepUpProofEraser(keys)
	if err != nil {
		t.Fatal(err)
	}
	keys["key-a"][0] ^= 0xff
	keys["key-b"] = public
	if len(eraser.keys) != 1 || !bytes.Equal(eraser.keys["key-a"], public) {
		t.Fatal("the eraser aliased the caller's verification keys")
	}
}
