package mfapostgres

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func otpOrganizationActionFactorPredecessor() OTPRecoveryRegenerationMigrationSource {
	proof := OTPFactorVerificationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}
	disable := OTPDisableMigrationSource{Base: proof, Version: 3}
	return OTPRecoveryRegenerationMigrationSource{Base: disable, Version: 4, ValidationVersion: 5}
}

func TestOTPOrganizationActionFactorMigrationFollowsRecoveryRegeneration(t *testing.T) {
	base := otpOrganizationActionFactorPredecessor()
	prior, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	history, err := (OTPOrganizationActionFactorMigrationSource{Base: base, Version: 6, ValidationVersion: 7, CutoverVersion: 8}).Load(t.Context())
	if err != nil || len(history) != len(prior)+3 {
		t.Fatal("missing separate expansion, validation or cutover", err)
	}
	for i, old := range prior {
		if old != history[i] {
			t.Fatal("installed OTP proof history changed")
		}
	}
	for i, version := range []migrations.Version{6, 7, 8} {
		step := history[len(prior)+i]
		if step.Version() != version || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault || !strings.Contains(step.UpSQL(), "SET LOCAL lock_timeout='5s'") {
			t.Fatal("invalid forward-only bounded OTP proof migration", version)
		}
	}
	expand, validate, cutover := history[len(prior)], history[len(prior)+1], history[len(prior)+2]
	if !strings.Contains(expand.UpSQL(), "NOT VALID") || strings.Contains(expand.UpSQL(), "DROP CONSTRAINT") || !strings.Contains(validate.UpSQL(), "VALIDATE CONSTRAINT") || !strings.Contains(cutover.UpSQL(), "RENAME CONSTRAINT") {
		t.Fatal("OTP organization proof purposes lost the keep-old expand, validate and cutover order")
	}
	for _, purpose := range []string{"identity.mfa.factor-update", "identity.mfa.disable", "identity.mfa.recovery-regenerate", "identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer"} {
		if !strings.Contains(expand.UpSQL(), "'"+purpose+"'") {
			t.Fatal("OTP proof purpose dropped or missing", purpose)
		}
	}
	for name, s := range map[string]OTPOrganizationActionFactorMigrationSource{
		"missing base":          {Version: 6, ValidationVersion: 7, CutoverVersion: 8},
		"no regeneration":       {Base: OTPDisableMigrationSource{Base: OTPFactorVerificationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 6, ValidationVersion: 7, CutoverVersion: 8},
		"installed version":     {Base: base, Version: 5, ValidationVersion: 7, CutoverVersion: 8},
		"validation overlaps":   {Base: base, Version: 6, ValidationVersion: 6, CutoverVersion: 8},
		"cutover overlaps":      {Base: base, Version: 6, ValidationVersion: 7, CutoverVersion: 7},
		"TOTP-only predecessor": {Base: MigrationSource{Version: 1}, Version: 6, ValidationVersion: 7, CutoverVersion: 8},
	} {
		if history, err := s.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid OTP organization factor history accepted", name)
		}
	}
}

func TestOTPOrganizationActionFactorSourceRequiresItsSelectedAction(t *testing.T) {
	selected := &otpActiveState{config: OTPActiveStepUpConfig{OrganizationActions: []auth.Purpose{"identity.organization.archive"}}}
	if !selected.allows("identity.organization.archive") || selected.allows("identity.organization.restore") {
		t.Fatal("OTP step-up issued an unselected organization action")
	}
	if (&otpActiveState{}).allows("identity.organization.archive") {
		t.Fatal("organization action admitted by default")
	}
	stepup := &OTPActiveStepUpService{state: selected}
	for _, action := range []auth.Purpose{"identity.organization.restore", "identity.organization.update", "identity.email.change-request", ""} {
		if source, err := NewOrganizationActionOTPFactorSource(stepup, action); err == nil || source != nil {
			t.Fatal("unselected or foreign organization action OTP source", action)
		}
	}
	if source, err := NewOrganizationActionOTPFactorSource(nil, "identity.organization.archive"); err == nil || source != nil {
		t.Fatal("missing OTP step-up accepted")
	}
	if (&EmailChangeFactorSource{kind: factorProofOTP}).proofMethod() != "otp" || (&EmailChangeFactorSource{kind: factorProofTOTP}).proofMethod() != "totp" || (&EmailChangeFactorSource{kind: factorProofSecurityKey}).proofMethod() != "security-key" || (&EmailChangeFactorSource{}).proofMethod() != "" {
		t.Fatal("source accepts the other kind's proofs")
	}
}

func TestActionFactorSessionFactorsByAction(t *testing.T) {
	for _, c := range []struct {
		method       string
		organization bool
		admitted     bool
	}{
		{"totp", false, true}, {"recovery-code", false, true}, {"otp", false, false}, {"security-key", false, false},
		{"totp", true, true}, {"otp", true, true}, {"security-key", true, true}, {"recovery-code", true, false},
	} {
		if got := actionSessionMethodAdmitted(c.method, c.organization); got != c.admitted {
			t.Fatal("session factor admission", c.method, c.organization, got)
		}
	}
	if err := requireActionSessionFactor(t.Context(), kernel.Work{}, identity.CommandBinding{}, true, session.MFAAuthenticationSpec{Method: "recovery-code"}); err == nil {
		t.Fatal("organization action fenced a recovery-code session factor")
	}
}

func TestActionFactorCurrentSQLNamesOnlyItsKinds(t *testing.T) {
	totp := actionFactorCurrentSQL(factorProofTOTP, "totp")
	if strings.Contains(totp, "identity_mfa.otp_factor") || strings.Contains(totp, "security_key") {
		t.Fatal("TOTP discovery names OTP or security-key storage")
	}
	otp := actionFactorCurrentSQL(factorProofOTP, "otp")
	if !strings.Contains(otp, "identity_mfa.otp_factor_verifications v") || strings.Contains(otp, "identity_mfa.factor_verifications v") || strings.Contains(otp, "totp_factors") {
		t.Fatal("OTP discovery reads TOTP storage")
	}
	if key := actionFactorCurrentSQL(factorProofOTP, "security-key"); !strings.Contains(key, "identity_mfa.security_key_factors sf") {
		t.Fatal("security-key session factor not discovered in its storage")
	}
	key := actionFactorCurrentSQL(factorProofSecurityKey, "totp")
	if !strings.Contains(key, "identity_mfa.security_key_factor_verifications v") || !strings.Contains(key, "JOIN identity_mfa.security_key_factors f") || strings.Contains(key, "identity_mfa.otp_factor") || strings.Contains(key, "identity_mfa.factor_verifications v") {
		t.Fatal("security-key proof discovery reads another kind's storage")
	}
}

// A TOTP organization source refuses an OTP proof, and an OTP source a TOTP
// proof, before any IO, so a delete proof of the wrong kind never reaches a
// profile that would accept it. The original session passes the session
// check, so the method check is what refuses: the matching-kind control gets
// past both checks and stops only at the source's zero read budget.
func TestOrganizationActionSourceRefusesTheOtherProofKind(t *testing.T) {
	original := passwordMFALocaleFactorSession(t, "totp", "BgYGBgYGBgYGBgYGBgYGBg", 1, 1)
	b, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []factorProofKind{factorProofTOTP, factorProofOTP, factorProofSecurityKey} {
		s := &EmailChangeFactorSource{trust: actionFactorTrust{audience: "reference-mfa", keys: map[string]ed25519.PublicKey{}}, source: &FactorVerificationSource{}, validator: &auth.AuthorityAuthenticator{}, action: "identity.organization.archive", kind: kind}
		use := auth.ReauthenticationUse{ProofUse: auth.ProofUse{Tenant: string(b.TenantID), Subject: string(b.UserID), Purpose: "identity.organization.archive", Audience: "reference-mfa"}, SessionID: b.SessionID, SessionVersion: b.Version, Action: "identity.organization.archive", MaximumAge: time.Minute}
		if _, err := emailChangeSessionFactor(original, use, true); err != nil {
			t.Fatal("the control session does not pass the session check", err)
		}
		proof := func(method string) auth.ReauthenticationProof {
			return auth.ReauthenticationProof{Proof: auth.Proof{Method: method, Assurance: auth.AssuranceMultiFactor, Purpose: "identity.organization.archive", Audience: "reference-mfa"}, Action: "identity.organization.archive"}
		}
		for _, other := range []factorProofKind{factorProofTOTP, factorProofOTP, factorProofSecurityKey} {
			if other == kind {
				continue
			}
			if _, err := s.Prepare(t.Context(), proof(other.method()), use, original); !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("an organization source accepted the other proof kind", kind, other, err)
			}
		}
		if _, err := s.Prepare(t.Context(), proof(kind.method()), use, original); err == nil || errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("the matching-kind control did not get past the method and session checks", kind, err)
		}
	}
}

// An OTP step-up proves every organization owner action, deletion included,
// and nothing beyond them.
func TestOTPOrganizationActionsIncludeDeletion(t *testing.T) {
	for _, action := range []auth.Purpose{"identity.organization.archive", "identity.organization.restore", "identity.organization.delete", "identity.organization.owner-transfer"} {
		if !otpOrganizationStepUpAction(action) {
			t.Fatal("OTP organization action refused", action)
		}
	}
	for _, foreign := range []auth.Purpose{"identity.organization.update", "identity.organization.deletion-plan", ""} {
		if otpOrganizationStepUpAction(foreign) {
			t.Fatal("foreign OTP organization action accepted", foreign)
		}
	}
	stepup := &OTPActiveStepUpService{state: &otpActiveState{config: OTPActiveStepUpConfig{OrganizationActions: []auth.Purpose{"identity.organization.archive"}}}}
	if source, err := NewOrganizationActionOTPFactorSource(stepup, "identity.organization.delete"); err == nil || source != nil {
		t.Fatal("an OTP delete proof source was built for an unselected action")
	}
}
