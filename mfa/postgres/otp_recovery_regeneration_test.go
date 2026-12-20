package mfapostgres

import (
	"context"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestOTPRecoveryRegenerationEvidenceKeepsDistinctSchema(t *testing.T) {
	r := otpFactorVerificationFixture(t)
	r.Schema = 3
	r.Original.Proof.Proof.Purpose = "identity.mfa.recovery-regenerate"
	r.Original.Proof.Action = "identity.mfa.recovery-regenerate"
	wire, err := encodeOTPFactorVerificationRecord(r)
	if err != nil {
		t.Fatal("selected OTP recovery evidence cannot be retained", err)
	}
	got, err := decodeOTPFactorVerificationRecord(r.Original.Proof.Proof.ID, "tenant-a", "user-a", wire)
	if err != nil || got.Schema != 3 || got.Original.Proof != r.Original.Proof {
		t.Fatal("original OTP recovery evidence lost", err)
	}
	if _, err := decodeFactorVerificationRecord(r.Original.Proof.Proof.ID, "tenant-a", "user-a", wire); err == nil {
		t.Fatal("OTP recovery evidence reinterpreted as TOTP")
	}
	r.Schema = 2
	if _, err := encodeOTPFactorVerificationRecord(r); err == nil {
		t.Fatal("new purpose silently widened old OTP schema")
	}
	r.Schema = 3
	r.Original.Proof.Proof.Purpose = "identity.mfa.factor-update"
	r.Original.Proof.Action = "identity.mfa.factor-update"
	if _, err := encodeOTPFactorVerificationRecord(r); err == nil {
		t.Fatal("recovery schema admitted factor update")
	}
}

func TestOTPRegenerationSessionFenceRequiresExactSelectedPhase(t *testing.T) {
	r := otpFactorVerificationFixture(t)
	b := identity.CommandBinding{TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser, CommandID: "AAAAAAAAAAAAAAAAAAAABA", OperationID: "identity.mfa.recovery-regenerate", SchemaID: "mfa-recovery-regenerate", SchemaVersion: 1, RecordID: "user-a", CorrelationID: "regenerate-a", PolicyID: "mfa", PolicyVersion: 1}
	p := &recoveryRegenerationPhase{state: &recoveryRegenerationState{otp: &otpActiveState{config: OTPActiveStepUpConfig{AllowedPurposes: []auth.Purpose{"identity.mfa.recovery-regenerate"}}}}, input: &recoveryRegenerationInput{Binding: b, Record: r}}
	f := kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: recoveryRegenerationOperation()}
	expected := OTPSessionFactorState{EnrollmentVersion: r.Original.CredentialVersion, AuthorityVersion: r.FactorAuthorityVersion}
	if nativeOTPSessionFactorConsumer(b, f) {
		t.Fatal("ordinary OTP action scope widened without exact phase")
	}
	if !nativeOTPRegenerationSessionFactorConsumer(p, b, f, b.UserID, r.Original.CredentialID, expected) {
		t.Fatal("exact OTP regeneration phase cannot fence its original session factor")
	}
	advanced := expected
	advanced.AuthorityVersion++
	if !nativeOTPRegenerationSessionFactorConsumer(p, b, f, b.UserID, r.Original.CredentialID, advanced) {
		t.Fatal("same phase cannot check its atomically advanced authority")
	}
	for name, edit := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration, *OTPSessionFactorState){
		"foreign-binding": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *OTPSessionFactorState) {
			b.TenantID = "foreign"
		},
		"foreign-operation": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *OTPSessionFactorState) {
			f.Operation.OperationID = "identity.mfa.disable"
		},
		"foreign-contributor": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *OTPSessionFactorState) {
			f.Contributor.ContractID = "foreign"
		},
		"foreign-enrollment": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, e *OTPSessionFactorState) {
			e.EnrollmentVersion++
		},
		"foreign-epoch": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, e *OTPSessionFactorState) {
			e.AuthorityVersion += 2
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate, feature, state := b, f, expected
			edit(&candidate, &feature, &state)
			if nativeOTPRegenerationSessionFactorConsumer(p, candidate, feature, b.UserID, r.Original.CredentialID, state) {
				t.Fatal("foreign scope acquired selected OTP fence")
			}
		})
	}
	p.state.otp.config.AllowedPurposes = nil
	if nativeOTPRegenerationSessionFactorConsumer(p, b, f, b.UserID, r.Original.CredentialID, expected) {
		t.Fatal("default OTP selection acquired regeneration fence")
	}
}

func TestOTPRecoveryRegenerationRejectsAbsentOrUnselectedOwners(t *testing.T) {
	if service, err := NewOTPRecoveryRegenerationService(nil, nil, RecoveryRegenerationConfig{}); err == nil || service != nil {
		t.Fatal("missing owners selected OTP regeneration")
	}
	shared := &totpEnrollmentState{method: "otp"}
	enrollment := &OTPEnrollmentService{engine: &TOTPEnrollmentService{state: func() *totpEnrollmentState { return shared }}}
	active := &OTPActiveStepUpService{state: &otpActiveState{shared: shared}}
	if service, err := NewOTPRecoveryRegenerationService(enrollment, active, RecoveryRegenerationConfig{}); err == nil || service != nil {
		t.Fatal("default factor-update owner selected regeneration")
	}
}

func TestOTPRecoveryRegenerationHistoryPreservesPrefixAndSeparateValidation(t *testing.T) {
	proof := OTPFactorVerificationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}
	disable := OTPDisableMigrationSource{Base: proof, Version: 3}
	before, err := disable.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := OTPRecoveryRegenerationMigrationSource{Base: disable, Version: 4, ValidationVersion: 5}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(before)+2 {
		t.Fatal("missing explicit OTP expansion/validation", err)
	}
	for i, old := range before {
		if history[i] != old {
			t.Fatal("OTP regeneration rewrote installed history")
		}
	}
	expand, validate := history[len(before)], history[len(before)+1]
	if expand.TransactionMode() != migrations.TransactionModeDefault || validate.TransactionMode() != migrations.TransactionModeDefault || !strings.Contains(expand.UpSQL(), "NOT VALID") || strings.Contains(expand.UpSQL(), "VALIDATE CONSTRAINT") || !strings.Contains(validate.UpSQL(), "VALIDATE CONSTRAINT") || !strings.Contains(expand.UpSQL(), "SET LOCAL lock_timeout = '5s'") || expand.DownSQL() != "" || validate.DownSQL() != "" {
		t.Fatal("regeneration migration lost bounded additive deployment")
	}
	for _, bad := range []OTPRecoveryRegenerationMigrationSource{{}, {Base: proof, Version: 4, ValidationVersion: 5}, {Base: disable, Version: 3, ValidationVersion: 4}, {Base: disable, Version: 4, ValidationVersion: 4}} {
		if steps, err := bad.Load(t.Context()); err == nil || steps != nil {
			t.Fatal("missing/foreign/conflicting prefix admitted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if steps, err := source.Load(ctx); err == nil || steps != nil {
		t.Fatal("canceled migration returned partial history")
	}
}
