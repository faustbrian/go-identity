package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func userAnonymizeActorFactorFixture(t *testing.T) (identity.FeatureCommandSpec, identity.Command, kernel.FeatureRegistration, kernel.LifecyclePlan) {
	t.Helper()
	intent, err := identity.NewUserAnonymizeCommand(identity.UserAnonymizeCommandSpec{
		Binding: identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", UserID: "target-user", ActorID: "actor-admin", ActorKind: authorization.SubjectUser,
			OperationID: identity.UserAnonymizeOperation, SchemaID: identity.UserAnonymizeSchema, SchemaVersion: 1, PolicyID: "admin", PolicyVersion: 1, CorrelationID: "anonymize"},
		ExpectedUserVersion: 1, ExpectedAuthorityVersion: 1, ExpectedPrivacyEpoch: 1, ExpectedLegalHoldVersion: 1,
		RetentionPolicyVersion: 1, Reason: "privacy-request", ConsumerManifestSHA256: [32]byte{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.UserAnonymizeProofDigest(intent)
	if err != nil {
		t.Fatal(err)
	}
	registration := kernel.FeatureRegistration{
		Operation:   identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.verify", SchemaID: "password-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		Contributor: kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password.reauthentication", Version: 1},
	}
	binding := identity.CommandBinding{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: "tenant-a", UserID: "actor-admin", ActorID: "actor-admin", ActorKind: authorization.SubjectUser,
		OperationID: registration.Operation.OperationID, SchemaID: registration.Operation.SchemaID, SchemaVersion: 1, RecordID: "AgICAgICAgICAgICAgICAg", PolicyID: "admin", PolicyVersion: 1, CorrelationID: "password-proof"}
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	proof := identity.FeatureCommandSpec{Binding: binding, Operation: registration.Operation, Fields: []identity.FeatureField{
		text("proof.action", identity.UserAnonymizeOperation), text("proof.purpose", "identity.password.verify"),
		text("proof.audience", "fixture."+base64.RawURLEncoding.EncodeToString(digest[:])),
		{Name: "proof.anonymize-intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
	}}
	return proof, intent, registration, kernel.LifecyclePlan{EventType: "password.verified.v1", AfterVersion: 1}
}

func userAnonymizeActorFactorProof(t *testing.T, spec identity.FeatureCommandSpec) identity.Command {
	t.Helper()
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	return command
}

func TestUserAnonymizeProofActorTOTPScopeBindsOriginalIntent(t *testing.T) {
	spec, original, registration, life := userAnonymizeActorFactorFixture(t)
	proof := userAnonymizeActorFactorProof(t, spec)
	if !userAnonymizeProofActorTOTPScopeMatches(proof, original, spec.Binding, registration, life) {
		t.Fatal("exact administrator proof rejected for distinct anonymization target")
	}
	for name, edit := range map[string]func(*identity.UserAnonymizeCommandSpec){
		"tenant":       func(s *identity.UserAnonymizeCommandSpec) { s.Binding.TenantID = "other-tenant" },
		"target":       func(s *identity.UserAnonymizeCommandSpec) { s.Binding.UserID = "other-target" },
		"actor":        func(s *identity.UserAnonymizeCommandSpec) { s.Binding.ActorID = "other-admin" },
		"command":      func(s *identity.UserAnonymizeCommandSpec) { s.Binding.CommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"policy":       func(s *identity.UserAnonymizeCommandSpec) { s.Binding.PolicyVersion++ },
		"user version": func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedUserVersion++ },
		"authority":    func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedAuthorityVersion++ },
		"privacy":      func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedPrivacyEpoch++ },
		"hold":         func(s *identity.UserAnonymizeCommandSpec) { s.ExpectedLegalHoldVersion++ },
		"retention":    func(s *identity.UserAnonymizeCommandSpec) { s.RetentionPolicyVersion++ },
		"manifest":     func(s *identity.UserAnonymizeCommandSpec) { s.ConsumerManifestSHA256[0]++ },
	} {
		t.Run(name, func(t *testing.T) {
			intent, _ := original.UserAnonymize()
			edit(&intent)
			changed, err := identity.NewUserAnonymizeCommand(intent)
			if err != nil {
				t.Fatal(err)
			}
			if userAnonymizeProofActorTOTPScopeMatches(proof, changed, spec.Binding, registration, life) {
				t.Fatal("retained proof admitted changed original intent")
			}
		})
	}
}

func TestUserAnonymizeProofActorTOTPScopeRejectsForeignProof(t *testing.T) {
	for name, edit := range map[string]func(*identity.FeatureCommandSpec, *kernel.FeatureRegistration, *kernel.LifecyclePlan){
		"target actor": func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Binding.UserID = "target-user"
		},
		"foreign actor": func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Binding.ActorID, s.Binding.UserID = "other-admin", "other-admin"
		},
		"service actor": func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Binding.ActorKind = authorization.SubjectServiceAccount
		},
		"foreign schema": func(s *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Operation.SchemaID, s.Binding.SchemaID, f.Operation.SchemaID = "other", "other", "other"
		},
		"foreign operation": func(s *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Operation.OperationID, s.Binding.OperationID, f.Operation.OperationID = "identity.password.other", "identity.password.other", "identity.password.other"
		},
		"foreign contributor": func(_ *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.ContractID = "identity.password"
		},
		"foreign contributor version": func(_ *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			f.Contributor.Version++
		},
		"foreign lifecycle": func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventType = "factor.verified.v1"
		},
		"foreign event index": func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventIndex++
		},
		"foreign before version": func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.BeforeVersion++
		},
		"foreign after version": func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.AfterVersion++
		},
		"missing intent": func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Fields = s.Fields[:3]
		},
		"wrong intent type": func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Fields[3].Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "digest"}
		},
		"wrong digest": func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Fields[3].Value.Bytes = make([]byte, 32)
		},
		"wrong action": func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Fields[0].Value.Text = "identity.user.delete"
		},
		"wrong purpose": func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Fields[1].Value.Text = "identity.password.reset"
		},
		"wrong audience": func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			s.Fields[2].Value.Text = "other-audience"
		},
	} {
		t.Run(name, func(t *testing.T) {
			spec, original, registration, life := userAnonymizeActorFactorFixture(t)
			edit(&spec, &registration, &life)
			if userAnonymizeProofActorTOTPScopeMatches(userAnonymizeActorFactorProof(t, spec), original, spec.Binding, registration, life) {
				t.Fatal("foreign proof scope accepted")
			}
		})
	}
}

func TestUserAnonymizeActorTOTPRequiresActualNativeWork(t *testing.T) {
	spec, original, _, _ := userAnonymizeActorFactorFixture(t)
	source := userAnonymizeActorFactorProof(t, spec)
	valid := TOTPSessionFactorState{EnrollmentVersion: 2, AuthorityVersion: 3}
	for _, tc := range []struct {
		name   string
		ctx    context.Context
		factor string
		state  TOTPSessionFactorState
	}{
		{"zero Work", t.Context(), "BAQEBAQEBAQEBAQEBAQEBA", valid},
		{"nil context", nil, "BAQEBAQEBAQEBAQEBAQEBA", valid},
		{"missing enrollment", t.Context(), "BAQEBAQEBAQEBAQEBAQEBA", TOTPSessionFactorState{AuthorityVersion: 3}},
		{"missing generation", t.Context(), "BAQEBAQEBAQEBAQEBAQEBA", TOTPSessionFactorState{EnrollmentVersion: 2}},
		{"missing factor", t.Context(), "", valid},
		{"noncanonical factor", t.Context(), "factor", valid},
		{"zero factor", t.Context(), "AAAAAAAAAAAAAAAAAAAAAA", valid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := RequireUserAnonymizeProofActorTOTP(tc.ctx, kernel.Work{}, nil, source, original, tc.factor, tc.state); err == nil {
				t.Fatal("issuance accepted absent authority")
			}
			if err := RequireUserAnonymizeConsumptionActorTOTP(tc.ctx, kernel.UserAnonymizePasswordWork{}, tc.factor, tc.state); err == nil {
				t.Fatal("consumption accepted absent authority")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := RequireUserAnonymizeProofActorTOTP(ctx, kernel.Work{}, nil, source, original, "BAQEBAQEBAQEBAQEBAQEBA", valid); !errors.Is(err, context.Canceled) {
		t.Fatal("issuance lost cancellation", err)
	}
	if err := RequireUserAnonymizeConsumptionActorTOTP(ctx, kernel.UserAnonymizePasswordWork{}, "BAQEBAQEBAQEBAQEBAQEBA", valid); !errors.Is(err, context.Canceled) {
		t.Fatal("consumption lost cancellation", err)
	}
}
