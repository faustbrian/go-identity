package mfapostgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type ssoBreakGlassIssueActorTOTPFixture struct {
	command  identity.FeatureCommandSpec
	binding  identity.CommandBinding
	feature  kernel.FeatureRegistration
	life     kernel.LifecyclePlan
	actor    identity.UserID
	factorID string
	expected TOTPSessionFactorState
}

func ssoBreakGlassIssueActorTOTPInput(t *testing.T) ssoBreakGlassIssueActorTOTPFixture {
	t.Helper()
	operation := kernel.SSOBreakGlassIssueOperation()
	binding := identity.CommandBinding{
		CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", UserID: "recipient-a",
		ActorID: "issuer-a", ActorKind: authorization.SubjectUser, RecordID: "organization-a",
		OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
		PolicyID: "sso-break-glass", PolicyVersion: 9, CorrelationID: "original-correlation",
	}
	fields, err := kernel.SSOBreakGlassIssueFields(kernel.SSOBreakGlassIssueIntent{
		PolicyVersion: 7, IssuedAt: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC), ReasonDigest: [32]byte{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ssoBreakGlassIssueActorTOTPFixture{
		command: identity.FeatureCommandSpec{Operation: operation, Binding: binding, Fields: fields},
		binding: binding,
		feature: kernel.FeatureRegistration{Operation: operation, Contributor: kernel.SSOBreakGlassIssueDescriptor()},
		actor:   "issuer-a", factorID: "AgICAgICAgICAgICAgICAg",
		expected: TOTPSessionFactorState{EnrollmentVersion: 7, AuthorityVersion: 11},
	}
}

func (f ssoBreakGlassIssueActorTOTPFixture) scope() error {
	return ssoBreakGlassIssueActorTOTPScope(f.command, f.binding, f.feature, f.life, f.actor, f.factorID, f.expected)
}

func TestSSOBreakGlassIssueActorTOTPScopeAcceptsSameAndDifferentRecipient(t *testing.T) {
	for _, recipient := range []identity.UserID{"recipient-a", "issuer-a"} {
		t.Run(string(recipient), func(t *testing.T) {
			input := ssoBreakGlassIssueActorTOTPInput(t)
			input.binding.UserID = recipient
			input.command.Binding = input.binding
			if _, err := identity.NewFeatureCommand(input.command); err != nil {
				t.Fatal("issue fixture is not a valid original feature command", err)
			}
			if err := input.scope(); err != nil {
				t.Fatal("issuing human's original TOTP authority denied", err)
			}
		})
	}
	input := ssoBreakGlassIssueActorTOTPInput(t)
	input.binding.RecordID = strings.Repeat("o", 128)
	input.command.Binding = input.binding
	input.expected.EnrollmentVersion, input.expected.AuthorityVersion = ^uint64(0), ^uint64(0)
	if err := input.scope(); err != nil {
		t.Fatal("bounded native organization or full-width positive TOTP versions denied", err)
	}
	input.command.Fields[0], input.command.Fields[2] = input.command.Fields[2], input.command.Fields[0]
	if err := input.scope(); err != nil {
		t.Fatal("field order changed original actor factor authority", err)
	}
}

func TestSSOBreakGlassIssueActorTOTPScopeRejectsSubstitutions(t *testing.T) {
	for name, mutate := range map[string]func(*ssoBreakGlassIssueActorTOTPFixture){
		"empty actor":               func(f *ssoBreakGlassIssueActorTOTPFixture) { f.actor = "" },
		"recipient factor":          func(f *ssoBreakGlassIssueActorTOTPFixture) { f.actor = f.binding.UserID },
		"foreign actor":             func(f *ssoBreakGlassIssueActorTOTPFixture) { f.actor = "foreign-issuer" },
		"foreign binding actor":     func(f *ssoBreakGlassIssueActorTOTPFixture) { f.binding.ActorID = "foreign-issuer" },
		"service actor":             func(f *ssoBreakGlassIssueActorTOTPFixture) { f.binding.ActorKind = authorization.SubjectServiceAccount },
		"api-key actor":             func(f *ssoBreakGlassIssueActorTOTPFixture) { f.binding.ActorKind = authorization.SubjectAPIKey },
		"missing recipient":         func(f *ssoBreakGlassIssueActorTOTPFixture) { f.binding.UserID = "" },
		"anonymous flow":            func(f *ssoBreakGlassIssueActorTOTPFixture) { f.binding.AnonymousFlowID = "flow-a" },
		"invalid tenant":            func(f *ssoBreakGlassIssueActorTOTPFixture) { f.binding.TenantID = "tenant a" },
		"missing organization":      func(f *ssoBreakGlassIssueActorTOTPFixture) { f.binding.RecordID = "" },
		"invalid organization":      func(f *ssoBreakGlassIssueActorTOTPFixture) { f.binding.RecordID = "organization a" },
		"non-native organization":   func(f *ssoBreakGlassIssueActorTOTPFixture) { f.binding.RecordID = "organization-ä" },
		"oversized organization":    func(f *ssoBreakGlassIssueActorTOTPFixture) { f.binding.RecordID = strings.Repeat("o", 129) },
		"zero authorization policy": func(f *ssoBreakGlassIssueActorTOTPFixture) { f.binding.PolicyVersion = 0 },
		"operation owner":           func(f *ssoBreakGlassIssueActorTOTPFixture) { f.command.Operation.Owner = "identity/mfa" },
		"consume operation": func(f *ssoBreakGlassIssueActorTOTPFixture) {
			f.command.Operation.OperationID = "identity.sso.break-glass.consume"
			f.binding.OperationID = f.command.Operation.OperationID
		},
		"schema alias": func(f *ssoBreakGlassIssueActorTOTPFixture) {
			f.command.Operation.SchemaID += ".alias"
			f.binding.SchemaID = f.command.Operation.SchemaID
		},
		"schema version": func(f *ssoBreakGlassIssueActorTOTPFixture) {
			f.command.Operation.SchemaVersion, f.binding.SchemaVersion = 2, 2
		},
		"omitted record": func(f *ssoBreakGlassIssueActorTOTPFixture) {
			f.command.Operation.RecordRequirement = identity.FeatureRecordOmitted
		},
		"anonymous operation": func(f *ssoBreakGlassIssueActorTOTPFixture) {
			f.command.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
		},
		"sequential version policy": func(f *ssoBreakGlassIssueActorTOTPFixture) {
			f.command.Operation.VersionPolicy = identity.FeatureVersionSequential
		},
		"contributor owner":     func(f *ssoBreakGlassIssueActorTOTPFixture) { f.feature.Contributor.Owner = "identity/mfa/postgres" },
		"contributor contract":  func(f *ssoBreakGlassIssueActorTOTPFixture) { f.feature.Contributor.ContractID += ".alias" },
		"contributor version":   func(f *ssoBreakGlassIssueActorTOTPFixture) { f.feature.Contributor.Version++ },
		"lifecycle event":       func(f *ssoBreakGlassIssueActorTOTPFixture) { f.life.EventType = "sso.policy.changed" },
		"lifecycle index":       func(f *ssoBreakGlassIssueActorTOTPFixture) { f.life.EventIndex = 1 },
		"lifecycle before":      func(f *ssoBreakGlassIssueActorTOTPFixture) { f.life.BeforeVersion = 7 },
		"lifecycle after":       func(f *ssoBreakGlassIssueActorTOTPFixture) { f.life.AfterVersion = 7 },
		"missing factor":        func(f *ssoBreakGlassIssueActorTOTPFixture) { f.factorID = "" },
		"zero factor":           func(f *ssoBreakGlassIssueActorTOTPFixture) { f.factorID = "AAAAAAAAAAAAAAAAAAAAAA" },
		"padded factor":         func(f *ssoBreakGlassIssueActorTOTPFixture) { f.factorID += "==" },
		"zero enrollment":       func(f *ssoBreakGlassIssueActorTOTPFixture) { f.expected.EnrollmentVersion = 0 },
		"zero factor authority": func(f *ssoBreakGlassIssueActorTOTPFixture) { f.expected.AuthorityVersion = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			input := ssoBreakGlassIssueActorTOTPInput(t)
			mutate(&input)
			input.command.Binding = input.binding
			input.feature.Operation = input.command.Operation
			if err := input.scope(); err == nil {
				t.Fatal("foreign issue actor factor authority admitted")
			}
		})
	}
}

func TestSSOBreakGlassIssueActorTOTPScopeRequiresOriginalWorkBinding(t *testing.T) {
	for name, mutate := range map[string]func(*ssoBreakGlassIssueActorTOTPFixture){
		"command":      func(f *ssoBreakGlassIssueActorTOTPFixture) { f.binding.CommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"tenant":       func(f *ssoBreakGlassIssueActorTOTPFixture) { f.binding.TenantID = "tenant-b" },
		"recipient":    func(f *ssoBreakGlassIssueActorTOTPFixture) { f.binding.UserID = "recipient-b" },
		"organization": func(f *ssoBreakGlassIssueActorTOTPFixture) { f.binding.RecordID = "organization-b" },
		"correlation":  func(f *ssoBreakGlassIssueActorTOTPFixture) { f.binding.CorrelationID = "substituted-correlation" },
		"registration": func(f *ssoBreakGlassIssueActorTOTPFixture) { f.feature.Operation.SchemaID += ".alias" },
	} {
		t.Run(name, func(t *testing.T) {
			input := ssoBreakGlassIssueActorTOTPInput(t)
			mutate(&input)
			if err := input.scope(); err == nil {
				t.Fatal("substituted Work scope admitted")
			}
		})
	}
}

func TestRequireSSOBreakGlassIssueActorTOTPRejectsUnownedInvocation(t *testing.T) {
	input := ssoBreakGlassIssueActorTOTPInput(t)
	command, err := identity.NewFeatureCommand(input.command)
	if err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{nil, t.Context()} {
		if err := RequireSSOBreakGlassIssueActorTOTP(ctx, kernel.Work{}, nil, command, input.actor, input.factorID, input.expected); err == nil {
			t.Fatal("unowned invocation borrowed issue actor factor authority")
		}
	}
	if err := RequireSSOBreakGlassIssueActorTOTP(t.Context(), kernel.Work{}, nil, identity.Command{}, input.actor, input.factorID, input.expected); err == nil {
		t.Fatal("missing original command borrowed issue actor factor authority")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := RequireSSOBreakGlassIssueActorTOTP(ctx, kernel.Work{}, nil, command, input.actor, input.factorID, input.expected); !errors.Is(err, context.Canceled) {
		t.Fatal("issue actor factor guard lost cancellation", err)
	}
}
