package mfapostgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type ssoEnforcementRecoveryTOTPFixture struct {
	command  identity.FeatureCommandSpec
	binding  identity.CommandBinding
	feature  kernel.FeatureRegistration
	life     kernel.LifecyclePlan
	actor    identity.UserID
	factorID string
	expected TOTPSessionFactorState
}

func ssoEnforcementRecoveryTOTPInput() ssoEnforcementRecoveryTOTPFixture {
	operation := identity.FeatureOperation{
		Owner: "sso", OperationID: "identity.sso.enforcement.update",
		SchemaID: "identity.sso.enforcement.update.native-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential,
	}
	binding := identity.CommandBinding{
		CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", UserID: "user-a",
		ActorID: "user-a", ActorKind: authorization.SubjectUser, RecordID: "organization-a",
		OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: 1,
		PolicyID: "sso-enforcement", PolicyVersion: 1, CorrelationID: "sso-enforcement-correlation",
	}
	return ssoEnforcementRecoveryTOTPFixture{
		command: identity.FeatureCommandSpec{Operation: operation, Binding: binding, Fields: []identity.FeatureField{
			{Name: "sso.enforcement.recovery.organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: binding.RecordID}},
			{Name: "sso.enforcement.recovery.user", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(binding.UserID)}},
			{Name: "sso.enforcement.recovery.factor", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "AgICAgICAgICAgICAgICAg"}},
			{Name: "sso.enforcement.recovery.enrollment-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}},
			{Name: "sso.enforcement.recovery.factor-authority-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 11}},
		}},
		binding: binding,
		feature: kernel.FeatureRegistration{Operation: operation, Contributor: kernel.ContributorDescriptor{
			Owner: "sso/postgres", ContractID: "identity.sso.enforcement", Version: 1,
		}},
		life:  kernel.LifecyclePlan{EventType: "sso.enforcement.updated.v1", BeforeVersion: 4, AfterVersion: 5},
		actor: binding.UserID, factorID: "AgICAgICAgICAgICAgICAg",
		expected: TOTPSessionFactorState{EnrollmentVersion: 7, AuthorityVersion: 11},
	}
}

func (f ssoEnforcementRecoveryTOTPFixture) scope() error {
	return ssoEnforcementRecoveryTOTPScope(f.command, f.binding, f.feature, f.life, f.actor, f.factorID, f.expected)
}

func TestSSOEnforcementRecoveryTOTPScopeBindsSelfProvingFactor(t *testing.T) {
	input := ssoEnforcementRecoveryTOTPInput()
	if _, err := identity.NewFeatureCommand(input.command); err != nil {
		t.Fatal("enforcement recovery fixture is not a valid feature command", err)
	}
	if err := input.scope(); err != nil {
		t.Fatal("exact self-proving recovery factor denied", err)
	}
	input.command.Fields[0], input.command.Fields[4] = input.command.Fields[4], input.command.Fields[0]
	input.command.Fields = append(input.command.Fields, identity.FeatureField{
		Name: "sso.enforcement.policy-mode", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "required"},
	})
	input.life.EventType, input.life.EventIndex = "another.native.event.v1", 3
	if err := input.scope(); err != nil {
		t.Fatal("field ordering, owner policy fields or native lifecycle event selected factor authority", err)
	}
	input = ssoEnforcementRecoveryTOTPInput()
	input.binding.RecordID = strings.Repeat("o", 128)
	input.command.Binding = input.binding
	input.command.Fields[0].Value.Text = input.binding.RecordID
	input.life.BeforeVersion, input.life.AfterVersion = ^uint64(0)-1, ^uint64(0)
	input.expected.EnrollmentVersion, input.expected.AuthorityVersion = ^uint64(0), ^uint64(0)
	input.command.Fields[3].Value.Uint64, input.command.Fields[4].Value.Uint64 = ^uint64(0), ^uint64(0)
	if err := input.scope(); err != nil {
		t.Fatal("bounded native organization or full-width positive factor versions denied", err)
	}
}

func TestSSOEnforcementRecoveryTOTPScopeRejectsForeignAuthority(t *testing.T) {
	for name, mutate := range map[string]func(*ssoEnforcementRecoveryTOTPFixture){
		"empty actor":               func(f *ssoEnforcementRecoveryTOTPFixture) { f.actor = "" },
		"foreign factor actor":      func(f *ssoEnforcementRecoveryTOTPFixture) { f.actor = "user-b" },
		"foreign command actor":     func(f *ssoEnforcementRecoveryTOTPFixture) { f.binding.ActorID = "user-b" },
		"foreign command subject":   func(f *ssoEnforcementRecoveryTOTPFixture) { f.binding.UserID = "user-b" },
		"service actor":             func(f *ssoEnforcementRecoveryTOTPFixture) { f.binding.ActorKind = authorization.SubjectServiceAccount },
		"api key actor":             func(f *ssoEnforcementRecoveryTOTPFixture) { f.binding.ActorKind = authorization.SubjectAPIKey },
		"anonymous subject":         func(f *ssoEnforcementRecoveryTOTPFixture) { f.binding.AnonymousFlowID = "flow-a" },
		"invalid tenant":            func(f *ssoEnforcementRecoveryTOTPFixture) { f.binding.TenantID = "tenant a" },
		"missing organization":      func(f *ssoEnforcementRecoveryTOTPFixture) { f.binding.RecordID = "" },
		"invalid organization":      func(f *ssoEnforcementRecoveryTOTPFixture) { f.binding.RecordID = "organization a" },
		"oversized organization":    func(f *ssoEnforcementRecoveryTOTPFixture) { f.binding.RecordID = strings.Repeat("o", 129) },
		"invalid organization utf8": func(f *ssoEnforcementRecoveryTOTPFixture) { f.binding.RecordID = string([]byte{255}) },
		"zero policy version":       func(f *ssoEnforcementRecoveryTOTPFixture) { f.binding.PolicyVersion = 0 },
		"operation owner":           func(f *ssoEnforcementRecoveryTOTPFixture) { f.command.Operation.Owner = "identity/mfa" },
		"sibling operation": func(f *ssoEnforcementRecoveryTOTPFixture) {
			f.command.Operation.OperationID = "identity.sso.enforcement.read"
			f.binding.OperationID = f.command.Operation.OperationID
		},
		"schema alias": func(f *ssoEnforcementRecoveryTOTPFixture) {
			f.command.Operation.SchemaID += ".alias"
			f.binding.SchemaID = f.command.Operation.SchemaID
		},
		"schema version": func(f *ssoEnforcementRecoveryTOTPFixture) {
			f.command.Operation.SchemaVersion, f.binding.SchemaVersion = 2, 2
		},
		"omitted record": func(f *ssoEnforcementRecoveryTOTPFixture) {
			f.command.Operation.RecordRequirement = identity.FeatureRecordOmitted
		},
		"anonymous operation": func(f *ssoEnforcementRecoveryTOTPFixture) {
			f.command.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
		},
		"unchanged version policy": func(f *ssoEnforcementRecoveryTOTPFixture) {
			f.command.Operation.VersionPolicy = identity.FeatureVersionSequentialOrUnchanged
		},
		"contributor owner":     func(f *ssoEnforcementRecoveryTOTPFixture) { f.feature.Contributor.Owner = "identity/mfa/postgres" },
		"contributor contract":  func(f *ssoEnforcementRecoveryTOTPFixture) { f.feature.Contributor.ContractID += ".alias" },
		"contributor version":   func(f *ssoEnforcementRecoveryTOTPFixture) { f.feature.Contributor.Version++ },
		"creation lifecycle":    func(f *ssoEnforcementRecoveryTOTPFixture) { f.life.BeforeVersion, f.life.AfterVersion = 0, 1 },
		"unchanged lifecycle":   func(f *ssoEnforcementRecoveryTOTPFixture) { f.life.AfterVersion = f.life.BeforeVersion },
		"jumped lifecycle":      func(f *ssoEnforcementRecoveryTOTPFixture) { f.life.AfterVersion++ },
		"wrapped lifecycle":     func(f *ssoEnforcementRecoveryTOTPFixture) { f.life.BeforeVersion, f.life.AfterVersion = ^uint64(0), 0 },
		"missing factor":        func(f *ssoEnforcementRecoveryTOTPFixture) { f.factorID = "" },
		"zero factor":           func(f *ssoEnforcementRecoveryTOTPFixture) { f.factorID = "AAAAAAAAAAAAAAAAAAAAAA" },
		"padded factor":         func(f *ssoEnforcementRecoveryTOTPFixture) { f.factorID += "==" },
		"zero enrollment":       func(f *ssoEnforcementRecoveryTOTPFixture) { f.expected.EnrollmentVersion = 0 },
		"zero factor authority": func(f *ssoEnforcementRecoveryTOTPFixture) { f.expected.AuthorityVersion = 0 },
		"unknown recovery field": func(f *ssoEnforcementRecoveryTOTPFixture) {
			f.command.Fields = append(f.command.Fields, identity.FeatureField{Name: "sso.enforcement.recovery.extra", Value: identity.FeatureValue{Kind: identity.FeatureBool}})
		},
		"recovery namespace root": func(f *ssoEnforcementRecoveryTOTPFixture) {
			f.command.Fields = append(f.command.Fields, identity.FeatureField{Name: "sso.enforcement.recovery", Value: identity.FeatureValue{Kind: identity.FeatureBool}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			input := ssoEnforcementRecoveryTOTPInput()
			mutate(&input)
			input.command.Binding = input.binding
			input.feature.Operation = input.command.Operation
			if err := input.scope(); err == nil {
				t.Fatal("foreign recovery factor authority admitted")
			}
		})
	}
}

func TestSSOEnforcementRecoveryTOTPScopeRequiresEveryExactLinkedField(t *testing.T) {
	for index := range 5 {
		field := ssoEnforcementRecoveryTOTPInput().command.Fields[index]
		for name, mutate := range map[string]func(*ssoEnforcementRecoveryTOTPFixture){
			"missing": func(f *ssoEnforcementRecoveryTOTPFixture) {
				f.command.Fields = append(f.command.Fields[:index], f.command.Fields[index+1:]...)
			},
			"duplicate": func(f *ssoEnforcementRecoveryTOTPFixture) {
				f.command.Fields = append(f.command.Fields, f.command.Fields[index])
			},
			"alias": func(f *ssoEnforcementRecoveryTOTPFixture) { f.command.Fields[index].Name += ".alias" },
			"wrong kind": func(f *ssoEnforcementRecoveryTOTPFixture) {
				f.command.Fields[index].Value = identity.FeatureValue{Kind: identity.FeatureBool}
			},
			"different value": func(f *ssoEnforcementRecoveryTOTPFixture) {
				if index < 3 {
					f.command.Fields[index].Value.Text += "-other"
				} else {
					f.command.Fields[index].Value.Uint64++
				}
			},
		} {
			t.Run(field.Name+"/"+name, func(t *testing.T) {
				input := ssoEnforcementRecoveryTOTPInput()
				mutate(&input)
				if err := input.scope(); err == nil {
					t.Fatal("missing or substituted recovery linkage admitted")
				}
			})
		}
	}
}

func TestSSOEnforcementRecoveryTOTPScopeRequiresExactWorkBinding(t *testing.T) {
	input := ssoEnforcementRecoveryTOTPInput()
	input.binding.CommandID = "AwMDAwMDAwMDAwMDAwMDAw"
	if err := input.scope(); err == nil {
		t.Fatal("substituted Work command admitted")
	}
	input = ssoEnforcementRecoveryTOTPInput()
	input.feature.Operation.SchemaID += ".alias"
	if err := input.scope(); err == nil {
		t.Fatal("substituted Work operation admitted")
	}
}

func TestSSOEnforcementRecoveryTOTPScopeRejectsNonNativeOrganizationID(t *testing.T) {
	input := ssoEnforcementRecoveryTOTPInput()
	input.binding.RecordID = "organization-ä"
	input.command.Binding = input.binding
	input.command.Fields[0].Value.Text = input.binding.RecordID
	if _, err := identity.NewFeatureCommand(input.command); err != nil {
		t.Fatal("non-ASCII organization must reach the stricter native SSO boundary", err)
	}
	if err := input.scope(); err == nil {
		t.Fatal("organization outside the native printable ASCII profile admitted")
	}
}

func TestRequireSSOEnforcementRecoveryTOTPRejectsUnownedInvocation(t *testing.T) {
	input := ssoEnforcementRecoveryTOTPInput()
	command, err := identity.NewFeatureCommand(input.command)
	if err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{nil, t.Context()} {
		if err := RequireSSOEnforcementRecoveryTOTP(ctx, kernel.Work{}, nil, command, input.actor, input.factorID, input.expected); err == nil {
			t.Fatal("unowned invocation borrowed recovery factor authority")
		}
	}
	if err := RequireSSOEnforcementRecoveryTOTP(t.Context(), kernel.Work{}, nil, identity.Command{}, input.actor, input.factorID, input.expected); err == nil {
		t.Fatal("missing original command borrowed recovery factor authority")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := RequireSSOEnforcementRecoveryTOTP(ctx, kernel.Work{}, nil, command, input.actor, input.factorID, input.expected); !errors.Is(err, context.Canceled) {
		t.Fatal("recovery TOTP guard lost cancellation", err)
	}
}
