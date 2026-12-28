package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

func TestActiveSecurityKeyPrimaryRejectsAbsentCurrentSession(t *testing.T) {
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []*PasswordActiveTOTPPrimarySource{nil, {}} {
		if primary, err := source.PrepareSecurityKeyStepUpOptions(t.Context(), mfa.SecurityKeyStepUpOptionsRequest{}, command); err == nil || primary != nil {
			t.Fatal("unowned security-key step-up options returned session custody")
		}
		if primary, err := source.PrepareSecurityKeyStepUpVerify(t.Context(), mfa.SecurityKeyStepUpVerifyRequest{}); err == nil || primary != nil {
			t.Fatal("unowned security-key step-up verify returned session custody")
		}
	}
}

// The step-up options command is record-free and verify names its factor;
// each borrows session custody only under its exact schema.
func TestSecurityKeyStepUpSessionCustodyRequiresExactSelectedSchema(t *testing.T) {
	for _, profile := range []struct {
		operation, schema string
		record            bool
	}{
		{"identity.mfa.security-key-step-up-options", "mfa-security-key-step-up-options", false},
		{"identity.mfa.security-key-step-up-verify", "mfa-security-key-step-up-verify", true},
	} {
		t.Run(profile.operation, func(t *testing.T) {
			g, input := mfaActionSessionFixture(t)
			p, _ := input.Command.Feature()
			bearer, _ := input.Command.SessionToken()
			p.Binding.OperationID, p.Binding.SchemaID = profile.operation, profile.schema
			p.Operation.OperationID, p.Operation.SchemaID = profile.operation, profile.schema
			if !profile.record {
				p.Binding.RecordID, p.Operation.RecordRequirement = "", identity.FeatureRecordOmitted
			}
			var err error
			input.Command, err = identity.NewFeatureSessionCommand(p, bearer)
			if err != nil || g.originalInput(input) != nil {
				t.Fatal("exact security-key step-up custody rejected", err)
			}
			for _, schema := range []string{"mfa-security-key-assert-options", "mfa-security-key-register-verify", "mfa-otp-step-up"} {
				p.Binding.SchemaID, p.Operation.SchemaID = schema, schema
				input.Command, err = identity.NewFeatureSessionCommand(p, bearer)
				if err != nil {
					t.Fatal(err)
				}
				if g.originalInput(input) == nil {
					t.Fatal("security-key step-up borrowed another profile's session custody", schema)
				}
			}
		})
	}
}

// The session primary builds the record-free options command and the
// factor-named verify command for the exact step-up operations.
func TestSecurityKeyStepUpPrimaryCommandsMatchTheirOperations(t *testing.T) {
	guard, input := mfaActionSessionFixture(t)
	spec, _ := input.Command.Feature()
	bearer, _ := input.Command.SessionToken()
	source := &PasswordActiveTOTPPrimarySource{sessions: &session.SessionService{}, guard: guard, config: PasswordActiveTOTPPrimaryConfig{
		Session:  SessionServiceConfig{Repository: guard.config, Profile: guard.profile, Validation: session.ServiceConfig{LookupKeys: []session.DigestKey{input.LookupKey}}},
		CSRFKeys: []session.CSRFKey{input.CSRFKey},
	}}
	for _, profile := range []struct {
		operation, schema, record string
		want                      identity.FeatureRecordRequirement
	}{
		{"identity.mfa.security-key-step-up-options", "mfa-security-key-step-up-options", "", identity.FeatureRecordOmitted},
		{"identity.mfa.security-key-step-up-verify", "mfa-security-key-step-up-verify", spec.Binding.RecordID, identity.FeatureRecordRequired},
	} {
		b := spec.Binding
		b.OperationID, b.SchemaID, b.RecordID = profile.operation, profile.schema, profile.record
		p := &passwordActiveTOTPPrimary{source: source, request: activeSessionRequest{TenantID: b.TenantID, UserID: b.UserID, CommandID: b.CommandID, OperationID: profile.operation, Session: bearer, CSRFToken: input.CSRFToken}, original: input.Original, until: input.ValidUntil}
		command, err := p.Command(b, nil)
		if err != nil {
			t.Fatal("step-up command refused", profile.operation, err)
		}
		feature, ok := command.Feature()
		if !ok || feature.Operation.RecordRequirement != profile.want || feature.Binding.RecordID != profile.record {
			t.Fatal("step-up command has the wrong record requirement", profile.operation)
		}
		other := b
		other.OperationID, other.SchemaID = "identity.mfa.security-key-assert-options", "mfa-security-key-assert-options"
		if _, err := p.Command(other, nil); err == nil {
			t.Fatal("the step-up primary built another operation's command")
		}
	}
}
