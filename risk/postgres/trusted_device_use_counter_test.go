package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

func trustedDeviceUseCounterFixture(t *testing.T) (*Repository, identity.Command, risk.Subject, kernel.CapabilityPlan, kernel.MFACompletionPlan, time.Time) {
	t.Helper()
	r, err := NewRepository(protectedConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := protectedCommand(t, "device-counter-tenant").Feature()
	s.Operation = identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-use", SchemaID: "mfa-trusted-device-use", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	s.Binding.UserID, s.Binding.RecordID, s.Binding.AnonymousFlowID = "", "", "bbbbbbbbbbbbbbbbbbbbbg"
	// This pure mapping fixture does not establish native device authentication.
	s.Fields = []identity.FeatureField{textField("device.id", "AAAAAAAAAAAAAAAAAAAABQ")}
	cookie := auth.NewBearerCredential(strings.Repeat("A", 43))
	c, err := identity.NewFeaturePreAuthCommand(s, cookie)
	if err != nil {
		t.Fatal(err)
	}
	child := kernel.CapabilityPlan{CapabilityID: "AgICAgICAgICAgICAgICAg", Purpose: "identity.mfa.complete", MaxUses: 1}
	completion := kernel.MFACompletionPlan{ID: identity.CommandID(child.CapabilityID), UserID: "subject", ScopeDigest: [32]byte{1}, PolicyVersion: 9, FactorVersion: 3, ContinuationVersion: 1}
	subject := risk.Subject{User: "subject", Network: "192.0.2.1"}
	at := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	return r, c, subject, child, completion, at
}

func TestTrustedDeviceUseCounterPreservesOriginalBrowserAndChild(t *testing.T) {
	r, original, subject, child, completion, at := trustedDeviceUseCounterFixture(t)
	mapped, plan, err := r.PrepareMFACompletionCommandCounters(original, subject, child, completion, at)
	if err != nil {
		t.Fatalf("trusted-device completion counter mapping rejected: %v", err)
	}
	if err := r.ValidateCommandCounters(mapped, plan); err != nil {
		t.Fatalf("counter projection cannot be restored: %v", err)
	}
	wantCookie, _ := original.PreAuthCookie()
	if got, ok := mapped.PreAuthCookie(); !ok || got != wantCookie {
		t.Fatal("counter mapping lost original browser custody")
	}
	_, code := mapped.OneTimeCode()
	_, recovery := mapped.RecoveryCode()
	_, session := mapped.SessionToken()
	s, _ := mapped.Feature()
	originalSpec, _ := original.Feature()
	if code || recovery || session || s.Binding != originalSpec.Binding || s.Operation != originalSpec.Operation {
		t.Fatal("trusted-device mapping fabricated a factor, session or command subject")
	}
	deviceRetained := false
	for _, field := range s.Fields {
		if field.Name == "device.id" {
			deviceRetained = field.Value.Kind == identity.FeatureText && field.Value.Text == "AAAAAAAAAAAAAAAAAAAABQ"
		}
	}
	if !deviceRetained {
		t.Fatal("counter mapping changed native device fields")
	}
	native, err := r.restoreCounter(mapped, plan)
	if err != nil || native.scope.Operation != "identity.mfa.trusted-device-use" || native.subject != subject || native.capabilityID != child.CapabilityID {
		t.Fatal("counter mapping changed original operation, subject or child")
	}
	binding := native.command.Bindings()
	if binding.Phase != risk.ReserveWithCommand || binding.Window != 15*time.Minute || binding.Limit != 5 || len(binding.Targets) != 4 || binding.Targets[2].Dimension != risk.CapabilityDimension {
		t.Fatal("device use changed protected policy or substituted a session dimension")
	}
	if err := native.validateAt(at.Add(15*time.Minute - time.Microsecond)); err != nil {
		t.Fatal("counter evidence expired before its original deadline")
	}
	if err := native.validateAt(at.Add(15 * time.Minute)); err == nil {
		t.Fatal("counter evidence renewed at its exclusive original expiry")
	}
	if _, _, err := r.PrepareCommandCounters(original, subject, at); !errors.Is(err, risk.ErrInvalidCounterCommand) {
		t.Fatal("ordinary session-based mapping admitted anonymous device use")
	}
	if _, err := r.ReserveCommandCounters(context.Background(), kernel.CommandCounterWork{}); err == nil {
		t.Fatal("pure mapping supplied reservation authority")
	}
	if err := r.CheckCommandCounters(context.Background(), kernel.CommandCounterAdmissionWork{}); err == nil {
		t.Fatal("pure mapping supplied current allowance")
	}
}

func TestTrustedDeviceUseCounterRejectsForeignCompletionAndScalarSession(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*risk.Subject, *kernel.CapabilityPlan, *kernel.MFACompletionPlan)
	}{
		{"foreign subject", func(s *risk.Subject, _ *kernel.CapabilityPlan, _ *kernel.MFACompletionPlan) { s.User = "other" }},
		{"scalar session", func(s *risk.Subject, _ *kernel.CapabilityPlan, _ *kernel.MFACompletionPlan) { s.Session = "invented" }},
		{"recipient substitute", func(s *risk.Subject, _ *kernel.CapabilityPlan, _ *kernel.MFACompletionPlan) {
			s.IdentifierDigest = "recipient"
		}},
		{"foreign child", func(_ *risk.Subject, c *kernel.CapabilityPlan, _ *kernel.MFACompletionPlan) {
			c.CapabilityID = "AwMDAwMDAwMDAwMDAwMDAw"
		}},
		{"foreign purpose", func(_ *risk.Subject, c *kernel.CapabilityPlan, _ *kernel.MFACompletionPlan) {
			c.Purpose = "identity.mfa.trusted-device-use"
		}},
		{"reusable child", func(_ *risk.Subject, c *kernel.CapabilityPlan, _ *kernel.MFACompletionPlan) { c.MaxUses = 2 }},
		{"missing continuation", func(_ *risk.Subject, _ *kernel.CapabilityPlan, p *kernel.MFACompletionPlan) {
			p.ScopeDigest = [32]byte{}
		}},
		{"missing continuation version", func(_ *risk.Subject, _ *kernel.CapabilityPlan, p *kernel.MFACompletionPlan) {
			p.ContinuationVersion = 0
		}},
		{"missing factor version", func(_ *risk.Subject, _ *kernel.CapabilityPlan, p *kernel.MFACompletionPlan) { p.FactorVersion = 0 }},
		{"missing policy version", func(_ *risk.Subject, _ *kernel.CapabilityPlan, p *kernel.MFACompletionPlan) { p.PolicyVersion = 0 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, original, subject, child, completion, at := trustedDeviceUseCounterFixture(t)
			test.change(&subject, &child, &completion)
			mapped, plan, err := r.PrepareMFACompletionCommandCounters(original, subject, child, completion, at)
			if !errors.Is(err, risk.ErrInvalidCounterCommand) || mapped != (identity.Command{}) || plan != (kernel.CommandCounterPlan{}) {
				t.Fatal("foreign completion or fabricated dimension admitted")
			}
		})
	}
}

func TestTrustedDeviceUseCounterRejectsOtherOperationAndCodeCustody(t *testing.T) {
	r, original, subject, child, completion, at := trustedDeviceUseCounterFixture(t)
	for _, operation := range []string{"identity.mfa.trusted-device-verify", "trusted-device-use", "identity.mfa.Trusted-device-use", "identity.mfa.trusted-device-use ", "identity.mfa.trusted-device-use-all"} {
		t.Run(operation, func(t *testing.T) {
			s, _ := original.Feature()
			s.Operation.OperationID, s.Binding.OperationID = operation, operation
			cookie, _ := original.PreAuthCookie()
			c, err := identity.NewFeaturePreAuthCommand(s, cookie)
			if err != nil {
				return // The command constructor itself may reject the alias.
			}
			if _, _, err := r.PrepareMFACompletionCommandCounters(c, subject, child, completion, at); !errors.Is(err, risk.ErrInvalidCounterCommand) {
				t.Fatal("noncanonical operation admitted")
			}
		})
	}
	s, _ := original.Feature()
	cookie, _ := original.PreAuthCookie()
	code, _ := proofauth.NewOneTimeCode("123456")
	withCode, err := identity.NewFeatureOneTimeCodePreAuthCommand(s, code, cookie)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.PrepareMFACompletionCommandCounters(withCode, subject, child, completion, at); !errors.Is(err, risk.ErrInvalidCounterCommand) {
		t.Fatal("trusted device accepted fabricated one-time-code custody")
	}
	recovery, _ := proofauth.NewRecoveryCode("synthetic-recovery-code")
	withRecovery, err := identity.NewFeatureRecoveryCodePreAuthCommand(s, recovery, cookie)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.PrepareMFACompletionCommandCounters(withRecovery, subject, child, completion, at); !errors.Is(err, risk.ErrInvalidCounterCommand) {
		t.Fatal("trusted device accepted fabricated recovery-code custody")
	}
}

func TestTrustedDeviceUseCounterRestoreRejectsChangedNativeScope(t *testing.T) {
	r, original, subject, child, completion, at := trustedDeviceUseCounterFixture(t)
	mapped, plan, err := r.PrepareMFACompletionCommandCounters(original, subject, child, completion, at)
	if err != nil {
		t.Fatalf("trusted-device completion counter mapping rejected: %v", err)
	}
	cookie, _ := original.PreAuthCookie()
	for _, test := range []struct {
		name   string
		change func(*identity.FeatureCommandSpec)
	}{
		{"foreign tenant", func(s *identity.FeatureCommandSpec) { s.Binding.TenantID = "other" }},
		{"foreign attempt", func(s *identity.FeatureCommandSpec) { s.Binding.CommandID = "AAAAAAAAAAAAAAAAAAAABg" }},
		{"TOTP operation", func(s *identity.FeatureCommandSpec) {
			s.Operation.OperationID, s.Operation.SchemaID = "identity.mfa.totp-verify", "mfa-totp-verify"
			s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
		}},
		{"foreign owner", func(s *identity.FeatureCommandSpec) { s.Operation.Owner = "other/mfa" }},
		{"foreign schema", func(s *identity.FeatureCommandSpec) {
			s.Operation.SchemaID, s.Binding.SchemaID = "mfa-totp-verify", "mfa-totp-verify"
		}},
		{"foreign child", func(s *identity.FeatureCommandSpec) {
			replaceTrustedDeviceCounterText(s, "counter.capability", "AwMDAwMDAwMDAwMDAwMDAw")
		}},
		{"foreign subject", func(s *identity.FeatureCommandSpec) { replaceTrustedDeviceCounterText(s, "counter.subject", "other") }},
		{"fabricated session", func(s *identity.FeatureCommandSpec) {
			replaceTrustedDeviceCounterText(s, "counter.session", "invented")
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, _ := mapped.Feature()
			test.change(&s)
			changed, err := identity.NewFeaturePreAuthCommand(s, cookie)
			if err == nil && r.ValidateCommandCounters(changed, plan) == nil {
				t.Fatal("changed native scope adopted original counter plan")
			}
		})
	}
	s, _ := mapped.Feature()
	bare, err := identity.NewFeatureCommand(s)
	if err != nil || r.ValidateCommandCounters(bare, plan) == nil {
		t.Fatal("counter restoration did not require original browser custody")
	}
	code, _ := proofauth.NewOneTimeCode("123456")
	withCode, err := identity.NewFeatureOneTimeCodePreAuthCommand(s, code, cookie)
	if err != nil || r.ValidateCommandCounters(withCode, plan) == nil {
		t.Fatal("counter restoration accepted substituted code-verification custody")
	}
}

func replaceTrustedDeviceCounterText(s *identity.FeatureCommandSpec, name, value string) {
	for i := range s.Fields {
		if s.Fields[i].Name == name {
			s.Fields[i].Value.Text = value
		}
	}
}
