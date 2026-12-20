package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func requiredPasswordChangePlanFixture(t *testing.T) (identity.CommandBinding, CommandPlan) {
	b, p := passwordMFAPlanFixture(t)
	user := p.MFAContinuation.UserID
	p.MFAContinuation = nil
	p.CapabilityIssuance.MFAContinuationUserID = ""
	p.CapabilityIssuance.RequiredPasswordChangeUserID = user
	p.CapabilityIssuance.Grants[0].Purpose = "identity.password.change"
	p.Lifecycle.EventType = "password.change.required.v1"
	return b, p
}

func TestRequiredPasswordChangePlanKeepsOriginalAnonymousSignin(t *testing.T) {
	b, p := requiredPasswordChangePlanFixture(t)
	wire, err := encodeFeaturePlan(b, [32]byte{1}, p)
	if err != nil {
		t.Fatal("required password change cannot declare existing one-use issuance", err)
	}
	got, err := decodeFeaturePlan(b, [32]byte{1}, wire)
	if err != nil || got.CapabilityIssuance == nil || got.CapabilityIssuance.RequiredPasswordChangeUserID != p.CapabilityIssuance.RequiredPasswordChangeUserID || got.Capability != nil || got.MFAContinuation != nil || got.Feature.Operation != p.Feature.Operation {
		t.Fatal("required change altered anonymous signin or borrowed MFA authority", err)
	}
	for name, edit := range map[string]func(*CommandPlan){
		"MFA target": func(p *CommandPlan) {
			p.CapabilityIssuance.MFAContinuationUserID = p.CapabilityIssuance.RequiredPasswordChangeUserID
		},
		"reset target": func(p *CommandPlan) {
			p.CapabilityIssuance.ResetRecipientUserID = p.CapabilityIssuance.RequiredPasswordChangeUserID
		},
		"session purpose":      func(p *CommandPlan) { p.CapabilityIssuance.Grants[0].Purpose = "identity.session.bearer-authorize" },
		"session lifecycle":    func(p *CommandPlan) { p.Lifecycle.EventType = "session.created.v1" },
		"foreign native owner": func(p *CommandPlan) { p.Feature.Contributor.Owner = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			b, invalid := requiredPasswordChangePlanFixture(t)
			edit(&invalid)
			if _, err := encodeFeaturePlan(b, [32]byte{1}, invalid); err == nil {
				t.Fatal("required change widened issuance profile")
			}
		})
	}
}
