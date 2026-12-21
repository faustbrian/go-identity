package postgres

import (
	"bytes"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func phoneOTPMFAPlanFixture(t *testing.T) (identity.CommandBinding, CommandPlan) {
	t.Helper()
	b, p := passwordMFAPlanFixture(t)
	b.OperationID, b.SchemaID = "identity.phone.signin", "identity.phone.signin.native-v1"
	p.Feature.Operation = identity.FeatureOperation{Owner: "identity/phone", OperationID: b.OperationID, SchemaID: b.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	old := p.Feature.Contributor
	p.Feature.Contributor = otpDescriptor()
	for i, d := range p.Contributors {
		if d == old {
			p.Contributors[i] = p.Feature.Contributor
		}
	}
	_, otp := otpPlanFixture(t)
	p.OTP = cloneOTPPlan(otp.OTP)
	p.MFAContinuation.PolicyVersion = b.PolicyVersion
	return b, p
}

func TestPhoneOTPMFAPlanRetainsOTPAndOneNonFinalChild(t *testing.T) {
	b, p := phoneOTPMFAPlanFixture(t)
	wire, err := encodeFeaturePlan(b, [32]byte{1}, p)
	if err != nil {
		t.Fatal("phone consuming OTP cannot declare its non-final MFA child", err)
	}
	got, err := decodeFeaturePlan(b, [32]byte{1}, wire)
	if err != nil || got.OTP == nil || *got.OTP != *p.OTP || got.MFAContinuation == nil || *got.MFAContinuation != *p.MFAContinuation || got.CapabilityIssuance == nil || got.CapabilityIssuance.Grants[0] != p.CapabilityIssuance.Grants[0] {
		t.Fatal("OTP or original MFA child lost in retained scope", err)
	}
	again, err := encodeFeaturePlan(b, [32]byte{1}, got)
	if err != nil || !bytes.Equal(wire, again) {
		t.Fatal("historical phone MFA scope changed", err)
	}
	for i := range wire {
		if _, err := decodeFeaturePlan(b, [32]byte{1}, wire[:i]); err == nil {
			t.Fatal("truncated phone MFA scope accepted")
		}
	}
	if _, err := decodeFeaturePlan(b, [32]byte{1}, append(wire, 0)); err == nil {
		t.Fatal("trailing phone MFA scope accepted")
	}
}

func TestPhoneOTPMFAPlanCannotSelectOrdinaryOTPOrSession(t *testing.T) {
	for name, change := range map[string]func(*identity.CommandBinding, *CommandPlan){
		"generic OTP": func(b *identity.CommandBinding, p *CommandPlan) {
			b.OperationID, b.SchemaID = "identity.otp.signin", "identity-otp-signin"
			p.Feature.Operation.Owner, p.Feature.Operation.OperationID, p.Feature.Operation.SchemaID = "identity/otp", b.OperationID, b.SchemaID
		},
		"no OTP":            func(_ *identity.CommandBinding, p *CommandPlan) { p.OTP = nil },
		"check only":        func(_ *identity.CommandBinding, p *CommandPlan) { p.OTP.Mode = OTPCheck },
		"session":           func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.EventType = "phone.signed-in.v1" },
		"another subject":   func(b *identity.CommandBinding, _ *CommandPlan) { b.UserID = "other" },
		"no original scope": func(_ *identity.CommandBinding, p *CommandPlan) { p.MFAContinuation.ScopeDigest = [32]byte{} },
		"foreign child":     func(_ *identity.CommandBinding, p *CommandPlan) { p.CapabilityIssuance.MFAContinuationUserID = "other" },
		"missing child": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance = nil
			p.Contributors = p.Contributors[:len(p.Contributors)-1]
		},
		"reusable child": func(_ *identity.CommandBinding, p *CommandPlan) { p.CapabilityIssuance.Grants[0].MaxUses = 2 },
		"different child": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance.Grants[0].CapabilityID = "other"
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, p := phoneOTPMFAPlanFixture(t)
			change(&b, &p)
			if _, err := encodeFeaturePlan(b, [32]byte{1}, p); err == nil {
				t.Fatal("foreign or session-producing phone MFA plan admitted")
			}
		})
	}
}

func FuzzPhoneOTPMFAPlanCanonicalScope(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0xa5})
	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > 65536 {
			return
		}
		b, p := phoneOTPMFAPlanFixture(t)
		if len(wire) == 0 {
			var err error
			wire, err = encodeFeaturePlan(b, [32]byte{1}, p)
			if err != nil {
				t.Fatal(err)
			}
		}
		got, err := decodeFeaturePlan(b, [32]byte{1}, wire)
		if err != nil {
			return
		}
		if wire[0] == 0xa5 && (got.MFAContinuation == nil || got.OTP == nil || got.CapabilityIssuance == nil) {
			t.Fatal("decoded selected envelope lost original consuming scope")
		}
		again, err := encodeFeaturePlan(b, [32]byte{1}, got)
		if err != nil || !bytes.Equal(again, wire) {
			t.Fatal("accepted noncanonical phone MFA history", err)
		}
	})
}
