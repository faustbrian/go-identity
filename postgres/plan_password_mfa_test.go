package postgres

import (
	"bytes"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func passwordMFAPlanFixture(t *testing.T) (identity.CommandBinding, CommandPlan) {
	t.Helper()
	b, p := magicLinkMFAPlanFixture(t)
	oldOwner := p.Feature.Contributor
	b.OperationID, b.SchemaID = "identity.password.signin", "password-signin"
	p.Feature.Operation = identity.FeatureOperation{Owner: "identity/password", OperationID: b.OperationID, SchemaID: b.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	p.Feature.Contributor = ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}
	for i, d := range p.Contributors {
		if d == oldOwner {
			p.Contributors[i] = p.Feature.Contributor
		}
	}
	// A password primary is a real comparison, not a consumed capability.
	p.Capability = nil
	p.Contributors = append(p.Contributors[:len(p.Contributors)-2:len(p.Contributors)-2], p.CapabilityIssuance.Contributor)
	p.CommandCounters = nil
	kept := make([]ContributorDescriptor, 0, len(p.Contributors))
	for _, d := range p.Contributors {
		if d != (ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1}) {
			kept = append(kept, d)
		}
	}
	p.Contributors = kept
	return b, p
}

func TestPasswordMFAFinalPreparationCannotReplaceOriginalScope(t *testing.T) {
	b, final := passwordMFAPlanFixture(t)
	original := final
	original.CapabilityIssuance = nil
	original.Contributors = append([]ContributorDescriptor(nil), final.Contributors[:len(final.Contributors)-1]...)
	if !preparationFinalDeclaration(b, original, final) {
		t.Fatal("password child cannot finish original preparation")
	}
	for _, change := range []func(*MFAContinuationPlan){
		func(m *MFAContinuationPlan) { m.UserID = "other" },
		func(m *MFAContinuationPlan) { m.PolicyVersion++ },
		func(m *MFAContinuationPlan) { m.FactorVersion++ },
		func(m *MFAContinuationPlan) { m.ScopeDigest[0]++ },
		func(m *MFAContinuationPlan) { m.ExpiresAt = m.ExpiresAt.Add(time.Second) },
	} {
		changed := final
		changed.MFAContinuation = cloneMFAContinuationPlan(final.MFAContinuation)
		change(changed.MFAContinuation)
		if preparationFinalDeclaration(b, original, changed) {
			t.Fatal("password challenge replaced original scope")
		}
	}
	initial := original
	initial.MFAContinuation = &MFAContinuationPlan{UserID: original.MFAContinuation.UserID, PolicyVersion: original.MFAContinuation.PolicyVersion, FactorVersion: original.MFAContinuation.FactorVersion}
	if !preparationFinalDeclaration(b, initial, final) {
		t.Fatal("password child cannot bind original journal-owned generation")
	}
}

func TestPasswordMFAPlanRejectsMissingScopeAndForeignProfiles(t *testing.T) {
	for name, change := range map[string]func(*CommandPlan){
		"missing challenge":            func(p *CommandPlan) { p.MFAContinuation = nil },
		"synthetic primary capability": func(p *CommandPlan) { p.Capability = &CapabilityPlan{} },
		"session event":                func(p *CommandPlan) { p.Lifecycle.EventType = "session.created.v1" },
		"changed child recipient":      func(p *CommandPlan) { p.CapabilityIssuance.MFAContinuationUserID = "other" },
		"recovery recipient union":     func(p *CommandPlan) { p.CapabilityIssuance.ResetRecipientUserID = p.MFAContinuation.UserID },
		"foreign owner":                func(p *CommandPlan) { p.Feature.Contributor.Owner = "other" },
		"missing factor":               func(p *CommandPlan) { p.MFAContinuation.FactorVersion = 0 },
		"excessive expiry":             func(p *CommandPlan) { p.MFAContinuation.ExpiresAt = p.MFAContinuation.IssuedAt.Add(6 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			b, p := passwordMFAPlanFixture(t)
			change(&p)
			if _, err := encodeFeaturePlan(b, [32]byte{1}, p); err == nil {
				t.Fatal("invalid password challenge admitted")
			}
		})
	}
}

func TestPasswordMFAPlanRetainsChallengeWithoutInventingPrimaryCapability(t *testing.T) {
	b, p := passwordMFAPlanFixture(t)
	wire, err := encodeFeaturePlan(b, [32]byte{1}, p)
	if err != nil {
		t.Fatal("password primary cannot declare challenge-only issuance", err)
	}
	got, err := decodeFeaturePlan(b, [32]byte{1}, wire)
	if err != nil || got.Capability != nil || got.MFAContinuation == nil || *got.MFAContinuation != *p.MFAContinuation || got.CapabilityIssuance == nil || got.CapabilityIssuance.Grants[0] != p.CapabilityIssuance.Grants[0] {
		t.Fatal("password challenge changed during recovery", err)
	}
	again, err := encodeFeaturePlan(b, [32]byte{1}, got)
	if err != nil || !bytes.Equal(wire, again) {
		t.Fatal("password challenge history is not canonical", err)
	}
	for i := range wire {
		if _, err := decodeFeaturePlan(b, [32]byte{1}, wire[:i]); err == nil {
			t.Fatal("truncated password challenge accepted", i)
		}
	}
}

func TestUsernameMFAChallengeRetainsOriginalAction(t *testing.T) {
	b, p := passwordMFAPlanFixture(t)
	b.OperationID, b.SchemaID = "identity.username.signin", "username-signin"
	p.Feature.Operation.Owner = "identity/username"
	p.Feature.Operation.OperationID, p.Feature.Operation.SchemaID = b.OperationID, b.SchemaID
	wire, err := encodeFeaturePlan(b, [32]byte{1}, p)
	if err != nil {
		t.Fatal("username password comparison cannot prepare its original MFA challenge", err)
	}
	got, err := decodeFeaturePlan(b, [32]byte{1}, wire)
	if err != nil || got.Feature == nil || got.Feature.Operation != p.Feature.Operation || got.MFAContinuation == nil || *got.MFAContinuation != *p.MFAContinuation {
		t.Fatal("username MFA challenge cannot recover its exact original operation", err)
	}
	if !bytes.Contains(wire, []byte("identity-username-mfa-challenge-v1")) {
		t.Fatal("username challenge reused a different origin's stored profile")
	}
	foreign := b
	foreign.OperationID, foreign.SchemaID = "identity.password.signin", "password-signin"
	if _, err := decodeFeaturePlan(foreign, [32]byte{1}, wire); err == nil {
		t.Fatal("username challenge was reinterpreted as email-password signin")
	}
	for _, origin := range []string{"password", "magic-link", "email-verification"} {
		changed := bytes.ReplaceAll(wire, []byte("identity-username-mfa-challenge-v1"), []byte("identity-"+origin+"-mfa-challenge-v1"))
		if _, err := decodeFeaturePlan(b, [32]byte{1}, changed); err == nil {
			t.Fatal("changed origin profile was accepted", origin)
		}
	}
}

func TestPhoneMFAChallengeRetainsOriginalAction(t *testing.T) {
	b, p := passwordMFAPlanFixture(t)
	b.OperationID, b.SchemaID = "identity.phone.password-signin", "phone-password-signin"
	p.Feature.Operation.Owner = "identity/phone"
	p.Feature.Operation.OperationID, p.Feature.Operation.SchemaID = b.OperationID, b.SchemaID
	wire, err := encodeFeaturePlan(b, [32]byte{1}, p)
	if err != nil {
		t.Fatal("verified phone password comparison cannot retain its TOTP challenge", err)
	}
	got, err := decodeFeaturePlan(b, [32]byte{1}, wire)
	if err != nil || got.Feature == nil || got.Feature.Operation != p.Feature.Operation || got.MFAContinuation == nil || *got.MFAContinuation != *p.MFAContinuation {
		t.Fatal("phone TOTP challenge cannot recover its original operation", err)
	}
	if !bytes.Contains(wire, []byte("identity-phone-mfa-challenge-v1")) {
		t.Fatal("phone comparison reused another primary's stored profile")
	}
	for _, origin := range []string{"password", "username", "magic-link", "email-verification"} {
		changed := bytes.ReplaceAll(wire, cborText("identity-phone-mfa-challenge-v1"), cborText("identity-"+origin+"-mfa-challenge-v1"))
		if _, err := decodeFeaturePlan(b, [32]byte{1}, changed); err == nil {
			t.Fatal("phone history accepted a substituted primary profile", origin)
		}
	}
	for _, operation := range [][2]string{{"identity.password.signin", "password-signin"}, {"identity.username.signin", "username-signin"}} {
		foreign := b
		foreign.OperationID, foreign.SchemaID = operation[0], operation[1]
		if _, err := decodeFeaturePlan(foreign, [32]byte{1}, wire); err == nil {
			t.Fatal("phone challenge was reinterpreted as another comparison")
		}
	}
}

func FuzzUsernameMFAOriginalChallenge(f *testing.F) {
	f.Add(uint32(0), byte(0))
	f.Add(uint32(1), byte(255))
	f.Fuzz(func(t *testing.T, index uint32, change byte) {
		b, p := passwordMFAPlanFixture(t)
		b.OperationID, b.SchemaID = "identity.username.signin", "username-signin"
		p.Feature.Operation.Owner = "identity/username"
		p.Feature.Operation.OperationID, p.Feature.Operation.SchemaID = b.OperationID, b.SchemaID
		wire, err := encodeFeaturePlan(b, [32]byte{1}, p)
		if err != nil {
			t.Fatal(err)
		}
		wire[uint64(index)%uint64(len(wire))] ^= change
		decoded, err := decodeFeaturePlan(b, [32]byte{1}, wire)
		if err != nil {
			return
		}
		again, err := encodeFeaturePlan(b, [32]byte{1}, decoded)
		if err != nil || !bytes.Equal(wire, again) || decoded.Feature.Operation.OperationID != "identity.username.signin" {
			t.Fatal("accepted original username challenge lost canonical action custody")
		}
	})
}

// A CAPTCHA-verified password challenge declares its one CAPTCHA use in the
// challenge plan; every field is bound and the use cannot be its own command.
func TestPasswordMFAChallengePlanCarriesCaptchaUse(t *testing.T) {
	b, p := passwordMFAPlanFixture(t)
	// The issuance participant stays last; the risk store joins before it.
	last := p.Contributors[len(p.Contributors)-1]
	p.Contributors = append(append(p.Contributors[:len(p.Contributors)-1:len(p.Contributors)-1], ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1}), last)
	at := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	p.CaptchaEvidence = &CaptchaEvidencePlan{IssuanceCommandID: "AQEBAQEBAQEBAQEBAQEBAQ", KeyVersion: 1, PolicyVersion: 3, OriginalSignature: [32]byte{1}, EvidenceDigest: [32]byte{2}, Signature: [32]byte{3}, IssuedAt: at, CheckedAt: at.Add(time.Nanosecond), ExpiresAt: at.Add(time.Minute)}
	if p.CaptchaEvidence.IssuanceCommandID == string(b.CommandID) {
		t.Fatal("fixture identities collide")
	}
	wire, err := encodeMFAContinuationPlanMode(b, [32]byte{1}, p, false)
	if err != nil {
		t.Fatal("CAPTCHA-verified password challenge plan refused", err)
	}
	decoded, err := decodeMFAContinuationPlanMode(b, [32]byte{1}, wire, false)
	if err != nil || decoded.CaptchaEvidence == nil || *decoded.CaptchaEvidence != *p.CaptchaEvidence {
		t.Fatal("CAPTCHA use lost in the password challenge plan", err)
	}
	counted := p
	counted.CommandCounters = &CommandCounterPlan{Fingerprint: [32]byte{4}, PolicyVersion: 3}
	wire, err = encodeMFAContinuationPlanMode(b, [32]byte{1}, counted, false)
	if err != nil {
		t.Fatal("CAPTCHA-verified password challenge with counters refused", err)
	}
	if decoded, err := decodeMFAContinuationPlanMode(b, [32]byte{1}, wire, false); err != nil || decoded.CaptchaEvidence == nil || decoded.CommandCounters == nil {
		t.Fatal("CAPTCHA use or counters lost in the password challenge plan", err)
	}
	self := p
	use := *p.CaptchaEvidence
	use.IssuanceCommandID = string(b.CommandID)
	self.CaptchaEvidence = &use
	if _, err := encodeMFAContinuationPlanMode(b, [32]byte{1}, self, false); err == nil {
		t.Fatal("a CAPTCHA use issued by the challenge command itself was admitted")
	}
	risk := p
	risk.RiskEvidence = &RiskEvidencePlan{PolicyVersion: 3}
	if _, err := encodeMFAContinuationPlanMode(b, [32]byte{1}, risk, false); err == nil {
		t.Fatal("risk evidence was admitted beside the CAPTCHA use")
	}
}
