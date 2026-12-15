package postgres

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestPasskeyCaptchaBridgePlanDecodesRetainedAnonymousScope(t *testing.T) {
	_, p := captchaUsePlanFixture(t)
	c := p.CaptchaEvidence
	wire := cborMap(map[string][]byte{
		"profile":                       cborText("identity-passkey-signin-captcha-bridge-v1"),
		"passkey_signin_anonymous_flow": cborText("original-browser-flow"),
		"issuance_command_id":           cborText(c.IssuanceCommandID),
		"key_version":                   cborUint(uint64(c.KeyVersion)), "policy_version": cborUint(c.PolicyVersion),
		"original_signature": cborBytes(c.OriginalSignature[:]), "evidence_digest": cborBytes(c.EvidenceDigest[:]), "signature": cborBytes(c.Signature[:]),
		"issued_at": cborText(c.IssuedAt.Format(time.RFC3339Nano)), "checked_at": cborText(c.CheckedAt.Format(time.RFC3339Nano)), "expires_at": cborText(c.ExpiresAt.Format(time.RFC3339Nano)),
	})
	r := planReader{attributeReader: attributeReader{data: wire}, ok: true}
	got := readCaptchaEvidencePlan(&r)
	if !r.ok || len(r.data) != 0 || !bytes.Equal(encodeCaptchaEvidencePlan(got), wire) {
		t.Fatal("original anonymous CAPTCHA scope cannot survive canonical historical decoding")
	}
}

func passkeyCaptchaBridgePlanFixture(t testing.TB, withMFA bool) (identity.CommandBinding, CommandPlan) {
	t.Helper()
	b, p := passkeyMFAPlanFixture(t)
	issuance := p.Contributors[len(p.Contributors)-1]
	p.Contributors = append([]ContributorDescriptor(nil), p.Contributors[:len(p.Contributors)-1]...)
	p.Contributors = append(p.Contributors, ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1})
	if withMFA {
		p.Contributors = append(p.Contributors, issuance)
	} else {
		p.MFAContinuation, p.CapabilityIssuance = nil, nil
		p.SubjectType = "session"
		p.Lifecycle = &LifecyclePlan{EventType: "session.created.v1", AfterVersion: 1}
	}
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	p.CaptchaEvidence = &CaptchaEvidencePlan{
		IssuanceCommandID: "AgICAgICAgICAgICAgICAg", KeyVersion: 1, PolicyVersion: 3,
		OriginalSignature: [32]byte{1}, EvidenceDigest: [32]byte{2}, Signature: [32]byte{3},
		IssuedAt: at, CheckedAt: at.Add(time.Microsecond), ExpiresAt: at.Add(time.Minute),
		PasskeySigninAnonymousFlow: "original-browser-flow",
	}
	return b, p
}

func TestPasskeyCaptchaBridgePlanRoundTripsOnlyExactRetainedScope(t *testing.T) {
	for _, withMFA := range []bool{false, true} {
		for _, withCounters := range []bool{false, true} {
			b, p := passkeyCaptchaBridgePlanFixture(t, withMFA)
			if withCounters {
				p.CommandCounters = &CommandCounterPlan{PolicyVersion: p.CaptchaEvidence.PolicyVersion, Fingerprint: [32]byte{8}}
			}
			wire, err := encodeFeaturePlan(b, [32]byte{1}, p)
			if err != nil {
				t.Fatal("exact bridge declaration rejected", withMFA, withCounters, err)
			}
			got, err := decodeFeaturePlan(b, [32]byte{1}, wire)
			if err != nil || got.CaptchaEvidence == nil || *got.CaptchaEvidence != *p.CaptchaEvidence || (got.MFAContinuation == nil) != !withMFA {
				t.Fatal("retained original scope or MFA selection lost", withMFA, withCounters, err)
			}
			base, err := FeaturePlanDigest(b, [32]byte{1}, p)
			if err != nil {
				t.Fatal(err)
			}
			p.CaptchaEvidence = cloneCaptchaEvidencePlan(p.CaptchaEvidence)
			p.CaptchaEvidence.PasskeySigninAnonymousFlow = "another-original-browser"
			changed, err := FeaturePlanDigest(b, [32]byte{1}, p)
			if err != nil || changed == base {
				t.Fatal("original anonymous scope omitted from immutable plan digest", err)
			}
			if got.CaptchaEvidence.PasskeySigninAnonymousFlow != "original-browser-flow" {
				t.Fatal("restored original scope aliases caller input")
			}
		}
	}
}

func TestPasskeyCaptchaBridgePlanRejectsForeignProfileOrFinalAuthority(t *testing.T) {
	for name, mutate := range map[string]func(*identity.CommandBinding, *CommandPlan){
		"generic CAPTCHA without bridge": func(_ *identity.CommandBinding, p *CommandPlan) { p.CaptchaEvidence.PasskeySigninAnonymousFlow = "" },
		"oversized original flow": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CaptchaEvidence.PasskeySigninAnonymousFlow = strings.Repeat("a", 129)
		},
		"invalid original flow": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CaptchaEvidence.PasskeySigninAnonymousFlow = "original flow"
		},
		"anonymous final binding": func(b *identity.CommandBinding, _ *CommandPlan) {
			b.UserID, b.AnonymousFlowID = "", "original-browser-flow"
		},
		"service final actor": func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorKind = authorization.SubjectServiceAccount },
		"foreign final actor": func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorID = "other" },
		"foreign record":      func(b *identity.CommandBinding, _ *CommandPlan) { b.RecordID = "other" },
		"foreign owner":       func(_ *identity.CommandBinding, p *CommandPlan) { p.Feature.Contributor.Owner = "other/postgres" },
		"options": func(b *identity.CommandBinding, p *CommandPlan) {
			b.OperationID = "identity.passkey.signin-options"
			p.Feature.Operation.OperationID = b.OperationID
		},
		"registration": func(b *identity.CommandBinding, p *CommandPlan) {
			b.OperationID = "identity.passkey.register-verify"
			p.Feature.Operation.OperationID = b.OperationID
		},
		"security-key MFA": func(b *identity.CommandBinding, p *CommandPlan) {
			b.OperationID = "identity.mfa.security-key-assert-verify"
			p.Feature.Operation.OperationID = b.OperationID
		},
		"different schema": func(b *identity.CommandBinding, p *CommandPlan) {
			b.SchemaID = "other"
			p.Feature.Operation.SchemaID = b.SchemaID
		},
		"replay issuance": func(_ *identity.CommandBinding, p *CommandPlan) { p.CaptchaReplayReservation = true },
		"renewed evidence lifetime": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CaptchaEvidence.ExpiresAt = p.CaptchaEvidence.IssuedAt.Add(3 * time.Minute)
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, p := passkeyCaptchaBridgePlanFixture(t, false)
			mutate(&b, &p)
			if _, err := FeaturePlanDigest(b, [32]byte{1}, p); err == nil {
				t.Fatal("foreign profile or caller scalar authority admitted")
			}
		})
	}
	legacyBinding, legacy := captchaUsePlanFixture(t)
	legacy.CaptchaEvidence.PasskeySigninAnonymousFlow = "original-browser-flow"
	if _, err := FeaturePlanDigest(legacyBinding, [32]byte{1}, legacy); err == nil {
		t.Fatal("legacy profile borrowed passkey-only retained scope")
	}
}

func TestPasskeyCaptchaBridgePlanMFARetainsSideEffectRestrictions(t *testing.T) {
	for name, mutate := range map[string]func(*CommandPlan){
		"arbitrary CAPTCHA":    func(p *CommandPlan) { p.CaptchaEvidence.PasskeySigninAnonymousFlow = "" },
		"premature session":    func(p *CommandPlan) { p.Lifecycle.EventType = "session.created.v1" },
		"synthetic capability": func(p *CommandPlan) { p.Capability = &CapabilityPlan{} },
		"foreign MFA user":     func(p *CommandPlan) { p.MFAContinuation.UserID = "other" },
		"foreign issuance":     func(p *CommandPlan) { p.CapabilityIssuance.MFAContinuationUserID = "other" },
		"foreign CAPTCHA policy": func(p *CommandPlan) {
			p.CommandCounters = &CommandCounterPlan{PolicyVersion: p.CaptchaEvidence.PolicyVersion + 1, Fingerprint: [32]byte{1}}
		},
		"foreign risk":     func(p *CommandPlan) { p.RiskEvidence = &RiskEvidencePlan{} },
		"foreign OTP":      func(p *CommandPlan) { p.OTP = &OTPAttemptPlan{} },
		"foreign delivery": func(p *CommandPlan) { p.Delivery = &DeliveryPlan{} },
		"registration":     func(p *CommandPlan) { p.PasskeyRegistration = &PasskeyRegistrationPlan{} },
	} {
		t.Run(name, func(t *testing.T) {
			b, p := passkeyCaptchaBridgePlanFixture(t, true)
			mutate(&p)
			if validPasskeyMFAPlanMode(b, p, false) {
				t.Fatal("CAPTCHA bridge relaxed existing passkey MFA side-effect restrictions")
			}
		})
	}
}

func TestPasskeyCaptchaBridgePlanMFAPreparationRetainsCounterBridge(t *testing.T) {
	for _, withCounters := range []bool{false, true} {
		b, p := passkeyCaptchaBridgePlanFixture(t, true)
		p.CapabilityIssuance = nil
		p.Contributors = p.Contributors[:len(p.Contributors)-1]
		if withCounters {
			p.CommandCounters = &CommandCounterPlan{PolicyVersion: p.CaptchaEvidence.PolicyVersion, Fingerprint: [32]byte{8}}
		}
		wire, err := encodeFeaturePlan(b, [32]byte{1}, p)
		if err != nil {
			t.Fatal("challenge preparation could not retain original CAPTCHA bridge", withCounters, err)
		}
		got, err := decodeFeaturePlan(b, [32]byte{1}, wire)
		if err != nil || got.MFAContinuation == nil || *got.MFAContinuation != *p.MFAContinuation || got.CapabilityIssuance != nil || got.CaptchaEvidence == nil || *got.CaptchaEvidence != *p.CaptchaEvidence {
			t.Fatal("unwrapped MFA preparation lost exact retained scope", withCounters, err)
		}
	}
}

func TestPasskeyCaptchaBridgePlanRejectsMalformedExtendedCustody(t *testing.T) {
	_, p := passkeyCaptchaBridgePlanFixture(t, false)
	wire := encodeCaptchaEvidencePlan(p.CaptchaEvidence)
	for name, malformed := range map[string][]byte{
		"unknown profile": bytes.Replace(wire, []byte(passkeySigninCaptchaBridgeProfile), []byte("identity-passkey-signin-captcha-bridge-v2"), 1),
		"unknown field":   bytes.Replace(wire, []byte("passkey_signin_anonymous_flow"), []byte("passkey_signin_anonymous_flox"), 1),
		"truncated":       wire[:len(wire)-1],
		"wrong map size":  append([]byte{0xaa}, wire[1:]...),
		"duplicate field": bytes.Replace(wire, cborText("policy_version"), cborText("key_version"), 1),
	} {
		t.Run(name, func(t *testing.T) {
			r := planReader{attributeReader: attributeReader{data: malformed}, ok: true}
			readCaptchaEvidencePlan(&r)
			if r.ok {
				t.Fatal("malformed extended custody accepted")
			}
		})
	}
	// An explicitly empty extension cannot be normalized into the historical
	// nine-field form: a selected bridge must retain its original flow.
	emptyFlow := bytes.Replace(wire, cborText("original-browser-flow"), cborText(""), 1)
	r := planReader{attributeReader: attributeReader{data: emptyFlow}, ok: true}
	readCaptchaEvidencePlan(&r)
	if r.ok {
		t.Fatal("empty bridge extension treated as a legacy default")
	}
}

func FuzzPasskeyCaptchaBridgePlan(f *testing.F) {
	for _, withMFA := range []bool{false, true} {
		b, p := passkeyCaptchaBridgePlanFixture(f, withMFA)
		wire, err := encodeFeaturePlan(b, [32]byte{1}, p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(withMFA, wire)
	}
	f.Fuzz(func(t *testing.T, withMFA bool, wire []byte) {
		if len(wire) > 65536 {
			return
		}
		b, _ := passkeyCaptchaBridgePlanFixture(t, withMFA)
		p, err := decodeFeaturePlan(b, [32]byte{1}, wire)
		if err != nil {
			return
		}
		canonical, err := encodeFeaturePlan(b, [32]byte{1}, p)
		if err != nil || !bytes.Equal(canonical, wire) {
			t.Fatal("accepted noncanonical retained-scope bridge", err)
		}
	})
}

func TestPasskeyCaptchaBridgePlanPreservesLegacyNineFieldEncoding(t *testing.T) {
	_, p := captchaUsePlanFixture(t)
	wire := encodeCaptchaEvidencePlan(p.CaptchaEvidence)
	if len(wire) == 0 || wire[0] != 0xa9 || bytes.Contains(wire, []byte("profile")) || bytes.Contains(wire, []byte("passkey_signin_anonymous_flow")) {
		t.Fatal("legacy CAPTCHA defaults acquired new encoding")
	}
	r := planReader{attributeReader: attributeReader{data: wire}, ok: true}
	got := readCaptchaEvidencePlan(&r)
	if !r.ok || len(r.data) != 0 || *got != *p.CaptchaEvidence || !bytes.Equal(encodeCaptchaEvidencePlan(got), wire) {
		t.Fatal("legacy CAPTCHA declaration changed")
	}
}

func TestPasskeyCaptchaBridgePreparationRetainsOriginalUse(t *testing.T) {
	for _, ungenerated := range []bool{false, true} {
		b, final := passkeyCaptchaBridgePlanFixture(t, true)
		original := final
		original.CapabilityIssuance = nil
		original.Contributors = append([]ContributorDescriptor(nil), final.Contributors[:len(final.Contributors)-1]...)
		if ungenerated {
			original.MFAContinuation = &MFAContinuationPlan{UserID: b.UserID, PolicyVersion: final.MFAContinuation.PolicyVersion, FactorVersion: final.MFAContinuation.FactorVersion}
		}
		if preparationProtected(original) || !preparationRetainsDeclaration(original) || !preparationFinalDeclaration(b, original, final) {
			t.Fatal("exact passkey MFA CAPTCHA cannot retain original use through child generation", ungenerated)
		}
		for name, mutate := range map[string]func(*CaptchaEvidencePlan){
			"original anonymous flow": func(p *CaptchaEvidencePlan) { p.PasskeySigninAnonymousFlow = "other-original" },
			"issuance command":        func(p *CaptchaEvidencePlan) { p.IssuanceCommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
			"original signature":      func(p *CaptchaEvidencePlan) { p.OriginalSignature[0]++ },
			"use signature":           func(p *CaptchaEvidencePlan) { p.Signature[0]++ },
			"evidence digest":         func(p *CaptchaEvidencePlan) { p.EvidenceDigest[0]++ },
			"issuance time":           func(p *CaptchaEvidencePlan) { p.IssuedAt = p.IssuedAt.Add(-time.Second) },
			"checked time":            func(p *CaptchaEvidencePlan) { p.CheckedAt = p.CheckedAt.Add(time.Second) },
			"expiry":                  func(p *CaptchaEvidencePlan) { p.ExpiresAt = p.ExpiresAt.Add(time.Second) },
		} {
			t.Run(name, func(t *testing.T) {
				changed := final
				changed.CaptchaEvidence = cloneCaptchaEvidencePlan(final.CaptchaEvidence)
				mutate(changed.CaptchaEvidence)
				if preparationFinalDeclaration(b, original, changed) {
					t.Fatal("MFA generation replaced or renewed original CAPTCHA use")
				}
			})
		}
		withoutOriginal := original
		withoutOriginal.CaptchaEvidence = nil
		if preparationFinalDeclaration(b, withoutOriginal, final) {
			t.Fatal("MFA restoration introduced CAPTCHA use not selected before generation")
		}
		removed := final
		removed.CaptchaEvidence = nil
		if preparationFinalDeclaration(b, original, removed) {
			t.Fatal("MFA restoration dropped original CAPTCHA use")
		}
	}
}

// This exact native-owner seam proves coordinator admission, not WebAuthn or
// risk cryptography. The real risk owner separately authenticates bridge MACs.
type passkeyCaptchaPreparationOwner struct {
	captchaUseReservationProbe
	command identity.Command
	plan    CaptchaEvidencePlan
}

func (p *passkeyCaptchaPreparationOwner) ValidateCaptchaUseCommand(command identity.Command, plan CaptchaEvidencePlan) error {
	if p.deny || command != p.command || plan != p.plan {
		return identity.ForbiddenError{}
	}
	return nil
}

func TestPasskeyCaptchaBridgePreparationAuthenticatesOriginalNativeCommand(t *testing.T) {
	c, _, _ := coordinatorFixture(t)
	b, p := passkeyCaptchaBridgePlanFixture(t, true)
	issuance := p.CapabilityIssuance
	p.CapabilityIssuance = nil
	command, err := identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: b, Operation: p.Feature.Operation}, auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	owner := &passkeyMFAValidationParticipant{outputPreparationParticipant: outputPreparationParticipant{scopeFeatureParticipant{operations: []identity.FeatureOperation{p.Feature.Operation}}}, expected: command, challenge: *p.MFAContinuation}
	riskOwner := &passkeyCaptchaPreparationOwner{command: command, plan: *p.CaptchaEvidence}
	registry, err := NewContributorRegistry([]Contributor{&Repository{}, &riskPassiveProbe{registryContributor{p.Contributors[1]}}, &riskPassiveProbe{registryContributor{p.Contributors[2]}}, owner, riskOwner, &issuancePlanProbe{}})
	if err != nil {
		t.Fatal(err)
	}
	c.registry = registry
	p.Contributors = registry.Descriptors()
	p.Contributors = p.Contributors[:len(p.Contributors)-1]
	seed, err := securityMutationAudit(t.Context(), b, 0, 1, time.Now().UTC().Truncate(time.Microsecond), "committed", p.Audits[0].EventType, p.SubjectType, b.RecordID, "protected", true)
	if err != nil {
		t.Fatal(err)
	}
	p.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(b, p.Feature.Operation, p.SubjectType, seed)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := c.PrepareFeaturePreparationPlan(command, p)
	if err != nil || prepared.CaptchaEvidence == nil || *prepared.CaptchaEvidence != *p.CaptchaEvidence {
		t.Fatal("original authenticated CAPTCHA use could not enter retained MFA preparation", err)
	}
	plain, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: p.Feature.Operation})
	if err != nil {
		t.Fatal(err)
	}
	owner.expected = plain
	if _, err := c.PrepareFeaturePreparationPlan(plain, prepared); err == nil {
		t.Fatal("CAPTCHA declaration replaced original pre-auth browser custody")
	}
	owner.expected = command
	riskOwner.deny = true
	if _, err := c.PrepareFeaturePreparationPlan(command, prepared); err == nil {
		t.Fatal("native risk owner denial ignored before MFA preparation")
	}
	riskOwner.deny = false
	changed := prepared
	changed.CaptchaEvidence = cloneCaptchaEvidencePlan(prepared.CaptchaEvidence)
	changed.CaptchaEvidence.Signature[0]++
	if _, err := c.PrepareFeaturePreparationPlan(command, changed); err == nil {
		t.Fatal("caller-supplied use signature bypassed native original authentication")
	}
	foreignSpec, _ := command.Feature()
	foreignSpec.Fields = append(foreignSpec.Fields, identity.FeatureField{Name: "captcha.passkey-bridge", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{1}}})
	foreign, err := identity.NewFeaturePreAuthCommand(foreignSpec, auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	owner.expected = foreign
	if _, err := c.PrepareFeaturePreparationPlan(foreign, prepared); err == nil {
		t.Fatal("changed native bridge bypassed risk owner before preparation")
	}
	final := prepared
	final.CapabilityIssuance = issuance
	final.Contributors = append(append([]ContributorDescriptor(nil), prepared.Contributors...), issuance.Contributor)
	if _, _, _, err := c.prepareRestoredFeature(b, foreign, final); err == nil {
		t.Fatal("changed final native bridge bypassed risk owner before attachment")
	}
	// The native risk owner may authenticate the newly bound final command
	// before first attachment; the plan still retains the unchanged use.
	riskOwner.command = foreign
	if _, _, admitted, err := c.prepareRestoredFeature(b, foreign, final); err != nil || admitted == nil || admitted.captchaUse == nil || *admitted.captchaUse != *prepared.CaptchaEvidence {
		t.Fatal("authenticated final command could not retain original use before attachment", err)
	}
}
