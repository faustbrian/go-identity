package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestOAuthFirstPasswordAdmissionSelectsOnlyTheProtectedInitialWrite(t *testing.T) {
	valid := func() CommandPlan {
		registration := OAuthFirstPasswordRegistration()
		return CommandPlan{
			Feature: &registration, SubjectType: "credential",
			CommandCounters: &CommandCounterPlan{},
			Lifecycle:       &LifecyclePlan{EventType: "password.set.v1", AfterVersion: 1},
			Audits: []AuditPlan{{EventType: "identity.password.set", Required: true,
				RequiredRecordCount: 1, RetentionClass: "protected"}},
		}
	}
	if !validOAuthFirstPasswordPlan(valid()) {
		t.Fatal("exact initial-password OAuth plan was rejected")
	}
	registration := OAuthFirstPasswordRegistration()
	if !featureContributorOwns(registration.Contributor, registration.Operation) {
		t.Fatal("exact native password owner cannot register the OAuth proof profile")
	}
	foreign := registration.Contributor
	foreign.ContractID = "other"
	if featureContributorOwns(foreign, registration.Operation) {
		t.Fatal("foreign participant registered the OAuth proof profile")
	}
	for _, test := range []struct {
		name   string
		change func(*CommandPlan)
	}{
		{"OTP registration", func(p *CommandPlan) { *p.Feature = FirstPasswordRegistration() }},
		{"unknown schema", func(p *CommandPlan) { p.Feature.Operation.SchemaID = "other-password-schema" }},
		{"foreign owner", func(p *CommandPlan) { p.Feature.Contributor.Owner = "other" }},
		{"OTP consumption", func(p *CommandPlan) { p.OTP = &OTPAttemptPlan{Mode: OTPConsume} }},
		{"different subject", func(p *CommandPlan) { p.SubjectType = "user" }},
		{"omitted counters", func(p *CommandPlan) { p.CommandCounters = nil }},
		{"replacement version", func(p *CommandPlan) { p.Lifecycle.BeforeVersion, p.Lifecycle.AfterVersion = 1, 2 }},
		{"delivery", func(p *CommandPlan) { p.Delivery = &DeliveryPlan{} }},
		{"capability consumption", func(p *CommandPlan) { p.Capability = &CapabilityPlan{} }},
		{"capability issuance", func(p *CommandPlan) { p.CapabilityIssuance = &CapabilityIssuancePlan{} }},
		{"no audit", func(p *CommandPlan) { p.Audits = nil }},
		{"optional audit", func(p *CommandPlan) { p.Audits[0].Required = false }},
		{"unprotected audit", func(p *CommandPlan) { p.Audits[0].RetentionClass = "standard" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan := valid()
			test.change(&plan)
			if validOAuthFirstPasswordPlan(plan) {
				t.Fatal("different operation or unprotected effects admitted")
			}
		})
	}
}

func TestOAuthFirstPasswordProofCommitRejectsDetachedWork(t *testing.T) {
	var w Work
	if err := w.RequireOAuthFirstPasswordProofCommit(context.Background(), nil, identity.Command{}); err == nil {
		t.Fatal("detached Work admitted the OAuth proof's final check")
	}
}

func TestOAuthFirstPasswordClaimBindsEachOriginal(t *testing.T) {
	spec := firstPasswordSpecFixture(t, firstPasswordIntentFixture())
	spec.Operation = identity.OAuthFirstPasswordOperation()
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	proof := passwordChangeCodecProof(spec)
	proof.Proof.Method, proof.Proof.Purpose = "oauth", authproof.Purpose(spec.Operation.OperationID)
	proof.SessionVersion = 9
	encode := func(value byte) auth.BearerCredential {
		return auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32)))
	}
	key, cookie, hash := [32]byte{4}, encode(32), firstPasswordCodecHash(t, false)
	claim := func(hash primitive.EncodedHash, cookie auth.BearerCredential, proof authproof.ReauthenticationProof) claimRequest {
		t.Helper()
		command, err := identity.NewFeatureOAuthFirstPasswordCommand(spec, hash, cookie, proof)
		if err != nil {
			t.Fatal("construct typed original", err)
		}
		got, err := prepareClaim(command, key)
		if err != nil {
			t.Fatal("OAuth first-password claim rejected", err)
		}
		return got
	}
	original := claim(hash, cookie, proof)
	for _, secret := range []string{hash.String(), cookie.Token(), string(proof.Proof.ID), proof.SessionID} {
		if bytes.Contains(original.canonical, []byte(secret)) || bytes.Contains(original.safeFields, []byte(secret)) {
			t.Fatal("original custody became visible in the claim")
		}
	}
	changed := proof
	changed.SessionVersion++
	for _, other := range []claimRequest{
		claim(firstPasswordCodecHash(t, true), cookie, proof),
		claim(hash, encode(33), proof),
		claim(hash, cookie, changed),
	} {
		if bytes.Equal(original.canonical, other.canonical) || !bytes.Equal(original.safeFields, other.safeFields) {
			t.Fatal("changed custody did not change the protected fingerprint only")
		}
	}
	if again := claim(hash, cookie, proof); !bytes.Equal(original.canonical, again.canonical) {
		t.Fatal("exact retry changed the fingerprint")
	}
}
