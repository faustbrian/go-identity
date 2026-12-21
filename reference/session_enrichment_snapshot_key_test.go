package reference

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestSessionEnrichmentSnapshotKeyRetainsEverySeparateProjection(t *testing.T) {
	base := syntheticDisplaySource(t)
	spec, _ := base.Bindings()
	authority, _ := spec.Authority.Bindings()
	remember, _ := spec.Remember.Bindings()
	now := spec.IssuedAt
	id1, id2 := identity.CommandID("AAAAAAAAAAAAAAAAAAAAAQ"), identity.CommandID("AAAAAAAAAAAAAAAAAAAAAg")
	id3, id4 := identity.CommandID("AAAAAAAAAAAAAAAAAAAAAw"), identity.CommandID("AAAAAAAAAAAAAAAAAAAABA")
	id5 := identity.CommandID("AAAAAAAAAAAAAAAAAAAABQ")
	mustRecord := func(record session.Session, err error) session.Session {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	type pair struct {
		name          string
		first, second session.Session
	}
	var cases []pair

	csrf, err := session.NewCSRFState(session.CSRFStateSpec{Binding: session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, KeyVersion: 1, Digest: [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	csrfOther, err := session.NewCSRFState(session.CSRFStateSpec{Binding: session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, KeyVersion: 1, Digest: [32]byte{2}})
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, pair{"CSRF", mustRecord(session.NewSessionWithCSRF(spec, csrf)), mustRecord(session.NewSessionWithCSRF(spec, csrfOther))})

	otpSpec := session.OTPAuthenticationSpec{CommandID: id1, SendCommandID: id2, ChallengeID: "display-challenge", AttemptID: string(id3), IdentifierID: identity.IdentifierID(id4), IdentifierKind: identity.IdentifierEmail, IdentifierVersion: 1, VerificationVersion: 1, AuthenticatedAt: now, ValidUntil: now.Add(time.Minute)}
	otp, err := session.NewOTPAuthentication(otpSpec)
	if err != nil {
		t.Fatal(err)
	}
	otpSpec.ChallengeID = "other-display-challenge"
	otpOther, err := session.NewOTPAuthentication(otpSpec)
	if err != nil {
		t.Fatal(err)
	}
	otpBase := spec
	otpBase.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationOTP}
	cases = append(cases, pair{"OTP", mustRecord(session.NewSessionWithOTP(otpBase, otp)), mustRecord(session.NewSessionWithOTP(otpBase, otpOther))})

	magicSpec := session.MagicLinkAuthenticationSpec{CommandID: id1, RequestCommandID: id2, CapabilityID: "display-capability", IdentifierID: identity.IdentifierID(id4), IdentifierVersion: 1, VerificationVersion: 1, AuthenticatedAt: now, ValidUntil: now.Add(time.Minute)}
	magic, err := session.NewMagicLinkAuthentication(magicSpec)
	if err != nil {
		t.Fatal(err)
	}
	magicSpec.CapabilityID = "other-display-capability"
	magicOther, err := session.NewMagicLinkAuthentication(magicSpec)
	if err != nil {
		t.Fatal(err)
	}
	magicBase := spec
	magicBase.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationMagicLink}
	cases = append(cases, pair{"magic-link", mustRecord(session.NewSessionWithMagicLink(magicBase, magic)), mustRecord(session.NewSessionWithMagicLink(magicBase, magicOther))})

	factorAuthority := authority
	factorAuthority.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor", Version: 1}}
	withFactor, err := session.NewAuthoritySnapshot(factorAuthority)
	if err != nil {
		t.Fatal(err)
	}
	mfaSpec := session.MFAAuthenticationSpec{CommandID: id2, PrimaryCommandID: id1, ContinuationID: id3, ContinuationScopeDigest: [32]byte{1}, Method: "totp", FactorID: string(id4), EnrollmentVersion: 1, FactorAuthorityVersion: 1, ContinuationVersion: 1, Remember: remember, VerifiedAt: now, ValidUntil: now.Add(time.Minute)}
	mfa, err := session.NewMFAAuthentication(mfaSpec)
	if err != nil {
		t.Fatal(err)
	}
	mfaSpec.EnrollmentVersion++
	mfaOther, err := session.NewMFAAuthentication(mfaSpec)
	if err != nil {
		t.Fatal(err)
	}
	mfaBase := magicBase
	mfaBase.Authority = withFactor
	cases = append(cases, pair{"MFA", mustRecord(session.NewSessionWithMagicLinkMFA(mfaBase, magic, mfa)), mustRecord(session.NewSessionWithMagicLinkMFA(mfaBase, magic, mfaOther))})

	passwordBase := spec
	passwordBase.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationVerified, ProofVersion: 1, CredentialID: "display-credential-reference", CredentialVersion: 1,
		Proof: auth.Proof{ID: auth.ProofID(id1), Tenant: string(spec.TenantID), Subject: string(spec.UserID), Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: spec.Audience, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}}
	deviceBase := passwordBase
	deviceBase.Authentication.Kind = session.AuthenticationTrustedDevice
	deviceBase.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
	deviceBase.Authority = withFactor
	deviceSpec := session.TrustedDeviceAuthenticationSpec{TenantID: spec.TenantID, UserID: spec.UserID, CommandID: id2, PrimaryCommandID: id1, ContinuationID: id3, ContinuationScopeDigest: [32]byte{1}, ContinuationVersion: 1, DeviceID: id4, DeviceOriginCommandID: id5, DeviceVersion: 1, FactorID: string(id4), EnrollmentVersion: 1, FactorAuthorityVersion: 1, Remember: remember, CheckedAt: now, ValidUntil: now.Add(time.Minute)}
	device, err := session.NewTrustedDeviceAuthentication(deviceSpec)
	if err != nil {
		t.Fatal(err)
	}
	deviceSpec.DeviceVersion++
	deviceOther, err := session.NewTrustedDeviceAuthentication(deviceSpec)
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, pair{"trusted-device", mustRecord(session.NewSessionWithTrustedDevice(deviceBase, device)), mustRecord(session.NewSessionWithTrustedDevice(deviceBase, deviceOther))})

	continuedAuthority := authority
	continuedAuthority.Credential.Version = 2
	passwordBase.Authority, err = session.NewAuthoritySnapshot(continuedAuthority)
	if err != nil {
		t.Fatal(err)
	}
	continuation := session.CredentialContinuationSpec{CommandID: id2, BeforeAuthorityVersion: 1, BeforeCredentialVersion: 1}
	continued := mustRecord(session.NewContinuedPasswordSession(passwordBase, session.CSRFState{}, continuation))
	continuation.CommandID = id3
	continuedOther := mustRecord(session.NewContinuedPasswordSession(passwordBase, session.CSRFState{}, continuation))
	cases = append(cases, pair{"continuation", continued, continuedOther}, pair{"continuation presence", mustRecord(session.NewSession(passwordBase)), continued})

	snapshot := syntheticDisplaySnapshot(t, 1, session.EnrichmentInputField{Name: "label", Value: "Label"})
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			firstBase, _ := test.first.Bindings()
			secondBase, _ := test.second.Bindings()
			if !reflect.DeepEqual(firstBase, secondBase) {
				t.Fatal("fixture changed base instead of independent projection")
			}
			first, ok := sessionEnrichmentSnapshotSourceIdentity(test.first, snapshotCacheConfig().Enrichment.Schema, snapshot)
			if !ok {
				t.Fatal("canonical structural projection is not cacheable")
			}
			second, ok := sessionEnrichmentSnapshotSourceIdentity(test.second, snapshotCacheConfig().Enrichment.Schema, snapshot)
			if !ok {
				t.Fatal("changed canonical structural projection is not cacheable")
			}
			firstBytes, err := json.Marshal(first)
			if err != nil {
				t.Fatal("complete source encoding failed")
			}
			secondBytes, err := json.Marshal(second)
			if err != nil || string(firstBytes) == string(secondBytes) {
				t.Fatal("separate complete-source projection was dropped")
			}
		})
	}
}

func TestSessionEnrichmentSnapshotKeyIncludesPolicyAuthoritySchemaAndSnapshotOrdering(t *testing.T) {
	record := syntheticDisplaySource(t)
	snapshot := syntheticDisplaySnapshot(t, 1, session.EnrichmentInputField{Name: "first", Value: "First label"}, session.EnrichmentInputField{Name: "second", Value: "Second label"})
	key, ok := sessionEnrichmentSnapshotSourceIdentity(record, snapshotCacheConfig().Enrichment.Schema, snapshot)
	if !ok {
		t.Fatal("canonical source cannot be encoded")
	}
	encoded, _ := json.Marshal(key)
	for _, test := range []struct {
		name   string
		change func(*sessionEnrichmentSnapshotIdentity)
	}{
		{"policy", func(k *sessionEnrichmentSnapshotIdentity) { k.Remember.RefreshAfter += time.Second }},
		{"authority", func(k *sessionEnrichmentSnapshotIdentity) { k.Authority.Authorization.Version++ }},
		{"lookup", func(k *sessionEnrichmentSnapshotIdentity) { k.Lookup.KeyVersion++ }},
		{"schema version", func(k *sessionEnrichmentSnapshotIdentity) { k.Schema.Version++ }},
		{"schema fields", func(k *sessionEnrichmentSnapshotIdentity) { k.Schema.FieldNames = []string{"renamed"} }},
		{"schema bytes", func(k *sessionEnrichmentSnapshotIdentity) { k.Schema.MaxBytes++ }},
		{"snapshot revision", func(k *sessionEnrichmentSnapshotIdentity) { k.SnapshotRevision++ }},
		{"snapshot order", func(k *sessionEnrichmentSnapshotIdentity) {
			k.Inputs = []sessionEnrichmentSnapshotInputKey{k.Inputs[1], k.Inputs[0]}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := key
			test.change(&changed)
			other, err := json.Marshal(changed)
			if err != nil || string(encoded) == string(other) {
				t.Fatal("complete key omitted a callback-visible input")
			}
		})
	}
}
