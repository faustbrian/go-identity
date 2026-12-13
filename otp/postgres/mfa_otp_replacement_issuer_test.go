package postgres

import (
	"context"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func otpReplacementSessionFixture(t *testing.T) (MFAEnrollmentIssuerConfig, session.Session, identity.CommandBinding) {
	t.Helper()
	codec, draft, spec, _, _ := mfaEnrollmentIssuanceFixture(t)
	native, _, _, original := nativeSessionFixture(t)
	native.Codec = codec
	s, _ := original.Bindings()
	vector, _ := s.Authority.Bindings()
	completed := passwordMFACustodyFixture(t, "otp", true)
	m, _ := completed.MFAAuthentication().Bindings()
	factorKey, err := mfapg.FactorAuthorityKey(s.TenantID, s.UserID)
	if err != nil {
		t.Fatal(err)
	}
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: factorKey, Version: m.FactorAuthorityVersion}}
	s.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	s.Authentication.Proof.ID = auth.ProofID(m.PrimaryCommandID)
	s.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
	m.VerifiedAt, m.ValidUntil = s.IssuedAt, s.Authentication.Proof.ExpiresAt
	factor, err := session.NewMFAAuthentication(m)
	if err != nil {
		t.Fatal(err)
	}
	original, err = session.NewSessionWithPasswordMFA(s, factor)
	if err != nil {
		t.Fatal(err)
	}
	issued, _ := draft.Bindings()
	config := MFAEnrollmentIssuerConfig{Store: native.ContributorConfig, Session: *native.Session, Delivery: issuanceDeliveryOwner(t), Policy: issued.Policy,
		TemplateID: "otp-code", TemplateVersion: 1, ProviderVersion: 1, LocaleChain: []string{"en"}, Templates: preparedSendTemplates("{{.code}}")}
	return config, original, spec.Binding
}

func TestMFAOTPReplacementIssuerPreservesCompletedPasswordOTPAdmission(t *testing.T) {
	config, original, binding := otpReplacementSessionFixture(t)
	issuer, err := NewMFAOTPReplacementIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []identity.FeatureOperation{mfaEnrollmentSendOperation(), mfaEnrollmentConfirmationOperation()} {
		binding.OperationID, binding.SchemaID = operation.OperationID, operation.SchemaID
		wantDirectory, wantCredential, wantPolicy, err := sessionpg.OriginalMFAPasswordSessionAdmission(config.Session.Profile, original, binding)
		if err != nil {
			t.Fatal("completed session fixture is not a valid native password/MFA source", err)
		}
		directory, credential, policy, err := issuer.store.originalSessionAdmission(original, binding)
		if err != nil || directory != wantDirectory || credential != wantCredential || policy != wantPolicy {
			t.Errorf("retained replacement %s lost original completed password/MFA admission: %v", operation.SchemaID, err)
		}
	}
}

func TestMFAOTPReplacementIssuerDoesNotBroadenOrdinaryEnrollment(t *testing.T) {
	config, original, binding := otpReplacementSessionFixture(t)
	ordinary, err := NewMFAEnrollmentIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []identity.FeatureOperation{mfaEnrollmentSendOperation(), mfaEnrollmentConfirmationOperation()} {
		binding.OperationID, binding.SchemaID = operation.OperationID, operation.SchemaID
		if _, _, _, err := ordinary.store.originalSessionAdmission(original, binding); err == nil {
			t.Errorf("ordinary %s admitted completed MFA without explicit replacement ownership", operation.SchemaID)
		}
	}
	replacement, err := NewMFAOTPReplacementIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	active := &MFAEnrollmentIssuer{active: true}
	for _, operation := range []identity.FeatureOperation{active.sendOperation(), active.verificationOperation()} {
		binding.OperationID, binding.SchemaID = operation.OperationID, operation.SchemaID
		if _, _, _, err := replacement.store.originalSessionAdmission(original, binding); err == nil {
			t.Errorf("replacement admission crossed into %s", operation.SchemaID)
		}
	}
	binding.OperationID, binding.SchemaID = mfaEnrollmentSendOperation().OperationID, mfaEnrollmentSendOperation().SchemaID
	binding.UserID = "other"
	if _, _, _, err := replacement.store.originalSessionAdmission(original, binding); err == nil {
		t.Fatal("replacement admission changed the original authenticated subject")
	}
}

func otpReplacementSendFixture(t *testing.T, original session.Session) (identity.Command, MFAEnrollmentSendInput) {
	t.Helper()
	_, draft, spec, bearer, authority := mfaEnrollmentIssuanceFixture(t)
	s, _ := draft.Bindings()
	b, _ := s.Continuation.Bindings()
	flow, err := otp.NewBoundSessionAuthorization(original)
	if err != nil {
		t.Fatal(err)
	}
	b.Scope.AuthorizationBinding = [32]byte{}
	continuation, err := otp.NewContinuation(b.Scope, flow, session.RememberPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	sessionBinding, _ := original.Bindings()
	at, until := sessionBinding.IssuedAt, sessionBinding.IssuedAt.Add(30*time.Second)
	recipient := kernel.RecipientRecord{
		Query:                kernel.RecipientQuery{TenantID: spec.Binding.TenantID, UserID: spec.Binding.UserID, Kind: identity.IdentifierEmail, CanonicalValue: b.Scope.Destination.Value(), Eligibility: kernel.RecipientVerified},
		User:                 identity.User{ID: spec.Binding.UserID, TenantID: spec.Binding.TenantID, Status: identity.StatusActive, Version: 7},
		Identifier:           identity.Identifier{ID: "email", UserID: spec.Binding.UserID, Kind: identity.IdentifierEmail, CanonicalValue: b.Scope.Destination.Value(), Verified: true, Version: 9},
		Verification:         identity.Verification{IdentifierID: "email", State: identity.VerificationVerified, VerifiedAt: at, Version: 3},
		UserAuthorityVersion: 11, IdentifierAuthorityVersion: 12, CredentialAuthorityVersion: 13, ObservedAt: at,
	}
	spec.Fields = []identity.FeatureField{{Name: "factor.parent-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "BAQEBAQEBAQEBAQEBAQEBA"}}}
	root, err := identity.NewFeatureSessionCommand(spec, bearer)
	if err != nil {
		t.Fatal(err)
	}
	return root, MFAEnrollmentSendInput{Continuation: continuation, Authority: authority, Recipient: recipient, IssuedAt: at, ExpiresAt: until}
}

func TestMFAOTPReplacementIssuerRetainsOriginalPurposeDeadlineAndCompletedSession(t *testing.T) {
	config, original, _ := otpReplacementSessionFixture(t)
	issuer, err := NewMFAOTPReplacementIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	root, input := otpReplacementSendFixture(t, original)
	wire, err := issuer.Generate(context.Background(), root, input, 1)
	if err != nil {
		t.Fatal("completed password/OTP replacement could not generate original issuance", err)
	}
	prepared, err := issuer.Restore(context.Background(), root, input, 1, wire)
	if err != nil {
		t.Fatal("replacement could not restore its retained original issuance", err)
	}
	custody, _, err := issuer.store.authenticateIssuance(context.Background(), prepared.generated)
	if err != nil {
		t.Fatal(err)
	}
	challenge, _ := custody.challenge.Bindings()
	continuation, _ := challenge.Continuation.Bindings()
	retained, ok := continuation.Authorization.AuthenticatedSession()
	wantFactor, _ := original.MFAAuthentication().Bindings()
	gotFactor, factorErr := retained.MFAAuthentication().Bindings()
	if !ok || factorErr != nil || gotFactor != wantFactor || continuation.Scope.Purpose != otp.PurposeMFA || !challenge.IssuedAt.Equal(input.IssuedAt) || !challenge.ExpiresAt.Equal(input.ExpiresAt) {
		t.Fatal("replacement changed original factor provenance, MFA purpose or ceremony deadline")
	}
	record, err := input.record(config.Policy, prepared.root.Binding)
	if err != nil {
		t.Fatal(err)
	}
	inputWire, err := encodeSendRequestRecord(record, prepared.root.Binding)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(inputWire)
	confirmation, err := issuer.RestoreEnrollmentConfirmation(context.Background(), root, inputWire, 1, wire)
	if err != nil || confirmation.Contributor() != issuer.ConfirmationContributor() {
		t.Fatal("replacement lost its existing consuming confirmation owner", err)
	}
	if _, err := issuer.Restore(context.Background(), root, input, 2, wire); err == nil {
		t.Fatal("replacement renewed retained generation")
	}
	changed := input
	changed.ExpiresAt = changed.ExpiresAt.Add(time.Second)
	if _, err := issuer.Restore(context.Background(), root, changed, 1, wire); err == nil {
		t.Fatal("replacement extended its original ceremony deadline")
	}
}

func TestMFAOTPReplacementIssuerCustodyCannotCrossOrdinaryEnrollment(t *testing.T) {
	config, _, _ := otpReplacementSessionFixture(t)
	_, _, _, original := nativeSessionFixture(t)
	ordinary, err := NewMFAEnrollmentIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := NewMFAOTPReplacementIssuer(config)
	if err != nil {
		t.Fatal(err)
	}
	ordinaryConfiguration, _ := ordinary.Configuration()
	replacementConfiguration, _ := replacement.Configuration()
	if ordinaryConfiguration == replacementConfiguration {
		t.Fatal("ordinary enrollment and retained replacement share preparation identity")
	}
	root, input := otpReplacementSendFixture(t, original)
	for _, pair := range [][2]*MFAEnrollmentIssuer{{ordinary, replacement}, {replacement, ordinary}} {
		wire, err := pair[0].Generate(context.Background(), root, input, 1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pair[0].Restore(context.Background(), root, input, 1, wire); err != nil {
			t.Fatal("selected issuer lost its own original custody", err)
		}
		if _, err := pair[1].Restore(context.Background(), root, input, 1, wire); err == nil {
			t.Fatal("ordinary enrollment and retained replacement exchanged generated custody")
		}
	}
}
