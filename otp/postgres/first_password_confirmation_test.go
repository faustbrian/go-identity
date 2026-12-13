package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
)

func firstPasswordConfirmationFixture(t testing.TB) (FirstPasswordConfirmation, identity.Command) {
	t.Helper()
	record, code := firstPasswordAttemptFixture(t)
	c := record.Attempt.Continuation
	b, _ := c.Bindings()
	original, action, _ := b.Authorization.OTPFirstPasswordSession()
	key, err := session.NewDigestKey(2, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if err != nil {
		t.Fatal(err)
	}
	s, _ := original.Bindings()
	s.Lookup, err = token.Digest(key, string(s.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	original, err = session.NewSessionWithOTPAndCSRF(s, original.OTPAuthentication(), original.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	flow, err := otp.NewOTPFirstPasswordAuthorization(original, action)
	if err != nil {
		t.Fatal(err)
	}
	b.Scope.AuthorizationBinding = [32]byte{}
	c, err = otp.NewContinuation(b.Scope, flow, session.RememberPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	profile := sessionpg.OTPAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "identity"}
	d, i, u, err := sessionpg.OriginalOTPSessionAdmission(profile, original, record.Binding)
	if err != nil {
		t.Fatal(err)
	}
	a := AttemptAuthority{Directory: d, UserAuthorization: u, UserAuthorityVersion: i.User.UserAuthorityVersion, IdentifierAuthorityVersion: i.User.IdentifierAuthorityVersion, CredentialAuthorityVersion: i.User.CredentialAuthorityVersion}
	codec, err := NewAttemptCodec(codecConfig())
	if err != nil {
		t.Fatal(err)
	}
	source := record.Binding
	source.CommandID, source.OperationID, source.SchemaID, source.RecordID = "BAQEBAQEBAQEBAQEBAQEBA", "identity.otp.send", "identity-otp-send", b.Scope.ChallengeID
	p := &firstPasswordConfirmation{source: identity.FeatureCommandSpec{Binding: source, Operation: issuanceOperation(identity.FeatureSubjectUser)}, issued: otp.ChallengeSpec{Continuation: c, Digest: otp.StoredCodeDigest{KeyVersion: 3}, IssuedAt: action.IssuedAt, ExpiresAt: action.ExpiresAt}, original: a}
	store := &Contributor{schema: "otp", global: "deployment", namespace: "users", codec: codec, firstPassword: &firstPasswordProfile{profile: profile, source: &preAuthProfile{keys: map[uint32]session.DigestKey{}}, freshness: 15 * time.Minute, action: kernel.CommandQueryPolicy{PolicyVersion: action.PolicyVersion}}}
	// The native fixture's source token is an all-zero 32-byte token; use its
	// matching original retained digest key rather than adopting caller metadata.
	store.firstPassword.source.keys = map[uint32]session.DigestKey{2: key}
	store.firstPasswordConfirmation, p.store = p, store
	hash, err := primitive.ParseEncodedHash("$argon2id$v=19$m=8,t=1,p=1$c3ludGhldGljLXNhbHQ$c3ludGhldGljLWRpZ2VzdC1vbmx5", primitive.Limits{EncodedHashBytes: 16384, MemoryKiB: 8, Argon2Time: 1, Parallelism: 1, SaltBytes: 64, OutputBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.NewFeaturePasswordFirstSetCommand(identity.FeatureCommandSpec{Binding: record.Binding, Operation: record.Operation}, hash, code, auth.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	if err != nil {
		t.Fatal(err)
	}
	return FirstPasswordConfirmation{read: func() *firstPasswordConfirmation { return p }}, root
}

func TestFirstPasswordConfirmationDeniesGenericAndChangedCustody(t *testing.T) {
	c, root := firstPasswordConfirmationFixture(t)
	command, plan, err := c.prepare(t.Context(), root, 1, 7)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := command.PasswordFirstSetFeature()
	hash, code, bearer, _ := root.PasswordFirstSetCustody()
	base, _ := root.PasswordFirstSetFeature()
	for name, change := range map[string]func(*identity.FeatureCommandSpec){
		"tenant": func(s *identity.FeatureCommandSpec) { s.Binding.TenantID = "other" },
		"user":   func(s *identity.FeatureCommandSpec) { s.Binding.UserID = "other" },
		"actor":  func(s *identity.FeatureCommandSpec) { s.Binding.ActorID = "other" },
		"target": func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "other" },
		"policy": func(s *identity.FeatureCommandSpec) { s.Binding.PolicyVersion-- },
	} {
		t.Run(name, func(t *testing.T) {
			changed := base
			change(&changed)
			input, err := identity.NewFeaturePasswordFirstSetCommand(changed, hash, code, bearer)
			if err != nil {
				return
			}
			if _, _, err := c.prepare(t.Context(), input, 1, 7); err == nil {
				t.Fatal("changed original binding admitted")
			}
		})
	}
	wrongBearer, err := identity.NewFeaturePasswordFirstSetCommand(base, hash, code, auth.NewBearerCredential("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.prepare(t.Context(), wrongBearer, 1, 7); err == nil {
		t.Fatal("different original bearer admitted")
	}
	wrongCode, _ := authproof.NewOneTimeCode("654321")
	changed, err := identity.NewFeaturePasswordFirstSetCommand(base, hash, wrongCode, bearer)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.RestorePrepared(t.Context(), changed, spec); err == nil {
		t.Fatal("different code restored an original submission")
	}
	generic, err := identity.NewFeatureOneTimeCodeSessionCommand(spec, code, bearer)
	if err != nil {
		t.Fatal(err)
	}
	if c.state().store.ValidateOTPAttemptCommand(generic, plan) == nil {
		t.Fatal("generic custody admitted first-password")
	}
	checked := plan
	checked.Mode = kernel.OTPCheck
	if c.state().store.ValidateOTPAttemptCommand(command, checked) == nil {
		t.Fatal("non-consuming check admitted")
	}
	attempt, err := c.state().store.codec.restoreAttempt(command, plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.state().store.codec.MapWithAuthority(t.Context(), attempt, 3, base, c.state().original); err == nil {
		t.Fatal("generic mapper admitted selected source")
	}
	flow, err := c.state().store.authenticateFlow(t.Context(), command, plan)
	if err != nil || flow.firstPassword == (otp.OTPFirstPasswordBinding{}) {
		t.Fatal("selected native flow lost", err)
	}
	if c.state().store.flowTime(flow, flow.firstPassword.ExpiresAt) == nil {
		t.Fatal("original deadline renewed")
	}
}

func TestFirstPasswordConfirmationZeroAndDiagnostics(t *testing.T) {
	var zero FirstPasswordConfirmation
	if zero.Contributor() != nil {
		t.Fatal("zero contributor")
	}
	if _, err := zero.OriginalAuthority(); err == nil {
		t.Fatal("zero authority")
	}
	if _, err := zero.SourceFields(); err == nil {
		t.Fatal("zero source")
	}
	if _, _, err := zero.Timeline(); err == nil {
		t.Fatal("zero timeline")
	}
	if _, _, err := zero.Prepare(t.Context(), nil, identity.Command{}, 7); err == nil {
		t.Fatal("zero prepare")
	}
	if _, _, err := zero.RestorePrepared(t.Context(), identity.Command{}, identity.FeatureCommandSpec{}); err == nil {
		t.Fatal("zero restore")
	}
	if err := zero.Admit(t.Context(), kernel.Work{}, nil, identity.Command{}); err == nil {
		t.Fatal("zero admission")
	}
	if err := zero.Check(t.Context(), kernel.Work{}, nil, identity.Command{}); err == nil {
		t.Fatal("zero final check")
	}
	var issuer *FirstPasswordIssuer
	if _, err := issuer.RestoreConfirmation(t.Context(), identity.FeatureCommandSpec{}); err == nil {
		t.Fatal("nil issuer restore")
	}
	if _, err := issuer.ResolveConfirmation(t.Context(), FirstPasswordConfirmationRequest{}); err == nil {
		t.Fatal("nil issuer resolve")
	}
	for _, value := range []any{zero, FirstPasswordConfirmationRequest{UserID: "private-user"}} {
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("custody serialized")
		}
		if got := fmt.Sprintf("%+v", value); !strings.Contains(got, "redacted") || strings.Contains(got, "private-user") {
			t.Fatal("diagnostic disclosure")
		}
	}
}

func TestFirstPasswordConfirmationRestoresOriginalNativeIssuance(t *testing.T) {
	c, root := firstPasswordConfirmationFixture(t)
	p := c.state()
	continuation, _ := p.issued.Continuation.Bindings()
	original, action, _ := firstPasswordAuthorization(p.issued.Continuation)
	profile, err := otp.NewCodeProfile(otp.CodeProfileSpec{Purpose: otp.PurposeStepUp, Alphabet: "0123456789", Length: 6, TTL: time.Minute, ResendInterval: 30 * time.Second, MaximumSends: 3, Attempts: 3, Replacement: otp.ReplacePrevious})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := otp.NewAttemptPolicy(profile, otp.CheckPolicySpec{LockoutAfter: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	issued := p.issued
	issued.Policy, issued.Digest.Value, issued.State, issued.Version = policy, [32]byte{1}, otp.ChallengeIssued, 1
	challenge, err := otp.NewChallenge(issued)
	if err != nil {
		t.Fatal(err)
	}
	i, _ := original.OTPAuthentication().Bindings()
	recipient := kernel.RecipientRecord{Query: kernel.RecipientQuery{TenantID: "tenant", UserID: "user", Kind: identity.IdentifierEmail, CanonicalValue: continuation.Scope.Destination.Value(), Eligibility: kernel.RecipientVerified}, User: identity.User{TenantID: "tenant", ID: "user", Status: identity.StatusActive, Version: 1}, Identifier: identity.Identifier{ID: i.IdentifierID, UserID: "user", Kind: identity.IdentifierEmail, CanonicalValue: continuation.Scope.Destination.Value(), Verified: true, Version: i.IdentifierVersion}, Verification: identity.Verification{IdentifierID: i.IdentifierID, State: identity.VerificationVerified, VerifiedAt: action.IssuedAt, Version: i.VerificationVersion}, UserAuthorityVersion: p.original.UserAuthorityVersion, IdentifierAuthorityVersion: p.original.IdentifierAuthorityVersion, CredentialAuthorityVersion: p.original.CredentialAuthorityVersion, ObservedAt: action.IssuedAt}
	_, _, bearer, _ := root.PasswordFirstSetCustody()
	generated, err := p.store.codec.mapFirstPasswordIssuance(t.Context(), challenge, p.source, bearer, p.original, recipient)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := generated.Feature()
	issuer := &FirstPasswordIssuer{sender: &SendService{owner: &authenticationSendContributor{store: p.store}}}
	restored, err := issuer.RestoreConfirmation(t.Context(), spec)
	if err != nil {
		t.Fatal("original issuance restoration", err)
	}
	if _, _, err := restored.prepare(t.Context(), root, 1, 7); err != nil {
		t.Fatal("restored original consuming preparation", err)
	}
	recovery, err := issuer.NewConfirmationRecoveryContributor()
	if err != nil {
		t.Fatal("code-free recovery owner", err)
	}
	prepared, plan, err := restored.prepare(t.Context(), root, 1, 7)
	if err != nil {
		t.Fatal(err)
	}
	if recovery.ValidateOTPAttemptCommand(prepared, plan) == nil {
		t.Fatal("recovery-only owner admitted a fresh submission")
	}
	preparedSpec, _ := prepared.PasswordFirstSetFeature()
	retained, err := recovery.codec.restoreCustody(preparedSpec)
	if err != nil {
		t.Fatal("code-free original restoration", err)
	}
	flow, err := retainedNativeFlow(retained)
	if err != nil || recovery.retainedFlowAuthority(flow, preparedSpec.Binding, *retained.authority) != nil {
		t.Fatal("original recovery provenance rejected", err)
	}
	before, after, err := restored.Timeline()
	if err != nil || before != action.IssuedAt || after != action.ExpiresAt {
		t.Fatal("original challenge deadline changed")
	}
	fields, err := restored.SourceFields()
	if err != nil || len(fields) == 0 {
		t.Fatal("original source projection", err)
	}
	fields[0].Name = "changed"
	again, err := restored.SourceFields()
	if err != nil || again[0].Name == "changed" {
		t.Fatal("caller changed retained source")
	}
	changed := spec
	changed.Binding.RecordID = "other"
	if _, err := issuer.RestoreConfirmation(t.Context(), changed); err == nil {
		t.Fatal("changed issuance target admitted")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := issuer.RestoreConfirmation(canceled, spec); err == nil {
		t.Fatal("canceled restoration succeeded")
	}
}

func TestFirstPasswordConfirmationPreservesJointCustodyAndOriginalAttempt(t *testing.T) {
	confirmation, root := firstPasswordConfirmationFixture(t)
	base, _ := root.PasswordFirstSetFeature()
	_, _, bearer, _ := root.PasswordFirstSetCustody()
	if err := confirmation.state().matches(base); err != nil {
		t.Fatal("fixture confirmation binding", err)
	}
	if _, err := confirmation.state().authenticate(t.Context(), base, bearer); err != nil {
		t.Fatal("fixture original bearer", err)
	}
	command, plan, err := confirmation.prepare(t.Context(), root, 1, 7)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Mode != kernel.OTPConsume || plan.ChallengeID == "" || plan.ExpectedVersion != 1 {
		t.Fatal("wrong consuming plan")
	}
	spec, ok := command.PasswordFirstSetFeature()
	if !ok {
		t.Fatal("joint command custody lost")
	}
	if _, ok := command.Feature(); ok {
		t.Fatal("generic metadata accessor admitted")
	}
	if _, ok := command.OneTimeCode(); ok {
		t.Fatal("generic code accessor admitted")
	}
	beforeHash, beforeCode, beforeBearer, _ := root.PasswordFirstSetCustody()
	afterHash, afterCode, afterBearer, _ := command.PasswordFirstSetCustody()
	if beforeHash.String() != afterHash.String() || beforeBearer.Token() != afterBearer.Token() {
		t.Fatal("original material changed")
	}
	a, _ := beforeCode.CommandDigest([32]byte{1}, "test")
	b, _ := afterCode.CommandDigest([32]byte{1}, "test")
	if a != b {
		t.Fatal("submitted OTP changed")
	}
	if err := confirmation.state().store.ValidateOTPAttemptCommand(command, plan); err != nil {
		t.Fatal(err)
	}
	restored, restoredPlan, err := confirmation.RestorePrepared(t.Context(), root, spec)
	if err != nil || restoredPlan != plan {
		t.Fatal("original retry rejected", err)
	}
	got, _ := restored.PasswordFirstSetFeature()
	if !reflect.DeepEqual(got, spec) {
		t.Fatal("retry replaced original custody")
	}
	wrong := spec
	wrong.Binding.RecordID = "different-target"
	if _, _, err := confirmation.RestorePrepared(t.Context(), root, wrong); err == nil {
		t.Fatal("target substitution admitted")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := confirmation.RestorePrepared(canceled, root, spec); err == nil {
		t.Fatal("cancellation ignored")
	}
}
