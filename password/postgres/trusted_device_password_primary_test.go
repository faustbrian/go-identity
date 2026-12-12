package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

type trustedDevicePasswordFixture struct {
	service      *SigninService
	primary      mfaSigninPrimary
	wire, digest []byte
	scope        mfa.ContinuationSpec
	record       session.Session
	recipient    kernel.RecipientRecord
}

type trustedDevicePasswordPolicyOwner struct {
	kernel.MFACompletionContributor
}

func TestTrustedDevicePasswordPolicyKeepsDistinctAdmission(t *testing.T) {
	f := newTrustedDevicePasswordFixture(t)
	fields, err := sessionpg.TrustedDeviceCompletionSessionFields(f.record)
	if err != nil {
		t.Fatal(err)
	}
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-use", SchemaID: "mfa-trusted-device-use", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectAnonymousFlow, RecordRequirement: identity.FeatureRecordOmitted}
	binding := identity.CommandBinding{TenantID: "tenant", CommandID: "BAQEBAQEBAQEBAQEBAQEBA", AnonymousFlowID: string(f.scope.SourcePreAuthID), ActorID: "ingress", ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "login", PolicyVersion: 7, CorrelationID: "device-use"}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	feature := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: op}
	life := kernel.LifecyclePlan{EventType: "session.created.v1"}
	intent, valid := passwordSigninPolicyRecipient(&trustedDevicePasswordPolicyOwner{}, command, binding, feature, life, "user")
	if !valid || intent.Stage != PasswordSigninPolicyTrustedDevice || intent.TOTPFactorID != "" || intent.EnrollmentVersion != 0 || intent.FactorAuthorityVersion != 0 {
		t.Fatal("trusted-device admission missing or classified as a fresh factor")
	}
	for name, change := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan, *identity.UserID){
		"foreign user": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, user *identity.UserID) {
			*user = "other"
		},
		"foreign binding": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.UserID) {
			b.CorrelationID = "other"
		},
		"foreign owner": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.UserID) {
			f.Contributor.Owner = "identity/password/postgres"
		},
		"wrong lifecycle": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan, _ *identity.UserID) {
			l.EventType = "mfa.challenge.created.v1"
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, feature, life, user := binding, feature, life, identity.UserID("user")
			change(&b, &feature, &life, &user)
			if _, valid := passwordSigninPolicyRecipient(&trustedDevicePasswordPolicyOwner{}, command, b, feature, life, user); valid {
				t.Fatal("foreign admission entered password policy")
			}
		})
	}
}

func TestTrustedDevicePasswordPrimaryRejectsUnownedExecution(t *testing.T) {
	f := newTrustedDevicePasswordFixture(t)
	for _, service := range []*SigninService{nil, {}, f.service} {
		var primary sessionpg.TrustedDevicePasswordPrimary = service
		for _, ctx := range []context.Context{nil, context.Background()} {
			if primary.RequireTrustedDevicePasswordPrimary(ctx, kernel.Work{}, &trustedDevicePasswordPolicyOwner{}, identity.Command{}, f.scope, f.record, f.recipient) == nil {
				t.Fatal("unowned execution admitted trusted-device primary")
			}
			if primary.RequireTrustedDeviceIssuingPasswordPrimary(ctx, kernel.Work{}, &trustedDevicePasswordPolicyOwner{}, identity.Command{}, mfapg.LockedTrustedDeviceCompletion{}, f.record) == nil {
				t.Fatal("unowned device custody admitted issuing credential")
			}
		}
	}
}

func newTrustedDevicePasswordFixture(t testing.TB) trustedDevicePasswordFixture {
	t.Helper()
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{27}, ed25519.SeedSize))
	signer, err := NewSigninSigningKey("device-primary", private)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	binding := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	authority := session.AuthoritySnapshotSpec{Global: binding("global"), Tenant: binding("tenant"), User: binding("user"), Identifier: binding("identifier"), Credential: binding("credential"), Authorization: binding("authorization"), SessionFamily: binding("original-family"), Session: binding("original-session")}
	primary, err := signer.signMFAPrimary(mfaSigninPrimary{
		Profile: mfaSigninPrimaryProfile, State: auth.SignInStateChallengeRequired, Issuer: "issuer", Environment: "test",
		Proof:        auth.Proof{ID: "AwMDAwMDAwMDAwMDAwMDAw", Tenant: "tenant", Subject: "user", Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: session.PasswordMFAPrimaryPurpose, Audience: "identity", IssuedAt: now, ExpiresAt: now.Add(time.Minute)},
		ProofVersion: 2, CredentialID: "password", CredentialVersion: 3, IdentifierID: "email", IdentifierVersion: 4, VerificationVersion: 5, Authority: authority,
	})
	if err != nil {
		t.Fatal(err)
	}
	wire, digest, err := encodeMFASigninPrimary(primary)
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	scope := mfa.ContinuationSpec{ID: "BQUFBQUFBQUFBQUFBQUFBQ", PrimaryProofID: primary.Proof.ID, PrimaryProofDigest: digest, PrimaryProofExpiresAt: primary.Proof.ExpiresAt, TenantID: "tenant", SubjectID: "user", SourcePreAuthID: "CQkJCQkJCQkJCQkJCQkJCQ", Origin: "https://identity.example", AllowedMethods: []string{"totp"}, PolicyVersion: 7, FactorVersion: 8, RememberPolicy: remember, Purpose: "identity.mfa.complete", Audience: "identity", IssuedAt: now, ExpiresAt: now.Add(time.Minute), MaxAttempts: 5, AttemptsRemaining: 5, State: mfa.Pending, Version: 1}
	continuation, err := mfa.NewPartialAuthContinuation(scope)
	if err != nil {
		t.Fatal(err)
	}
	scopeDigest, err := continuation.ScopeDigest()
	if err != nil {
		t.Fatal(err)
	}
	authority.Session, authority.SessionFamily = binding("new-session"), binding("new-family")
	authority.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor", Version: 8}}
	snapshot, err := session.NewAuthoritySnapshot(authority)
	if err != nil {
		t.Fatal(err)
	}
	rp, _ := remember.Bindings()
	device, err := session.NewTrustedDeviceAuthentication(session.TrustedDeviceAuthenticationSpec{TenantID: "tenant", UserID: "user", CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: identity.CommandID(primary.Proof.ID), ContinuationID: identity.CommandID(scope.ID), ContinuationScopeDigest: scopeDigest, ContinuationVersion: scope.Version, DeviceID: "BwcHBwcHBwcHBwcHBwcHBw", DeviceOriginCommandID: "CAgICAgICAgICAgICAgICA", DeviceVersion: 1, FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 8, Remember: rp, CheckedAt: now.Add(time.Second), ValidUntil: scope.ExpiresAt})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithTrustedDevice(session.SessionSpec{TenantID: "tenant", UserID: "user", SessionID: "new-session", FamilyID: "new-family", Audience: "identity", Version: 1, FamilyVersion: 1, Remember: remember, Authority: snapshot, Lookup: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{1}}, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationTrustedDevice, Proof: primary.Proof, ProofVersion: primary.ProofVersion, CredentialID: primary.CredentialID, CredentialVersion: primary.CredentialVersion}, IssuedAt: now.Add(time.Second), LastActivityAt: now.Add(time.Second)}, device)
	if err != nil {
		t.Fatal(err)
	}
	recipient := kernel.RecipientRecord{Query: kernel.RecipientQuery{TenantID: "tenant", Kind: identity.IdentifierEmail, CanonicalValue: "synthetic@example.test", Eligibility: kernel.RecipientVerified}, User: identity.User{TenantID: "tenant", ID: "user", Status: identity.StatusActive, Version: 1}, Identifier: identity.Identifier{ID: "email", UserID: "user", Kind: identity.IdentifierEmail, CanonicalValue: "synthetic@example.test", Verified: true, Version: 4}, Verification: identity.Verification{IdentifierID: "email", State: identity.VerificationVerified, VerifiedAt: now.Add(-time.Hour), Version: 5}, UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1, ObservedAt: now}
	if recipient.Validate() != nil {
		t.Fatal("invalid recipient fixture")
	}
	service := &SigninService{c: SigninConfig{Repository: Config{MaximumDuration: time.Second}, Issuer: "issuer", Environment: "test", VerificationKeys: map[string]ed25519.PublicKey{"device-primary": private.Public().(ed25519.PublicKey)}, Profile: sessionpg.IdentifierAdmissionConfig{Audience: "identity"}}, mfa: &signinMFAComposition{}}
	return trustedDevicePasswordFixture{service: service, primary: primary, wire: wire, digest: digest[:], scope: scope, record: record, recipient: recipient}
}

func TestTrustedDevicePasswordPrimaryPreservesSignedOriginal(t *testing.T) {
	f := newTrustedDevicePasswordFixture(t)
	record, _ := f.record.Bindings()
	got, err := f.service.trustedDevicePasswordPrimaryEvidence(f.wire, f.digest, f.scope, record, f.recipient)
	if err != nil || got.Proof != f.primary.Proof || got.CredentialVersion != f.primary.CredentialVersion || got.Authority != f.primary.Authority {
		t.Fatal("original signed password primary rejected or renewed", err)
	}
}

func TestTrustedDevicePasswordPrimaryRejectsSubstitution(t *testing.T) {
	for name, change := range map[string]func(*trustedDevicePasswordFixture, *session.SessionSpec){
		"tampered signature": func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) {
			f.wire = bytes.Replace(f.wire, []byte(`"CredentialVersion":3`), []byte(`"CredentialVersion":4`), 1)
		},
		"stored digest":         func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) { f.digest = bytes.Repeat([]byte{2}, 32) },
		"missing stored digest": func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) { f.digest = nil },
		"continuation digest":   func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) { f.scope.PrimaryProofDigest[0] ^= 1 },
		"foreign proof": func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) {
			f.scope.PrimaryProofID = "AgICAgICAgICAgICAgICAg"
		},
		"foreign subject": func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) { f.scope.SubjectID = "other" },
		"foreign tenant":  func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) { f.scope.TenantID = "other" },
		"renewed original expiry": func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) {
			f.scope.PrimaryProofExpiresAt = f.scope.PrimaryProofExpiresAt.Add(time.Second)
		},
		"changed primary time": func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) {
			f.scope.IssuedAt = f.scope.IssuedAt.Add(time.Second)
		},
		"verification primary": func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) {
			f.scope.VerificationCommandID = "AgICAgICAgICAgICAgICAg"
		},
		"passkey primary": func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) {
			f.scope.PasskeyCommandID = identity.CommandID(f.scope.PrimaryProofID)
		},
		"retired signer":             func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) { f.service.c.VerificationKeys = nil },
		"wrong issuer":               func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) { f.service.c.Issuer = "other" },
		"wrong environment":          func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) { f.service.c.Environment = "other" },
		"wrong audience":             func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) { f.service.c.Profile.Audience = "other" },
		"changed proof version":      func(_ *trustedDevicePasswordFixture, s *session.SessionSpec) { s.Authentication.ProofVersion++ },
		"changed credential":         func(_ *trustedDevicePasswordFixture, s *session.SessionSpec) { s.Authentication.CredentialID = "other" },
		"changed credential version": func(_ *trustedDevicePasswordFixture, s *session.SessionSpec) { s.Authentication.CredentialVersion++ },
		"renewed proof": func(_ *trustedDevicePasswordFixture, s *session.SessionSpec) {
			s.Authentication.Proof.ExpiresAt = s.Authentication.Proof.ExpiresAt.Add(time.Second)
		},
		"stronger assurance": func(_ *trustedDevicePasswordFixture, s *session.SessionSpec) {
			s.Authentication.Proof.Assurance = auth.AssuranceMultiFactor
		},
		"different kind": func(_ *trustedDevicePasswordFixture, s *session.SessionSpec) {
			s.Authentication.Kind = session.AuthenticationVerified
		},
		"changed remember": func(_ *trustedDevicePasswordFixture, s *session.SessionSpec) {
			remember, _ := s.Remember.Bindings()
			remember.Choice = session.PersistentSession
			s.Remember, _ = session.NewRememberPolicy(remember)
		},
		"changed authority": func(_ *trustedDevicePasswordFixture, s *session.SessionSpec) {
			a, _ := s.Authority.Bindings()
			a.Authorization.Version++
			s.Authority, _ = session.NewAuthoritySnapshot(a)
		},
		"changed recipient identifier": func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) {
			f.recipient.Identifier.ID = "other"
			f.recipient.Verification.IdentifierID = "other"
		},
		"changed recipient version":      func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) { f.recipient.Identifier.Version++ },
		"changed recipient verification": func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) { f.recipient.Verification.Version++ },
		"changed recipient authority": func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) {
			f.recipient.CredentialAuthorityVersion++
		},
		"self-selected recipient": func(f *trustedDevicePasswordFixture, _ *session.SessionSpec) {
			f.recipient.Query.UserID = f.recipient.User.ID
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTrustedDevicePasswordFixture(t)
			record, _ := f.record.Bindings()
			change(&f, &record)
			if got, err := f.service.trustedDevicePasswordPrimaryEvidence(f.wire, f.digest, f.scope, record, f.recipient); err == nil || got.Proof.ID != "" {
				t.Fatal("substituted primary admitted")
			}
		})
	}
}

func TestTrustedDeviceIssuingPasswordPrimaryRetainsSameCredentialAfterOriginalExpiry(t *testing.T) {
	f := newTrustedDevicePasswordFixture(t)
	old := f.primary
	old.Proof.ID = "AgICAgICAgICAgICAgICAg"
	old.Proof.IssuedAt = old.Proof.IssuedAt.Add(-48 * time.Hour)
	old.Proof.ExpiresAt = old.Proof.ExpiresAt.Add(-48 * time.Hour)
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{27}, ed25519.SeedSize))
	signer, err := NewSigninSigningKey("device-primary", private)
	if err != nil {
		t.Fatal(err)
	}
	old, err = signer.signMFAPrimary(old)
	if err != nil {
		t.Fatal(err)
	}
	wire, digest, err := encodeMFASigninPrimary(old)
	if err != nil {
		t.Fatal(err)
	}
	record, _ := f.record.Bindings()
	if err := f.service.trustedDeviceIssuingPasswordPrimaryEvidence(wire, digest[:], "identity.password.signin", identity.CommandID(old.Proof.ID), record); err != nil {
		t.Fatal("same exact credential lost device eligibility when its issuing proof expired", err)
	}
	for purpose, profile := range map[string]string{
		"identity.username.signin":       usernameMFASigninPrimaryProfile,
		"identity.phone.password-signin": phoneMFASigninPrimaryProfile,
	} {
		t.Run(purpose, func(t *testing.T) {
			other := old
			other.Profile = profile
			signed, err := signer.signMFAPrimary(other)
			if err != nil {
				t.Fatal(err)
			}
			otherWire, otherDigest, err := encodeMFASigninPrimary(signed)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.service.trustedDeviceIssuingPasswordPrimaryEvidence(otherWire, otherDigest[:], purpose, identity.CommandID(old.Proof.ID), record); err != nil {
				t.Fatal("same exact password credential was restricted to its original identifier-login profile", err)
			}
		})
	}
	for name, change := range map[string]func(*session.SessionSpec){
		"different credential ID":      func(s *session.SessionSpec) { s.Authentication.CredentialID = "another-password" },
		"different credential version": func(s *session.SessionSpec) { s.Authentication.CredentialVersion++ },
		"different tenant":             func(s *session.SessionSpec) { s.TenantID = "other" },
		"different user":               func(s *session.SessionSpec) { s.UserID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := record
			change(&changed)
			if err := f.service.trustedDeviceIssuingPasswordPrimaryEvidence(wire, digest[:], "identity.password.signin", identity.CommandID(old.Proof.ID), changed); err == nil {
				t.Fatal("remembered device crossed issuing credential scope")
			}
		})
	}
	for name, change := range map[string]func(*SigninService, *[]byte, *[]byte, *string, *identity.CommandID){
		"tampered original": func(_ *SigninService, wire *[]byte, _ *[]byte, _ *string, _ *identity.CommandID) {
			*wire = bytes.Replace(*wire, []byte(`"CredentialVersion":3`), []byte(`"CredentialVersion":4`), 1)
		},
		"wrong digest": func(_ *SigninService, _ *[]byte, digest *[]byte, _ *string, _ *identity.CommandID) {
			*digest = bytes.Repeat([]byte{9}, 32)
		},
		"wrong purpose": func(_ *SigninService, _ *[]byte, _ *[]byte, purpose *string, _ *identity.CommandID) {
			*purpose = "identity.password.verify"
		},
		"retagged purpose": func(_ *SigninService, _ *[]byte, _ *[]byte, purpose *string, _ *identity.CommandID) {
			*purpose = "identity.username.signin"
		},
		"foreign origin": func(_ *SigninService, _ *[]byte, _ *[]byte, _ *string, origin *identity.CommandID) {
			*origin = "AQEBAQEBAQEBAQEBAQEBAQ"
		},
		"retired issuing signer": func(service *SigninService, _ *[]byte, _ *[]byte, _ *string, _ *identity.CommandID) {
			service.c.VerificationKeys = nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTrustedDevicePasswordFixture(t)
			changedWire, changedDigest, purpose, origin := bytes.Clone(wire), bytes.Clone(digest[:]), "identity.password.signin", identity.CommandID(old.Proof.ID)
			change(f.service, &changedWire, &changedDigest, &purpose, &origin)
			if err := f.service.trustedDeviceIssuingPasswordPrimaryEvidence(changedWire, changedDigest, purpose, origin, record); err == nil {
				t.Fatal("unauthentic issuing credential accepted")
			}
		})
	}
}
