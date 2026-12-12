package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func otpRotationFixture(t *testing.T) (session.RotationRequest, *Repository, kernel.CommandPlan) {
	t.Helper()
	profile := OTPAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a"}
	source := otpRecordFixture(t, true)
	s, _ := source.Bindings()
	a, _ := s.Authority.Bindings()
	s.Version, a.Session.Version = 1, 1
	keys, _ := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: profile.GlobalAuthorityID, TenantID: s.TenantID}, s.UserID)
	sk, _ := SessionAuthorityKeys(s.TenantID, s.UserID, s.FamilyID, s.SessionID)
	pk, _ := (authority.AuthorityScope{TenantID: "tenant-a", PolicyNamespace: "users", SubjectID: "user-a"}).Key()
	a.Global.ScopeKey, a.Tenant.ScopeKey, a.User.ScopeKey, a.Identifier.ScopeKey, a.Credential.ScopeKey = keys.Global, keys.Tenant, keys.User, keys.Identifier, keys.Credential
	a.SessionFamily.ScopeKey, a.Session.ScopeKey, a.Authorization.ScopeKey = sk.Family, sk.Session, pk
	s.Authority, _ = session.NewAuthoritySnapshot(a)
	p, _ := source.OTPAuthentication().Bindings()
	p.IdentifierKind = identity.IdentifierEmail
	proof, err := session.NewOTPAuthentication(p)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	s.Lookup, _ = token.Digest(key, string(s.TenantID))
	sourceCSRF, _ := session.NewCSRFState(session.CSRFStateSpec{Binding: session.CSRFBinding{TenantID: s.TenantID, SessionID: s.SessionID, SessionVersion: s.Version}, KeyVersion: 7, Digest: [32]byte{9}})
	source, err = session.NewSessionWithOTPAndCSRF(s, proof, sourceCSRF)
	if err != nil {
		t.Fatal(err)
	}
	now := s.LastActivityAt.Add(2 * time.Minute)
	reader, err := session.NewProfileSessionService(rotationObservation{Session: source, Current: s.Authority, Active: true, ReadStartedAt: now, ValidUntil: now.Add(20 * time.Second)}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: s.Audience, Clock: sessionReadClock(func() time.Time { return now }), MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}, session.AuthenticationOTP, "otp-rotation")
	if err != nil {
		t.Fatal(err)
	}
	credential, _ := session.NewCredential(session.CredentialCookie, token)
	caller, err := reader.Get(context.Background(), session.GetRequest{TenantID: s.TenantID, Credential: credential})
	if err != nil || !caller.Authenticated {
		t.Fatal("original OTP admission", err)
	}
	next := s
	next.Version++
	next.LastActivityAt = now
	next.Lookup.Sum[0] ^= 1
	a.Session.Version = next.Version
	next.Authority, _ = session.NewAuthoritySnapshot(a)
	nextCSRF, _ := session.NewCSRFState(session.CSRFStateSpec{Binding: session.CSRFBinding{TenantID: s.TenantID, SessionID: s.SessionID, SessionVersion: next.Version}, KeyVersion: 7, Digest: [32]byte{10}})
	nextRecord, err := session.NewSessionWithOTPAndCSRF(next, proof, nextCSRF)
	if err != nil {
		t.Fatal(err)
	}
	b := revokeBinding()
	op := session.RotateOperation()
	b.OperationID, b.SchemaID, b.RecordID = op.OperationID, op.SchemaID, s.SessionID
	command, err := session.NewRotateCommand(b, source, nextRecord)
	if err != nil {
		t.Fatal(err)
	}
	request, err := reader.PrepareRotation(caller, command)
	if err != nil {
		t.Fatal(err)
	}
	_, _, password := identifierSessionFixture(t)
	password.GlobalAuthorityID = profile.GlobalAuthorityID
	repo := &Repository{schema: "session_store", issueAdmission: (*IssueAdmissionConfig)(&password), rotationOTP: &profile}
	plan := kernel.CommandPlan{Feature: &kernel.FeatureRegistration{Contributor: repo.Descriptor(), Operation: op}, SubjectType: "session", Lifecycle: &kernel.LifecyclePlan{EventType: "session.rotated.v1", BeforeVersion: s.Version, AfterVersion: next.Version}, Audits: []kernel.AuditPlan{{EventType: "identity.session.refresh", SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "standard"}}}
	return request, repo, plan
}

func TestOTPRotationAdmissionPreservesExactVerifiedIdentifierAndSecurityEpochs(t *testing.T) {
	request, repo, _ := otpRotationFixture(t)
	command, _ := request.Command()
	rotation, _ := command.Rotation()
	s, _ := rotation.Source.Bindings()
	a, _ := s.Authority.Bindings()
	p, _ := rotation.Source.OTPAuthentication().Bindings()
	admission, err := repo.rotationRecordAdmission(rotation.Source, rotation.Binding)
	if err != nil || admission.credential != nil || admission.identifier == nil {
		t.Fatal("OTP provenance became a password credential", err)
	}
	identifier := admission.identifier
	if identifier.IdentifierID != p.IdentifierID || identifier.Kind != identity.IdentifierEmail || identifier.IdentifierVersion != p.IdentifierVersion || identifier.VerificationVersion != p.VerificationVersion || identifier.User.UserAuthorityVersion != a.User.Version || identifier.User.IdentifierAuthorityVersion != a.Identifier.Version || identifier.User.CredentialAuthorityVersion != a.Credential.Version || admission.directory.GlobalVersion != a.Global.Version || admission.directory.TenantVersion != a.Tenant.Version || admission.policy.Version != a.Authorization.Version {
		t.Fatal("original verified identifier or security epoch was replaced")
	}
	for _, change := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.TenantID = "foreign" },
		func(b *identity.CommandBinding) { b.UserID = "foreign" },
		func(b *identity.CommandBinding) { b.ActorID = "foreign" },
		func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount },
		func(b *identity.CommandBinding) { b.RecordID = "foreign" },
	} {
		binding := rotation.Binding
		change(&binding)
		if _, err := repo.rotationRecordAdmission(rotation.Source, binding); err == nil {
			t.Fatal("rotation changed exact tenant, user, actor or session scope")
		}
	}
	_, mfa := mfaCompletionMappingFixture(t, true)
	passkey, _, _ := passkeySessionFixture(t)
	phoneProofSpec := p
	phoneProofSpec.IdentifierKind = identity.IdentifierPhone
	phoneProof, err := session.NewOTPAuthentication(phoneProofSpec)
	if err != nil {
		t.Fatal(err)
	}
	phone, err := session.NewSessionWithOTPAndCSRF(s, phoneProof, rotation.Source.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	for _, unsupported := range []session.Session{magicLinkRecordFixture(t, true), phone, mfa, passkey} {
		spec, _ := unsupported.Bindings()
		binding := rotation.Binding
		binding.TenantID, binding.UserID, binding.ActorID, binding.RecordID = spec.TenantID, spec.UserID, identity.ActorID(spec.UserID), spec.SessionID
		if _, err := repo.rotationRecordAdmission(unsupported, binding); err == nil {
			t.Fatal("email OTP rotation borrowed an uncomposed method or factor")
		}
	}
	standard := *repo
	standard.rotationOTP = nil
	magicLink := MagicLinkAdmissionConfig(*repo.rotationOTP)
	for _, profile := range []*MagicLinkAdmissionConfig{nil, &magicLink} {
		standard.rotationMagicLink = profile
		if _, err := standard.rotationRecordAdmission(rotation.Source, rotation.Binding); err == nil {
			t.Fatal("existing standard or magic-link profile silently admitted OTP")
		}
	}
}

func TestOTPRotationPlanPreservesOriginalMethodLifetimeAndEffectGuards(t *testing.T) {
	request, repo, plan := otpRotationFixture(t)
	mapped, err := MapRotationRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	if err = repo.ValidateFeatureCommand(mapped, plan); err != nil {
		t.Fatal("native single-factor email OTP rotation denied", err)
	}
	restored, until, transport, err := nativeRotationIntent(mapped)
	if err != nil || !until.Equal(request.ValidUntil()) || transport != session.CredentialCookie {
		t.Fatal("rotation changed original admission", err)
	}
	r, _ := restored.Rotation()
	s, _ := r.Source.Bindings()
	n, _ := r.Successor.Bindings()
	beforeProof, _ := r.Source.OTPAuthentication().Bindings()
	afterProof, _ := r.Successor.OTPAuthentication().Bindings()
	if s.Authentication != n.Authentication || s.Remember != n.Remember || !s.IssuedAt.Equal(n.IssuedAt) || beforeProof != afterProof {
		t.Fatal("rotation changed OTP provenance or original lifetime")
	}
	for _, mode := range []string{"unselected", "audience", "namespace", "global", "audit", "lifecycle"} {
		t.Run(mode, func(t *testing.T) {
			badRepo := *repo
			profile := *repo.rotationOTP
			badRepo.rotationOTP = &profile
			badPlan := plan
			lifecycle := *plan.Lifecycle
			badPlan.Lifecycle = &lifecycle
			badPlan.Audits = append([]kernel.AuditPlan(nil), plan.Audits...)
			switch mode {
			case "unselected":
				badRepo.rotationOTP = nil
			case "audience":
				profile.Audience = "foreign"
			case "namespace":
				profile.PolicyNamespace = "foreign"
			case "global":
				profile.GlobalAuthorityID = "foreign"
			case "audit":
				badPlan.Audits[0].Required = false
			case "lifecycle":
				badPlan.Lifecycle.AfterVersion++
			}
			if badRepo.ValidateFeatureCommand(mapped, badPlan) == nil {
				t.Fatal("unconfigured owner or incomplete effects admitted")
			}
		})
	}
}
