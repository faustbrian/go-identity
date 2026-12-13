package postgres

import (
	"bytes"
	"errors"
	"testing"

	authorization "github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestOriginalOTPSessionAdmissionRetainsExactOriginalAuthority(t *testing.T) {
	request, repo, _ := otpRotationFixture(t)
	command, _ := request.Command()
	rotation, _ := command.Rotation()
	original := rotation.Source
	binding := rotation.Binding
	// The operation's target is not the source session or its identifier.
	binding.OperationID, binding.SchemaID, binding.RecordID = "identity.password.set", "identity-password-set", "new-password"
	s, _ := original.Bindings()
	a, _ := s.Authority.Bindings()
	p, _ := original.OTPAuthentication().Bindings()
	before, expiry, _ := encodeRecord(original)
	wantDirectory := kernel.DirectoryAuthorityAdmission{Query: kernel.DirectoryAuthorityQuery{GlobalAuthorityID: repo.rotationOTP.GlobalAuthorityID, TenantID: s.TenantID}, GlobalVersion: a.Global.Version, TenantVersion: a.Tenant.Version}
	wantPolicy := kernel.UserAuthorizationAdmission{Scope: authority.AuthorityScope{TenantID: authorization.TenantID(s.TenantID), PolicyNamespace: repo.rotationOTP.PolicyNamespace, SubjectID: authorization.SubjectID(s.UserID)}, Version: a.Authorization.Version}
	if err := repo.rotationOTP.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []identity.IdentifierKind{identity.IdentifierEmail, identity.IdentifierPhone} {
		t.Run(string(kind), func(t *testing.T) {
			p.IdentifierKind = kind
			metadata, err := session.NewOTPAuthentication(p)
			if err != nil {
				t.Fatal(err)
			}
			record, err := session.NewSessionWithOTPAndCSRF(s, metadata, original.CSRFState())
			if err != nil {
				t.Fatal(err)
			}
			d, identifier, policy, err := OriginalOTPSessionAdmission(*repo.rotationOTP, record, binding)
			wantIdentifier := kernel.VerifiedIdentifierAdmission{IdentifierID: p.IdentifierID, Kind: kind, IdentifierVersion: p.IdentifierVersion, VerificationVersion: p.VerificationVersion, User: kernel.UserAuthorityAdmission{UserAuthorityVersion: a.User.Version, IdentifierAuthorityVersion: a.Identifier.Version, CredentialAuthorityVersion: a.Credential.Version}}
			if err != nil || d != wantDirectory || identifier != wantIdentifier || policy != wantPolicy {
				t.Fatal("original OTP authority replaced or credential invented", err)
			}
		})
	}
	after, afterExpiry, _ := encodeRecord(original)
	if !bytes.Equal(before, after) || expiry != afterExpiry {
		t.Fatal("source session or lifetime changed")
	}
	_, _, password := identifierSessionFixture(t)
	if _, _, _, err := OriginalSessionAdmission(password, original, binding); err == nil {
		t.Fatal("ordinary credential profile silently admitted OTP")
	}
}

func TestOriginalOTPSessionAdmissionRejectsForeignAndUnselectedSources(t *testing.T) {
	request, repo, _ := otpRotationFixture(t)
	command, _ := request.Command()
	rotation, _ := command.Rotation()
	profile := *repo.rotationOTP
	deny := func(t *testing.T, profile OTPAdmissionConfig, original session.Session, binding identity.CommandBinding) {
		t.Helper()
		d, i, p, err := OriginalOTPSessionAdmission(profile, original, binding)
		if _, ok := errors.AsType[identity.ForbiddenError](err); !ok || d != (kernel.DirectoryAuthorityAdmission{}) || i != (kernel.VerifiedIdentifierAdmission{}) || p != (kernel.UserAuthorizationAdmission{}) {
			t.Fatal("invalid source admitted or partial expectations returned", err)
		}
	}
	for _, change := range []struct {
		name string
		edit func(*identity.CommandBinding)
	}{
		{"other-tenant", func(b *identity.CommandBinding) { b.TenantID = "foreign" }},
		{"same-tenant-other-user", func(b *identity.CommandBinding) { b.UserID, b.ActorID = "foreign", "foreign" }},
		{"other-actor", func(b *identity.CommandBinding) { b.ActorID = "foreign" }},
		{"non-user-actor", func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount }},
	} {
		t.Run(change.name, func(t *testing.T) {
			b := rotation.Binding
			change.edit(&b)
			deny(t, profile, rotation.Source, b)
		})
	}
	for _, change := range []struct {
		name string
		edit func(*OTPAdmissionConfig)
	}{
		{"other-global-owner", func(p *OTPAdmissionConfig) { p.GlobalAuthorityID = "foreign" }},
		{"other-policy-owner", func(p *OTPAdmissionConfig) { p.PolicyNamespace = "foreign" }},
		{"other-audience", func(p *OTPAdmissionConfig) { p.Audience = "foreign" }},
		{"unselected", func(p *OTPAdmissionConfig) { *p = OTPAdmissionConfig{} }},
	} {
		t.Run(change.name, func(t *testing.T) {
			p := profile
			change.edit(&p)
			deny(t, p, rotation.Source, rotation.Binding)
		})
	}
	password, _, _ := identifierSessionFixture(t)
	passkey, _, _ := passkeySessionFixture(t)
	for _, record := range []session.Session{{}, password, passkey, magicLinkRecordFixture(t, true)} {
		deny(t, profile, record, rotation.Binding)
	}
	if (OTPAdmissionConfig{}).Validate() == nil {
		t.Fatal("zero OTP profile validated")
	}
}

func TestOriginalOTPSessionAdmissionRequiresEveryOriginalOwnerScope(t *testing.T) {
	request, repo, _ := otpRotationFixture(t)
	command, _ := request.Command()
	rotation, _ := command.Rotation()
	s, _ := rotation.Source.Bindings()
	authority, _ := s.Authority.Bindings()
	for _, change := range []struct {
		name string
		edit func(*session.AuthoritySnapshotSpec)
	}{
		{"global", func(a *session.AuthoritySnapshotSpec) { a.Global.ScopeKey = "foreign" }},
		{"tenant", func(a *session.AuthoritySnapshotSpec) { a.Tenant.ScopeKey = "foreign" }},
		{"user", func(a *session.AuthoritySnapshotSpec) { a.User.ScopeKey = "foreign" }},
		{"identifier", func(a *session.AuthoritySnapshotSpec) { a.Identifier.ScopeKey = "foreign" }},
		{"credential", func(a *session.AuthoritySnapshotSpec) { a.Credential.ScopeKey = "foreign" }},
		{"family", func(a *session.AuthoritySnapshotSpec) { a.SessionFamily.ScopeKey = "foreign" }},
		{"session", func(a *session.AuthoritySnapshotSpec) { a.Session.ScopeKey = "foreign" }},
		{"authorization", func(a *session.AuthoritySnapshotSpec) { a.Authorization.ScopeKey = "foreign" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			a := authority
			change.edit(&a)
			var err error
			s.Authority, err = session.NewAuthoritySnapshot(a)
			if err != nil {
				t.Fatal(err)
			}
			record, err := session.NewSessionWithOTPAndCSRF(s, rotation.Source.OTPAuthentication(), rotation.Source.CSRFState())
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := OriginalOTPSessionAdmission(*repo.rotationOTP, record, rotation.Binding); err == nil {
				t.Fatal("foreign original owner scope admitted")
			}
		})
	}
}
