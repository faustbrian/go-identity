package postgres

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	authorization "github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func originalMagicLinkAdmissionFixture(t *testing.T, csrf bool) (session.Session, identity.CommandBinding, MagicLinkAdmissionConfig) {
	t.Helper()
	profile := MagicLinkAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a"}
	original := magicLinkRecordFixture(t, csrf)
	spec, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: profile.GlobalAuthorityID, TenantID: spec.TenantID}, spec.UserID)
	if err != nil {
		t.Fatal(err)
	}
	sessionKeys, err := SessionAuthorityKeys(spec.TenantID, spec.UserID, spec.FamilyID, spec.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := (authority.AuthorityScope{TenantID: authorization.TenantID(spec.TenantID), PolicyNamespace: profile.PolicyNamespace, SubjectID: authorization.SubjectID(spec.UserID)}).Key()
	if err != nil {
		t.Fatal(err)
	}
	vector.Global.ScopeKey, vector.Tenant.ScopeKey = keys.Global, keys.Tenant
	vector.User.ScopeKey, vector.Identifier.ScopeKey, vector.Credential.ScopeKey = keys.User, keys.Identifier, keys.Credential
	vector.SessionFamily.ScopeKey, vector.Session.ScopeKey, vector.Authorization.ScopeKey = sessionKeys.Family, sessionKeys.Session, policyKey
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	if csrf {
		original, err = session.NewSessionWithMagicLinkAndCSRF(spec, original.MagicLinkAuthentication(), original.CSRFState())
	} else {
		original, err = session.NewSessionWithMagicLink(spec, original.MagicLinkAuthentication())
	}
	if err != nil {
		t.Fatal(err)
	}
	binding := revokeBinding()
	binding.OperationID, binding.SchemaID, binding.RecordID = "identity.i18n.set", "identity.i18n.preference.native-v1", "locale-preference"
	return original, binding, profile
}

func TestOriginalMagicLinkSessionAdmissionRetainsExactOriginalAuthorityAndProvenance(t *testing.T) {
	for _, csrf := range []bool{false, true} {
		t.Run(fmt.Sprint(csrf), func(t *testing.T) {
			original, binding, profile := originalMagicLinkAdmissionFixture(t, csrf)
			spec, _ := original.Bindings()
			vector, _ := spec.Authority.Bindings()
			metadata, _ := original.MagicLinkAuthentication().Bindings()
			before, expiry, err := encodeRecord(original)
			if err != nil {
				t.Fatal(err)
			}
			wantDirectory := kernel.DirectoryAuthorityAdmission{Query: kernel.DirectoryAuthorityQuery{GlobalAuthorityID: profile.GlobalAuthorityID, TenantID: spec.TenantID}, GlobalVersion: vector.Global.Version, TenantVersion: vector.Tenant.Version}
			wantIdentifier := kernel.VerifiedIdentifierAdmission{IdentifierID: metadata.IdentifierID, Kind: identity.IdentifierEmail, IdentifierVersion: metadata.IdentifierVersion, VerificationVersion: metadata.VerificationVersion, User: kernel.UserAuthorityAdmission{UserAuthorityVersion: vector.User.Version, IdentifierAuthorityVersion: vector.Identifier.Version, CredentialAuthorityVersion: vector.Credential.Version}}
			wantPolicy := kernel.UserAuthorizationAdmission{Scope: authority.AuthorityScope{TenantID: authorization.TenantID(spec.TenantID), PolicyNamespace: profile.PolicyNamespace, SubjectID: authorization.SubjectID(spec.UserID)}, Version: vector.Authorization.Version}
			fields, err := OriginalSessionFields(original)
			if err != nil {
				t.Fatal(err)
			}
			restored, err := OriginalSessionFromFields(spec.TenantID, spec.UserID, fields)
			if err != nil {
				t.Fatal("original trusted command mapping", err)
			}
			for _, record := range []session.Session{original, restored} {
				directory, identifier, policy, err := OriginalMagicLinkSessionAdmission(profile, record, binding)
				if err != nil || directory != wantDirectory || identifier != wantIdentifier || policy != wantPolicy {
					t.Fatal("original email or authority replaced by command target or credential", err)
				}
				retained, err := record.MagicLinkAuthentication().Bindings()
				if err != nil || retained != metadata {
					t.Fatal("original grant/identifier provenance changed", err)
				}
			}
			after, afterExpiry, err := encodeRecord(original)
			if err != nil || !bytes.Equal(before, after) || expiry != afterExpiry {
				t.Fatal("pure derivation changed source session or lifetime", err)
			}
			if _, _, _, err := OriginalOTPSessionAdmission(OTPAdmissionConfig(profile), original, binding); err == nil {
				t.Fatal("OTP admission silently broadened to magic-link")
			}
			_, _, password := identifierSessionFixture(t)
			if _, _, _, err := OriginalSessionAdmission(password, original, binding); err == nil {
				t.Fatal("credential admission silently broadened to magic-link")
			}
		})
	}
}

func TestOriginalMagicLinkSessionAdmissionRejectsForeignAndUnselectedSources(t *testing.T) {
	original, binding, profile := originalMagicLinkAdmissionFixture(t, true)
	deny := func(t *testing.T, profile MagicLinkAdmissionConfig, original session.Session, binding identity.CommandBinding) {
		t.Helper()
		directory, identifier, policy, err := OriginalMagicLinkSessionAdmission(profile, original, binding)
		if _, ok := errors.AsType[identity.ForbiddenError](err); !ok || directory != (kernel.DirectoryAuthorityAdmission{}) || identifier != (kernel.VerifiedIdentifierAdmission{}) || policy != (kernel.UserAuthorizationAdmission{}) {
			t.Fatal("invalid source admitted or partial expectations returned", err)
		}
	}
	for _, change := range []struct {
		name string
		edit func(*identity.CommandBinding)
	}{
		{"other-tenant", func(b *identity.CommandBinding) { b.TenantID = "foreign" }},
		{"other-user", func(b *identity.CommandBinding) { b.UserID, b.ActorID = "foreign", "foreign" }},
		{"other-actor", func(b *identity.CommandBinding) { b.ActorID = "foreign" }},
		{"non-user-actor", func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount }},
	} {
		t.Run(change.name, func(t *testing.T) {
			changed := binding
			change.edit(&changed)
			deny(t, profile, original, changed)
		})
	}
	for _, change := range []struct {
		name string
		edit func(*MagicLinkAdmissionConfig)
	}{
		{"other-global-owner", func(p *MagicLinkAdmissionConfig) { p.GlobalAuthorityID = "foreign" }},
		{"other-policy-owner", func(p *MagicLinkAdmissionConfig) { p.PolicyNamespace = "foreign" }},
		{"other-audience", func(p *MagicLinkAdmissionConfig) { p.Audience = "foreign" }},
		{"unselected", func(p *MagicLinkAdmissionConfig) { *p = MagicLinkAdmissionConfig{} }},
	} {
		t.Run(change.name, func(t *testing.T) {
			changed := profile
			change.edit(&changed)
			deny(t, changed, original, binding)
		})
	}
	password, _, _ := identifierSessionFixture(t)
	passkey, _, _ := passkeySessionFixture(t)
	_, mfa := mfaCompletionMappingFixture(t, true)
	for _, record := range []session.Session{{}, password, passkey, otpRecordFixture(t, false), mfa} {
		candidateBinding := binding
		if spec, err := record.Bindings(); err == nil {
			candidateBinding.TenantID, candidateBinding.UserID, candidateBinding.ActorID = spec.TenantID, spec.UserID, identity.ActorID(spec.UserID)
		}
		deny(t, profile, record, candidateBinding)
	}
}

func TestOriginalMagicLinkSessionAdmissionRequiresEveryOriginalOwnerScope(t *testing.T) {
	original, binding, profile := originalMagicLinkAdmissionFixture(t, true)
	spec, _ := original.Bindings()
	vector, _ := spec.Authority.Bindings()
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
			changed := vector
			change.edit(&changed)
			var err error
			spec.Authority, err = session.NewAuthoritySnapshot(changed)
			if err != nil {
				t.Fatal(err)
			}
			record, err := session.NewSessionWithMagicLinkAndCSRF(spec, original.MagicLinkAuthentication(), original.CSRFState())
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := OriginalMagicLinkSessionAdmission(profile, record, binding); err == nil {
				t.Fatal("foreign original owner scope admitted")
			}
		})
	}
}
