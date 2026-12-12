package postgres

import (
	"bytes"
	"errors"
	"testing"

	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func trustedDeviceSessionLogoutFixture(t testing.TB) (session.Session, IdentifierAdmissionConfig, identity.CommandBinding, *revokeCSRFInput) {
	t.Helper()
	original := trustedDeviceCompletionFixture(t)
	s, _ := original.Bindings()
	profile := IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: s.Audience, AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	a, _ := s.Authority.Bindings()
	keys, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: profile.GlobalAuthorityID, TenantID: s.TenantID}, s.UserID)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := SessionAuthorityKeys(s.TenantID, s.UserID, s.FamilyID, s.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := (authority.AuthorityScope{TenantID: "tenant-a", PolicyNamespace: profile.PolicyNamespace, SubjectID: "user-a"}).Key()
	if err != nil {
		t.Fatal(err)
	}
	factorKey, err := mfapg.FactorAuthorityKey(s.TenantID, s.UserID)
	if err != nil {
		t.Fatal(err)
	}
	a.Global.ScopeKey, a.Tenant.ScopeKey, a.User.ScopeKey = keys.Global, keys.Tenant, keys.User
	a.Identifier.ScopeKey, a.Credential.ScopeKey = keys.Identifier, keys.Credential
	a.Session.ScopeKey, a.SessionFamily.ScopeKey, a.Authorization.ScopeKey = sk.Session, sk.Family, policyKey
	a.Factor.Binding.ScopeKey = factorKey
	s.Authority, err = session.NewAuthoritySnapshot(a)
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewCSRFKey(7, []byte("independent-logout-csrf-test-material"))
	if err != nil {
		t.Fatal(err)
	}
	state, err := token.Digest(key, session.CSRFBinding{TenantID: s.TenantID, SessionID: s.SessionID, SessionVersion: s.Version})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithTrustedDeviceAndCSRF(s, original.TrustedDeviceAuthentication(), state)
	if err != nil {
		t.Fatal(err)
	}
	binding := revokeBinding()
	op := session.RevokeOneOperation()
	binding.RecordID, binding.OperationID, binding.SchemaID, binding.SchemaVersion = s.SessionID, op.OperationID, op.SchemaID, op.SchemaVersion
	return record, profile, binding, &revokeCSRFInput{token: token, key: key}
}

func TestTrustedDeviceSessionLogoutRetainsOriginalPasswordAndDeviceAuthority(t *testing.T) {
	record, profile, binding, csrf := trustedDeviceSessionLogoutFixture(t)
	r := &Repository{revokeTrustedDevicePassword: &profile, cookieRevoke: csrf}
	admission, err := r.revokeRecordAdmission(record, binding)
	if err != nil {
		t.Fatal("selected current cookie cannot sign out its trusted-device session", err)
	}
	s, _ := record.Bindings()
	a, _ := s.Authority.Bindings()
	if admission.credential == nil || admission.credential.Credential.ID != identity.CredentialID(s.Authentication.CredentialID) || admission.credential.Credential.Version != s.Authentication.CredentialVersion || admission.credential.UserAuthorityVersion != a.User.Version || admission.credential.IdentifierAuthorityVersion != a.Identifier.Version || admission.credential.CredentialAuthorityVersion != a.Credential.Version || admission.policy.Version != a.Authorization.Version {
		t.Fatal("logout changed original password or authority expectations")
	}
	if admission.factor != nil || record.MFAAuthentication() != (session.MFAAuthentication{}) {
		t.Fatal("trusted-device signout invented fresh MFA")
	}
	device, _ := record.TrustedDeviceAuthentication().Bindings()
	if admission.trustedDevice == nil || *admission.trustedDevice != device {
		t.Fatal("logout lost the stored factor enrollment and generation")
	}
}

func TestTrustedDeviceSessionLogoutRequiresSelectedCurrentCookie(t *testing.T) {
	record, profile, binding, csrf := trustedDeviceSessionLogoutFixture(t)
	for _, mode := range []string{"unselected", "legacy MFA selection", "no cookie", "no token", "no key", "no CSRF state", "other operation", "other session", "other profile"} {
		t.Run(mode, func(t *testing.T) {
			selected := profile
			input := *csrf
			r := &Repository{revokeTrustedDevicePassword: &selected, cookieRevoke: &input}
			b, candidate := binding, record
			switch mode {
			case "unselected":
				r.revokeTrustedDevicePassword = nil
			case "legacy MFA selection":
				r.revokeTrustedDevicePassword = nil
				r.revokeMFAPassword = &selected
			case "no cookie":
				r.cookieRevoke = nil
			case "no token":
				input.token = session.CSRFToken{}
			case "no key":
				input.key = session.CSRFKey{}
			case "no CSRF state":
				s, _ := record.Bindings()
				var err error
				candidate, err = session.NewSessionWithTrustedDevice(s, record.TrustedDeviceAuthentication())
				if err != nil {
					t.Fatal(err)
				}
			case "other operation":
				b.OperationID = session.RevokeAllOperation().OperationID
			case "other session":
				b.RecordID = "other-session"
			case "other profile":
				selected.GlobalAuthorityID = "other-deployment"
			}
			if _, err := r.revokeRecordAdmission(candidate, b); err == nil {
				t.Fatal("logout admitted a session outside the selected current cookie")
			}
		})
	}
}

func TestTrustedDeviceSessionLogoutMappingRetainsHistoricalAuthentication(t *testing.T) {
	record, _, binding, _ := trustedDeviceSessionLogoutFixture(t)
	native, err := session.NewRevokeOneCommand(binding, record)
	if err != nil {
		t.Fatal(err)
	}
	command, err := MapCommand(native)
	if err != nil {
		t.Fatal("trusted-device logout cannot retain its original session", err)
	}
	restored, err := nativeRevokeOne(command)
	if err != nil {
		t.Fatal(err)
	}
	one, _ := restored.RevokeOne()
	want, _, _ := encodeRecord(record)
	got, _, _ := encodeRecord(one.Session)
	if one.Binding != binding || !bytes.Equal(want, got) || one.Session.MFAAuthentication() != (session.MFAAuthentication{}) {
		t.Fatal("logout rewrote original password/device authority or command identity")
	}
	if _, err := mapSessionRecord(binding, session.IssueOperation(), record); err == nil {
		t.Fatal("historical trusted-device metadata entered generic proof-only issuance")
	}
}

func TestTrustedDeviceSessionLogoutOriginalCodecRetainsOptionalCSRF(t *testing.T) {
	withCSRF, _, _, _ := trustedDeviceSessionLogoutFixture(t)
	s, _ := withCSRF.Bindings()
	withoutCSRF, err := session.NewSessionWithTrustedDevice(s, withCSRF.TrustedDeviceAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range []session.Session{withCSRF, withoutCSRF} {
		fields, err := OriginalSessionFields(record)
		if err != nil {
			t.Fatal(err)
		}
		restored, err := OriginalSessionFromFields(s.TenantID, s.UserID, fields)
		if err != nil {
			t.Fatal("original device projection cannot be restored", err)
		}
		want, _, _ := encodeRecord(record)
		got, _, _ := encodeRecord(restored)
		if !bytes.Equal(want, got) || restored.MFAAuthentication() != (session.MFAAuthentication{}) {
			t.Fatal("original codec changed device provenance or optional CSRF")
		}
	}
}

func TestTrustedDeviceSessionLogoutCannotSelectBearerExecutor(t *testing.T) {
	_, profile, _, _ := trustedDeviceSessionLogoutFixture(t)
	executor, err := NewRevokeOneExecutor(nil, RevokeOneExecutorConfig{TrustedDevicePassword: &profile})
	if executor != nil || !errors.Is(err, session.ErrInvalidInput) {
		t.Fatal("trusted-device signout selected a non-cookie executor", err)
	}
}
