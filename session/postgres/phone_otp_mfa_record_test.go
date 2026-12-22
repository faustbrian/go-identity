package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// phoneOTPMFARecordFixture is an original phone SMS-code session record that
// then completed TOTP within the code's admission window.
func phoneOTPMFARecordFixture(t testing.TB, csrf bool) session.Session {
	t.Helper()
	base := otpRecordFixture(t, csrf)
	s, _ := base.Bindings()
	p, _ := base.OTPAuthentication().Bindings()
	p.AuthenticatedAt, p.ValidUntil = s.IssuedAt.Add(-time.Minute), s.IssuedAt.Add(time.Minute)
	primary, err := session.NewOTPAuthentication(p)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Authority.Bindings()
	a.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor/user", Version: 7}}
	s.Authority, err = session.NewAuthoritySnapshot(a)
	if err != nil {
		t.Fatal(err)
	}
	remember, _ := s.Remember.Bindings()
	factor, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: p.CommandID, ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: "totp", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 7, ContinuationVersion: 1, Remember: remember, VerifiedAt: s.IssuedAt, ValidUntil: p.ValidUntil})
	if err != nil {
		t.Fatal(err)
	}
	var record session.Session
	if csrf {
		record, err = session.NewSessionWithOTPMFAAndCSRF(s, primary, factor, base.CSRFState())
	} else {
		record, err = session.NewSessionWithOTPMFA(s, primary, factor)
	}
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestPhoneOTPMFARecordRoundTripsStorageAndFields(t *testing.T) {
	for _, csrf := range []bool{false, true} {
		original := phoneOTPMFARecordFixture(t, csrf)
		wire, _, err := encodeRecord(original)
		if err != nil {
			t.Fatal(err)
		}
		restored, err := decodeRecord(wire)
		if err != nil {
			t.Fatal("storage dropped phone OTP MFA provenance", err)
		}
		again, _, _ := encodeRecord(restored)
		if string(again) != string(wire) {
			t.Fatal("storage changed phone OTP MFA record")
		}
		gotOTP, _ := restored.OTPAuthentication().Bindings()
		wantOTP, _ := original.OTPAuthentication().Bindings()
		gotMFA, _ := restored.MFAAuthentication().Bindings()
		wantMFA, _ := original.MFAAuthentication().Bindings()
		if gotOTP != wantOTP || gotMFA != wantMFA {
			t.Fatal("storage substituted primary or factor")
		}
		s, _ := original.Bindings()
		fields, err := OriginalSessionFields(original)
		if err != nil {
			t.Fatal(err)
		}
		mapped, err := OriginalSessionFromFields(s.TenantID, s.UserID, fields)
		mappedMFA, _ := mapped.MFAAuthentication().Bindings()
		if err != nil || mappedMFA != wantMFA {
			t.Fatal("field mapping dropped phone OTP MFA provenance", err)
		}
	}
}

func TestPhoneOTPMFARecordMigrationIsThreeBoundedStages(t *testing.T) {
	history, err := (PhoneOTPMFARecordMigrationSource{Schema: "sessions", Version: 40, PreviousConstraint: "session_record_binding_v9"}).Load(context.Background())
	if err != nil || len(history) != 3 || history[0].Version() != 40 || history[2].Version() != 42 {
		t.Fatal("phone OTP MFA record history is not three versioned stages", err)
	}
	for _, step := range history {
		if !containsAll(step.UpSQL(), "lock_timeout='2s'", "session_record_binding_phone_otp_mfa_v1") {
			t.Fatal("stage lost bounded lock or replacement name", step.Name())
		}
	}
	if !containsAll(history[0].UpSQL(), "NOT VALID", "''33''", "''34''", "''phone''") {
		t.Fatal("expansion does not add the exact phone OTP MFA schemas")
	}
	staged, err := (PhoneOTPMFARecordMigrationSource{Schema: "sessions", Version: 40, PreviousConstraint: "session_record_binding_password_mfa_v1"}).Load(context.Background())
	if err != nil || len(staged) != 3 {
		t.Fatal("staged password MFA predecessor not accepted", err)
	}
	for _, name := range []string{"session_record_binding_password_mfa_v1", "session_credential_continuation_password_mfa_v1"} {
		if !strings.Contains(staged[0].UpSQL(), "c.conname='"+name+"'") {
			t.Fatal("expansion does not capture the staged password MFA predecessor", name)
		}
		if !strings.Contains(staged[2].UpSQL(), "DROP CONSTRAINT "+name+";") {
			t.Fatal("cutover does not drop the staged password MFA predecessor", name)
		}
	}
	for _, bad := range []PhoneOTPMFARecordMigrationSource{{Schema: "sessions", Version: 40, PreviousConstraint: "foreign"}, {Schema: "sessions", PreviousConstraint: "session_record_binding_v9"}, {Schema: "bad schema", Version: 40, PreviousConstraint: "session_record_binding_v9"}} {
		if _, err := bad.Load(context.Background()); err == nil {
			t.Fatal("invalid phone OTP MFA migration source accepted")
		}
	}
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	if _, err := (PhoneOTPMFARecordMigrationSource{Schema: "sessions", Version: 40, PreviousConstraint: "session_record_binding_v9"}).Load(cancelled); err == nil {
		t.Fatal("cancelled load produced history")
	}
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}

// phoneOTPMFAOwnedRecord binds the fixture to real owner scope keys so current
// admission can derive the same directory, policy and factor owners.
func phoneOTPMFAOwnedRecord(t *testing.T, c MagicLinkAdmissionConfig) session.Session {
	t.Helper()
	record := phoneOTPMFARecordFixture(t, true)
	s, _ := record.Bindings()
	a, _ := s.Authority.Bindings()
	keys, _ := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: c.GlobalAuthorityID, TenantID: s.TenantID}, s.UserID)
	sk, _ := SessionAuthorityKeys(s.TenantID, s.UserID, s.FamilyID, s.SessionID)
	pk, _ := (authority.AuthorityScope{TenantID: authorization.TenantID(s.TenantID), PolicyNamespace: c.PolicyNamespace, SubjectID: authorization.SubjectID(s.UserID)}).Key()
	fk, _ := mfapg.FactorAuthorityKey(s.TenantID, s.UserID)
	a.Global.ScopeKey, a.Tenant.ScopeKey, a.User.ScopeKey, a.Identifier.ScopeKey, a.Credential.ScopeKey = keys.Global, keys.Tenant, keys.User, keys.Identifier, keys.Credential
	a.SessionFamily.ScopeKey, a.Session.ScopeKey, a.Authorization.ScopeKey, a.Factor.Binding.ScopeKey = sk.Family, sk.Session, pk, fk
	s.Authority, _ = session.NewAuthoritySnapshot(a)
	owned, err := session.NewSessionWithOTPMFAAndCSRF(s, record.OTPAuthentication(), record.MFAAuthentication(), record.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	return owned
}

func TestPhoneOTPMFAReaderAndRevokeAdmissionCarryTheFactor(t *testing.T) {
	c := MagicLinkAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a"}
	record := phoneOTPMFAOwnedRecord(t, c)
	s, _ := record.Bindings()
	if _, _, err := mfaPhoneOTPSessionAdmission(c, record); err != nil {
		t.Fatal("exact phone OTP MFA owners denied", err)
	}
	// Single-factor OTP and magic-link MFA owners must not admit this session.
	if _, _, err := otpSessionAdmission(OTPAdmissionConfig(c), record); err == nil {
		t.Fatal("single-factor OTP admission erased the factor")
	}
	if _, _, err := mfaMagicLinkSessionAdmission(c, record); err == nil {
		t.Fatal("magic-link MFA admission accepted an SMS-code primary")
	}
	if _, _, err := mfaPhoneOTPSessionAdmission(c, otpRecordFixture(t, true)); err == nil {
		t.Fatal("phone OTP MFA admission accepted a single-factor OTP session")
	}
	foreign := c
	foreign.Audience = "foreign"
	if _, _, err := mfaPhoneOTPSessionAdmission(foreign, record); err == nil {
		t.Fatal("foreign audience admitted")
	}
	b := identity.CommandBinding{TenantID: s.TenantID, UserID: s.UserID, ActorID: identity.ActorID(s.UserID), ActorKind: authorization.SubjectUser}
	verified := IdentifierAdmissionConfig{GlobalAuthorityID: c.GlobalAuthorityID, PolicyNamespace: c.PolicyNamespace, Audience: c.Audience}
	native := &Repository{revokeAdmission: &SingleFactorSessionAdmissionConfig{Verified: &verified}}
	if _, err := native.revokeRecordAdmission(record, b); err == nil {
		t.Fatal("revoke admitted phone OTP MFA without its selected profile")
	}
	native.revokeMFAPhoneOTP = &c
	admitted, err := native.revokeRecordAdmission(record, b)
	m, _ := record.MFAAuthentication().Bindings()
	if err != nil || admitted.factor == nil || *admitted.factor != m || admitted.identifier == nil || admitted.identifier.Kind != identity.IdentifierPhone {
		t.Fatal("revoke dropped the factor or phone provenance", err)
	}
}

func TestSelectedAdmissionLayersPhoneOTPMFAOverSingleFactorOTP(t *testing.T) {
	c := MagicLinkAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a"}
	otp := OTPAdmissionConfig(c)
	single, singleProfile, err := selectedSessionAdmission(SelectedSessionAdmissionConfig{SingleFactor: SingleFactorSessionAdmissionConfig{OTP: &otp}})
	if err != nil {
		t.Fatal(err)
	}
	both, bothProfile, err := selectedSessionAdmission(SelectedSessionAdmissionConfig{SingleFactor: SingleFactorSessionAdmissionConfig{OTP: &otp}, MFAPhoneOTP: &c})
	if err != nil || len(both) != len(single) || bothProfile == singleProfile {
		t.Fatal("phone OTP MFA did not extend the single-factor OTP selection with its own cache identity", err)
	}
	alone, _, err := selectedSessionAdmission(SelectedSessionAdmissionConfig{MFAPhoneOTP: &c})
	if err != nil || len(alone) != 1 || alone[0] != session.AuthenticationOTP {
		t.Fatal("phone OTP MFA alone did not select the OTP method", err)
	}
	foreign := otp
	foreign.Audience = "foreign"
	if _, _, err := selectedSessionAdmission(SelectedSessionAdmissionConfig{SingleFactor: SingleFactorSessionAdmissionConfig{OTP: &foreign}, MFAPhoneOTP: &c}); err == nil {
		t.Fatal("phone OTP MFA admitted a foreign single-factor owner")
	}
	invalid := MagicLinkAdmissionConfig{}
	if _, _, err := selectedSessionAdmission(SelectedSessionAdmissionConfig{MFAPhoneOTP: &invalid}); err == nil {
		t.Fatal("zero phone OTP MFA profile admitted")
	}
}

// Every co-selected owner, including passkey, passkey MFA, organization and
// SSO sessions, must share the phone owner's deployment and namespace.
func TestSelectedPhoneOTPMFARejectsForeignCoSelectedOwners(t *testing.T) {
	c := MagicLinkAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a"}
	build := func(namespace string) map[string]SelectedSessionAdmissionConfig {
		key := PasskeyAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: namespace, Audience: "service-a", RPNamespace: "rp"}
		password := IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: namespace, Audience: "service-a", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
		sso := IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: namespace, Audience: "service-a", AuthenticationMethod: "sso-oidc", CredentialKind: identity.CredentialProvider, CredentialOwner: "sso"}
		return map[string]SelectedSessionAdmissionConfig{
			"passkey":               {MFAPhoneOTP: &c, Passkey: &PasskeySessionAdmission{Profile: key, Authority: &passkeyTestAuthority{}}},
			"mfa-passkey":           {MFAPhoneOTP: &c, MFAPasskey: &MFAPasskeySessionAdmission{Profile: key, Authority: &mfaPasskeyTestAuthority{}}},
			"organization-password": {MFAPhoneOTP: &c, OrganizationPassword: &OrganizationPasswordSessionAdmission{Profile: password, Authority: organizationReadAuthority{}}},
			"sso-oidc":              {MFAPhoneOTP: &c, SSOOIDC: &SSOOIDCSessionAdmission{Profile: sso, Authority: organizationReadAuthority{}}},
		}
	}
	matching := build("users")
	for name, selection := range build("foreign") {
		t.Run(name, func(t *testing.T) {
			// The same owner in the shared namespace is admitted, so the foreign
			// case below fails only on the common-owner check.
			if _, _, err := selectedSessionAdmission(matching[name]); err != nil {
				t.Fatal("matching co-selected owner denied", err)
			}
			if _, _, err := selectedSessionAdmission(selection); err == nil {
				t.Fatal("foreign co-selected owner admitted beside phone OTP MFA")
			}
		})
	}
}
