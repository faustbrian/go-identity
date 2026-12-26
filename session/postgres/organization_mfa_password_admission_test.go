package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// organizationMFAPasswordFixture returns a password/TOTP bearer record, the
// same record with a selected organization, and the selection binding.
func organizationMFAPasswordFixture(t *testing.T, method string) (session.Session, session.Session, identity.CommandBinding, IdentifierAdmissionConfig) {
	t.Helper()
	original, _, profile := identifierSessionFixture(t)
	s, _ := original.Bindings()
	s.Authentication.Proof.ID = "AAAAAAAAAAAAAAAAAAAAAQ"
	s.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
	key, err := mfapg.FactorAuthorityKey(s.TenantID, s.UserID)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Authority.Bindings()
	a.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: key, Version: 7}}
	s.Authority, _ = session.NewAuthoritySnapshot(a)
	remember, _ := s.Remember.Bindings()
	spec := session.MFAAuthenticationSpec{CommandID: "AgICAgICAgICAgICAgICAg", PrimaryCommandID: "AAAAAAAAAAAAAAAAAAAAAQ", ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: method, FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 7, ContinuationVersion: 1, Remember: remember, VerifiedAt: s.IssuedAt, ValidUntil: s.Authentication.Proof.ExpiresAt}
	if method == "recovery-code" {
		spec.RecoverySetID, spec.RecoverySetVersion = "BwcHBwcHBwcHBwcHBwcHBw", 2
	}
	factor, err := session.NewMFAAuthentication(spec)
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithPasswordMFA(s, factor)
	if err != nil {
		t.Fatal(err)
	}
	b := revokeBinding()
	b.TenantID, b.UserID, b.ActorID, b.RecordID = s.TenantID, s.UserID, identity.ActorID(s.UserID), s.SessionID
	op := session.OrganizationSelectionOperation()
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	if method != "totp" {
		// Only a TOTP completion can carry a selected organization.
		if _, err := session.NewOrganizationSelectionCommand(b, record, session.ActiveOrganizationSelection{TenantID: s.TenantID, SessionID: s.SessionID, SessionVersion: session.SessionVersion(s.Version), OrganizationID: "organization", Authority: session.AuthorityBinding{ScopeKey: "organization:selected", Version: 9}}); err == nil {
			t.Fatal("non-TOTP password/MFA session selected an organization", method)
		}
		return record, session.Session{}, b, profile
	}
	c, err := session.NewOrganizationSelectionCommand(b, record, session.ActiveOrganizationSelection{TenantID: s.TenantID, SessionID: s.SessionID, SessionVersion: session.SessionVersion(s.Version), OrganizationID: "organization", Authority: session.AuthorityBinding{ScopeKey: "organization:selected", Version: 9}})
	if err != nil {
		t.Fatal("password/MFA organization selection", err)
	}
	transition, _ := c.Bindings()
	return record, transition.Successor, b, profile
}

func TestOrganizationMFAPasswordAdmissionKeepsFactorAndOrganization(t *testing.T) {
	record, selected, b, profile := organizationMFAPasswordFixture(t, "totp")
	for name, candidate := range map[string]session.Session{"unselected": record, "selected": selected} {
		_, credential, policy, err := OriginalOrganizationMFAPasswordSessionAdmission(profile, candidate, b)
		if err != nil || credential.Credential.ID != "password-a" || policy.Version != 8 {
			t.Fatal("password/MFA organization admission lost the original vector", name, err)
		}
	}
	if _, _, _, err := OriginalOrganizationPasswordSessionAdmission(profile, selected, b); err == nil {
		t.Fatal("single-factor organization admission accepted a password/MFA record")
	}
	if _, _, _, err := passwordMFASessionAdmission(profile, selected, b, b.RecordID, 2); err == nil {
		t.Fatal("factor-only admission dropped the selected organization")
	}
	single, _, _ := identifierSessionFixture(t)
	if _, _, _, err := OriginalOrganizationMFAPasswordSessionAdmission(profile, single, b); err == nil {
		t.Fatal("single-factor record entered the password/MFA organization profile")
	}
	cookie, _, _ := csrfAdmissionFixture(t, selected)
	if _, _, _, err := OriginalOrganizationMFAPasswordSessionAdmission(profile, cookie, b); err == nil {
		t.Fatal("selected cookie record entered the bearer-only profile")
	}
	// TOTP, OTP and security-key completions enter; a recovery code does not.
	for _, method := range []string{"otp", "security-key"} {
		other, _, ob, _ := organizationMFAPasswordFixture(t, method)
		if _, _, _, err := OriginalOrganizationMFAPasswordSessionAdmission(profile, other, ob); err != nil {
			t.Fatal("a session-owned MFA completion was refused by the organization profile", method, err)
		}
	}
	recovery, _, _, _ := organizationMFAPasswordFixture(t, "recovery-code")
	if _, _, _, err := OriginalOrganizationMFAPasswordSessionAdmission(profile, recovery, b); err == nil {
		t.Fatal("a recovery-code completion entered the organization profile")
	}
}

func TestOrganizationSelectionEffectAdmitsPasswordMFAOnlyWhenSelected(t *testing.T) {
	record, _, b, profile := organizationMFAPasswordFixture(t, "totp")
	c := Config{Schema: "session_store", MaximumDuration: time.Second}
	p := OrganizationPasswordSessionAdmission{Profile: profile, Authority: organizationReadAuthority{}}
	single, err := NewOrganizationSelectionEffect(c, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := single.admission(record, b); err == nil {
		t.Fatal("single-factor selection effect admitted a password/MFA source")
	}
	mfa, err := NewOrganizationMFASelectionEffect(c, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := mfa.admission(record, b); err != nil {
		t.Fatal("MFA selection effect refused a password/TOTP source", err)
	}
	plain, _, _ := identifierSessionFixture(t)
	if _, _, _, err := mfa.admission(plain, b); err != nil {
		t.Fatal("MFA selection effect lost the single-factor profile", err)
	}
}

func TestRevokeAdmissionFencesFactorOfSelectedPasswordMFA(t *testing.T) {
	_, selected, b, profile := organizationMFAPasswordFixture(t, "totp")
	op := session.RevokeOneOperation()
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	r := &Repository{issueAdmission: (*IssueAdmissionConfig)(&profile), revokeMFAPassword: &profile, revokeOrganizationPassword: &OrganizationPasswordSessionAdmission{Profile: profile, Authority: organizationReadAuthority{}}}
	if _, err := r.revokeRecordAdmission(selected, b); err == nil {
		t.Fatal("selected password/MFA revocation admitted without its explicit profile")
	}
	r.revokeOrganizationMFAPassword = true
	got, err := r.revokeRecordAdmission(selected, b)
	if err != nil || !got.organization || got.factor == nil || got.factor.FactorAuthorityVersion != 7 || got.credential == nil {
		t.Fatal("selected password/MFA revocation lost its factor or organization fence", err)
	}
	r.revokeMFAPassword = nil
	if _, err := r.revokeRecordAdmission(selected, b); err == nil {
		t.Fatal("selected password/MFA revocation admitted without MFAPassword")
	}
}

func TestOrganizationMFAPasswordSelectionRequiresBothProfiles(t *testing.T) {
	_, _, profile := identifierSessionFixture(t)
	organization := OrganizationPasswordSessionAdmission{Profile: profile, Authority: organizationReadAuthority{}}
	for name, c := range map[string]SelectedSessionAdmissionConfig{
		"no organization": {MFAPassword: &profile, OrganizationMFAPassword: true},
		"no MFA":          {OrganizationPassword: &organization, OrganizationMFAPassword: true},
	} {
		if _, _, err := selectedSessionAdmission(c); err == nil {
			t.Fatal("organization MFA selection admitted without", name)
		}
	}
	_, both, err := selectedSessionAdmission(SelectedSessionAdmissionConfig{MFAPassword: &profile, OrganizationPassword: &organization, OrganizationMFAPassword: true})
	if err != nil {
		t.Fatal(err)
	}
	_, without, err := selectedSessionAdmission(SelectedSessionAdmissionConfig{MFAPassword: &profile, OrganizationPassword: &organization})
	if err != nil || both == without {
		t.Fatal("organization MFA selection shares the cache profile of the factor-free one", err)
	}
}

func TestOrganizationMFAPasswordSessionFactorFencesTOTPOnly(t *testing.T) {
	for _, method := range []string{"otp", "recovery-code"} {
		record, _, _, _ := organizationMFAPasswordFixture(t, method)
		if err := RequireOrganizationMFAPasswordSessionFactor(t.Context(), kernel.Work{}, &Repository{}, record); err == nil {
			t.Fatal("non-TOTP factor reached the organization selection fence", method)
		}
	}
	single, _, _ := identifierSessionFixture(t)
	if err := RequireOrganizationMFAPasswordSessionFactor(t.Context(), kernel.Work{}, &Repository{}, single); err == nil {
		t.Fatal("single-factor record reached the organization selection fence")
	}
}

func TestOrganizationSelectionFactorScopeRequiresTheSessionItself(t *testing.T) {
	_, selected, b, _ := organizationMFAPasswordFixture(t, "totp")
	s, _ := selected.Bindings()
	if !organizationSelectionFactorScope(b, s) {
		t.Fatal("Work bound to the session itself was refused")
	}
	for name, edit := range map[string]func(*identity.CommandBinding){
		"another session": func(b *identity.CommandBinding) { b.RecordID = "another-session" },
		"no record":       func(b *identity.CommandBinding) { b.RecordID = "" },
		"another tenant":  func(b *identity.CommandBinding) { b.TenantID = "another-tenant" },
		"another user":    func(b *identity.CommandBinding) { b.UserID = "another-user" },
	} {
		candidate := b
		edit(&candidate)
		if organizationSelectionFactorScope(candidate, s) {
			t.Fatal("factor fence admitted Work for", name)
		}
	}
}
