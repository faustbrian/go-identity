package session

import (
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func passwordMFARecordFixture(t *testing.T) (SessionSpec, MFAAuthentication) {
	t.Helper()
	now := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	remember, err := NewRememberPolicy(RememberPolicySpec{Choice: BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: 30 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	vector := AuthoritySnapshotSpec{}
	for i, binding := range []*AuthorityBinding{&vector.Global, &vector.Tenant, &vector.User, &vector.Identifier, &vector.Credential, &vector.SessionFamily, &vector.Session, &vector.Authorization} {
		*binding = AuthorityBinding{ScopeKey: string(rune('a' + i)), Version: 1}
	}
	vector.Factor = OptionalAuthorityBinding{Present: true, Binding: AuthorityBinding{ScopeKey: "factor", Version: 7}}
	authority, err := NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := remember.Bindings()
	factor, err := NewMFAAuthentication(MFAAuthenticationSpec{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: "AwMDAwMDAwMDAwMDAwMDAw", ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: "totp", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 7, ContinuationVersion: 1, Remember: policy, VerifiedAt: now, ValidUntil: now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	spec := SessionSpec{SessionID: "session", FamilyID: "family", TenantID: "tenant", UserID: "user", Audience: "identity", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: TokenDigest{KeyVersion: 1, Sum: [32]byte{1}}, IssuedAt: now, LastActivityAt: now, Authentication: AuthenticationMetadata{Kind: AuthenticationVerified, Proof: auth.Proof{ID: auth.ProofID("AwMDAwMDAwMDAwMDAwMDAw"), Tenant: "tenant", Subject: "user", Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: "identity", IssuedAt: now.Add(-4 * time.Minute), ExpiresAt: now.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password", CredentialVersion: 3}}
	spec.Authentication.Proof.Purpose = "identity.password.mfa-primary"
	return spec, factor
}

func TestPasswordMFARecordRetainsPrimaryCredentialAndFreshness(t *testing.T) {
	spec, factor := passwordMFARecordFixture(t)
	record, err := newSessionWithMFA(spec, OTPAuthentication{}, MagicLinkAuthentication{}, factor)
	if err != nil {
		t.Fatal("genuine password primary with completed factor rejected", err)
	}
	got, _ := record.Bindings()
	if got.Authentication != spec.Authentication || record.MFAAuthentication() != factor || record.MagicLinkAuthentication() != (MagicLinkAuthentication{}) {
		t.Fatal("password primary was replaced or factor provenance lost")
	}
	lifetime, err := record.Lifetime(spec.Authentication.Proof.IssuedAt.Add(15 * time.Minute))
	if err != nil || lifetime.Fresh {
		t.Fatal("factor renewed password freshness", err)
	}
	updated, err := rebuildSession(spec, record, CSRFState{})
	if err != nil || updated.MFAAuthentication() != factor {
		t.Fatal("reconstruction lost factor", err)
	}
}

func TestPasswordMFARecordRejectsForeignOrExpandedPrimary(t *testing.T) {
	for name, change := range map[string]func(*SessionSpec, *MFAAuthenticationSpec){
		"final signin substitution": func(s *SessionSpec, _ *MFAAuthenticationSpec) { s.Authentication.Proof.Purpose = "session-issue" },
		"foreign primary":           func(_ *SessionSpec, m *MFAAuthenticationSpec) { m.PrimaryCommandID = "BwcHBwcHBwcHBwcHBwcHBw" },
		"renewed expiry":            func(_ *SessionSpec, m *MFAAuthenticationSpec) { m.ValidUntil = m.ValidUntil.Add(time.Second) },
		"factor predates primary": func(s *SessionSpec, m *MFAAuthenticationSpec) {
			s.Authentication.Proof.IssuedAt = m.VerifiedAt.Add(identity.MaximumStampLead + time.Second)
		},
		"wrong method": func(s *SessionSpec, _ *MFAAuthenticationSpec) { s.Authentication.Proof.Method = "oauth" },
		"fabricated assurance": func(s *SessionSpec, _ *MFAAuthenticationSpec) {
			s.Authentication.Proof.Assurance = auth.AssuranceMultiFactor
		},
		"changed policy": func(_ *SessionSpec, m *MFAAuthenticationSpec) { m.Remember.Choice = PersistentSession },
		"stale factor":   func(_ *SessionSpec, m *MFAAuthenticationSpec) { m.FactorAuthorityVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			s, factor := passwordMFARecordFixture(t)
			m, _ := factor.Bindings()
			change(&s, &m)
			factor, err := NewMFAAuthentication(m)
			if err != nil {
				return
			}
			if _, err := newSessionWithMFA(s, OTPAuthentication{}, MagicLinkAuthentication{}, factor); err == nil {
				t.Fatal("invalid completed password record accepted")
			}
		})
	}
}

func TestPasswordMFAIssuanceUsesOriginalPrimaryAndContinuationDeadline(t *testing.T) {
	spec, factor := passwordMFARecordFixture(t)
	record, err := NewSessionWithPasswordMFA(spec, factor)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateMFAIssuanceAt(record, spec.IssuedAt); err != nil {
		t.Fatal("valid completed password intent denied", err)
	}
	// The factor is stamped on database time, so a clock trailing it within
	// identity.MaximumStampLead still admits it.
	if err := validateMFAIssuanceAt(record, spec.IssuedAt.Add(-time.Second)); err != nil {
		t.Fatal("factor stamped within the maximum lead denied", err)
	}
	if err := validateMFAIssuanceAt(record, spec.IssuedAt.Add(-identity.MaximumStampLead-time.Nanosecond)); err == nil {
		t.Fatal("factor admitted before verification")
	}
	if err := validateMFAIssuanceAt(record, spec.Authentication.Proof.ExpiresAt); err == nil {
		t.Fatal("expired original password admitted")
	}
}

func TestPasswordMFARecordSelectsAndClearsAnOrganization(t *testing.T) {
	spec, factor := passwordMFARecordFixture(t)
	record, err := newSessionWithMFA(spec, OTPAuthentication{}, MagicLinkAuthentication{}, factor)
	if err != nil {
		t.Fatal(err)
	}
	selection := ActiveOrganizationSelection{TenantID: "tenant", SessionID: "session", SessionVersion: 1, OrganizationID: "org", Authority: AuthorityBinding{ScopeKey: "organization", Version: 1}}
	binding := passwordMFAOrganizationSelectionBinding(t, spec)
	command, err := NewOrganizationSelectionCommand(binding, record, selection)
	if err != nil {
		t.Fatal("a password/MFA session could not select an organization", err)
	}
	c, _ := command.Bindings()
	next, _ := c.Successor.Bindings()
	vector, _ := next.Authority.Bindings()
	if c.Successor.MFAAuthentication() != factor || !vector.Factor.Present || vector.Factor.Binding.Version != 7 || !vector.Organization.Present || vector.ActiveOrganizationID != "org" || next.Authentication != spec.Authentication {
		t.Fatal("selection lost the factor or the password primary")
	}
	binding.RecordID, binding.CommandID = "session", "CAgICAgICAgICAgICAgICA"
	cleared, err := NewOrganizationSelectionCommand(binding, c.Successor, ActiveOrganizationSelection{TenantID: "tenant", SessionID: "session", SessionVersion: 2})
	if err != nil {
		t.Fatal("a selected password/MFA session could not clear its organization", err)
	}
	k, _ := cleared.Bindings()
	if k.Successor.MFAAuthentication() != factor {
		t.Fatal("clearing lost the factor")
	}
}

func TestMFARecordOrganizationStaysPasswordPrimaryOnly(t *testing.T) {
	spec, factor := passwordMFARecordFixture(t)
	a, _ := spec.Authority.Bindings()
	a.ActiveOrganizationID = "org"
	a.Organization = OptionalAuthorityBinding{Present: true, Binding: AuthorityBinding{ScopeKey: "organization", Version: 1}}
	spec.Authority, _ = NewAuthoritySnapshot(a)
	if _, err := newSessionWithMFA(spec, OTPAuthentication{}, MagicLinkAuthentication{}, factor); err != nil {
		t.Fatal("organization-selected password/MFA record refused", err)
	}
	// TOTP, OTP and security-key completions may carry a selected
	// organization; a recovery-code completion may not.
	for _, method := range []string{"otp", "recovery-code", "security-key"} {
		metadata, _ := factor.Bindings()
		metadata.Method = method
		if method == "recovery-code" {
			metadata.RecoverySetID, metadata.RecoverySetVersion = "BwcHBwcHBwcHBwcHBwcHBw", 1
		}
		other, err := NewMFAAuthentication(metadata)
		if err != nil {
			t.Fatal(err)
		}
		_, err = newSessionWithMFA(spec, OTPAuthentication{}, MagicLinkAuthentication{}, other)
		if method == "recovery-code" && err == nil {
			t.Fatal("organization-selected recovery-code password/MFA record admitted")
		}
		if method != "recovery-code" && err != nil {
			t.Fatal("organization-selected password/MFA record refused", method, err)
		}
	}
	oauth, oauthFactor := oauthMFARecordFixture(t)
	oauth.Authority = spec.Authority
	if _, err := NewSessionWithOAuthMFA(oauth, oauthFactor); err == nil {
		t.Fatal("organization-selected OAuth/MFA record admitted")
	}
}

func passwordMFAOrganizationSelectionBinding(t *testing.T, s SessionSpec) identity.CommandBinding {
	t.Helper()
	op := OrganizationSelectionOperation()
	return identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: s.TenantID, UserID: s.UserID, ActorID: identity.ActorID(s.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, RecordID: s.SessionID, PolicyID: "session-policy", PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, CorrelationID: "correlation-a"}
}

func TestPasswordMFARecordSelectsAnOrganizationForEachSessionFactor(t *testing.T) {
	for _, method := range []string{"otp", "security-key"} {
		spec, factor := passwordMFARecordFixture(t)
		metadata, _ := factor.Bindings()
		metadata.Method = method
		other, err := NewMFAAuthentication(metadata)
		if err != nil {
			t.Fatal(err)
		}
		record, err := newSessionWithMFA(spec, OTPAuthentication{}, MagicLinkAuthentication{}, other)
		if err != nil {
			t.Fatal(method, err)
		}
		selection := ActiveOrganizationSelection{TenantID: "tenant", SessionID: "session", SessionVersion: 1, OrganizationID: "org", Authority: AuthorityBinding{ScopeKey: "organization", Version: 1}}
		command, err := NewOrganizationSelectionCommand(passwordMFAOrganizationSelectionBinding(t, spec), record, selection)
		if err != nil {
			t.Fatal("a password/MFA session could not select an organization", method, err)
		}
		c, _ := command.Bindings()
		next, _ := c.Successor.Bindings()
		vector, _ := next.Authority.Bindings()
		if c.Successor.MFAAuthentication() != other || !vector.Organization.Present || vector.ActiveOrganizationID != "org" {
			t.Fatal("selection lost the factor or the organization", method)
		}
	}
}
