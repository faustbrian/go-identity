package reference

import (
	"errors"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// adminTOTPSession reads a password+TOTP session whose stamps the database
// wrote at stamped through a session service whose clock reads now.
func adminTOTPSession(t *testing.T, now, stamped time.Time) session.GetResult {
	t.Helper()
	policy, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: time.Minute, FreshFor: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	bind := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: bind("global"), Tenant: bind("tenant"), User: bind("user"), Identifier: bind("identifier"), Credential: bind("credential"), SessionFamily: bind("family"), Session: bind("session"), Authorization: bind("authorization"), Factor: session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor/user", Version: 7}}})
	if err != nil {
		t.Fatal(err)
	}
	lookup, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	spec := session.SessionSpec{SessionID: "AwMDAwMDAwMDAwMDAwMDAw", FamilyID: "BwcHBwcHBwcHBwcHBwcHBw", TenantID: "AQEBAQEBAQEBAQEBAQEBAQ", UserID: "AgICAgICAgICAgICAgICAg", Audience: "admin", Version: 1, FamilyVersion: 1, Remember: policy, Authority: authority, IssuedAt: stamped, LastActivityAt: stamped}
	spec.Lookup, err = token.Digest(lookup, string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	primary := identity.CommandID("CAgICAgICAgICAgICAgICA")
	spec.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: authentication.Proof{ID: authentication.ProofID(primary), Tenant: string(spec.TenantID), Subject: string(spec.UserID), Method: "password", Assurance: authentication.AssuranceSingleFactor, Purpose: "identity.password.mfa-primary", Audience: spec.Audience, IssuedAt: stamped.Add(-time.Minute), ExpiresAt: stamped.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password", CredentialVersion: 1}
	remember, _ := spec.Remember.Bindings()
	factor, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: primary, ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: "totp", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 7, ContinuationVersion: 1, Remember: remember, VerifiedAt: stamped, ValidUntil: stamped.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithPasswordMFA(spec, factor)
	if err != nil {
		t.Fatal(err)
	}
	clock := &canonicalRevokePreparationClock{now}
	reader, err := session.NewSessionService(canonicalRevokePreparationReader{session.SessionObservation{Session: record, Current: spec.Authority, Active: true, ReadStartedAt: now, ValidUntil: now.Add(20 * time.Second)}}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: spec.Audience, Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}})
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := reader.Get(t.Context(), session.GetRequest{TenantID: spec.TenantID, Credential: credential})
	if err != nil || !observed.Authenticated {
		t.Fatal("password+TOTP session not admitted by the session service", err)
	}
	return observed
}

// TOTP completion stamps the session and VerifiedAt on database time; the
// administrator and audit services judge them on their own clock, which may
// trail or lead it. Within identity.MaximumStampLead both admit the session.
func TestAdminFreshnessAcrossClocks(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		database time.Duration
	}{
		{"database 2s ahead", 2 * time.Second},
		{"database 100ms behind", -100 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observed := adminTOTPSession(t, now, now.Add(tc.database))
			if err := checkAdminStatusFreshness(observed, now); err != nil {
				t.Fatal("administrator status freshness refused a session within the stamp lead", err)
			}
			if !freshAuditInvestigator(observed, now) {
				t.Fatal("audit freshness refused a session within the stamp lead")
			}
		})
	}
	observed := adminTOTPSession(t, now, now.Add(-adminStatusFreshness))
	if err := checkAdminStatusFreshness(observed, now); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("stale TOTP verification admitted", err)
	}
}
