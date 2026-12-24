package session_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// skewCase places the judging clock relative to the record's stamps. A
// negative offset is a clock trailing the stamps, as when the database that
// stamped them leads the application clock; a positive one is a clock that
// leads them.
type skewCase struct {
	name     string
	offset   time.Duration
	admitted bool
}

func skewCases() []skewCase {
	return []skewCase{
		{"stamps lead the clock by 2s", -2 * time.Second, true},
		{"stamps trail the clock by 100ms", 100 * time.Millisecond, true},
		{"stamps lead beyond the maximum lead", -identity.MaximumStampLead - time.Millisecond, false},
	}
}

// Anonymous upgrade stamps the target session on database time, while the
// issuer judges it on its application clock.
func TestAnonymousUpgradeIssuerJudgesDatabaseStampsAcrossClocks(t *testing.T) {
	for _, tc := range skewCases() {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, observed, _, _ := validationFixture(t)
			spec, _ := observed.Session.Bindings()
			spec.Lookup, spec.Version, spec.FamilyVersion = session.TokenDigest{}, 1, 1
			spec.LastActivityAt = spec.IssuedAt
			vector, _ := spec.Authority.Bindings()
			vector.Session.Version, vector.SessionFamily.Version = 1, 1
			spec.Authority, _ = session.NewAuthoritySnapshot(vector)
			key, _ := session.NewDigestKey(1, make([]byte, 32))
			cookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
			clock := &mutableIssueClock{now: spec.IssuedAt.Add(tc.offset)}
			issuer, err := session.NewAnonymousUpgradeSessionIssuer(&issueExecutor{}, session.IssuerConfig{Clock: clock, MaximumDuration: time.Second, LookupKey: key, TokenSize: 32, Cookie: cookie})
			if err != nil {
				t.Fatal(err)
			}
			b := issueBinding(spec)
			b.OperationID, b.SchemaID, b.RecordID, b.ActorID, b.ActorKind = "identity.anonymous.upgrade", "identity.anonymous.upgrade.native-v1", "distinct-guest", identity.ActorID(spec.UserID), authorization.SubjectUser
			_, err = issuer.PrepareAnonymousUpgrade(b, spec, 7, spec.IssuedAt.Add(20*time.Second))
			if tc.admitted && err != nil {
				t.Fatal("upgrade within the maximum stamp lead was refused", err)
			}
			if !tc.admitted && err == nil {
				t.Fatal("upgrade beyond the maximum stamp lead was admitted")
			}
		})
	}
}

// TOTP and recovery-code completion stamp VerifiedAt, IssuedAt and
// LastActivityAt on database time, while password plus OTP completion stamps
// on the application clock and stays exact.
func TestMFAIssuerJudgesDatabaseStampedFactorsAcrossClocks(t *testing.T) {
	prepare := func(t *testing.T, method string, offset time.Duration) error {
		t.Helper()
		spec, primary, provenance := mfaMagicLinkSession(t)
		spec.Authentication = sessionSpec(t).Authentication
		spec.Authentication.Proof.Purpose = "identity.password.mfa-primary"
		spec.Authentication.Proof.ID = auth.ProofID(provenance.PrimaryCommandID)
		original, _ := primary.Bindings()
		spec.Authentication.Proof.IssuedAt = original.AuthenticatedAt
		spec.Authentication.Proof.ExpiresAt = original.ValidUntil
		spec.Lookup, spec.Version = session.TokenDigest{}, 1
		vector, _ := spec.Authority.Bindings()
		vector.Session.Version = 1
		spec.Authority, _ = session.NewAuthoritySnapshot(vector)
		provenance.Method = method
		b := issueBinding(spec)
		b.CommandID, b.UserID, b.RecordID = provenance.CommandID, "", ""
		b.AnonymousFlowID = "original-browser"
		b.ActorID, b.ActorKind = "ingress", authorization.SubjectServiceAccount
		b.OperationID, b.SchemaID = "identity.mfa.totp-verify", "mfa-totp-verify"
		if method == "recovery-code" {
			provenance.RecoverySetID, provenance.RecoverySetVersion = "BwcHBwcHBwcHBwcHBwcHBw", 2
			b.OperationID, b.SchemaID = "identity.mfa.recovery-use", "mfa-recovery-use"
		}
		if method == "otp" {
			b.OperationID, b.SchemaID = "identity.mfa.otp-verify", "mfa-otp-verify"
		}
		metadata, err := session.NewMFAAuthentication(provenance)
		if err != nil {
			t.Fatal(err)
		}
		lookup, _ := session.NewDigestKey(1, make([]byte, 32))
		cookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
		csrf, _ := session.NewCSRFKey(1, make([]byte, 32))
		clock := &mutableIssueClock{now: spec.IssuedAt.Add(offset)}
		issuer, err := session.NewMFAPasswordSessionIssuerWithCSRF(&issueExecutor{}, session.IssuerConfig{Clock: clock, MaximumDuration: time.Second, LookupKey: lookup, TokenSize: 32, Cookie: cookie}, csrf)
		if err != nil {
			t.Fatal(err)
		}
		_, err = issuer.PrepareMFAPassword(b, spec, metadata)
		return err
	}
	for _, method := range []string{"totp", "recovery-code"} {
		for _, tc := range skewCases() {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				err := prepare(t, method, tc.offset)
				if tc.admitted && err != nil {
					t.Fatal("factor completion within the maximum stamp lead was refused", err)
				}
				if !tc.admitted && err == nil {
					t.Fatal("factor completion beyond the maximum stamp lead was admitted")
				}
			})
		}
	}
	t.Run("otp stays exact", func(t *testing.T) {
		if err := prepare(t, "otp", 100*time.Millisecond); err != nil {
			t.Fatal("application-stamped OTP completion was refused", err)
		}
		if prepare(t, "otp", -time.Second) == nil {
			t.Fatal("application-stamped OTP completion ahead of its own clock was admitted")
		}
	})
}

// An administrator write is judged on database time, which may trail or lead
// the application clock that accepted the caller.
func TestAdminSessionRevocationJudgesAcceptanceAcrossClocks(t *testing.T) {
	service, request, clock, observed, _, _ := validationFixture(t)
	spec, primary, factor := mfaMagicLinkSession(t)
	base, _ := observed.Session.Bindings()
	spec.Lookup = base.Lookup
	spec.Authentication = base.Authentication
	proof, _ := primary.Bindings()
	spec.Authentication.Proof.Purpose = "identity.password.mfa-primary"
	spec.Authentication.Proof.ID = auth.ProofID(factor.PrimaryCommandID)
	spec.Authentication.Proof.IssuedAt = proof.AuthenticatedAt
	spec.Authentication.Proof.ExpiresAt = proof.ValidUntil
	mfa, err := session.NewMFAAuthentication(factor)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := session.NewCSRFKey(1, make([]byte, 32))
	token, _ := session.NewCSRFToken()
	csrf, err := token.Digest(key, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	observed.Session, err = session.NewSessionWithPasswordMFAAndCSRF(spec, mfa, csrf)
	if err != nil {
		t.Fatal(err)
	}
	observed.Current = spec.Authority
	caller, err := service.Get(context.Background(), request)
	if err != nil || !caller.Authenticated {
		t.Fatal("positive password/TOTP admission missing", err)
	}
	command := issueBinding(spec)
	command.OperationID, command.SchemaID = "identity.admin.session-revoke", "session-admin-revoke-one"
	command.UserID, command.RecordID = "target-user", "target-session"
	prepared, err := service.PrepareAdminSessionRevoke(caller, command, token, key)
	if err != nil {
		t.Fatal(err)
	}
	accepted := clock.now
	for _, tc := range skewCases() {
		t.Run(tc.name, func(t *testing.T) {
			err := prepared.Validate(service, accepted.Add(tc.offset))
			if tc.admitted && err != nil {
				t.Fatal("administrator admission within the maximum stamp lead was refused", err)
			}
			if !tc.admitted && err == nil {
				t.Fatal("administrator admission beyond the maximum stamp lead was admitted")
			}
		})
	}
	if prepared.Validate(service, caller.ValidUntil()) == nil {
		t.Fatal("administrator admission outlived its observation deadline")
	}
}
