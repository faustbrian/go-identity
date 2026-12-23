//go:build integration

package reference_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// A successful email OTP signin records "email-otp" as the durable last-login
// method inside its own commit; a wrong code writes nothing. All requests are
// real HTTPS into the composed graph over PostgreSQL.
func TestReferenceEmailOTPLastLoginRecordedHTTPS(t *testing.T) {
	fixture := &referenceLastLoginFixture{method: reference.EmailOTPLoginMethod, consented: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailSignin: "browser", methodLastLogin: fixture})
	if !fixture.proved {
		t.Fatal("email OTP last-login proof skipped")
	}
}

// Without consent (a privacy-disabled user) the same signin writes nothing.
func TestReferenceEmailOTPLastLoginPrivacyDisabledHTTPS(t *testing.T) {
	fixture := &referenceLastLoginFixture{method: reference.EmailOTPLoginMethod}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailSignin: "browser", methodLastLogin: fixture})
	if !fixture.proved {
		t.Fatal("email OTP last-login proof skipped")
	}
}

// A successful phone OTP signin records "phone-otp" inside its own commit; a
// wrong code writes nothing.
func TestReferencePhoneOTPLastLoginRecordedHTTPS(t *testing.T) {
	proveReferencePhoneOTPLastLogin(t, true)
}

// Without consent (a privacy-disabled user) the same phone signin writes
// nothing.
func TestReferencePhoneOTPLastLoginPrivacyDisabledHTTPS(t *testing.T) {
	proveReferencePhoneOTPLastLogin(t, false)
}

func proveReferencePhoneOTPLastLogin(t *testing.T, consented bool) {
	fixture := &referenceLastLoginFixture{method: reference.PhoneOTPLoginMethod, consented: consented}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, phoneEnrollment: true, phoneOTP: "browser", methodLastLogin: fixture}, true)
	if !fixture.proved {
		t.Fatal("phone OTP last-login proof skipped")
	}
}

// A successful passkey signin records "passkey" inside its own commit; the
// foreign-browser and changed-mode denials before it write nothing.
func TestReferencePasskeyLastLoginRecordedHTTPS(t *testing.T) {
	proveReferencePasskeyLastLogin(t, true)
}

// Without consent (a privacy-disabled user) the same passkey signin writes
// nothing.
func TestReferencePasskeyLastLoginPrivacyDisabledHTTPS(t *testing.T) {
	proveReferencePasskeyLastLogin(t, false)
}

func proveReferencePasskeyLastLogin(t *testing.T, consented bool) {
	fixture := &referenceLastLoginFixture{method: reference.PasskeyLoginMethod, consented: consented}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, passkey: true, passkeyKeyed: true, passkeySessionHTTP: true, passkeyHTTP: true, methodLastLogin: fixture}, true)
	if !fixture.proved {
		t.Fatal("passkey last-login proof skipped")
	}
}

// A successful magic-link signin records "magic-link" inside its own commit;
// the superseded-link and foreign-browser denials before it write nothing.
func TestReferenceMagicLinkLastLoginRecordedHTTPS(t *testing.T) {
	proveReferenceMagicLinkLastLogin(t, true)
}

// Without consent (a privacy-disabled user) the same magic-link signin
// writes nothing.
func TestReferenceMagicLinkLastLoginPrivacyDisabledHTTPS(t *testing.T) {
	proveReferenceMagicLinkLastLogin(t, false)
}

func proveReferenceMagicLinkLastLogin(t *testing.T, consented bool) {
	fixture := &referenceLastLoginFixture{method: reference.MagicLinkLoginMethod, consented: consented}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{methodLastLogin: fixture}, false, true)
	if !fixture.proved {
		t.Fatal("magic-link last-login proof skipped")
	}
}

// A successful social OIDC signin records "oidc:<provider>" inside its own
// commit; a provider denial writes nothing; without consent nothing is
// written either. All run over real HTTPS against the controlled provider.
func TestReferenceSocialOIDCLastLoginHTTPS(t *testing.T) {
	for _, scenario := range []struct {
		name              string
		consented, denied bool
	}{{"recorded", true, false}, {"provider-denial", true, true}, {"privacy-disabled", false, false}} {
		t.Run(scenario.name, func(t *testing.T) {
			fixture := &referenceLastLoginFixture{method: "oidc:reference-oidc", consented: scenario.consented}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCHTTPSignin: true, socialOIDCHTTPDenial: scenario.denied, methodLastLogin: fixture}, true)
			if !fixture.proved {
				t.Fatal("social OIDC last-login proof skipped")
			}
		})
	}
}

// A successful One Tap signin records its provider's "oidc:<provider>"
// inside its own commit; the foreign-browser, wrong double-submit and forged
// signature denials before it write nothing.
func TestReferenceOneTapLastLoginHTTPS(t *testing.T) {
	for _, consented := range []bool{true, false} {
		name := "recorded"
		if !consented {
			name = "privacy-disabled"
		}
		t.Run(name, func(t *testing.T) {
			fixture := &referenceLastLoginFixture{method: "oidc:google", consented: consented}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oneTapPopup: true, methodLastLogin: fixture}, true)
			if !fixture.proved {
				t.Fatal("One Tap last-login proof skipped")
			}
		})
	}
}

// A successful enterprise OIDC signin records the organization-free "sso"
// inside its own commit; a forged-state callback before it writes nothing.
func TestReferenceEnterpriseSSOLastLoginHTTPS(t *testing.T) {
	for _, consented := range []bool{true, false} {
		name := "recorded"
		if !consented {
			name = "privacy-disabled"
		}
		t.Run(name, func(t *testing.T) {
			fixture := &referenceLastLoginFixture{method: "sso", consented: consented}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, organization: true, enterpriseOIDC: true, methodLastLogin: fixture})
			if !fixture.proved {
				t.Fatal("enterprise SSO last-login proof skipped")
			}
		})
	}
}

const referenceEmailOTPLastLoginNamespace = "reference.otp-last-login"

type referenceLastLoginFixture struct {
	method            session.LoginMethodID
	consented, proved bool
	user              string
	before            referenceLastLoginRow
	sessions          map[string]bool
}

type referenceLastLoginRow struct {
	present            bool
	method, observedAt sql.NullString
}

func (p *referenceLastLoginFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	switch {
	case c.Session == nil,
		p.method == reference.PasskeyLoginMethod && c.Passkey == nil,
		p.method == reference.MagicLinkLoginMethod && (c.MagicLink == nil || c.MagicLink.Consume == nil),
		p.method == reference.PhoneOTPLoginMethod && c.PhoneOTPSignin == nil,
		(p.method == reference.EmailOTPLoginMethod || p.method == reference.PhoneOTPLoginMethod) && (c.OTP == nil || c.OTP.Signin == nil):
		t.Fatal("last-login proof needs the real signin graph of", p.method)
	}
	policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: referenceEmailOTPLastLoginNamespace, NoticeVersion: "login-method.explicit.1",
		Methods: []session.LoginMethodID{"password", p.method}, Retention: 72 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Session.LastLoginMethodHistory = true
	c.Session.LastLoginMethod = &policy
}

func (p *referenceLastLoginFixture) row(t *testing.T, ctx context.Context, f liveStores) referenceLastLoginRow {
	t.Helper()
	var got referenceLastLoginRow
	err := f.pool.Raw().QueryRow(ctx, `SELECT method,observed_at FROM session_store.last_login_methods WHERE tenant_id=$1 AND user_id=$2 AND namespace=$3`, otpTenant, p.user, referenceEmailOTPLastLoginNamespace).Scan(&got.method, &got.observedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return got
	}
	if err != nil {
		t.Fatal(err)
	}
	got.present = true
	return got
}

// start resolves the registered user and, for the consented case, records the
// user's explicit consent. Consent itself is proved by the password durable
// last-login tests; here it is only the precondition.
func (p *referenceLastLoginFixture) start(t *testing.T, ctx context.Context, f liveStores, user string) {
	t.Helper()
	p.user = user
	if p.consented {
		if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO session_store.last_login_methods(tenant_id,user_id,namespace,notice_version,consented_at) VALUES($1,$2,$3,'login-method.explicit.1',$4)
 ON CONFLICT(tenant_id,user_id,namespace) DO UPDATE SET notice_version=EXCLUDED.notice_version,consented_at=EXCLUDED.consented_at,method=NULL,observed_at=NULL,expires_at=NULL`,
			otpTenant, p.user, referenceEmailOTPLastLoginNamespace, time.Now().UTC().Add(-time.Minute).Format("2006-01-02T15:04:05.000000000Z")); err != nil {
			t.Fatal("consent precondition", err)
		}
	}
	p.before = p.row(t, ctx, f)
	p.sessions = p.sessionIDs(t, ctx, f)
}

func (p *referenceLastLoginFixture) sessionIDs(t *testing.T, ctx context.Context, f liveStores) map[string]bool {
	t.Helper()
	rows, err := f.pool.Raw().Query(ctx, `SELECT session_id FROM session_store.sessions WHERE tenant_id=$1 AND user_id=$2`, otpTenant, p.user)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	ids := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids[id] = true
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	return ids
}

// unchanged runs after a wrong code: no observation was written.
func (p *referenceLastLoginFixture) unchanged(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	if got := p.row(t, ctx, f); got != p.before {
		t.Fatal("a failed signin wrote a last-login observation")
	}
}

// recorded runs after the committed signin. It is the one session the user
// gained since start, and the observation's instant is that signin's own
// authentication instant.
func (p *referenceLastLoginFixture) recorded(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	var sessionID string
	for id := range p.sessionIDs(t, ctx, f) {
		if !p.sessions[id] {
			if sessionID != "" {
				t.Fatal("more than one session issued since the last-login baseline")
			}
			sessionID = id
		}
	}
	if sessionID == "" {
		t.Fatal("the signin issued no session")
	}
	got := p.row(t, ctx, f)
	if p.consented {
		if !got.present || got.method.String != string(p.method) || !got.observedAt.Valid {
			t.Fatal("successful signin did not record its method", p.method, got.method.String)
		}
		var wire []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT record FROM session_store.sessions WHERE tenant_id=$1 AND session_id=$2`, otpTenant, sessionID).Scan(&wire); err != nil {
			t.Fatal("committed session unavailable", err)
		}
		var stored struct {
			OTP            struct{ AuthenticatedAt time.Time }
			MagicLink      struct{ AuthenticatedAt time.Time }
			Authentication struct{ Proof struct{ IssuedAt time.Time } }
		}
		if json.Unmarshal(wire, &stored) != nil {
			t.Fatal("committed session record unreadable")
		}
		authenticated := stored.OTP.AuthenticatedAt
		switch {
		case strings.HasPrefix(string(p.method), "oidc:") || strings.HasPrefix(string(p.method), "oauth:") || p.method == "sso":
			authenticated = stored.Authentication.Proof.IssuedAt
		case p.method == reference.PasskeyLoginMethod:
			authenticated = stored.Authentication.Proof.IssuedAt
		case p.method == reference.MagicLinkLoginMethod:
			authenticated = stored.MagicLink.AuthenticatedAt
		}
		observed, err := time.Parse("2006-01-02T15:04:05.000000000Z", got.observedAt.String)
		if err != nil || authenticated.IsZero() || !observed.Equal(authenticated) {
			t.Fatal("recorded instant is not the signin's authentication instant", got.observedAt.String, authenticated)
		}
	} else if got.present {
		t.Fatal("privacy-disabled user received a last-login observation")
	}
	p.proved = true
}
