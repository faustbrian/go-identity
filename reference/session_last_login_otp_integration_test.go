//go:build integration

package reference_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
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
	fixture := &referenceOTPLastLoginFixture{method: reference.EmailOTPLoginMethod, consented: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailSignin: "browser", otpLastLogin: fixture})
	if !fixture.proved {
		t.Fatal("email OTP last-login proof skipped")
	}
}

// Without consent (a privacy-disabled user) the same signin writes nothing.
func TestReferenceEmailOTPLastLoginPrivacyDisabledHTTPS(t *testing.T) {
	fixture := &referenceOTPLastLoginFixture{method: reference.EmailOTPLoginMethod}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailSignin: "browser", otpLastLogin: fixture})
	if !fixture.proved {
		t.Fatal("email OTP last-login proof skipped")
	}
}

const referenceEmailOTPLastLoginNamespace = "reference.otp-last-login"

type referenceOTPLastLoginFixture struct {
	method            session.LoginMethodID
	consented, proved bool
	user              string
	before            referenceLastLoginRow
}

type referenceLastLoginRow struct {
	present            bool
	method, observedAt sql.NullString
}

func (p *referenceOTPLastLoginFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.Session == nil || c.OTP == nil || c.OTP.Signin == nil {
		t.Fatal("OTP last-login proof needs the real OTP signin graph")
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

func (p *referenceOTPLastLoginFixture) row(t *testing.T, ctx context.Context, f liveStores) referenceLastLoginRow {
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
func (p *referenceOTPLastLoginFixture) start(t *testing.T, ctx context.Context, f liveStores, user string) {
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
}

// unchanged runs after a wrong code: no observation was written.
func (p *referenceOTPLastLoginFixture) unchanged(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	if got := p.row(t, ctx, f); got != p.before {
		t.Fatal("a failed OTP signin wrote a last-login observation")
	}
}

// recorded runs after the committed signin of sessionID. The observation's
// instant is that signin's own OTP authentication instant.
func (p *referenceOTPLastLoginFixture) recorded(t *testing.T, ctx context.Context, f liveStores, sessionID string) {
	t.Helper()
	got := p.row(t, ctx, f)
	if p.consented {
		if !got.present || got.method.String != string(p.method) || !got.observedAt.Valid {
			t.Fatal("successful OTP signin did not record its method", p.method, got.method.String)
		}
		var wire []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT record FROM session_store.sessions WHERE tenant_id=$1 AND session_id=$2`, otpTenant, sessionID).Scan(&wire); err != nil {
			t.Fatal("committed session unavailable", err)
		}
		var stored struct {
			OTP struct{ AuthenticatedAt time.Time }
		}
		observed, err := time.Parse("2006-01-02T15:04:05.000000000Z", got.observedAt.String)
		if json.Unmarshal(wire, &stored) != nil || err != nil || stored.OTP.AuthenticatedAt.IsZero() || !observed.Equal(stored.OTP.AuthenticatedAt) {
			t.Fatal("recorded instant is not the signin's authentication instant", got.observedAt.String, stored.OTP.AuthenticatedAt)
		}
	} else if got.present {
		t.Fatal("privacy-disabled user received a last-login observation")
	}
	p.proved = true
}
