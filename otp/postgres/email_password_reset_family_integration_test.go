//go:build integration

package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// The email reset owner's hourly cap and its replay after the wait answer
// a registered and an absent address alike: both charge one address-keyed
// family, so the refusal and the wait reported for it are the same.
func TestEmailPasswordResetFamilyThrottlesRegisteredAndAbsentAlike(t *testing.T) {
	ctx, db, _ := otpDatabase(t)
	nativeChallenge(t, ctx, db)
	lockout := installIssuanceStorage(t, ctx, db)
	r, _ := emailOTPResetIssuanceRecordFixture(t)
	store, _, _ := preparedSendFixture(t)
	issuer, err := NewEmailPasswordResetIssuer(EmailPasswordResetIssuerConfig{Store: ContributorConfig{Schema: "otp_store", GlobalAuthorityID: store.global, UserPolicyNamespace: store.namespace, Codec: store.codec, LockoutKey: [32]byte{91}, PreAuth: sessionpg.Config{Schema: "preauth", MaximumDuration: time.Second}, PreAuthCookieKeys: map[uint32][]byte{3: []byte("VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV")}}, Delivery: store.send.delivery, Policy: r.policy, TemplateID: "otp-code", TemplateVersion: 1, ProviderVersion: 1, LocaleChain: []string{"en"}, Templates: preparedSendTemplates("{{.code}}")})
	if err != nil {
		t.Fatal(err)
	}
	c, err := r.continuation.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	// A real reset keys its continuation on the user and credential; a
	// suppressed one on the stand-in subject. The family ignores both.
	registered := c.Scope
	registered.SubjectID, registered.TargetID = "registered-user", "registered-credential"
	absent := c.Scope
	absent.SubjectID, absent.TargetID = suppressedPasswordResetSubject, suppressedPasswordResetSubject
	fromRegistered, err := lockout.sendIdentity(registered)
	if err != nil {
		t.Fatal(err)
	}
	if fromAbsent, err := lockout.sendIdentity(absent); err != nil || fromAbsent != fromRegistered {
		t.Fatal("registered and absent addresses charge different reset families", err)
	}
	profile, _, err := r.policy.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	// Fill the hour so the oldest send leaves it three seconds from now.
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	query, exec := sqlChallengeQuery(tx), sqlChallengeExec(tx)
	if err := lockout.initializeSendFamily(ctx, query, exec, "otp_store", registered); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	for i := uint32(0); i < profile.MaximumSends; i++ {
		row, err := lockout.loadSendFamily(ctx, query, "otp_store", registered)
		if err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err := persistSendWindow(ctx, exec, row, mustIssueProfile(profile), now.Add(-time.Hour+3*time.Second+time.Duration(i)*profile.ResendInterval)); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	refusal := func(scope otp.DigestScopeSpec) time.Duration {
		t.Helper()
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		row, err := lockout.loadSendFamily(ctx, sqlChallengeQuery(tx), "otp_store", scope)
		if err != nil {
			t.Fatal(err)
		}
		var at time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
			t.Fatal(err)
		}
		_, err = nextSendWindow(mustIssueProfile(profile), row.sent, at)
		limited, ok := errors.AsType[sendLimitedError](err)
		if !ok {
			t.Fatal("hourly cap did not refuse", err)
		}
		return otp.NewSendLimitedError(limited.retry).RetryAfter
	}
	waits := func() (time.Duration, time.Duration, time.Duration) {
		t.Helper()
		owner, err := issuer.SendRetryAfter(ctx, db, identity.TenantID(c.Scope.TenantID), c.Scope.Destination.Value())
		if err != nil {
			t.Fatal(err)
		}
		forRegistered, err := issuer.state().store.SendRetryAfter(ctx, db, registered, r.policy)
		if err != nil {
			t.Fatal(err)
		}
		forAbsent, err := issuer.state().store.SendRetryAfter(ctx, db, absent, r.policy)
		if err != nil {
			t.Fatal(err)
		}
		return owner, forRegistered, forAbsent
	}
	if a, b := refusal(registered), refusal(absent); a != b || a < time.Second || a > 3*time.Second {
		t.Fatal("hourly cap refused registered and absent differently", a, b)
	}
	if owner, forRegistered, forAbsent := waits(); otp.NewSendLimitedError(forRegistered) != otp.NewSendLimitedError(forAbsent) || otp.NewSendLimitedError(owner) != otp.NewSendLimitedError(forAbsent) || owner > 3*time.Second {
		t.Fatal("reset waits differ", owner, forRegistered, forAbsent)
	}
	// After the wait, a replay of the journaled refusal reports the least
	// wait for both.
	elapsed := time.NewTimer(time.Until(now.Add(3*time.Second + 500*time.Millisecond)))
	select {
	case <-elapsed.C:
	case <-ctx.Done():
		t.Fatal("deadline waiting out the reset cap")
	}
	if owner, forRegistered, forAbsent := waits(); owner != time.Second || forRegistered != time.Second || forAbsent != time.Second {
		t.Fatal("reset replay after the wait did not report the least wait for both", owner, forRegistered, forAbsent)
	}
}
