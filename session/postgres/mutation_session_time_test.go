package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// The bearer issue phase refuses each stale stamp alone: a capsule
// stamped ahead, an expired capsule or bearer, and a source proof past its
// 15 minutes.
func TestBearerIssuePhaseCheckTimeRefusesEachStaleStamp(t *testing.T) {
	source := testSession(t)
	spec, err := source.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	phase := func(now time.Time, change func(*bearerAuthorizeCapsule)) *bearerIssuePhase {
		c := bearerAuthorizeCapsule{IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute), BearerExpiresAt: now.Add(time.Minute)}
		change(&c)
		return &bearerIssuePhase{source: source, origin: bearerIssueOrigin{capsule: c}}
	}
	now := spec.IssuedAt.Add(time.Second)
	if err := phase(now, func(*bearerAuthorizeCapsule) {}).checkTime(now); err != nil {
		t.Fatal("a current phase was refused", err)
	}
	proofEnd := spec.Authentication.Proof.IssuedAt.Add(15 * time.Minute)
	if err := phase(proofEnd.Add(-time.Microsecond), func(*bearerAuthorizeCapsule) {}).checkTime(proofEnd.Add(-time.Microsecond)); err != nil {
		t.Fatal("a phase just inside the proof's 15 minutes was refused", err)
	}
	for name, tc := range map[string]struct {
		now    time.Time
		change func(*bearerAuthorizeCapsule)
	}{
		"a capsule stamped ahead": {now, func(c *bearerAuthorizeCapsule) { c.IssuedAt = now.Add(time.Hour) }},
		"an expired capsule":      {now, func(c *bearerAuthorizeCapsule) { c.ExpiresAt = now }},
		"an expired bearer":       {now, func(c *bearerAuthorizeCapsule) { c.BearerExpiresAt = now }},
		"a proof past 15 minutes": {proofEnd, func(*bearerAuthorizeCapsule) {}},
	} {
		if err := phase(tc.now, tc.change).checkTime(tc.now); err == nil {
			t.Fatal("the bearer issue phase accepted", name)
		}
	}
}

// The MFA primary issue check refuses a factor verification that has
// expired while the primary proof is still current, and a proof for
// another purpose.
func TestMFAPrimaryIssueTimeRefusesExpiredFactorAndOtherPurpose(t *testing.T) {
	record := mfaProofAtIssue(t)
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	factor, err := record.MFAAuthentication().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	factor.ValidUntil = spec.IssuedAt.Add(time.Second)
	metadata, err := session.NewMFAAuthentication(factor)
	if err != nil {
		t.Fatal(err)
	}
	short, err := session.NewSessionWithPasskeyMFA(spec, metadata)
	if err != nil {
		t.Fatal(err)
	}
	if err := judgeMFAPrimaryIssueTime(short, session.PasskeyMFAPrimaryPurpose, spec.IssuedAt); err != nil {
		t.Fatal("a current MFA session was refused", err)
	}
	if err := judgeMFAPrimaryIssueTime(short, session.PasskeyMFAPrimaryPurpose, factor.ValidUntil); err == nil {
		t.Fatal("an expired factor verification was accepted")
	}
	if err := judgeMFAPrimaryIssueTime(record, session.PasswordMFAPrimaryPurpose, spec.IssuedAt); err == nil {
		t.Fatal("a proof for another purpose was accepted")
	}
}

// mfaSessionWithin rebuilds the passkey MFA fixture under a remember policy
// with the given idle lifetime, a primary proof issued proofAge before the
// session's IssuedAt and expiring proofFor after it, and a factor
// verification at IssuedAt valid for factorFor.
func mfaSessionWithin(t *testing.T, idle, proofAge, proofFor, factorFor time.Duration) session.Session {
	t.Helper()
	record, _, _ := passkeyMFASessionFixture(t)
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	factor, err := record.MFAAuthentication().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := session.ResolveRememberPolicy(spec.Remember.Choice(), session.LifetimeConfig{Default: spec.Remember.Choice(), AbsoluteTTL: time.Hour, IdleTTL: idle, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	spec.Remember = policy
	spec.Authentication.Proof.IssuedAt = spec.IssuedAt.Add(-proofAge)
	spec.Authentication.Proof.ExpiresAt = spec.IssuedAt.Add(proofFor)
	factor.Remember, err = policy.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	factor.VerifiedAt, factor.ValidUntil = spec.IssuedAt, spec.IssuedAt.Add(factorFor)
	metadata, err := session.NewMFAAuthentication(factor)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := session.NewSessionWithPasskeyMFA(spec, metadata)
	if err != nil {
		t.Fatal(err)
	}
	return rebuilt
}

// With the factor verification and primary proof still current, the MFA
// primary issue check refuses an expired session lifetime and a session
// whose primary proof is too old to be fresh, each on its own.
func TestMFAPrimaryIssueTimeRefusesExpiredAndStaleLifetime(t *testing.T) {
	window := 5*time.Minute + identity.MaximumStampLead
	expiring := mfaSessionWithin(t, 5*time.Minute, 0, window, window)
	spec, err := expiring.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	if err := judgeMFAPrimaryIssueTime(expiring, session.PasskeyMFAPrimaryPurpose, spec.IssuedAt.Add(5*time.Minute-time.Microsecond)); err != nil {
		t.Fatal("a session inside its idle lifetime was refused", err)
	}
	expired := spec.IssuedAt.Add(5 * time.Minute)
	if _, err := expiring.Lifetime(expired); !errors.Is(err, session.ErrExpired) {
		t.Fatal("the fixture did not expire at its idle lifetime", err)
	}
	if err := judgeMFAPrimaryIssueTime(expiring, session.PasskeyMFAPrimaryPurpose, expired); err == nil {
		t.Fatal("an expired session lifetime was accepted")
	}
	fresh := mfaSessionWithin(t, 30*time.Minute, 15*time.Minute-time.Microsecond, time.Minute, time.Minute)
	if err := judgeMFAPrimaryIssueTime(fresh, session.PasskeyMFAPrimaryPurpose, spec.IssuedAt); err != nil {
		t.Fatal("a session inside its freshness was refused", err)
	}
	stale := mfaSessionWithin(t, 30*time.Minute, 15*time.Minute, time.Minute, time.Minute)
	if life, err := stale.Lifetime(spec.IssuedAt); err != nil || life.Fresh {
		t.Fatal("the fixture was fresh or expired", err)
	}
	if err := judgeMFAPrimaryIssueTime(stale, session.PasskeyMFAPrimaryPurpose, spec.IssuedAt); err == nil {
		t.Fatal("a session past its freshness was accepted")
	}
}

// otpMFASessionWithin rebuilds the phone OTP MFA fixture under a remember
// policy with the given idle lifetime, a code admitted codeAge before the
// session's IssuedAt and valid until codeFor after it, and a factor
// verification at IssuedAt valid for factorFor.
func otpMFASessionWithin(t *testing.T, idle, codeAge, codeFor, factorFor time.Duration) session.Session {
	t.Helper()
	record := phoneOTPMFARecordFixture(t, false)
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	code, err := record.OTPAuthentication().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	factor, err := record.MFAAuthentication().Bindings()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := session.ResolveRememberPolicy(spec.Remember.Choice(), session.LifetimeConfig{Default: spec.Remember.Choice(), AbsoluteTTL: time.Hour, IdleTTL: idle, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	spec.Remember = policy
	code.AuthenticatedAt, code.ValidUntil = spec.IssuedAt.Add(-codeAge), spec.IssuedAt.Add(codeFor)
	factor.Remember, err = policy.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	factor.VerifiedAt, factor.ValidUntil = spec.IssuedAt, spec.IssuedAt.Add(factorFor)
	primary, err := session.NewOTPAuthentication(code)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := session.NewMFAAuthentication(factor)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := session.NewSessionWithOTPMFA(spec, primary, metadata)
	if err != nil {
		t.Fatal(err)
	}
	return rebuilt
}

// For an OTP primary, with the factor verification still current, the MFA
// primary issue check refuses an expired session lifetime and a code too old
// to be fresh, each on its own.
func TestMFAPrimaryIssueTimeRefusesExpiredAndStaleOTPLifetime(t *testing.T) {
	window := 5*time.Minute + identity.MaximumStampLead
	expiring := otpMFASessionWithin(t, 5*time.Minute, time.Minute, window, window)
	spec, err := expiring.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	if err := judgeMFAPrimaryIssueTime(expiring, session.PasswordMFAPrimaryPurpose, spec.IssuedAt.Add(5*time.Minute-time.Microsecond)); err != nil {
		t.Fatal("an OTP session inside its idle lifetime was refused", err)
	}
	expired := spec.IssuedAt.Add(5 * time.Minute)
	if _, err := expiring.Lifetime(expired); !errors.Is(err, session.ErrExpired) {
		t.Fatal("the OTP fixture did not expire at its idle lifetime", err)
	}
	if err := judgeMFAPrimaryIssueTime(expiring, session.PasswordMFAPrimaryPurpose, expired); err == nil {
		t.Fatal("an expired OTP session lifetime was accepted")
	}
	fresh := otpMFASessionWithin(t, 30*time.Minute, 15*time.Minute-time.Microsecond, time.Minute, time.Minute)
	if err := judgeMFAPrimaryIssueTime(fresh, session.PasswordMFAPrimaryPurpose, spec.IssuedAt); err != nil {
		t.Fatal("an OTP session inside its freshness was refused", err)
	}
	stale := otpMFASessionWithin(t, 30*time.Minute, 15*time.Minute, time.Minute, time.Minute)
	if life, err := stale.Lifetime(spec.IssuedAt); err != nil || life.Fresh {
		t.Fatal("the OTP fixture was fresh or expired", err)
	}
	if err := judgeMFAPrimaryIssueTime(stale, session.PasswordMFAPrimaryPurpose, spec.IssuedAt); err == nil {
		t.Fatal("an OTP session past its freshness was accepted")
	}
}
