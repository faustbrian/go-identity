package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

type skewCase struct {
	name  string
	now   time.Time
	valid bool
}

// skewCases are database readings against record: within the bounded lead of
// its stamps the session is judged valid; beyond the lead or at its expiry it
// is not.
func skewCases(t *testing.T, record session.Session) []skewCase {
	t.Helper()
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	life, err := record.Lifetime(spec.LastActivityAt)
	if err != nil {
		t.Fatal(err)
	}
	issued := spec.IssuedAt
	return []skewCase{
		{"database trails the stamp by 100ms", issued.Add(-100 * time.Millisecond), true},
		{"database trails by 2s", issued.Add(-2 * time.Second), true},
		{"database trails by exactly the maximum lead", issued.Add(-identity.MaximumStampLead), true},
		{"database trails beyond the maximum lead", issued.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"database leads the stamp", issued.Add(time.Second), true},
		{"database at the idle expiry", life.ExpiresAt, false},
	}
}

// withSession rebuilds record with mutate applied to its bindings.
func withSession(t *testing.T, record session.Session, mutate func(*session.SessionSpec)) session.Session {
	t.Helper()
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	mutate(&spec)
	rebuilt, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	return rebuilt
}

// passwordIssueSession is testSession as a password sign-in, which stamps on
// the application clock.
func passwordIssueSession(t *testing.T) session.Session {
	t.Helper()
	return withSession(t, testSession(t), func(s *session.SessionSpec) {
		s.Authentication.Proof.Method, s.Authentication.CredentialID = "password", "password-a"
	})
}

// proofAtIssue moves the primary proof's issue time onto the session's
// IssuedAt, so a proof check at database time trailing the stamp fails
// unless it reads the judging instant.
func proofAtIssue(t *testing.T, record session.Session) session.Session {
	t.Helper()
	return withSession(t, record, func(s *session.SessionSpec) {
		s.Authentication.Proof.IssuedAt = s.IssuedAt
		s.Authentication.Proof.ExpiresAt = s.IssuedAt.Add(time.Minute)
	})
}

// mfaProofAtIssue is the passkey MFA fixture with its primary proof and the
// factor verification both at the session's IssuedAt, as a TOTP completion
// that stamps them together.
func mfaProofAtIssue(t *testing.T) session.Session {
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
	spec.Authentication.Proof.IssuedAt = spec.IssuedAt
	spec.Authentication.Proof.ExpiresAt = spec.IssuedAt.Add(time.Minute)
	factor.VerifiedAt, factor.ValidUntil = spec.IssuedAt, spec.IssuedAt.Add(time.Minute)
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

func runSkew(t *testing.T, record session.Session, judge func(session.Session, time.Time) error) {
	t.Helper()
	for _, tc := range skewCases(t, record) {
		t.Run(tc.name, func(t *testing.T) {
			if err := judge(record, tc.now); (err == nil) != tc.valid {
				t.Fatalf("valid=%v, want %v: %v", err == nil, tc.valid, err)
			}
		})
	}
}

// Effect pattern: an issue-time check reads database time and judges a
// session the sign-in stamped on the application clock.
func TestPasswordIssueTimeJudgesStampsThroughTheBoundedLead(t *testing.T) {
	runSkew(t, passwordIssueSession(t), judgePasswordIssueTime)
}

// The primary proof is checked at the judging instant too: with the proof
// issued at the session's stamp, a database trailing by 2s still admits.
func TestIssueTimeProofChecksReadTheJudgingInstant(t *testing.T) {
	password := proofAtIssue(t, passwordIssueSession(t))
	_, oauth, _ := oauthSigninEffectFixture(t)
	oauth = proofAtIssue(t, oauth)
	mfa := mfaProofAtIssue(t)
	for _, tc := range []struct {
		name   string
		record session.Session
		judge  func(session.Session, time.Time) error
	}{
		{"password", password, judgePasswordIssueTime},
		{"provider sign-in", oauth, judgeProviderSigninIssueTime},
		{"MFA primary", mfa, func(r session.Session, now time.Time) error {
			return judgeMFAPrimaryIssueTime(r, session.PasskeyMFAPrimaryPurpose, now)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, _ := tc.record.Bindings()
			if err := tc.judge(tc.record, spec.IssuedAt.Add(-2*time.Second)); err != nil {
				t.Fatal("session with its proof at the stamp refused 2s behind", err)
			}
		})
	}
}

// Provider sign-in serves OAuth code, One Tap and enterprise SSO sessions,
// the latter two stamped on the application clock.
func TestProviderSigninIssueTimeJudgesStampsThroughTheBoundedLead(t *testing.T) {
	_, record, _ := oauthSigninEffectFixture(t)
	runSkew(t, record, judgeProviderSigninIssueTime)
}

// MFA records mix clocks: VerifiedAt on database time, the primary proof on
// the application clock.
func TestMFAPrimaryIssueTimeJudgesStampsThroughTheBoundedLead(t *testing.T) {
	record, _, _ := passkeyMFASessionFixture(t)
	runSkew(t, record, func(r session.Session, now time.Time) error {
		return judgeMFAPrimaryIssueTime(r, session.PasskeyMFAPrimaryPurpose, now)
	})
}

// A password change keeps a stored session that is current at its judging
// instant; judging exactly at database time would revoke it.
func TestPasswordChangeKeepsSessionsThroughTheBoundedLead(t *testing.T) {
	runSkew(t, passwordIssueSession(t), func(r session.Session, now time.Time) error {
		if !passwordChangeKeepsSessionAt(r, now) {
			return identity.ForbiddenError{}
		}
		return nil
	})
}

// Revoke pattern: the revoking caller's stored session is judged at database
// time, while the admission deadline stays on database time.
func TestSetDeadlineJudgesCallerStampsThroughTheBoundedLead(t *testing.T) {
	caller := testSession(t)
	runSkew(t, caller, func(r session.Session, now time.Time) error {
		return judgeSetDeadline(r, now.Add(10*time.Second), now)
	})
	spec, _ := caller.Bindings()
	if err := judgeSetDeadline(caller, spec.IssuedAt, spec.IssuedAt); err == nil {
		t.Fatal("an admission deadline at database time was admitted")
	}
}

// Phase pattern: a feature phase judges its source session at the reading it
// is given.
func TestBearerIssuePhaseJudgesSourceStampsThroughTheBoundedLead(t *testing.T) {
	source := testSession(t)
	for _, tc := range skewCases(t, source) {
		if tc.name == "database at the idle expiry" {
			continue // The source's 15-minute proof freshness ends first.
		}
		t.Run(tc.name, func(t *testing.T) {
			p := &bearerIssuePhase{source: source, origin: bearerIssueOrigin{capsule: bearerAuthorizeCapsule{
				IssuedAt: tc.now.Add(-time.Second), ExpiresAt: tc.now.Add(time.Minute), BearerExpiresAt: tc.now.Add(time.Minute),
			}}}
			if err := p.checkTime(tc.now); (err == nil) != tc.valid {
				t.Fatalf("valid=%v, want %v: %v", err == nil, tc.valid, err)
			}
		})
	}
}

func TestTransferConsumePhaseJudgesSourceStampsThroughTheBoundedLead(t *testing.T) {
	source := testSession(t)
	for _, tc := range skewCases(t, source) {
		if tc.name == "database at the idle expiry" {
			continue // The source's 15-minute proof freshness ends first.
		}
		t.Run(tc.name, func(t *testing.T) {
			flow := testPreAuth(t, tc.now.Add(-time.Minute))
			flowSpec, err := flow.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			p := &transferConsumePhase{source: source, flow: flow, flowSpec: flowSpec, cookie: flowSpec.Cookie}
			p.origin.proof.ExpiresAt = tc.now.Add(time.Minute)
			if err := p.checkTime(tc.now); (err == nil) != tc.valid {
				t.Fatalf("valid=%v, want %v: %v", err == nil, tc.valid, err)
			}
		})
	}
}

// Sites whose sessions are stamped on database time and judged on it stay
// exact: a stamp ahead of database time still refuses.
func TestDatabaseStampedSitesStayExact(t *testing.T) {
	otp := otpRecordFixture(t, false)
	_, anonymous := anonymousSessionMappingFixture(t)
	for _, tc := range []struct {
		name   string
		record session.Session
		judge  func(session.Session, time.Time) error
	}{
		{"OTP issue", otp, judgeOTPIssueTime},
		{"anonymous issue", anonymous, judgeAnonymousIssueTime},
		{"anonymous disposal", anonymous, func(r session.Session, now time.Time) error {
			return judgeAnonymousDisposalTime(r, false, now.Add(10*time.Second), now)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, _ := tc.record.Bindings()
			if err := tc.judge(tc.record, spec.IssuedAt.Add(time.Second)); err != nil {
				t.Fatal("database-stamped session refused after its stamp", err)
			}
			if err := tc.judge(tc.record, spec.IssuedAt.Add(-time.Nanosecond)); err == nil {
				t.Fatal("database-stamped session admitted before its stamp")
			}
		})
	}
}
