package postgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// totpAdmission is a password-plus-TOTP session admitted through Get on an
// application clock, with what a session-set preparation needs.
type totpAdmission struct {
	observed session.GetResult
	issued   time.Time
	service  *session.SessionService
	csrf     session.CSRFToken
	csrfKey  session.CSRFKey
	audience string
}

// admitTOTPActor admits a CSRF-bound password-plus-TOTP session through Get on
// an application clock reading accepted(issuedAt). The TOTP VerifiedAt equals
// IssuedAt.
func admitTOTPActor(t *testing.T, accepted func(issuedAt time.Time) time.Time) totpAdmission {
	t.Helper()
	_, original := mfaCompletionMappingProfile(t, false, true)
	return admitSession(t, original, accepted)
}

// admitSession admits original, rebuilt with a lookup digest and CSRF state,
// through Get on an application clock reading accepted(issuedAt).
func admitSession(t *testing.T, original session.Session, accepted func(issuedAt time.Time) time.Time) totpAdmission {
	t.Helper()
	actor, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	clock := &issueTestClock{now: accepted(actor.IssuedAt)}
	lookupKey, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	if actor.Lookup, err = token.Digest(lookupKey, string(actor.TenantID)); err != nil {
		t.Fatal(err)
	}
	proof, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, err := session.NewCSRFKey(7, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	state, err := proof.Digest(csrfKey, session.CSRFBinding{TenantID: actor.TenantID, SessionID: actor.SessionID, SessionVersion: actor.Version})
	if err != nil {
		t.Fatal(err)
	}
	var record session.Session
	if _, mfaErr := original.MFAAuthentication().Bindings(); mfaErr == nil {
		record, err = session.NewSessionWithPasswordMFAAndCSRF(actor, original.MFAAuthentication(), state)
	} else {
		record, err = session.NewSessionWithCSRF(actor, state)
	}
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	primary, err := session.NewSessionService(lastMethodPrimary(func(context.Context, session.SessionLookup) (session.SessionObservation, error) {
		return session.SessionObservation{Session: record, Current: actor.Authority, Active: true,
			ReadStartedAt: clock.now, ValidUntil: clock.now.Add(20 * time.Second)}, nil
	}), session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: actor.Audience, Clock: clock,
		MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookupKey}})
	if err != nil {
		t.Fatal(err)
	}
	observed, err := primary.Get(context.Background(), session.GetRequest{TenantID: actor.TenantID, Credential: credential})
	if err != nil || !observed.Authenticated {
		t.Fatalf("Get = %+v, %v", observed.Authenticated, err)
	}
	return totpAdmission{observed: observed, issued: actor.IssuedAt, service: primary, csrf: proof, csrfKey: csrfKey, audience: actor.Audience}
}

// observeTOTPActor is admitTOTPActor's admission and the session's IssuedAt.
func observeTOTPActor(t *testing.T, accepted func(issuedAt time.Time) time.Time) (session.GetResult, time.Time) {
	t.Helper()
	a := admitTOTPActor(t, accepted)
	return a.observed, a.issued
}

// The TOTP confirmation is stamped on database time and the session on the
// application clock. Database time trailing both by less than the bounded
// lead must not refuse a fresh administrator actor.
func TestTOTPActorChecksJudgeVerifiedAtAtTheSessionInstant(t *testing.T) {
	checks := map[string]func(session.GetResult, time.Time) error{
		"admin MFA reset":      requireFreshAdminMFAResetActor,
		"privacy archive hold": requireFreshArchiveHoldActor,
	}
	for name, check := range checks {
		t.Run(name, func(t *testing.T) {
			observed, issued := observeTOTPActor(t, func(issued time.Time) time.Time { return issued.Add(-3 * time.Second) })
			if err := check(observed, issued.Add(-2*time.Second)); err != nil {
				t.Fatalf("database 2s behind the TOTP stamp: %v", err)
			}
			if err := check(observed, issued.Add(-identity.MaximumStampLead-time.Nanosecond)); err == nil {
				t.Fatal("database beyond the maximum lead was admitted")
			}
		})
	}
}

// Get accepted the session on the application clock; these checks read
// database time. Database time trailing that acceptance must not refuse the
// admission, whose acceptance window belongs to the application clock.
func TestActorChecksKeepTheAcceptanceOnItsOwnClock(t *testing.T) {
	checks := map[string]func(session.GetResult, time.Time) error{
		"admin MFA reset":      requireFreshAdminMFAResetActor,
		"privacy archive hold": requireFreshArchiveHoldActor,
		"privacy download":     requireFreshPrivacyDownloadSession,
	}
	for name, check := range checks {
		t.Run(name, func(t *testing.T) {
			observed, issued := observeTOTPActor(t, func(issued time.Time) time.Time { return issued.Add(time.Second) })
			if err := check(observed, issued.Add(-time.Second)); err != nil {
				t.Fatalf("database 2s behind the acceptance: %v", err)
			}
		})
	}
}

// Checks inside Work read database time, while the admission they recheck
// was accepted on the application clock. Database time 2s behind that
// acceptance must not refuse it; each check's own windows stay on database
// time.
func TestWorkChecksKeepTheAcceptanceOnItsOwnClock(t *testing.T) {
	accepted := func(issued time.Time) time.Time { return issued.Add(time.Second) }
	t.Run("profile update and MFA action session", func(t *testing.T) {
		observed, issued := observeTOTPActor(t, accepted)
		if err := admittedAcross(observed, issued.Add(-time.Second)); err != nil {
			t.Fatal("database 2s behind the acceptance:", err)
		}
		if err := admittedAcross(observed, issued.Add(-identity.MaximumStampLead-time.Nanosecond)); err == nil {
			t.Fatal("database beyond the maximum lead admitted")
		}
		if err := admittedAcross(session.GetResult{}, issued); err == nil {
			t.Fatal("zero admission admitted")
		}
	})
	t.Run("bearer authorize", func(t *testing.T) {
		a := admitSession(t, ordinaryPasswordSession(t), accepted)
		target, err := session.NewBearerIssuanceTarget("https://app.example", a.audience, session.BearerTransportBody)
		if err != nil {
			t.Fatal(err)
		}
		spec, _ := a.observed.Session.Bindings()
		key, err := session.NewBearerAuthorizeKey([]byte("bearer-skew-test-key-0123456789"))
		if err != nil {
			t.Fatal(err)
		}
		observed, err := a.service.PrepareBearerIssuanceSource(a.observed, target, session.BearerAuthorizeRequest{SessionID: spec.SessionID, SessionVersion: session.SessionVersion(spec.Version), Audience: target.Audience(), Origin: target.Origin(), Lifetime: 5 * time.Minute, Transport: target.Transport(), IdempotencyKey: key})
		if err != nil {
			t.Fatal(err)
		}
		issued := a.issued
		now := issued.Add(-time.Second)
		capsule := bearerAuthorizeCapsule{IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}
		if err := judgeBearerAuthorizeTime(observed, capsule, now); err != nil {
			t.Fatal("database 2s behind the acceptance:", err)
		}
		capsule.ExpiresAt = now
		if err := judgeBearerAuthorizeTime(observed, capsule, now); err == nil {
			t.Fatal("capsule expiry not judged on database time")
		}
	})
	t.Run("transfer generate", func(t *testing.T) {
		a := admitSession(t, ordinaryPasswordSession(t), accepted)
		target, err := session.NewSessionTransferTarget("https://target.example", a.audience, session.TransferResponseOnly)
		if err != nil {
			t.Fatal(err)
		}
		observed, err := a.service.PrepareTransferSource(a.observed, target)
		if err != nil {
			t.Fatal(err)
		}
		issued := a.issued
		now := issued.Add(-time.Second)
		if err := judgeTransferGenerateTime(observed, now.Add(time.Minute), now); err != nil {
			t.Fatal("database 2s behind the acceptance:", err)
		}
		if err := judgeTransferGenerateTime(observed, now, now); err == nil {
			t.Fatal("transfer expiry not judged on database time")
		}
	})
	t.Run("account set and OAuth account selection", func(t *testing.T) {
		a := admitSession(t, ordinaryPasswordSession(t), accepted)
		policy, err := session.NewMaximumSessionsPolicy(2)
		if err != nil {
			t.Fatal(err)
		}
		selector, err := session.NewActiveSessionSelector(a.service, []session.CSRFKey{a.csrfKey}, policy)
		if err != nil {
			t.Fatal(err)
		}
		const origin = "https://accounts.example.test"
		spec, _ := a.observed.Session.Bindings()
		set, err := session.NewSessionSet(session.SessionSetSpec{ContainerID: "owned-browser-set", TenantID: spec.TenantID, Audience: a.audience, Origin: origin})
		if err != nil {
			t.Fatal(err)
		}
		prepared, err := selector.PrepareEnrollment(set, origin, session.SessionSetAuthorization{}, session.SessionSetAuthorization{Admission: a.observed, Synchronizer: a.csrf})
		if err != nil {
			t.Fatal(err)
		}
		if err := preparedAcross(prepared, a.issued.Add(-time.Second)); err != nil {
			t.Fatal("database 2s behind the acceptance:", err)
		}
		if err := preparedAcross(prepared, a.issued.Add(-identity.MaximumStampLead-time.Nanosecond)); err == nil {
			t.Fatal("database beyond the maximum lead admitted")
		}
		if err := preparedAcross(session.SessionSetTransition{}, a.issued); err == nil {
			t.Fatal("zero preparation admitted")
		}
	})
}

// ordinaryPasswordSession is a password sign-in with no organization, factor
// or passkey authority: the ordinary browser profile bearer issuance, session
// transfer and session sets accept.
func ordinaryPasswordSession(t *testing.T) session.Session {
	t.Helper()
	return withSession(t, passwordIssueSession(t), func(s *session.SessionSpec) {
		a, err := s.Authority.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		a.ActiveOrganizationID = ""
		a.Organization, a.Factor, a.Passkey = session.OptionalAuthorityBinding{}, session.OptionalAuthorityBinding{}, session.OptionalAuthorityBinding{}
		if s.Authority, err = session.NewAuthoritySnapshot(a); err != nil {
			t.Fatal(err)
		}
	})
}
