package session_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// phoneOTPMFASession is an original phone SMS-code primary admitted four
// minutes before issuance, followed by TOTP within its deadline.
func phoneOTPMFASession(t testing.TB) (session.SessionSpec, session.OTPAuthenticationSpec, session.MFAAuthenticationSpec) {
	t.Helper()
	s, p := otpSession(t)
	p.IdentifierKind = identity.IdentifierPhone
	p.AuthenticatedAt = s.IssuedAt.Add(-4 * time.Minute)
	p.ValidUntil = s.IssuedAt.Add(time.Minute)
	a, _ := s.Authority.Bindings()
	a.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor/user", Version: 7}}
	var err error
	s.Authority, err = session.NewAuthoritySnapshot(a)
	if err != nil {
		t.Fatal(err)
	}
	remember, _ := s.Remember.Bindings()
	return s, p, session.MFAAuthenticationSpec{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: p.CommandID, ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: "totp", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 7, ContinuationVersion: 1, Remember: remember, VerifiedAt: s.IssuedAt, ValidUntil: p.ValidUntil}
}

func TestPhoneOTPMFASessionPreservesPrimaryAndFactor(t *testing.T) {
	s, p, m := phoneOTPMFASession(t)
	primary, _ := session.NewOTPAuthentication(p)
	factor, _ := session.NewMFAAuthentication(m)
	r, err := session.NewSessionWithOTPMFA(s, primary, factor)
	if err != nil {
		t.Fatal(err)
	}
	gotPrimary, _ := r.OTPAuthentication().Bindings()
	gotFactor, _ := r.MFAAuthentication().Bindings()
	if gotPrimary != p || gotFactor != m {
		t.Fatal("primary or factor provenance lost")
	}
	policy, _ := s.Remember.Bindings()
	life, err := r.Lifetime(p.AuthenticatedAt.Add(policy.FreshFor))
	if err != nil || life.Fresh {
		t.Fatal("factor completion renewed primary freshness", err)
	}
	if _, err := session.NewSessionWithOTP(s, primary); err == nil {
		t.Fatal("single-factor OTP session accepted factor authority")
	}
}

func TestPhoneOTPMFASessionRejectsForeignOrMalformedProvenance(t *testing.T) {
	for name, change := range map[string]func(*session.SessionSpec, *session.OTPAuthenticationSpec, *session.MFAAuthenticationSpec){
		"email-primary": func(_ *session.SessionSpec, p *session.OTPAuthenticationSpec, _ *session.MFAAuthenticationSpec) {
			p.IdentifierKind = identity.IdentifierEmail
		},
		"otp-factor": func(_ *session.SessionSpec, _ *session.OTPAuthenticationSpec, m *session.MFAAuthenticationSpec) {
			m.Method = "otp"
		},
		"foreign-primary": func(_ *session.SessionSpec, _ *session.OTPAuthenticationSpec, m *session.MFAAuthenticationSpec) {
			m.PrimaryCommandID = "BwcHBwcHBwcHBwcHBwcHBw"
		},
		"factor-before-sms": func(_ *session.SessionSpec, p *session.OTPAuthenticationSpec, m *session.MFAAuthenticationSpec) {
			// Live at issuance, so only the predate rule can reject it.
			m.VerifiedAt = p.AuthenticatedAt.Add(-time.Second)
			m.ValidUntil = p.AuthenticatedAt.Add(4*time.Minute + 30*time.Second)
		},
		"factor-outlives": func(_ *session.SessionSpec, p *session.OTPAuthenticationSpec, m *session.MFAAuthenticationSpec) {
			m.ValidUntil = p.ValidUntil.Add(time.Second)
		},
		"stale-factor": func(s *session.SessionSpec, _ *session.OTPAuthenticationSpec, _ *session.MFAAuthenticationSpec) {
			a, _ := s.Authority.Bindings()
			a.Factor.Binding.Version++
			s.Authority, _ = session.NewAuthoritySnapshot(a)
		},
		"no-factor-authority": func(s *session.SessionSpec, _ *session.OTPAuthenticationSpec, _ *session.MFAAuthenticationSpec) {
			a, _ := s.Authority.Bindings()
			a.Factor = session.OptionalAuthorityBinding{}
			s.Authority, _ = session.NewAuthoritySnapshot(a)
		},
		"magic-link-kind": func(s *session.SessionSpec, _ *session.OTPAuthenticationSpec, _ *session.MFAAuthenticationSpec) {
			s.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationMagicLink}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, p, m := phoneOTPMFASession(t)
			change(&s, &p, &m)
			primary, perr := session.NewOTPAuthentication(p)
			factor, ferr := session.NewMFAAuthentication(m)
			if perr != nil || ferr != nil {
				t.Fatal("fixture change must reach session construction", perr, ferr)
			}
			if _, err := session.NewSessionWithOTPMFA(s, primary, factor); err == nil {
				t.Fatal("foreign or malformed phone-OTP MFA provenance accepted")
			}
		})
	}
}

func TestPhoneOTPMFASessionEncryptedRestartRetainsProvenance(t *testing.T) {
	for _, withCSRF := range []bool{false, true} {
		service, request, clock, observed, config, _ := validationFixture(t)
		s, p, m := phoneOTPMFASession(t)
		base, _ := observed.Session.Bindings()
		s.Lookup = base.Lookup
		primary, _ := session.NewOTPAuthentication(p)
		factor, _ := session.NewMFAAuthentication(m)
		var err error
		observed.Session, err = session.NewSessionWithOTPMFA(s, primary, factor)
		if withCSRF {
			state, _ := session.NewCSRFState(session.CSRFStateSpec{Binding: session.CSRFBinding{TenantID: s.TenantID, SessionID: s.SessionID, SessionVersion: s.Version}, KeyVersion: 1, Digest: [32]byte{7}})
			observed.Session, err = session.NewSessionWithOTPMFAAndCSRF(s, primary, factor, state)
		}
		if err != nil {
			t.Fatal(err)
		}
		observed.Current = s.Authority
		original, err := service.Get(context.Background(), request)
		if err != nil || !original.Authenticated {
			t.Fatal("current observation denied", err)
		}
		keys, _ := keyring.New(map[string][]byte{"cache": make([]byte, 32)})
		crypto, _ := envelope.NewService(keys)
		profile := session.EncryptedCacheConfig{Issuer: "issuer", Environment: "test", DeploymentEpoch: 1, KeyReference: "cache", MaximumAge: time.Minute, MaximumBytes: 32768}
		codec, _ := session.NewEncryptedCacheCodec(service, crypto, profile)
		blob, err := codec.Seal(context.Background(), original)
		if err != nil {
			t.Fatal(err)
		}
		restarted, _ := session.NewSessionService(observedSession(func(context.Context, session.SessionLookup) (session.SessionObservation, error) {
			return session.SessionObservation{}, session.ErrUnavailable
		}), config)
		cache, _ := session.NewEncryptedCacheCodec(restarted, crypto, profile)
		clock.now = original.ValidUntil().Add(-time.Nanosecond)
		warm, err := cache.Get(context.Background(), request, blob)
		gotPrimary, _ := warm.Session.OTPAuthentication().Bindings()
		gotFactor, _ := warm.Session.MFAAuthentication().Bindings()
		if err != nil || !warm.Authenticated || gotPrimary != p || gotFactor != m || !warm.ValidUntil().Equal(original.ValidUntil()) {
			t.Fatal("restart lost phone-OTP MFA provenance or renewed validity", withCSRF, err)
		}
		if _, ok := warm.Session.CSRFState().Bindings(); (ok == nil) != withCSRF {
			t.Fatal("restart changed synchronizer presence")
		}
	}
}

func TestPhoneOTPMFAIssuerIsExplicitAndRevealsOnlyFreshCommit(t *testing.T) {
	s, p, m := phoneOTPMFASession(t)
	s.Lookup, s.Version = session.TokenDigest{}, 1
	vector, _ := s.Authority.Bindings()
	vector.Session.Version = 1
	s.Authority, _ = session.NewAuthoritySnapshot(vector)
	primary, _ := session.NewOTPAuthentication(p)
	factor, _ := session.NewMFAAuthentication(m)
	b := issueBinding(s)
	b.CommandID, b.UserID, b.RecordID = m.CommandID, "", ""
	b.AnonymousFlowID = "original-browser"
	b.ActorID, b.ActorKind = "ingress", authorization.SubjectServiceAccount
	b.OperationID, b.SchemaID = "identity.mfa.totp-verify", "mfa-totp-verify"
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: b.OperationID, SchemaID: b.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	clock := &mutableIssueClock{now: s.IssuedAt}
	var original identity.Command
	executor := &issueExecutor{execute: func(_ context.Context, r session.IssueRequest) (session.IssueExecution, error) {
		command, record, ok := r.MFACommand()
		if !ok || command != original {
			t.Fatal("phone-OTP MFA lost original opaque command")
		}
		return session.IssueExecution{Receipt: identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit", Feature: &identity.FeatureReceipt{Operation: op}}, Session: record}, nil
	}, recover: func(context.Context, session.IssueRequest) (session.IssueExecution, error) {
		t.Fatal("secret-bearing MFA entered recovery route")
		return session.IssueExecution{}, nil
	}}
	lookup, _ := session.NewDigestKey(1, make([]byte, 32))
	cookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	csrf, _ := session.NewCSRFKey(1, make([]byte, 32))
	config := session.IssuerConfig{Clock: clock, MaximumDuration: time.Second, LookupKey: lookup, TokenSize: 32, Cookie: cookie}
	if _, err := session.NewMFAPhoneOTPSessionIssuerWithCSRF(executor, config, session.CSRFKey{}); err == nil {
		t.Fatal("phone-OTP MFA issuer accepted no synchronizer key")
	}
	issuer, err := session.NewMFAPhoneOTPSessionIssuerWithCSRF(executor, config, csrf)
	if err != nil {
		t.Fatal(err)
	}
	magic, _ := session.NewMFAMagicLinkSessionIssuerWithCSRF(executor, config, csrf)
	password, _ := session.NewMFAPasswordSessionIssuerWithCSRF(executor, config, csrf)
	for _, other := range []*session.SessionIssuer{magic, password} {
		if _, err := other.PrepareMFAPhoneOTP(b, s, primary, factor); err == nil {
			t.Fatal("other MFA issuer accepted phone-OTP primary")
		}
	}
	if _, err := issuer.PrepareMFAPassword(b, s, factor); err == nil {
		t.Fatal("phone-OTP MFA issuer accepted password primary")
	}
	_, magicPrimary, _ := mfaMagicLinkSession(t)
	if _, err := issuer.PrepareMFAMagicLink(b, s, magicPrimary, factor); err == nil {
		t.Fatal("phone-OTP MFA issuer accepted magic-link primary")
	}
	prepared, err := issuer.PrepareMFAPhoneOTP(b, s, primary, factor)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := auth.NewOneTimeCode("123456")
	original, err = identity.NewFeatureOneTimeCodePreAuthCommand(identity.FeatureCommandSpec{Binding: b, Operation: op}, code, bearerauth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	bound, err := issuer.BindMFA(prepared, original)
	if err != nil {
		t.Fatal(err)
	}
	result, err := issuer.Issue(context.Background(), bound)
	if err != nil || result.Token == (session.Token{}) || result.Replayed {
		t.Fatal("fresh committed phone-OTP MFA issuance withheld its token", err)
	}
	gotPrimary, _ := result.Session.OTPAuthentication().Bindings()
	gotFactor, _ := result.Session.MFAAuthentication().Bindings()
	if gotPrimary != p || gotFactor != m {
		t.Fatal("issued session lost phone-OTP MFA provenance")
	}
	if _, err := bound.CSRFToken(); err != nil {
		t.Fatal("fresh commit withheld synchronizer", err)
	}
}
