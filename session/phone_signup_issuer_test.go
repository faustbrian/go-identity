package session_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func phoneSignupIssuerFixture(t testing.TB, choice session.RememberChoice) (*session.SessionIssuer, session.PreparedIssuance, identity.Command, *issueExecutor) {
	t.Helper()
	_, original, command, _, clock := otpIssuerPolicyFixture(t, true, true, choice, true)
	record, _ := original.Session()
	spec, _ := record.Bindings()
	spec.Lookup = session.TokenDigest{}
	spec.FamilyVersion = 1
	vector, _ := spec.Authority.Bindings()
	vector.User.Version, vector.Identifier.Version, vector.Credential.Version, vector.Authorization.Version = 1, 1, 1, 1
	vector.SessionFamily.Version = 1
	spec.Authority, _ = session.NewAuthoritySnapshot(vector)
	metadata, _ := record.OTPAuthentication().Bindings()
	metadata.IdentifierVersion, metadata.VerificationVersion = 1, 1
	phone, _ := session.NewOTPAuthentication(metadata)
	f, _ := command.Feature()
	f.Binding.OperationID, f.Binding.SchemaID = "identity.phone.verify", "identity.phone.verify.signup.native-v1"
	f.Binding.RecordID = string(f.Binding.CommandID)
	f.Operation.OperationID, f.Operation.SchemaID = f.Binding.OperationID, f.Binding.SchemaID
	f.Operation.RecordRequirement = identity.FeatureRecordRequired
	code, _ := command.OneTimeCode()
	cookie, _ := command.PreAuthCookie()
	command, err := identity.NewFeatureOneTimeCodePreAuthCommand(f, code, cookie)
	if err != nil {
		t.Fatal(err)
	}
	executor := &issueExecutor{execute: func(_ context.Context, request session.IssueRequest) (session.IssueExecution, error) {
		command, projected, ok := request.PhoneSignupCommand()
		if !ok {
			t.Fatal("phone signup request lost original command")
		}
		if _, _, ok := request.OTPCommand(); ok {
			t.Fatal("signup request became signin")
		}
		feature, _ := command.Feature()
		return session.IssueExecution{Receipt: identity.CommandResult{Binding: feature.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit", Feature: &identity.FeatureReceipt{Operation: feature.Operation, AfterVersion: 1}}, Session: projected}, nil
	}}
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	csrf, _ := session.NewCSRFKey(2, make([]byte, 32))
	policy, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	issuer, err := session.NewPhoneSignupSessionIssuerWithCSRF(executor, session.IssuerConfig{Clock: clock, MaximumDuration: time.Second, LookupKey: key, TokenSize: 32, Cookie: policy}, csrf)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := issuer.PreparePhoneSignup(f.Binding, spec, phone)
	if err != nil {
		t.Fatal(err)
	}
	return issuer, prepared, command, executor
}

func TestPhoneSignupIssuerRetainsOriginalVerifyAndRemember(t *testing.T) {
	for _, choice := range []session.RememberChoice{session.BrowserSession, session.PersistentSession} {
		t.Run(map[session.RememberChoice]string{session.BrowserSession: "browser", session.PersistentSession: "persistent"}[choice], func(t *testing.T) {
			issuer, prepared, command, _ := phoneSignupIssuerFixture(t, choice)
			original, _ := prepared.Session()
			if _, err := prepared.CSRFToken(); err == nil {
				t.Fatal("preparation disclosed CSRF before commit")
			}
			if _, err := issuer.BindOTP(prepared, command); !errors.Is(err, session.ErrInvalidIssuance) {
				t.Fatal("signup accepted signin bind", err)
			}
			bound, err := issuer.BindPhoneSignup(prepared, command)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := bound.Request(); ok {
				t.Fatal("code-bearing signup advertised recovery input")
			}
			result, err := issuer.Issue(context.Background(), bound)
			if err != nil || result.CommitOutcome != identity.CommitOutcomeCommitted || result.Replayed {
				t.Fatal("original signup commit rejected", err)
			}
			before, _ := original.Bindings()
			after, _ := result.Session.Bindings()
			beforeOTP, _ := original.OTPAuthentication().Bindings()
			afterOTP, _ := result.Session.OTPAuthentication().Bindings()
			remember, _ := after.Remember.Bindings()
			if before != after || beforeOTP != afterOTP || remember.Choice != choice {
				t.Fatal("signup changed original session or remember custody")
			}
			key, _ := session.NewDigestKey(1, make([]byte, 32))
			if digest, err := result.Token.Digest(key, string(after.TenantID)); err != nil || digest != before.Lookup {
				t.Fatal("signup did not deliver original token", err)
			}
			if _, err := bound.CSRFToken(); err != nil {
				t.Fatal("exact new commit withheld CSRF", err)
			}
		})
	}
}

func TestPhoneSignupIssuerWithholdsBearerForNonOriginalResults(t *testing.T) {
	for _, outcome := range []string{"unknown", "not-committed", "replayed", "signin-receipt", "different-user"} {
		t.Run(outcome, func(t *testing.T) {
			issuer, prepared, command, executor := phoneSignupIssuerFixture(t, session.PersistentSession)
			original := executor.execute
			executor.execute = func(ctx context.Context, request session.IssueRequest) (session.IssueExecution, error) {
				result, _ := original(ctx, request)
				switch outcome {
				case "unknown":
					return session.IssueExecution{}, identity.UnknownCommitError{}
				case "not-committed":
					result.Receipt.Outcome, result.Session = identity.CommitOutcomeNotCommitted, session.Session{}
				case "replayed":
					result.Replayed = true
				case "signin-receipt":
					result.Receipt.Feature.Operation.OperationID = "identity.phone.signin"
				case "different-user":
					spec, _ := result.Session.Bindings()
					spec.UserID = "different-user"
					result.Session, _ = session.NewSessionWithOTP(spec, result.Session.OTPAuthentication())
				}
				return result, nil
			}
			bound, err := issuer.BindPhoneSignup(prepared, command)
			if err != nil {
				t.Fatal(err)
			}
			result, err := issuer.Issue(context.Background(), bound)
			if outcome != "replayed" && err == nil {
				t.Fatal("non-original result succeeded")
			}
			requireNoIssuedToken(t, result)
			if _, err := bound.CSRFToken(); err == nil {
				t.Fatal("non-original result disclosed CSRF")
			}
		})
	}
}

func TestPhoneSignupIssuerRequiresInitialAnonymousPhoneCreation(t *testing.T) {
	issuer, prepared, command, _ := phoneSignupIssuerFixture(t, session.BrowserSession)
	record, _ := prepared.Session()
	original, _ := record.Bindings()
	original.Lookup = session.TokenDigest{}
	feature, _ := command.Feature()
	for name, change := range map[string]func(*identity.CommandBinding, *session.SessionSpec, *session.OTPAuthenticationSpec){
		"existing-user": func(b *identity.CommandBinding, _ *session.SessionSpec, _ *session.OTPAuthenticationSpec) {
			b.UserID, b.AnonymousFlowID = original.UserID, ""
		},
		"enrollment-verify": func(b *identity.CommandBinding, _ *session.SessionSpec, _ *session.OTPAuthenticationSpec) {
			b.SchemaID = "identity.phone.verify.native-v1"
		},
		"signin": func(b *identity.CommandBinding, _ *session.SessionSpec, _ *session.OTPAuthenticationSpec) {
			b.OperationID, b.SchemaID = "identity.phone.signin", "identity.phone.signin.native-v1"
		},
		"email": func(_ *identity.CommandBinding, _ *session.SessionSpec, p *session.OTPAuthenticationSpec) {
			p.IdentifierKind = identity.IdentifierEmail
		},
		"old-identifier": func(_ *identity.CommandBinding, _ *session.SessionSpec, p *session.OTPAuthenticationSpec) {
			p.IdentifierVersion++
		},
		"old-verification": func(_ *identity.CommandBinding, _ *session.SessionSpec, p *session.OTPAuthenticationSpec) {
			p.VerificationVersion++
		},
		"old-family": func(_ *identity.CommandBinding, s *session.SessionSpec, _ *session.OTPAuthenticationSpec) {
			s.FamilyVersion++
			vector, _ := s.Authority.Bindings()
			vector.SessionFamily.Version = s.FamilyVersion
			s.Authority, _ = session.NewAuthoritySnapshot(vector)
		},
	} {
		t.Run(name, func(t *testing.T) {
			binding, spec := feature.Binding, original
			metadata, _ := record.OTPAuthentication().Bindings()
			change(&binding, &spec, &metadata)
			phone, err := session.NewOTPAuthentication(metadata)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := issuer.PreparePhoneSignup(binding, spec, phone); !errors.Is(err, session.ErrInvalidIssuance) {
				t.Fatal("non-signup preparation admitted", err)
			}
		})
	}
	if _, err := issuer.PrepareOTP(feature.Binding, original, record.OTPAuthentication()); !errors.Is(err, session.ErrInvalidIssuance) {
		t.Fatal("signup issuer accepted ordinary OTP preparation", err)
	}
	ordinary, _, _, _, _ := otpIssuerPolicyFixture(t, true, true, session.BrowserSession, true)
	if _, err := ordinary.PreparePhoneSignup(feature.Binding, original, record.OTPAuthentication()); !errors.Is(err, session.ErrInvalidIssuance) {
		t.Fatal("ordinary signin issuer accepted signup preparation", err)
	}
}
