package session_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// A security key completes an identity/oauth primary as it does a password
// one, so users whose only factor is a security key are not locked out.
// This tests the issuer's structural command and commit-delivery boundary.
// The native security-key owner must separately authenticate WebAuthn and the
// original primary/browser/child; the executor below is a receipt oracle only.
func TestSecurityKeyMFAOAuthIssuerBindsAndCommitsTheAssertion(t *testing.T) {
	for _, mode := range []string{"commit", "unknown", "replay", "changed-factor", "expired"} {
		t.Run(mode, func(t *testing.T) {
			spec, provenance := securityKeyMFASession(t)
			spec.Lookup, spec.Version = session.TokenDigest{}, 1
			spec.Authentication.CredentialID = "oauth-credential"
			spec.Authentication.Proof.Method = "oauth"
			spec.Authentication.Proof.Purpose = session.OAuthMFAPrimaryPurpose
			vector, _ := spec.Authority.Bindings()
			vector.Session.Version = 1
			spec.Authority, _ = session.NewAuthoritySnapshot(vector)
			metadata, err := session.NewMFAAuthentication(provenance)
			if err != nil {
				t.Fatal(err)
			}
			binding := issueBinding(spec)
			binding.CommandID, binding.UserID, binding.RecordID = provenance.CommandID, "", ""
			binding.ActorID, binding.ActorKind = "ingress", authorization.SubjectServiceAccount
			binding.AnonymousFlowID = "original-browser"
			binding.OperationID, binding.SchemaID = "identity.mfa.security-key-assert-verify", "mfa-security-key-assert-verify"
			op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: binding.OperationID, SchemaID: binding.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
			clock := &mutableIssueClock{now: spec.IssuedAt}
			var original identity.Command
			calls := 0
			executor := &issueExecutor{execute: func(_ context.Context, request session.IssueRequest) (session.IssueExecution, error) {
				calls++
				command, record, ok := request.MFACommand()
				if !ok || command != original {
					t.Fatal("original assertion/browser command lost")
				}
				if _, ok := command.OneTimeCode(); ok {
					t.Fatal("security-key assertion coerced to OTP")
				}
				if _, ok := command.RecoveryCode(); ok {
					t.Fatal("security-key assertion coerced to recovery code")
				}
				result := session.IssueExecution{Receipt: identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit", Feature: &identity.FeatureReceipt{Operation: op}}, Session: record}
				switch mode {
				case "commit":
				case "unknown":
					result.Receipt.Outcome, result.Session = identity.CommitOutcomeUnknown, session.Session{}
				case "replay":
					result.Replayed = true
				case "changed-factor":
					changed := provenance
					changed.EnrollmentVersion++
					factor, e := session.NewMFAAuthentication(changed)
					if e != nil {
						t.Fatal(e)
					}
					state, _ := record.Bindings()
					result.Session, e = session.NewSessionWithOAuthMFAAndCSRF(state, factor, record.CSRFState())
					if e != nil {
						t.Fatal(e)
					}
				case "expired":
					clock.now = provenance.ValidUntil
				}
				return result, nil
			}}
			lookup, _ := session.NewDigestKey(1, make([]byte, 32))
			cookiePolicy, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
			csrf, _ := session.NewCSRFKey(1, make([]byte, 32))
			config := session.IssuerConfig{Clock: clock, MaximumDuration: time.Second, LookupKey: lookup, TokenSize: 32, Cookie: cookiePolicy}
			issuer, err := session.NewMFAOAuthSessionIssuerWithCSRF(executor, config, csrf)
			if err != nil {
				t.Fatal(err)
			}
			prepared, err := issuer.PrepareMFAOAuth(binding, spec, metadata)
			if err != nil {
				t.Fatal("OAuth/security-key preparation rejected", err)
			}
			if _, ok := prepared.Request(); ok {
				t.Fatal("unbound secret-bearing preparation became recoverable")
			}
			cookie := bearerauth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
			commandSpec := identity.FeatureCommandSpec{Binding: binding, Operation: op}
			original, err = identity.NewFeaturePreAuthCommand(commandSpec, cookie)
			if err != nil {
				t.Fatal(err)
			}
			code, _ := auth.NewOneTimeCode("123456")
			recovery, _ := auth.NewRecoveryCode("fixture-recovery-code")
			otpCommand, _ := identity.NewFeatureOneTimeCodePreAuthCommand(commandSpec, code, cookie)
			recoveryCommand, _ := identity.NewFeatureRecoveryCodePreAuthCommand(commandSpec, recovery, cookie)
			bareCommand, _ := identity.NewFeatureCommand(commandSpec)
			sessionCommand, _ := identity.NewFeatureSessionCommand(commandSpec, cookie)
			foreignSpec := commandSpec
			foreignSpec.Binding.TenantID = "other"
			foreignCommand, _ := identity.NewFeaturePreAuthCommand(foreignSpec, cookie)
			for _, wrong := range []identity.Command{otpCommand, recoveryCommand, bareCommand, sessionCommand, foreignCommand} {
				if _, err := issuer.BindMFASecurityKey(prepared, wrong); err == nil {
					t.Fatal("security-key binder accepted wrong credential variant or scope")
				}
			}
			for _, wrong := range []identity.Command{original, otpCommand, recoveryCommand} {
				if _, err := issuer.BindMFA(prepared, wrong); err == nil {
					t.Fatal("ordinary OTP/recovery binder admitted security-key completion")
				}
			}
			passkeyIssuer, err := session.NewMFAPasskeySessionIssuerWithCSRF(executor, config, csrf)
			if err != nil {
				t.Fatal(err)
			}
			magicLinkIssuer, err := session.NewMFAMagicLinkSessionIssuer(executor, config)
			if err != nil {
				t.Fatal(err)
			}
			for name, other := range map[string]*session.SessionIssuer{"passkey": passkeyIssuer, "magic-link": magicLinkIssuer} {
				if _, err := other.BindMFASecurityKey(prepared, original); err == nil {
					t.Fatal(name, "issuer bound a security-key completion")
				}
				if _, err := other.PrepareMFAOAuth(binding, spec, metadata); err == nil {
					t.Fatal(name, "issuer prepared an OAuth primary")
				}
			}
			if _, err := issuer.Issue(context.Background(), prepared); err == nil || calls != 0 {
				t.Fatal("unbound security-key command executed")
			}
			bound, err := issuer.BindMFASecurityKey(prepared, original)
			if err != nil {
				t.Fatal("exact security-key/browser command rejected", err)
			}
			if _, err := issuer.BindMFASecurityKey(prepared, original); !errors.Is(err, session.ErrIssuanceAlreadyBound) {
				t.Fatal("security-key command alias rebound", err)
			}
			result, err := issuer.Issue(context.Background(), bound)
			if calls != 1 {
				t.Fatal("native receipt boundary was not reached exactly once")
			}
			if mode == "commit" {
				if err != nil || result.Token == (session.Token{}) {
					t.Fatal("exact fresh commit withheld credential", err)
				}
				if _, err := bound.CSRFToken(); err != nil {
					t.Fatal("exact commit withheld synchronizer", err)
				}
				if _, err := result.Token.Reveal(); err != nil {
					t.Fatal(err)
				}
				if _, err := result.Token.Reveal(); !errors.Is(err, session.ErrTokenAlreadyRevealed) {
					t.Fatal("security-key session token revealed twice", err)
				}
			} else if result.Token != (session.Token{}) || result.Cookie.Name != "" {
				t.Fatal("unsafe native result disclosed security-key session credential", err)
			}
		})
	}
}
