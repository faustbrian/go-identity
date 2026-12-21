package session

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func oauthAuthorizationIssuerFixture(t *testing.T) (*PreAuthIssuer, *preAuthIssueStub, *preAuthIssuerClock, PreAuthIssuerConfig, OAuthAuthorizationPreAuthScope) {
	t.Helper()
	_, key, flow := oauthAuthorizationFlowFixture(t)
	clock := &preAuthIssuerClock{now: flow.Transaction.Binding.IssuedAt}
	config := PreAuthIssuerConfig{ActorID: "oauth-authorize-service", Action: OAuthAuthorizationPreAuthAction,
		Origin: flow.Scope.Issuer, CallbackURL: flow.Scope.RedirectURI, PolicyID: "oauth-authorize", PolicyVersion: 3,
		Clock: clock, MaximumDuration: time.Second, FlowTTL: 5 * time.Minute, LookupKey: key, TokenSize: 32,
		Purpose: PreAuthOAuthAuthorization}
	executor := &preAuthIssueStub{}
	issuer, err := NewOAuthAuthorizationPreAuthIssuer(executor, config, flow.Scope)
	if err != nil {
		t.Fatal(err)
	}
	executor.execute = func(_ context.Context, c PreAuthIssueCommand) (PreAuthIssueExecution, error) {
		return oauthAuthorizationCommitted(issuer, c), nil
	}
	return issuer, executor, clock, config, flow.Scope
}

func oauthAuthorizationCommitted(issuer *PreAuthIssuer, c PreAuthIssueCommand) PreAuthIssueExecution {
	return PreAuthIssueExecution{Receipt: identity.CommandResult{Binding: issuer.binding(c), Outcome: identity.CommitOutcomeCommitted,
		AuditEventID: "oauth-preauth-audit", Feature: &identity.FeatureReceipt{Operation: PreAuthIssueOperation(), AfterVersion: 1}}}
}

func prepareOAuthAuthorization(t *testing.T, issuer *PreAuthIssuer) PreparedPreAuthIssuance {
	t.Helper()
	prepared, err := issuer.PrepareOAuthAuthorization(PreAuthPrepareInput{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: "tenant", CorrelationID: "oauth-authorization"})
	if err != nil {
		t.Fatal(err)
	}
	return prepared
}

func TestOAuthAuthorizationPreAuthIssuerDeliversOriginalScopedCookieOnlyAfterNewCommit(t *testing.T) {
	issuer, _, clock, _, scope := oauthAuthorizationIssuerFixture(t)
	p := prepareOAuthAuthorization(t, issuer)
	command, ok := p.Command()
	if !ok {
		t.Fatal("original preparation did not retain recoverable command")
	}
	original, err := command.Record.OAuthAuthorizationBindings()
	if err != nil || original.Scope != scope || original.Transaction.Binding.Intent.Remember != (RememberPolicy{}) ||
		original.Transaction.Binding.Intent.IdentifierBinding != ([32]byte{}) || !original.Transaction.Binding.IssuedAt.Equal(clock.now) ||
		original.Transaction.Binding.ExpiresAt.Sub(clock.now) != 5*time.Minute {
		t.Fatal("issuer changed original scope or borrowed a session policy", err)
	}
	out, err := issuer.Issue(t.Context(), p)
	if err != nil || out.Replayed || out.CommitOutcome != identity.CommitOutcomeCommitted || out.Flow != command.Record {
		t.Fatal("new exact commitment did not deliver original flow", err)
	}
	if out.Cookie.Name != "__Host-identity_oauth_authorization_flow" || out.Cookie.SameSite != http.SameSiteLaxMode ||
		!out.Cookie.Secure || !out.Cookie.HttpOnly || out.Cookie.Path != "/" || out.Cookie.Domain != "" ||
		out.Cookie.Value != "" || out.Cookie.MaxAge != 300 || !out.Cookie.Expires.Equal(original.Transaction.Binding.ExpiresAt) {
		t.Fatal("OAuth cookie lost distinct host scope or original lifetime")
	}
	wire, err := out.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	token, err := ParseToken(wire)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.OAuthAuthorizationPreAuthDigest(issuer.config.LookupKey, original.Transaction.Binding, scope)
	if err != nil || digest != original.Transaction.Cookie {
		t.Fatal("delivered cookie does not own the original OAuth transaction", err)
	}
	if _, err := out.Token.Reveal(); !errors.Is(err, ErrTokenAlreadyRevealed) {
		t.Fatal("cookie custody was delivered twice", err)
	}
	if retry, err := issuer.Issue(t.Context(), p); !errors.Is(err, ErrIssuanceAlreadyAttempted) {
		t.Fatal("copied preparation executed twice", err)
	} else {
		noPreAuthDelivery(t, retry)
	}
}

func TestOAuthAuthorizationPreAuthIssuerWithholdsHistoricalFailedAndLateDelivery(t *testing.T) {
	for _, mode := range []string{"replay", "dependency error", "cancel", "expiry", "subsecond", "receipt substitution", "unknown", "not committed", "panic"} {
		t.Run(mode, func(t *testing.T) {
			issuer, executor, clock, _, _ := oauthAuthorizationIssuerFixture(t)
			p := prepareOAuthAuthorization(t, issuer)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			executor.execute = func(_ context.Context, c PreAuthIssueCommand) (PreAuthIssueExecution, error) {
				e := oauthAuthorizationCommitted(issuer, c)
				switch mode {
				case "replay":
					e.Replayed = true
				case "dependency error":
					return e, errors.New("private dependency detail")
				case "cancel":
					cancel()
				case "expiry":
					clock.now = clock.now.Add(5 * time.Minute)
				case "subsecond":
					clock.now = clock.now.Add(5*time.Minute - time.Nanosecond)
				case "receipt substitution":
					e.Receipt.Binding.CorrelationID = "other"
				case "unknown":
					e.Receipt.Outcome, e.Receipt.AuditEventID, e.Receipt.Feature.AfterVersion = identity.CommitOutcomeUnknown, "", 0
				case "not committed":
					e.Receipt.Outcome, e.Receipt.AuditEventID, e.Receipt.Feature.AfterVersion = identity.CommitOutcomeNotCommitted, "", 0
				case "panic":
					panic("private dependency detail")
				}
				return e, nil
			}
			out, err := issuer.Issue(ctx, p)
			noPreAuthDelivery(t, out)
			if mode == "replay" {
				if err != nil || !out.Replayed || out.CommitOutcome != identity.CommitOutcomeCommitted {
					t.Fatal("historical known commitment was lost", err)
				}
			} else if err == nil {
				t.Fatal("failed or late execution gained cookie delivery")
			}
			if (mode == "dependency error" || mode == "cancel" || mode == "expiry" || mode == "subsecond") && out.CommitOutcome != identity.CommitOutcomeCommitted {
				t.Fatal("delivery failure erased known commitment")
			}
		})
	}
}

func TestOAuthAuthorizationPreAuthIssuerRejectsProfileScopeAndOrdinaryPreparation(t *testing.T) {
	issuer, executor, _, config, scope := oauthAuthorizationIssuerFixture(t)
	if _, err := NewPreAuthIssuer(executor, config); !errors.Is(err, ErrInvalidIssuer) {
		t.Fatal("ordinary issuer activated OAuth authorization", err)
	}
	if _, err := issuer.Prepare(PreAuthPrepareInput{}); !errors.Is(err, ErrInvalidIssuance) {
		t.Fatal("ordinary preparation selected OAuth authorization", err)
	}
	ordinary, _, _, _ := preAuthIssuerFixture(t)
	if _, err := ordinary.PrepareOAuthAuthorization(PreAuthPrepareInput{}); !errors.Is(err, ErrInvalidIssuance) {
		t.Fatal("ordinary issuer obtained OAuth preparation", err)
	}
	_, _, legacy := preAuthFixture(t)
	if _, err := issuer.PrepareOAuthAuthorization(PreAuthPrepareInput{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: "tenant", CorrelationID: "oauth", Remember: legacy.Binding.Intent.Remember}); !errors.Is(err, ErrInvalidIssuance) {
		t.Fatal("OAuth issuance accepted session remember policy", err)
	}
	for name, change := range map[string]func(*PreAuthIssuerConfig, *OAuthAuthorizationPreAuthScope){
		"wrong purpose": func(c *PreAuthIssuerConfig, _ *OAuthAuthorizationPreAuthScope) { c.Purpose = PreAuthSessionIssuance },
		"wrong action":  func(c *PreAuthIssuerConfig, _ *OAuthAuthorizationPreAuthScope) { c.Action = "identity.password.signin" },
		"wrong issuer": func(_ *PreAuthIssuerConfig, s *OAuthAuthorizationPreAuthScope) {
			s.Issuer = "https://other.example.test"
		},
		"wrong redirect":   func(_ *PreAuthIssuerConfig, s *OAuthAuthorizationPreAuthScope) { s.RedirectURI += "?other=1" },
		"missing request":  func(_ *PreAuthIssuerConfig, s *OAuthAuthorizationPreAuthScope) { s.RequestDigest = [32]byte{} },
		"shorter lifetime": func(c *PreAuthIssuerConfig, _ *OAuthAuthorizationPreAuthScope) { c.FlowTTL -= time.Second },
		"longer lifetime":  func(c *PreAuthIssuerConfig, _ *OAuthAuthorizationPreAuthScope) { c.FlowTTL += time.Second },
		"cookie override":  func(c *PreAuthIssuerConfig, _ *OAuthAuthorizationPreAuthScope) { c.Cookie = ordinary.config.Cookie },
	} {
		t.Run(name, func(t *testing.T) {
			c, s := config, scope
			change(&c, &s)
			if _, err := NewOAuthAuthorizationPreAuthIssuer(executor, c, s); !errors.Is(err, ErrInvalidIssuer) {
				t.Fatal("incomplete or mixed OAuth profile selected issuance", err)
			}
		})
	}
}

func TestOAuthAuthorizationPreAuthIssuerRecoveryIsOutcomeOnlyAndScopeBound(t *testing.T) {
	issuer, executor, _, config, scope := oauthAuthorizationIssuerFixture(t)
	p := prepareOAuthAuthorization(t, issuer)
	command, _ := p.Command()
	expected := oauthAuthorizationCommitted(issuer, command).Receipt
	executor.recover = func(_ context.Context, q identity.RecoveryQuery) (identity.CommandResult, error) {
		if q.CommandID != expected.Binding.CommandID || q.AnonymousFlowID != expected.Binding.AnonymousFlowID || q.OperationID != PreAuthIssueOperation().OperationID || q.UserID != "" {
			t.Fatal("recovery changed original anonymous command scope")
		}
		return expected, nil
	}
	out, err := issuer.Recover(t.Context(), command)
	if err != nil || !out.Replayed || out.CommitOutcome != identity.CommitOutcomeCommitted || out.Flow != (PreAuthTransaction{}) {
		t.Fatal("outcome-only recovery lost original historical commitment", err)
	}
	noPreAuthDelivery(t, out)
	scope.RequestDigest[0]++
	other, err := NewOAuthAuthorizationPreAuthIssuer(executor, config, scope)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := other.Recover(t.Context(), command); !errors.Is(err, ErrInvalidIssuance) {
		t.Fatal("different request scope adopted original recovery", err)
	} else {
		noPreAuthDelivery(t, out)
	}
}
