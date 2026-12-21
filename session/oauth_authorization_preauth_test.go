package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func oauthAuthorizationFlowFixture(t *testing.T) (Token, DigestKey, OAuthAuthorizationPreAuthTransactionSpec) {
	t.Helper()
	token, key, spec := preAuthFixture(t)
	b := &spec.Binding
	b.Intent.Purpose, b.Intent.Action = PreAuthOAuthAuthorization, OAuthAuthorizationPreAuthAction
	b.Intent.Origin, b.Intent.CallbackURL = "https://issuer.example.test", "https://client.example.test/callback"
	b.Intent.Remember, b.Intent.IdentifierBinding = RememberPolicy{}, [32]byte{}
	scope := OAuthAuthorizationPreAuthScope{Issuer: b.Intent.Origin, Environment: "test", ClientID: "managed.client-a", ClientVersion: 3,
		RedirectURI: b.Intent.CallbackURL, RequestDigest: [32]byte{7}}
	digest, err := token.OAuthAuthorizationPreAuthDigest(key, spec.Binding, scope)
	if err != nil {
		t.Fatal(err)
	}
	spec.Cookie = digest
	return token, key, OAuthAuthorizationPreAuthTransactionSpec{Transaction: spec, Scope: scope}
}

func TestOAuthAuthorizationPreAuthRetainsOriginalScopeWithoutLegacyProjection(t *testing.T) {
	token, key, fixture := oauthAuthorizationFlowFixture(t)
	spec, scope := fixture.Transaction, fixture.Scope
	record, err := NewOAuthAuthorizationPreAuthTransaction(fixture)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := record.OAuthAuthorizationBindings(); err != nil || got != fixture {
		t.Fatal("original OAuth authorization scope was not retained", err)
	}
	if err := record.CheckOAuthAuthorization(spec.Binding.IssuedAt, spec.Binding, scope, spec.Cookie); err != nil {
		t.Fatal("original flow cookie and request denied", err)
	}
	if _, err := NewPreAuthTransaction(spec); !errors.Is(err, ErrInvalidPreAuthTransaction) {
		t.Fatal("ordinary constructor stripped OAuth request scope", err)
	}
	if _, err := record.Bindings(); !errors.Is(err, ErrInvalidPreAuthTransaction) {
		t.Fatal("ordinary projection stripped OAuth request scope", err)
	}
	if err := record.Check(spec.Binding.IssuedAt, spec.Binding, spec.Cookie); !errors.Is(err, ErrPreAuthDenied) {
		t.Fatal("ordinary check accepted OAuth transaction", err)
	}
	if _, err := token.PreAuthDigest(key, spec.Binding); !errors.Is(err, ErrInvalidPreAuthTransaction) {
		t.Fatal("ordinary digest omitted OAuth request scope", err)
	}
	if _, err := record.ProviderBindings(); !errors.Is(err, ErrInvalidPreAuthTransaction) {
		t.Fatal("provider projection accepted OAuth transaction", err)
	}
	if _, err := record.SSORecoveryBindings(); !errors.Is(err, ErrInvalidPreAuthTransaction) {
		t.Fatal("recovery projection accepted OAuth transaction", err)
	}
	projection, _ := record.OAuthAuthorizationBindings()
	projection.Scope.RequestDigest[0]++
	projection.Transaction.Cookie.Sum[0]++
	if err := record.CheckOAuthAuthorization(spec.Binding.IssuedAt, spec.Binding, scope, spec.Cookie); err != nil {
		t.Fatal("caller projection mutated original transaction", err)
	}
}

func TestOAuthAuthorizationPreAuthBindsEveryRequestScopeAndOriginalDeadline(t *testing.T) {
	token, key, fixture := oauthAuthorizationFlowFixture(t)
	spec := fixture.Transaction
	record, err := NewOAuthAuthorizationPreAuthTransaction(fixture)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*OAuthAuthorizationPreAuthScope){
		"environment":    func(s *OAuthAuthorizationPreAuthScope) { s.Environment += "-other" },
		"client":         func(s *OAuthAuthorizationPreAuthScope) { s.ClientID += "-other" },
		"client version": func(s *OAuthAuthorizationPreAuthScope) { s.ClientVersion++ },
		"request":        func(s *OAuthAuthorizationPreAuthScope) { s.RequestDigest[0]++ },
	} {
		t.Run(name, func(t *testing.T) {
			scope := fixture.Scope
			change(&scope)
			digest, err := token.OAuthAuthorizationPreAuthDigest(key, spec.Binding, scope)
			if err != nil || digest == spec.Cookie || record.CheckOAuthAuthorization(spec.Binding.IssuedAt, spec.Binding, scope, spec.Cookie) == nil {
				t.Fatal("different request scope retained cookie authority", err)
			}
		})
	}
	for name, at := range map[string]time.Time{"before issuance": spec.Binding.IssuedAt.Add(-time.Nanosecond), "at expiry": spec.Binding.ExpiresAt, "after expiry": spec.Binding.ExpiresAt.Add(time.Nanosecond)} {
		t.Run(name, func(t *testing.T) {
			if err := record.CheckOAuthAuthorization(at, spec.Binding, fixture.Scope, spec.Cookie); !errors.Is(err, ErrPreAuthDenied) {
				t.Fatal("original exclusive time window was not enforced", err)
			}
		})
	}
	for name, change := range map[string]func(*OAuthAuthorizationPreAuthTransactionSpec){
		"issuer and origin": func(s *OAuthAuthorizationPreAuthTransactionSpec) {
			s.Scope.Issuer, s.Transaction.Binding.Intent.Origin = "https://other.example.test", "https://other.example.test"
		},
		"registered redirect": func(s *OAuthAuthorizationPreAuthTransactionSpec) {
			s.Scope.RedirectURI += "?other=1"
			s.Transaction.Binding.Intent.CallbackURL = s.Scope.RedirectURI
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := fixture
			change(&changed)
			digest, err := token.OAuthAuthorizationPreAuthDigest(key, changed.Transaction.Binding, changed.Scope)
			if err != nil || digest == spec.Cookie || record.CheckOAuthAuthorization(spec.Binding.IssuedAt, changed.Transaction.Binding, changed.Scope, spec.Cookie) == nil {
				t.Fatal("coherent replacement retained original cookie authority", err)
			}
		})
	}
	wrongCookie := spec.Cookie
	wrongCookie.Sum[0]++
	if record.CheckOAuthAuthorization(spec.Binding.IssuedAt, spec.Binding, fixture.Scope, wrongCookie) == nil {
		t.Fatal("different flow cookie accepted")
	}
	for name, change := range map[string]func(*PreAuthBinding){
		"tenant":   func(b *PreAuthBinding) { b.Intent.TenantID += "-other" },
		"issuer":   func(b *PreAuthBinding) { b.Intent.Origin = "https://other.example.test" },
		"redirect": func(b *PreAuthBinding) { b.Intent.CallbackURL += "?other=1" },
		"nonce":    func(b *PreAuthBinding) { b.Intent.Nonce[0]++ },
		"policy":   func(b *PreAuthBinding) { b.Intent.PolicyVersion++ },
		"renewed timeline": func(b *PreAuthBinding) {
			b.IssuedAt = b.IssuedAt.Add(time.Second)
			b.ExpiresAt = b.ExpiresAt.Add(time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			binding := spec.Binding
			change(&binding)
			if record.CheckOAuthAuthorization(spec.Binding.IssuedAt, binding, fixture.Scope, spec.Cookie) == nil {
				t.Fatal("original flow binding was replaced")
			}
		})
	}
}

func TestOAuthAuthorizationPreAuthRejectsIncompleteMixedAndUnsupportedIssuance(t *testing.T) {
	_, key, fixture := oauthAuthorizationFlowFixture(t)
	_, _, ordinary := preAuthFixture(t)
	for name, change := range map[string]func(*OAuthAuthorizationPreAuthTransactionSpec){
		"wrong purpose": func(s *OAuthAuthorizationPreAuthTransactionSpec) {
			s.Transaction.Binding.Intent.Purpose = PreAuthSessionIssuance
		},
		"wrong action": func(s *OAuthAuthorizationPreAuthTransactionSpec) {
			s.Transaction.Binding.Intent.Action = "identity.password.signin"
		},
		"remember": func(s *OAuthAuthorizationPreAuthTransactionSpec) {
			s.Transaction.Binding.Intent.Remember = ordinary.Binding.Intent.Remember
		},
		"identifier": func(s *OAuthAuthorizationPreAuthTransactionSpec) {
			s.Transaction.Binding.Intent.IdentifierBinding[0] = 1
		},
		"wrong issuer":   func(s *OAuthAuthorizationPreAuthTransactionSpec) { s.Scope.Issuer = "https://other.example.test" },
		"wrong redirect": func(s *OAuthAuthorizationPreAuthTransactionSpec) { s.Scope.RedirectURI += "?other=1" },
		"HTTP issuer": func(s *OAuthAuthorizationPreAuthTransactionSpec) {
			s.Scope.Issuer = "http://localhost"
			s.Transaction.Binding.Intent.Origin = s.Scope.Issuer
		},
		"redirect fragment": func(s *OAuthAuthorizationPreAuthTransactionSpec) {
			s.Scope.RedirectURI += "#fragment"
			s.Transaction.Binding.Intent.CallbackURL = s.Scope.RedirectURI
		},
		"empty environment":   func(s *OAuthAuthorizationPreAuthTransactionSpec) { s.Scope.Environment = "" },
		"oversized client":    func(s *OAuthAuthorizationPreAuthTransactionSpec) { s.Scope.ClientID = strings.Repeat("a", 129) },
		"zero client version": func(s *OAuthAuthorizationPreAuthTransactionSpec) { s.Scope.ClientVersion = 0 },
		"missing request":     func(s *OAuthAuthorizationPreAuthTransactionSpec) { s.Scope.RequestDigest = [32]byte{} },
		"shortened lifetime": func(s *OAuthAuthorizationPreAuthTransactionSpec) {
			s.Transaction.Binding.ExpiresAt = s.Transaction.Binding.ExpiresAt.Add(-time.Second)
		},
		"extended lifetime": func(s *OAuthAuthorizationPreAuthTransactionSpec) {
			s.Transaction.Binding.ExpiresAt = s.Transaction.Binding.ExpiresAt.Add(time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			spec := fixture
			change(&spec)
			if _, err := NewOAuthAuthorizationPreAuthTransaction(spec); !errors.Is(err, ErrInvalidPreAuthTransaction) {
				t.Fatal("incomplete or mixed OAuth profile accepted", err)
			}
		})
	}
	issuer, _, executor, clock := preAuthIssuerFixture(t)
	config := issuer.config
	config.Purpose, config.Action = PreAuthOAuthAuthorization, OAuthAuthorizationPreAuthAction
	config.Origin, config.CallbackURL = fixture.Scope.Issuer, fixture.Scope.RedirectURI
	config.LookupKey, config.Clock = key, clock
	if _, err := NewPreAuthIssuer(executor, config); !errors.Is(err, ErrInvalidIssuer) {
		t.Fatal("legacy issuer activated OAuth without compatible scoped persistence", err)
	}
	ordinary.Binding.Intent.Action = OAuthAuthorizationPreAuthAction
	if _, err := NewPreAuthTransaction(ordinary); !errors.Is(err, ErrInvalidPreAuthTransaction) {
		t.Fatal("ordinary login accepted dedicated OAuth authorization action", err)
	}
}

func TestOAuthAuthorizationPreAuthPrivateProjectionsAreRedacted(t *testing.T) {
	_, _, fixture := oauthAuthorizationFlowFixture(t)
	record, err := NewOAuthAuthorizationPreAuthTransaction(fixture)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{fixture.Scope, fixture, record} {
		if _, err := json.Marshal(value); !errors.Is(err, ErrSecretSerialization) {
			t.Fatal("private OAuth flow was automatically serialized", err)
		}
		if out := fmt.Sprintf("%#v", value); strings.Contains(out, fixture.Scope.Issuer) || strings.Contains(out, fixture.Scope.ClientID) {
			t.Fatal("private OAuth flow escaped formatting redaction")
		}
	}
}

func TestOAuthAuthorizationPreAuthPreservesApprovedLoopbackRedirectShape(t *testing.T) {
	token, key, fixture := oauthAuthorizationFlowFixture(t)
	fixture.Scope.RedirectURI = "http://127.0.0.1:43129/callback"
	fixture.Transaction.Binding.Intent.CallbackURL = fixture.Scope.RedirectURI
	digest, err := token.OAuthAuthorizationPreAuthDigest(key, fixture.Transaction.Binding, fixture.Scope)
	if err != nil {
		t.Fatal("OAuth owner's approved loopback redirect shape denied", err)
	}
	fixture.Transaction.Cookie = digest
	if _, err := NewOAuthAuthorizationPreAuthTransaction(fixture); err != nil {
		t.Fatal("loopback transaction denied", err)
	}
}
