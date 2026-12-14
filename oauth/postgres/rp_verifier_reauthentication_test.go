package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"testing"
	"time"

	oauth "github.com/faustbrian/go-identity/oauth"
	secretenvelope "github.com/faustbrian/go-secret-envelope/v2"
)

const verifierReauthenticationOperation = "identity.oauth.reauthentication-start"

func verifierReauthenticationProfile() oauth.ProviderProfile {
	p := verifierProfile()
	p.AuthorizationEndpoint, p.TokenEndpoint = "https://issuer.example/authorize", "https://issuer.example/token"
	p.ClientAuthentication = oauth.PublicClient
	p.Scopes, p.Algorithms = []string{"openid", "profile"}, []string{"ES256", "RS256"}
	p.Timeout, p.ClockSkew = 5*time.Second, time.Minute
	p.MaxResponseBytes, p.MaxTokenBytes, p.MaxCodeBytes = 65536, 16384, 4096
	return p
}

func TestRPVerifierReauthenticationExactRecoverableCustody(t *testing.T) {
	profile := verifierReauthenticationProfile()
	if profile.ValidateQueryCallback() != nil {
		t.Fatal("the fixture must supply the complete generic OIDC query profile")
	}
	base := verifierBinding(t)
	binding, err := newRPVerifierBinding(base.tenant, profile, base.transactionID, base.stateDigest, verifierReauthenticationOperation)
	if err != nil {
		t.Fatal("the complete generic OIDC reauthentication profile must bind", err)
	}
	owner, err := newRPVerifierCustody(verifierKeys())
	if err != nil {
		t.Fatal(err)
	}
	verifier := bytes.Repeat([]byte{'r'}, 64)
	want := sha256.Sum256(verifier)
	expires := verifierIssued.Add(5 * time.Minute)
	sealed, err := owner.seal(context.Background(), binding, verifier, verifierIssued, expires)
	if err != nil {
		t.Fatal("seal through the original native verifier owner", err)
	}
	if bytes.Contains(sealed.ciphertext, verifier) {
		t.Fatal("the persisted verifier must not expose its original bytes")
	}
	clear(verifier)
	recovered, err := owner.open(context.Background(), binding, sealed, verifierIssued, expires, verifierIssued.Add(time.Minute))
	if err != nil {
		t.Fatal("restore the exact original native reauthentication verifier", err)
	}
	defer recovered.Destroy()
	if recovered.Challenge() != base64.RawURLEncoding.EncodeToString(want[:]) {
		t.Fatal("reauthentication changed the original verifier bytes")
	}
}

func TestRPVerifierReauthenticationOperationIsolation(t *testing.T) {
	owner, err := newRPVerifierCustody(verifierKeys())
	if err != nil {
		t.Fatal(err)
	}
	base := verifierBinding(t)
	operations := []string{"identity.account.link-start", "identity.oauth.signin-start", verifierReauthenticationOperation}
	bindings := make([]rpVerifierBinding, len(operations))
	sealed := make([]rpSealedVerifier, len(operations))
	expires := verifierIssued.Add(time.Minute)
	for i, operation := range operations {
		bindings[i], err = newRPVerifierBinding(base.tenant, verifierReauthenticationProfile(), base.transactionID, base.stateDigest, operation)
		if err != nil {
			t.Fatal("the selected operation must have its own native verifier binding", err)
		}
		sealed[i], err = owner.seal(context.Background(), bindings[i], bytes.Repeat([]byte{'v'}, 64), verifierIssued, expires)
		if err != nil {
			t.Fatal(err)
		}
	}
	for original := range operations {
		for replacement := range operations {
			if original == replacement {
				continue
			}
			out, err := owner.open(context.Background(), bindings[replacement], sealed[original], verifierIssued, expires, verifierIssued)
			out.Destroy()
			if err == nil {
				t.Fatal("a different operation borrowed the original verifier envelope")
			}
		}
	}
}

func TestRPVerifierReauthenticationRejectsNonOIDCAndIncompleteProfile(t *testing.T) {
	base := verifierBinding(t)
	for _, test := range []struct {
		name   string
		change func(*oauth.ProviderProfile)
	}{
		{"legacy-partial-profile", func(p *oauth.ProviderProfile) { *p = verifierProfile() }},
		{"oauth2-userinfo", func(p *oauth.ProviderProfile) { *p = nativeOAuth2Profile() }},
		{"google-accounts-policy", func(p *oauth.ProviderProfile) { *p = nativeGoogleProfile(); p.GoogleAccounts = true }},
		{"google-alias", func(p *oauth.ProviderProfile) { p.GoogleAccounts = true; p.Issuer = "accounts.google.com" }},
		{"authorization-endpoint", func(p *oauth.ProviderProfile) { p.AuthorizationEndpoint = "" }},
		{"token-endpoint", func(p *oauth.ProviderProfile) { p.TokenEndpoint = "" }},
		{"client-authentication", func(p *oauth.ProviderProfile) { p.ClientAuthentication = "" }},
		{"openid-scope", func(p *oauth.ProviderProfile) { p.Scopes = []string{"profile"} }},
		{"algorithms", func(p *oauth.ProviderProfile) { p.Algorithms = nil }},
		{"duplicate-algorithm", func(p *oauth.ProviderProfile) { p.Algorithms = []string{"ES256", "ES256"} }},
		{"nonce-required", func(p *oauth.ProviderProfile) { p.NonceRequired = false }},
		{"nonce-size", func(p *oauth.ProviderProfile) { p.NonceBytes = 16 }},
		{"state-size", func(p *oauth.ProviderProfile) { p.StateBytes = 16 }},
		{"pkce", func(p *oauth.ProviderProfile) { p.PKCEMethod = "plain" }},
		{"response-mode", func(p *oauth.ProviderProfile) { p.ResponseMode = "form_post" }},
		{"timeout", func(p *oauth.ProviderProfile) { p.Timeout = 0 }},
		{"clock-skew", func(p *oauth.ProviderProfile) { p.ClockSkew = 0 }},
		{"response-bound", func(p *oauth.ProviderProfile) { p.MaxResponseBytes = 0 }},
		{"token-bound", func(p *oauth.ProviderProfile) { p.MaxTokenBytes = 0 }},
		{"code-bound", func(p *oauth.ProviderProfile) { p.MaxCodeBytes = 0 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			profile := verifierReauthenticationProfile()
			test.change(&profile)
			if _, err := newRPVerifierBinding(base.tenant, profile, base.transactionID, base.stateDigest, verifierReauthenticationOperation); err == nil {
				t.Fatal("an incomplete or non-selected reauthentication profile was admitted")
			}
			binding := base
			binding.provider, binding.operation = profile, verifierReauthenticationOperation
			if _, err := binding.aad(); err == nil {
				t.Fatal("retained binding bypassed complete OIDC reauthentication validation")
			}
		})
	}
	for _, operation := range []string{"identity.oauth.reauthenticate", "identity.oauth.reauthentication-start ", "identity.oauth.reauthentication-finish"} {
		if _, err := newRPVerifierBinding(base.tenant, verifierReauthenticationProfile(), base.transactionID, base.stateDigest, operation); err == nil {
			t.Fatal("a different operation acquired reauthentication verifier custody")
		}
	}
}

func TestRPVerifierReauthenticationPreservesLegacyAADBytes(t *testing.T) {
	base := verifierBinding(t)
	google := nativeGoogleProfile()
	google.GoogleAccounts = true
	for _, profile := range []oauth.ProviderProfile{verifierProfile(), nativeOAuth2Profile(), google} {
		for _, operation := range []string{"identity.account.link-start", "identity.oauth.signin-start"} {
			binding, err := newRPVerifierBinding(base.tenant, profile, base.transactionID, base.stateDigest, operation)
			if err != nil {
				t.Fatal("the released legacy profile was rejected", err)
			}
			actual, err := binding.aad()
			if err != nil {
				t.Fatal(err)
			}
			expected, err := secretenvelope.NewContext(map[string]string{
				"tenant": base.tenant, "provider": profile.ID, "issuer": profile.Issuer, "client_id": profile.ClientID,
				"transaction_id": base.transactionID, "state_digest": hex.EncodeToString(base.stateDigest[:]),
				"redirect_uri": profile.RedirectURI, "response_mode": profile.ResponseMode, "operation": operation,
				"configuration_version": strconv.FormatUint(profile.Version, 10),
			})
			if err != nil || !bytes.Equal(actual.AdditionalData(), expected.AdditionalData()) {
				t.Fatal("the released legacy AAD bytes changed", err)
			}
		}
	}
}
