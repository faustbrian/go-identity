package oauth_test

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
)

func TestDiscordExchangeRetainsExactSnowflakeAndSeparateEvidenceExpiry(t *testing.T) {
	const validSubject = "18446744073709551615"
	const verifierText = "test-verifier-only-do-not-use-outside-this-controlled-fixture"
	const token = `{"access_token":"test-only-access","refresh_token":"test-only-refresh","token_type":"Bearer","expires_in":604800,"scope":"identify"}`
	for _, test := range []struct{ name, response, want string }{
		{"canonical uint64 string", `{"id":"18446744073709551615","username":"display-only"}`, validSubject},
		{"JSON number", `{"id":18446744073709551615}`, ""},
		{"string outside uint64", `{"id":"18446744073709551616"}`, ""},
		{"noncanonical decimal", `{"id":"0042"}`, ""},
		{"null ID", `{"id":null}`, ""},
		{"missing ID", `{"username":"display-only"}`, ""},
		{"duplicate ID", `{"id":"42","id":"43"}`, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := discordOAuth2Config()
			now := time.Date(2026, 12, 13, 13, 0, 0, 0, time.UTC)
			config.Clock = oauth2Clock{now}
			config.HTTPClient = providerFixtureTLSClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if !strings.HasPrefix(r.UserAgent(), "DiscordBot (") || r.URL.RawQuery != "" {
					t.Error("Discord request lost the required client identity or included query credentials")
				}
				switch r.URL.Path {
				case "/api/oauth2/token":
					if r.Method != http.MethodPost || r.ParseForm() != nil || r.PostForm.Get("client_id") != "registered-client" || r.PostForm.Get("client_secret") != "test-only-client-secret" ||
						r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("code") != "test-only-code" || r.PostForm.Get("code_verifier") != verifierText || r.PostForm.Get("redirect_uri") != config.RedirectURI {
						t.Error("Discord token request did not retain the chosen client and callback")
					}
					_, _ = io.WriteString(w, token)
				case "/api/v10/users/@me":
					if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer test-only-access" {
						t.Error("Discord current-user fetch did not use the issued bearer")
					}
					_, _ = io.WriteString(w, test.response)
				default:
					t.Error("unexpected Discord endpoint")
					w.WriteHeader(http.StatusBadRequest)
				}
			}), "discord.com")
			provider, err := oauth.NewOAuth2UserInfoProviderWithPolicy(config, oauth.OAuth2DiscordOAuthAppPolicy)
			if err != nil {
				t.Fatal(err)
			}
			defer provider.Close()
			state := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			query := "code=test-only-code&state=" + state + "&iss=" + url.QueryEscape(config.Issuer)
			callback, err := oauth.ParseOAuth2QueryCallbackWithPolicy(t.Context(), query, config.RedirectURI, provider.OAuth2Profile(), oauth.OAuth2DiscordOAuthAppPolicy)
			if err != nil {
				t.Fatal(err)
			}
			defer callback.Destroy()
			verifier, err := oauth.NewPKCEVerifier([]byte(verifierText))
			if err != nil {
				t.Fatal(err)
			}
			defer verifier.Destroy()
			input, _ := callback.Input()
			result, err := provider.Exchange(t.Context(), input, verifier, "")
			defer result.Tokens.Destroy()
			if test.want == "" {
				if err == nil || result.Identity.Subject() != "" || !result.Tokens.ReceivedAt().IsZero() {
					t.Fatal("an invalid Discord ID produced account or token custody")
				}
				return
			}
			if err != nil || result.Identity.Subject() != test.want || !result.Tokens.ExpiresAt().Equal(now.Add(7*24*time.Hour)) ||
				!result.Identity.EvidenceExpiresAt().Equal(now.Add(20*time.Second)) || !result.Identity.IDTokenExpiresAt().IsZero() {
				t.Fatal("Discord exchange changed the subject or confused token and identity lifetimes", err)
			}
		})
	}
}
