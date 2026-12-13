package oauth_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
)

// This controlled TLS fixture exercises the exact selected client profile; it
// is not live Discord or independent provider-interoperability evidence.
func discordRefreshFixture(t *testing.T, handler http.HandlerFunc) (*oauth.OAuth2UserInfoProvider, *oauth.OAuth2RefreshProvider) {
	t.Helper()
	config := discordOAuth2Config()
	config.Clock = oauth2Clock{testNow}
	config.Timeout = time.Second
	config.HTTPClient = providerFixtureTLSClient(t, handler, "discord.com")
	provider, err := oauth.NewOAuth2UserInfoProviderWithPolicy(config, oauth.OAuth2DiscordOAuthAppPolicy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	adapter, err := oauth.NewOAuth2RefreshProvider(provider)
	if err != nil {
		t.Fatal("explicit Discord provider could not select refresh", err)
	}
	return provider, adapter
}

func discordStoredRefresh(t *testing.T, profile oauth.ProviderProfile) oauth.RefreshToken {
	t.Helper()
	input, err := oauth.NewRefreshToken([]byte("discord-original +/=: refresh"), profile, []string{"identify"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(input.Destroy)
	return input
}

func TestDiscordRefreshExactTLSFormAndExplicitSuccessor(t *testing.T) {
	for _, explicitScope := range []bool{false, true} {
		t.Run(fmt.Sprint("explicitScope=", explicitScope), func(t *testing.T) {
			var calls atomic.Int32
			provider, adapter := discordRefreshFixture(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				want := url.Values{
					"grant_type": {"refresh_token"}, "refresh_token": {"discord-original +/=: refresh"},
					"client_id": {"registered-client"}, "client_secret": {"test-only-client-secret"},
				}
				if explicitScope {
					want.Set("scope", "identify")
				}
				if r.TLS == nil || r.Host != "discord.com" || r.Method != http.MethodPost || r.URL.RequestURI() != "/api/oauth2/token" ||
					r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" ||
					r.Header.Get("User-Agent") != "DiscordBot (https://github.com/faustbrian/go-identity, 1)" ||
					r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Header.Get("Accept") != "application/json" ||
					r.ParseForm() != nil || !reflect.DeepEqual(r.PostForm, want) {
					t.Error("Discord refresh changed the exact TLS endpoint, credential channel, token bytes or scope selection")
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"access_token":"discord-new-access","token_type":"Bearer","expires_in":60,"scope":"identify","refresh_token":"discord-new-refresh"}`)
			})
			input := discordStoredRefresh(t, provider.Profile())
			refresh := adapter.Refresh
			if explicitScope {
				refresh = adapter.RefreshWithExplicitScope
			}
			result, err := refresh(t.Context(), input)
			if err != nil {
				t.Fatal(err)
			}
			defer result.Tokens.Destroy()
			if calls.Load() != 1 || result.Rotation != oauth.RotatedRefreshToken || !result.Tokens.ScopeReported() ||
				!reflect.DeepEqual(result.Tokens.RequestedScopes(), []string{"identify"}) || !reflect.DeepEqual(result.Tokens.GrantedScopes(), []string{"identify"}) ||
				!result.Tokens.ReceivedAt().Equal(testNow) || !result.Tokens.ExpiresAt().Equal(testNow.Add(time.Minute)) {
				t.Fatal("Discord refresh lost explicit rotation, scope or expiry, or performed additional I/O")
			}
			if err := result.Tokens.Use(t.Context(), func(_ context.Context, value oauth.TokenBytes) error {
				if string(value.AccessToken) != "discord-new-access" || string(value.RefreshToken) != "discord-new-refresh" || len(value.IDToken) != 0 {
					t.Error("Discord refresh returned wrong custody or invented identity evidence")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDiscordRefreshIncompleteSuccessIsUnknownWithoutRetention(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"missing successor", func(response map[string]any) { delete(response, "refresh_token") }},
		{"empty successor", func(response map[string]any) { response["refresh_token"] = "" }},
		{"malformed successor", func(response map[string]any) { response["refresh_token"] = 42 }},
		{"unchanged successor", func(response map[string]any) { response["refresh_token"] = "discord-original +/=: refresh" }},
		{"missing scope", func(response map[string]any) { delete(response, "scope") }},
		{"expanded scope", func(response map[string]any) { response["scope"] = "identify email" }},
		{"wrong scope", func(response map[string]any) { response["scope"] = "email" }},
		{"malformed scope", func(response map[string]any) { response["scope"] = []string{"identify"} }},
		{"missing expiry", func(response map[string]any) { delete(response, "expires_in") }},
		{"zero expiry", func(response map[string]any) { response["expires_in"] = 0 }},
		{"negative expiry", func(response map[string]any) { response["expires_in"] = -1 }},
		{"unbounded expiry", func(response map[string]any) { response["expires_in"] = 365*24*60*60 + 1 }},
		{"string expiry", func(response map[string]any) { response["expires_in"] = "60" }},
		{"non-bearer token", func(response map[string]any) { response["token_type"] = "Basic" }},
		{"ID token", func(response map[string]any) { response["id_token"] = "not-selected" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			provider, adapter := discordRefreshFixture(t, func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				response := map[string]any{"access_token": "discord-new-access", "token_type": "Bearer", "expires_in": 60, "scope": "identify", "refresh_token": "discord-new-refresh"}
				test.change(response)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(response)
			})
			result, err := adapter.Refresh(t.Context(), discordStoredRefresh(t, provider.Profile()))
			defer result.Tokens.Destroy()
			refreshKind(t, err, oauth.Unknown)
			if calls.Load() != 1 || result.Rotation != "" || result.Tokens.Use(t.Context(), func(context.Context, oauth.TokenBytes) error {
				t.Error("incomplete Discord response exposed token custody")
				return nil
			}) == nil {
				t.Fatal("incomplete Discord refresh retried or authorized token retention")
			}
		})
	}
}

func TestDiscordRefreshRetainsDefinitiveRefusalAndUnknownOutcomes(t *testing.T) {
	for _, test := range []struct {
		name, body string
		status     int
		kind       oauth.ErrorKind
	}{
		{"invalid grant", `{"error":"invalid_grant"}`, 400, oauth.RefreshGrantRejected},
		{"invalid client", `{"error":"invalid_client"}`, 401, oauth.Refused},
		{"wrong refusal status", `{"error":"invalid_grant"}`, 401, oauth.Unknown},
		{"malformed response", `{"access_token":`, 200, oauth.Unknown},
		{"redirect", `{}`, 302, oauth.Unknown},
		{"unavailable", `{}`, 503, oauth.Unknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			provider, adapter := discordRefreshFixture(t, func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Location", "https://discord.com/api/v10/users/@me")
				w.WriteHeader(test.status)
				fmt.Fprint(w, test.body)
			})
			result, err := adapter.Refresh(t.Context(), discordStoredRefresh(t, provider.Profile()))
			defer result.Tokens.Destroy()
			refreshKind(t, err, test.kind)
			if calls.Load() != 1 || result.Rotation != "" {
				t.Fatal("Discord refusal retried, requested UserInfo or returned success evidence")
			}
		})
	}
}

func TestDiscordRefreshExactCustodyAndBorrowedLifetimeDenyBeforeIO(t *testing.T) {
	var calls atomic.Int32
	provider, adapter := discordRefreshFixture(t, func(http.ResponseWriter, *http.Request) { calls.Add(1) })
	profile := provider.Profile()
	profile.ClientID = "different-client"
	_, err := adapter.Refresh(t.Context(), discordStoredRefresh(t, profile))
	refreshKind(t, err, oauth.InvalidInput)
	_, err = adapter.Refresh(nil, discordStoredRefresh(t, provider.Profile()))
	refreshKind(t, err, oauth.InvalidInput)
	input := discordStoredRefresh(t, provider.Profile())
	provider.Close()
	_, err = adapter.Refresh(t.Context(), input)
	refreshKind(t, err, oauth.InvalidInput)
	if selected, err := oauth.NewOAuth2RefreshProvider(provider); err == nil || selected != nil {
		t.Fatal("closed Discord provider gained refresh capability")
	}
	if calls.Load() != 0 {
		t.Fatal("invalid custody or closed Discord provider exposed credentials")
	}
}
