//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	"golang.org/x/oauth2"
)

func proveReferenceOAuthSessionAccessHTTPS(t *testing.T, ctx context.Context, features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string, user identity.UserID, f liveStores, toolkit bool) {
	t.Helper()
	const clientID = "reference-private-session"
	const resource = "https://resource.example"
	const redirect = "https://rp.example/callback"
	const scope = "identity:read"
	const preparationPath = "/v1/oauth-server/session-token-prepare"
	const exchangePath = "/v1/oauth-server/session-token"
	if len(cookies) != 1 || cookies[0] == nil || cookies[0].Value == "" || user == "" {
		t.Fatal("private session access requires the original real password session")
	}
	csrf, err := session.ParseCSRFToken(wireCSRF)
	if err != nil {
		t.Fatal("private session access requires the original signin synchronizer")
	}
	browser := auth.NewBearerCredential(cookies[0].Value)
	owner, err := features.OAuthSessionAccess()
	if err != nil {
		t.Fatal("selected Reference private session owner is unavailable")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("private session signing entropy unavailable")
	}
	if err := owner.InstallSigningKey(ctx, "reference-private-session", key); err != nil {
		t.Fatal("install native private session signing key")
	}
	if keys, err := owner.PublishSigningKeys(ctx); err != nil || len(keys) != 1 || keys[0].Kid != "reference-private-session" {
		t.Fatal("publish the installed native private session signing key")
	}
	if err := owner.ActivateSigningKey(ctx, "reference-private-session"); err != nil {
		t.Fatal("activate native private session signing key")
	}

	verifier := oauth2.GenerateVerifier()
	begin, err := owner.Authorize(ctx, oauth.AuthorizeRequest{
		TenantID: otpTenant, Session: browser, Network: "127.0.0.1",
		Request: oauth.AuthorizationRequest{ClientID: clientID, RedirectURI: redirect,
			Resource: resource, Scopes: []string{scope}, CodeChallenge: oauth2.S256ChallengeFromVerifier(verifier)},
	})
	if err != nil || begin.Outcome != oauth.ConsentRequired {
		t.Fatal("current password session did not enter ordinary native explicit consent")
	}
	continuation, err := begin.Continuation.Reveal()
	if err != nil {
		t.Fatal("original native consent continuation was not deliverable")
	}
	approved, err := owner.Continue(ctx, oauth.ContinueRequest{
		TenantID: otpTenant, Session: browser, CSRF: csrf, ClientID: clientID,
		Continuation: continuation, Origin: origin, Network: "127.0.0.1", Approve: true, Scopes: []string{scope},
	})
	if err != nil || approved.Outcome != oauth.AuthorizationRedirect {
		t.Fatal("ordinary native consent did not commit the authorization")
	}
	location, err := approved.Location()
	if err != nil {
		t.Fatal("committed native authorization did not deliver the original redirect")
	}
	callback, err := url.Parse(location)
	if err != nil || callback.Scheme+"://"+callback.Host+callback.Path != redirect ||
		callback.Query().Get("code") == "" || callback.Query().Get("iss") != origin {
		t.Fatal("ordinary native consent changed its registered callback")
	}

	listCommand, err := oauth.NewConsentCommand(oauth.ConsentCommandSpec{
		Operation: oauth.ConsentEnumerate, TenantID: otpTenant, Session: browser, Limit: 1,
	})
	if err != nil {
		t.Fatal("construct own-consent list")
	}
	listed, err := owner.ConsentList(ctx, oauth.ConsentListRequest{Consent: listCommand})
	if err != nil || len(listed.Page.Items()) != 1 || listed.NextCursor.String() != "" {
		t.Fatal("ordinary native consent was not available to its original browser")
	}
	consent := listed.Page.Items()[0]
	if consent.ClientID() != clientID || !slices.Equal(consent.Scopes(), []string{scope}) {
		t.Fatal("native approval did not retain the selected client and sole resource scope")
	}
	if toolkit {
		withdraw := func(ctx context.Context) error {
			command, err := oauth.NewConsentCommand(oauth.ConsentCommandSpec{
				Operation: oauth.ConsentRemove, TenantID: otpTenant, Session: browser,
				ID: consent.ID(), Version: consent.Version(), Origin: origin, CSRF: csrf, Network: "127.0.0.1",
			})
			if err != nil {
				return err
			}
			removed, err := owner.ConsentDelete(ctx, oauth.ConsentDeleteRequest{Consent: command})
			if err != nil {
				return err
			}
			if !removed.Deleted || removed.Completion.Outcome != identity.CommitOutcomeCommitted {
				return errors.New("native consent withdrawal did not commit")
			}
			return nil
		}
		proveReferenceOAuthSessionAccessToolkit(t, ctx, f, features, owner, client, origin, cookies[0], wireCSRF, user, withdraw)
		return
	}

	post := func(path, requestKey string, body []byte) (referenceSessionAccessHTTPResponse, map[string]json.RawMessage) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal("construct private session HTTPS request")
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-CSRF-Token", wireCSRF)
		request.Header.Set("Idempotency-Key", requestKey)
		request.AddCookie(cookies[0])
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("private session HTTPS request failed")
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 32769))
		closeErr := response.Body.Close()
		defer clear(wire)
		if readErr != nil || closeErr != nil || len(wire) > 32768 || response.TLS == nil || response.StatusCode != http.StatusOK {
			t.Fatal("private session HTTPS response failed", path, response.StatusCode)
		}
		if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" ||
			len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" ||
			bytes.Contains(wire, []byte(cookies[0].Value)) || bytes.Contains(wire, []byte(wireCSRF)) {
			t.Fatal("private HTTPS result changed or disclosed original browser custody")
		}
		var result referenceSessionAccessHTTPResponse
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &result) != nil || json.Unmarshal(wire, &fields) != nil || result.Completion.Outcome != "committed" || result.Completion.CommandID == "" {
			t.Fatal("private session HTTPS did not acknowledge a native committed result")
		}
		return result, fields
	}
	assertReplay := func(path, requestKey string, body []byte, original identity.CommandID) {
		t.Helper()
		replay, fields := post(path, requestKey, body)
		if len(fields) != 1 || fields["completion"] == nil || !replay.Completion.Replayed || replay.Completion.CommandID != original ||
			replay.Proof != "" || replay.ProofCommandID != "" || replay.GrantID != "" || replay.AccessToken != "" ||
			replay.TokenType != "" || !replay.ExpiresAt.IsZero() || len(replay.Scopes) != 0 {
			t.Fatal("exact original request replay did not return completion alone", path)
		}
	}

	started := time.Now()
	preparationKey := "reference-private-session-preparation-original"
	prepared, fields := post(preparationPath, preparationKey, []byte("{}"))
	if len(fields) != 5 || prepared.Completion.Replayed || prepared.Proof == "" ||
		prepared.ProofCommandID != prepared.Completion.CommandID || prepared.GrantID == "" ||
		!prepared.ExpiresAt.After(started) || prepared.ExpiresAt.After(time.Now().Add(time.Minute)) {
		t.Fatal("first acknowledged preparation did not deliver the original one-use proof and expiry")
	}
	assertReplay(preparationPath, preparationKey, []byte("{}"), prepared.Completion.CommandID)
	exchangeBody, err := json.Marshal(map[string]string{
		"proof": prepared.Proof, "proof_command_id": string(prepared.ProofCommandID), "grant_id": prepared.GrantID,
	})
	if err != nil {
		t.Fatal("encode original HTTPS proof for its native exchange")
	}
	defer clear(exchangeBody)
	exchangeKey := "reference-private-session-exchange-original"
	exchanged, fields := post(exchangePath, exchangeKey, exchangeBody)
	if len(fields) != 5 || exchanged.Completion.Replayed || exchanged.Completion.CommandID == prepared.Completion.CommandID ||
		exchanged.AccessToken == "" || exchanged.TokenType != "Bearer" || !exchanged.ExpiresAt.After(time.Now()) ||
		!slices.Equal(exchanged.Scopes, []string{scope}) {
		t.Fatal("first acknowledged exchange did not deliver the native access token and sole scope")
	}
	assertReplay(exchangePath, exchangeKey, exchangeBody, exchanged.Completion.CommandID)

	resourceHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, err := owner.Verify(r.Context(), oauth.ResourceVerifyRequest{
			AccessToken: strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), Scope: scope,
		})
		if errors.Is(err, oauth.ErrInvalidResourceToken) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if principal.TenantID() != otpTenant || principal.Subject() != user || principal.Resource() != resource || principal.RequireScope(scope) != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	resourceServer := httptest.NewUnstartedServer(resourceHandler)
	resourceServer.Config.ReadHeaderTimeout = time.Second
	resourceServer.Config.ReadTimeout = 5 * time.Second
	resourceServer.Config.WriteTimeout = 6 * time.Second
	resourceServer.Config.IdleTimeout = time.Second
	resourceServer.StartTLS()
	t.Cleanup(resourceServer.Close)
	resourceClient := resourceServer.Client()
	resourceClient.Timeout = 6 * time.Second
	readResource := func(want int) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, resourceServer.URL+"/identity", nil)
		if err != nil {
			t.Fatal("construct consumer resource HTTPS read")
		}
		request.Header.Set("Authorization", "Bearer "+exchanged.AccessToken)
		response, err := resourceClient.Do(request)
		if err != nil {
			t.Fatal("consumer resource HTTPS read failed")
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 1))
		closeErr := response.Body.Close()
		defer clear(body)
		if response.TLS == nil || response.StatusCode != want || readErr != nil || closeErr != nil || len(body) != 0 {
			t.Fatal("consumer resource did not enforce current native private-token authority", response.StatusCode, "expected", want)
		}
	}
	readResource(http.StatusNoContent)
	withdrawal, err := oauth.NewConsentCommand(oauth.ConsentCommandSpec{
		Operation: oauth.ConsentRemove, TenantID: otpTenant, Session: browser,
		ID: consent.ID(), Version: consent.Version(), Origin: origin, CSRF: csrf, Network: "127.0.0.1",
	})
	if err != nil {
		t.Fatal("construct ordinary native consent withdrawal")
	}
	removed, err := owner.ConsentDelete(ctx, oauth.ConsentDeleteRequest{Consent: withdrawal})
	if err != nil || !removed.Deleted || removed.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("ordinary native consent withdrawal did not commit")
	}
	if !exchanged.ExpiresAt.After(time.Now()) {
		t.Fatal("private access token expired before withdrawal denial could be demonstrated")
	}
	readResource(http.StatusUnauthorized)
	if !exchanged.ExpiresAt.After(time.Now()) {
		t.Fatal("resource denial was not observed within the original access-token lifetime")
	}

	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "/oauth2/token"},
		{http.MethodGet, "/.well-known/oauth-authorization-server"},
		{http.MethodGet, "/.well-known/openid-configuration"},
	} {
		request, err := http.NewRequestWithContext(ctx, route.method, origin+route.path, nil)
		if err != nil {
			t.Fatal("construct unselected sibling route check")
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("unselected sibling route HTTPS request failed")
		}
		closeErr := response.Body.Close()
		if closeErr != nil || response.TLS == nil || response.StatusCode != http.StatusNotFound {
			t.Fatal("private session selection exposed an unselected standard OAuth route", route.path, response.StatusCode)
		}
	}
}

type referenceSessionAccessHTTPResponse struct {
	Completion struct {
		Outcome   string             `json:"outcome"`
		CommandID identity.CommandID `json:"command_id"`
		Replayed  bool               `json:"replayed"`
	} `json:"completion"`
	Proof          string             `json:"proof"`
	ProofCommandID identity.CommandID `json:"proof_command_id"`
	GrantID        string             `json:"grant_id"`
	AccessToken    string             `json:"access_token"`
	TokenType      string             `json:"token_type"`
	ExpiresAt      time.Time          `json:"expires_at"`
	Scopes         []string           `json:"scopes"`
}
