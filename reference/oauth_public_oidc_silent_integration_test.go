//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"testing"
	"time"

	rp "github.com/coreos/go-oidc/v3/oidc"
	"github.com/faustbrian/go-identity/reference"
	database "github.com/faustbrian/go-postgres"
	"golang.org/x/oauth2"
)

func TestReferencePostgresManagedPublicOIDCSilentHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthPublicOIDCSilent: true})
}

func proveReferencePublicOIDCSilentHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, pool *database.Pool, client *http.Client, origin string, cookies []*http.Cookie, wireCSRF string) {
	t.Helper()
	issuer, err := url.Parse(origin)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.Path != "" || issuer.RawQuery != "" || issuer.Fragment != "" {
		t.Fatal("silent public OIDC requires the actual fixed HTTPS issuer")
	}
	if pool == nil || client == nil || c.OAuthPublicOIDC == nil {
		t.Fatal("silent public OIDC requires its owned PostgreSQL and public issuer fixture")
	}
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request := func(method, path string) *http.Request {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, origin+path, nil)
		if err != nil {
			t.Fatal("construct local silent public OIDC HTTPS request")
		}
		return req
	}
	call := func(req *http.Request, want int) ([]byte, http.Header) {
		t.Helper()
		response, err := browser.Do(req)
		if err != nil {
			t.Fatal("local silent public OIDC HTTPS request failed")
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if response.TLS == nil || readErr != nil || closeErr != nil || len(wire) > 16384 || response.StatusCode != want {
			t.Fatalf("%s %s: got status %d; want %d with a bounded complete HTTPS response", req.Method, req.URL.Path, response.StatusCode, want)
		}
		if response.Header.Get("Cache-Control") != "no-store" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("Authorization") != "" {
			t.Fatal("silent public OIDC changed its private response or minted browser credentials")
		}
		return wire, response.Header
	}
	authorize := func(clientID, label string, sessionCookies []*http.Cookie, wantError string) (string, string, string) {
		t.Helper()
		verifier := oauth2.GenerateVerifier()
		state, nonce := "reference-silent-state-"+label, "reference-silent-nonce-"+label
		query := url.Values{
			"response_type": {"code"}, "scope": {"openid"}, "client_id": {clientID}, "redirect_uri": {referenceOIDCRedirect},
			"resource": {c.OAuthPublicOIDC.Protocol.Resource}, "state": {state}, "nonce": {nonce},
			"code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}, "code_challenge_method": {"S256"}, "prompt": {"none"},
		}
		req := request(http.MethodGet, "/oauth2/authorize?"+query.Encode())
		for _, cookie := range sessionCookies {
			req.AddCookie(cookie)
		}
		wire, headers := call(req, http.StatusSeeOther)
		location, err := url.Parse(headers.Get("Location"))
		callback, callbackErr := url.Parse(referenceOIDCRedirect)
		if err != nil || callbackErr != nil || len(wire) != 0 || location.Scheme != callback.Scheme || location.Host != callback.Host || location.Path != callback.Path || location.User != nil || location.Fragment != "" {
			t.Fatal("silent public OIDC did not return the exact bodyless registered HTTPS callback")
		}
		expected := url.Values{"state": {state}, "iss": {origin}}
		code := location.Query().Get("code")
		if wantError != "" {
			expected.Set("error", wantError)
		} else {
			if code == "" {
				t.Fatal("current explicit approval did not issue a silent authorization code")
			}
			expected.Set("code", code)
		}
		if !reflect.DeepEqual(location.Query(), expected) || headers.Get("Location") != referenceOIDCRedirect+"?"+expected.Encode() {
			t.Fatal("silent public OIDC changed the exact issuer, state or native protocol result")
		}
		return code, verifier, nonce
	}

	var original referenceConsentDeleteGrant
	originalSubject := proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, cookies, wireCSRF, referenceConfidentialOIDCTrial{
		Redirect: referenceOIDCRedirect, Public: true, InitializeSigning: true,
		BeforeAuthorization: func(clientID string) {
			authorize(clientID, "without-session", nil, "login_required")
			authorize(clientID, "without-approval", cookies, "consent_required")
		},
		KeepLiveGrant: func(grant referenceConsentDeleteGrant) { original = grant },
	})
	if originalSubject == "" || original.ClientID == "" || original.ClientSecret != "" || original.AccessToken == "" || original.RefreshToken == "" || !time.Now().Before(original.ValidUntil) {
		t.Fatal("silent public OIDC requires the original explicitly approved live secretless public grant")
	}
	type approvalSnapshot struct {
		Version, Generation  string
		GrantedAt, ExpiresAt time.Time
	}
	readApproval := func() approvalSnapshot {
		t.Helper()
		var snapshot approvalSnapshot
		var count int64
		// This fresh fixture owns one explicitly approved client; inspect only
		// that known client's approval, never substitute another account's row.
		err := pool.Raw().QueryRow(ctx, `SELECT version::text,generation::text,granted_at,expires_at,count(*) OVER () FROM oauth_store.consents WHERE tenant_id=$1 AND client_id=$2`, otpTenant, original.ClientID).
			Scan(&snapshot.Version, &snapshot.Generation, &snapshot.GrantedAt, &snapshot.ExpiresAt, &count)
		if err != nil || count != 1 || snapshot.Version == "" || snapshot.Generation == "" || snapshot.GrantedAt.IsZero() || !snapshot.ExpiresAt.Equal(snapshot.GrantedAt.Add(time.Minute)) {
			t.Fatal("explicit public approval did not retain its single bounded original PostgreSQL row", err)
		}
		return snapshot
	}
	originalApproval := readApproval()
	code, verifier, nonce := authorize(original.ClientID, "approved", cookies, "")

	rpCtx := rp.ClientContext(ctx, &browser)
	provider, err := rp.NewProvider(rpCtx, origin)
	if err != nil || provider.Endpoint().AuthURL != origin+"/oauth2/authorize" || provider.Endpoint().TokenURL != origin+"/oauth2/token" {
		t.Fatal("independent silent public RP could not discover the actual HTTPS issuer")
	}
	standard := oauth2.Config{ClientID: original.ClientID, RedirectURL: referenceOIDCRedirect, Endpoint: provider.Endpoint()}
	standard.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	tokens, err := standard.Exchange(rpCtx, code, oauth2.VerifierOption(verifier))
	if err != nil || tokens.AccessToken == "" || tokens.RefreshToken == "" || tokens.TokenType != "Bearer" {
		t.Fatal("independent silent public RP did not complete the secretless S256 token exchange")
	}
	idWire, ok := tokens.Extra("id_token").(string)
	if !ok || idWire == "" {
		t.Fatal("silent public S256 exchange omitted its signed ID token")
	}
	verified, err := provider.Verifier(&rp.Config{ClientID: original.ClientID}).Verify(rpCtx, idWire)
	if err != nil || verified.Nonce != nonce || verified.Subject != originalSubject {
		t.Fatal("independent silent public RP did not verify signature, issuer, audience, nonce and original subject")
	}
	for _, access := range []string{tokens.AccessToken, original.AccessToken} {
		req := request(http.MethodGet, "/oauth2/userinfo")
		req.Header.Set("Authorization", "Bearer "+access)
		wire, headers := call(req, http.StatusOK)
		var claims map[string]any
		if headers.Get("Content-Type") != "application/json" || json.Unmarshal(wire, &claims) != nil || len(claims) != 1 || claims["sub"] != originalSubject {
			t.Fatal("silent public or retained original bearer-only UserInfo changed the original openid-only subject")
		}
	}
	currentApproval := readApproval()
	if currentApproval.Version != originalApproval.Version || currentApproval.Generation != originalApproval.Generation || !currentApproval.GrantedAt.Equal(originalApproval.GrantedAt) || !currentApproval.ExpiresAt.Equal(originalApproval.ExpiresAt) {
		t.Fatal("silent public sign-in renewed or mutated the stored original approval")
	}
	if !time.Now().Before(original.ValidUntil) {
		t.Fatal("original public grant expired before its retained live authority was established")
	}
}
