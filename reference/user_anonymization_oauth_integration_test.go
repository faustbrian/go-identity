//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// The anonymization target links a real social account through the public
// link journey, a real cascade is admitted through the Reference owner, and
// the identity/oauth worker erases the stored provider custody, applies its
// acknowledgement to the owner and leaves the account pending.
func TestReferencePostgresUserAnonymizationOAuth(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePendingStatus: true, anonymizeOAuth: true,
	}, true)
}

const referenceOAuthAnonymizationKeyVersion = 9

func configureReferenceOAuthAnonymization(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referenceOAuthAnonymizationKeyVersion, [32]byte{0x6f})
	if err != nil {
		t.Fatal(err)
	}
	c.SocialOAuth.RetainUnlinkRevocationHistory = true
	c.UserAnonymization.OAuth = &reference.UserAnonymizationOAuthConfig{
		CurrentKeyVersion: referenceOAuthAnonymizationKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referenceOAuthAnonymizationKeyVersion: key},
	}
}

// linkReferenceSocialOIDCOnce links the controlled provider to the human
// through the public link-start, provider authorization and callback routes.
func linkReferenceSocialOIDCOnce(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base, origin string, p *referenceSocialOIDCIssuer, human organizationTestHuman) {
	t.Helper()
	app := *client
	app.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	appURL, err := url.Parse(base)
	if err != nil || len(human.cookies) != 1 {
		t.Fatal("expected the target's real session cookie", err)
	}
	jar.SetCookies(appURL, human.cookies)
	app.Jar = jar
	started, wire := referenceSocialLinkStart(t, ctx, &app, base, origin, human.csrf, "reference-anonymization-oauth-link")
	var out struct {
		RedirectURI string `json:"redirectURI"`
	}
	if started.StatusCode != http.StatusOK || json.Unmarshal(wire, &out) != nil || !strings.HasPrefix(out.RedirectURI, p.server.URL+"/authorize?") {
		t.Fatal("the target's link start did not return a provider authorization", started.StatusCode, string(wire))
	}
	provider := *p.server.Client()
	provider.CheckRedirect = app.CheckRedirect
	authorize, err := http.NewRequestWithContext(ctx, http.MethodGet, out.RedirectURI, nil)
	if err != nil {
		t.Fatal(err)
	}
	authorized, _ := doReferenceOAuthAnonymizationRequest(t, &provider, authorize)
	if authorized.StatusCode != http.StatusSeeOther || !strings.HasPrefix(authorized.Header.Get("Location"), p.redirect+"?") {
		t.Fatal("the controlled provider did not return its code callback", authorized.StatusCode)
	}
	// The callback names the configured origin; it is served by the fixture's
	// listener, so the request goes there with the origin's path and query.
	location, err := url.Parse(authorized.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	callback, err := http.NewRequestWithContext(ctx, http.MethodGet, base+location.RequestURI(), nil)
	if err != nil {
		t.Fatal(err)
	}
	completed, _ := doReferenceOAuthAnonymizationRequest(t, &app, callback)
	if completed.StatusCode != http.StatusSeeOther || completed.Header.Get("Location") != origin+"/social/complete" {
		t.Fatal("the public link callback did not complete", completed.StatusCode, completed.Header.Get("Location"))
	}
	var vaults int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_social.token_sets v JOIN identity.accounts a
 ON (a.tenant_id,a.user_id,a.account_id)=(v.tenant_id,v.user_id,v.account_id)
 WHERE v.tenant_id=$1 AND v.user_id=$2 AND a.linked AND v.local_disposition='retained' AND octet_length(v.token_ciphertext)>0`,
		otpTenant, string(human.user)).Scan(&vaults); err != nil || vaults != 1 {
		t.Fatal("the public link did not store the target's encrypted provider tokens", err, vaults)
	}
}

// referenceSocialLinkStart sends the public link-start request with the
// client's cookies and returns the raw response.
func referenceSocialLinkStart(t *testing.T, ctx context.Context, app *http.Client, base, origin, csrf, key string) (*http.Response, []byte) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"provider": "reference-oidc", "callback": origin + "/social/complete",
		"errorCallback": origin + "/social/error", "scopes": []string{"openid", "profile"}, "signupDisabled": true})
	if err != nil {
		t.Fatal(err)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/account/link-start", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", origin)
	r.Header.Set("X-CSRF-Token", csrf)
	r.Header.Set("Idempotency-Key", key)
	return doReferenceOAuthAnonymizationRequest(t, app, r)
}

// requireReferenceSocialLinkDenied proves a definite link-start refusal is a
// typed 403, never 503: a session the link's credential epoch made stale, and
// a password-plus-factor session (linking requires known-empty MFA).
func requireReferenceSocialLinkDenied(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, csrf, key, why string) {
	t.Helper()
	app := *client
	app.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	appURL, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(appURL, cookies)
	app.Jar = jar
	response, wire := referenceSocialLinkStart(t, ctx, &app, base, origin, csrf, key)
	if response.StatusCode != http.StatusForbidden || strings.TrimSpace(string(wire)) != `{"error":"denied"}` {
		t.Fatal("link start did not deny", why, response.StatusCode, string(wire))
	}
}

func doReferenceOAuthAnonymizationRequest(t *testing.T, client *http.Client, r *http.Request) (*http.Response, []byte) {
	t.Helper()
	response, err := client.Do(r)
	if err != nil {
		t.Fatal("execute request", err)
	}
	wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || len(wire) > 16384 {
		t.Fatal("read bounded response")
	}
	return response, wire
}

type referenceOAuthAnonymizationCustody struct {
	disposition, reason string
	retained            bool
	source              []byte
	linked              bool
}

func readReferenceOAuthAnonymizationCustody(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) referenceOAuthAnonymizationCustody {
	t.Helper()
	var c referenceOAuthAnonymizationCustody
	var reason *string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT v.local_disposition,v.erasure_reason,v.token_ciphertext IS NOT NULL,v.erasure_source,a.linked
 FROM identity_social.token_sets v JOIN identity.accounts a ON (a.tenant_id,a.user_id,a.account_id)=(v.tenant_id,v.user_id,v.account_id)
 WHERE v.tenant_id=$1 AND v.user_id=$2`, otpTenant, string(user)).Scan(&c.disposition, &reason, &c.retained, &c.source, &c.linked); err != nil {
		t.Fatal("read the target's provider custody", err)
	}
	if reason != nil {
		c.reason = *reason
	}
	return c
}

// proveReferenceOAuthAnonymization runs the identity/oauth worker on the real
// admitted cascade: a hold erases nothing, the owner refuses an absent
// acknowledgement as pending, completion erases custody once with the cascade
// as its source while keeping the account linkage, and the owner application
// becomes visible in pending status while the account stays pending.
func proveReferenceOAuthAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, owner *reference.UserAnonymizationService, admin reference.AdminUserAnonymizeSession, admitted identity.CommandResult) {
	t.Helper()
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	worker, err := features.UserAnonymizationOAuth()
	if err != nil {
		t.Fatal("initialized Reference OAuth anonymization worker", err)
	}
	if got, err := worker.Complete(ctx, scope); err != nil || got.State != oauthpg.UserAnonymizationHeld || got.Acknowledgement.Valid() {
		t.Fatal("a held target must not erase or acknowledge", err)
	}
	if c := readReferenceOAuthAnonymizationCustody(t, ctx, f, scope.UserID); c.disposition != "retained" || !c.retained {
		t.Fatal("a hold erased the target's provider custody")
	}
	if got, err := worker.ApplyToOwner(ctx, scope); !errors.Is(err, oauthpg.ErrUserAnonymizationAcknowledgementAbsent) || got != (kernel.AppliedUserAnonymizeOAuth{}) {
		t.Fatal("the owner did not report the absent acknowledgement as pending", err)
	}
	if got, err := worker.ApplicationStatus(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeOAuthApplicationAbsent) || got != (kernel.AppliedUserAnonymizeOAuth{}) {
		t.Fatal("an owner application was recorded before the acknowledgement", err)
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the disposable target's fixture hold", err)
	}
	completed, err := worker.Complete(ctx, scope)
	record := completed.Acknowledgement.Record()
	if err != nil || completed.State != oauthpg.UserAnonymizationApplied || record.ConsumerID != "identity/oauth" || record.CascadeID != scope.CascadeID ||
		record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion != 1 || record.MutationVersion != 1 {
		t.Fatal("the worker did not erase and acknowledge the admitted cascade", err)
	}
	cascade, err := base64.RawURLEncoding.Strict().DecodeString(string(scope.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	if c := readReferenceOAuthAnonymizationCustody(t, ctx, f, scope.UserID); c.disposition != "erased" || c.reason != "user-anonymized" || c.retained ||
		!bytes.Equal(c.source, cascade) || !c.linked {
		t.Fatal("completion did not crypto-erase the provider custody while keeping its account linkage", c.disposition, c.reason)
	}
	if again, err := worker.Complete(ctx, scope); err != nil || again.Acknowledgement.Record() != record {
		t.Fatal("a repeated completion did not return the original acknowledgement", err)
	}
	if status, err := worker.AcknowledgementStatus(ctx, scope); err != nil || status.Acknowledgement.Record() != record {
		t.Fatal("acknowledgement status did not return the original", err)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != record.Digest || applied.EvidenceKeyVersion != record.EvidenceKeyVersion || applied.AppliedAt.IsZero() {
		t.Fatal("the owner did not apply the exact OAuth acknowledgement", err)
	}
	if again, err := worker.ApplyToOwner(ctx, scope); err != nil || again != applied {
		t.Fatal("a repeated owner application was not idempotent", err)
	}
	if status, err := worker.ApplicationStatus(ctx, scope); err != nil || status != applied {
		t.Fatal("application status did not return the original owner application", err)
	}
	assertReferencePendingStatus(t, ctx, owner, admitted, admin, false, "identity/oauth")
	t.Logf("identity/oauth erased the linked custody of cascade %s, applied it to the owner and left the account pending", scope.CascadeID)
}

const referenceWebAuthnAnonymizationKeyVersion = 8

// configureReferenceWebAuthnAnonymization selects the webauthn consumer's
// own signed evidence key.
func configureReferenceWebAuthnAnonymization(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referenceWebAuthnAnonymizationKeyVersion, [32]byte{0x77})
	if err != nil {
		t.Fatal(err)
	}
	c.UserAnonymization.WebAuthn = &reference.UserAnonymizationWebAuthnConfig{
		CurrentKeyVersion: referenceWebAuthnAnonymizationKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referenceWebAuthnAnonymizationKeyVersion: key},
	}
}
