//go:build integration

package postgres

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/oauth/onetap"
)

func TestOneTapGenericAssertionCommitsOriginalLinkedAccount(t *testing.T) {
	ctx, pool, start, completion, _, signing := oneTapNativeCallbackFixture(t, true)
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.accounts SET provider=$2::text,issuer=$3::text,subject=$4::text,subject_key=sha256(convert_to(octet_length($2::text)::text||':'||$2::text||octet_length($3::text)::text||':'||$3::text||octet_length($4::text)::text||':'||$4::text,'UTF8')) WHERE tenant_id=$1 AND account_id='google-account'`, oneTapStartTenant, "test-issuer", "https://issuer.example", "stable-generic-subject"); err != nil {
		t.Fatal(err)
	}
	_, startRequest := oneTapStartIntegrationRequest(t, "generic-assertion-original")
	started, err := start.Start(ctx, startRequest)
	flow, delivered := started.Browser()
	if err != nil || !delivered {
		t.Fatal("generic start did not deliver original browser custody", err)
	}
	wire, err := flow.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	request := OneTapAssertionCallbackRequest{FlowID: flow.FlowID, FlowCookie: auth.NewBearerCredential(wire), Network: netip.MustParseAddr("192.0.2.19"), Device: "trusted-onetap-browser",
		Callback: onetap.AssertionCallback{Origin: flow.Origin, CSRFCookies: []string{"browser-csrf"}, CSRFBody: []string{"browser-csrf"},
			Assertion: oauth.SignedAssertion{IDToken: oneTapGenericAssertion(t, signing, flow)}}}
	_, originalBrowser, _, err := start.readOneTapCallbackBrowser(ctx, flow.FlowID, request.FlowCookie, completion.config.FlowKeys)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := start.loadOneTapCallbackGrant(ctx, originalBrowser)
	if err != nil {
		t.Fatal(err)
	}
	defer grant.Proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	binding, err := oneTapCallbackBinding(grant.Original)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := completion.Callback(ctx, OneTapCallbackRequest{}); err == nil {
		t.Fatal("generic owner accepted the legacy Google callback command")
	}
	wrong := request
	wrong.Callback.CSRFBody = []string{"foreign-csrf"}
	denied, err := completion.AssertionCallback(ctx, wrong)
	if err == nil {
		t.Fatal("foreign CSRF completed the generic assertion flow")
	}
	oneTapNativeCallbackNoDelivery(t, denied)
	oneTapNativeCallbackState(t, ctx, pool, flow.FlowID, grant.Grant.CapabilityID, binding.CommandID, false)
	result, err := completion.AssertionCallback(ctx, request)
	if err != nil || result.Session.CommitOutcome != identity.CommitOutcomeCommitted || result.Session.Replayed {
		t.Fatal("generic assertion did not commit its exact original flow", err)
	}
	spec, err := result.Session.Session.Bindings()
	original, _ := startRequest.Bindings()
	if err != nil || spec.UserID != "onetap-user" || spec.Authentication.CredentialID != "google-credential" || spec.Remember != original.Remember {
		t.Fatal("generic assertion changed linked identity or Remember custody", err)
	}
	if _, err := result.Session.Token.Reveal(); err != nil {
		t.Fatal("committed generic assertion withheld its first bearer", err)
	}
	if _, err := result.CSRF.Reveal(); err != nil {
		t.Fatal("committed generic assertion withheld CSRF", err)
	}
	oneTapNativeCallbackState(t, ctx, pool, flow.FlowID, grant.Grant.CapabilityID, binding.CommandID, true)
	replay, err := completion.AssertionCallback(ctx, request)
	if err == nil && replay.Session.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("generic assertion retry changed known outcome")
	}
	oneTapNativeCallbackNoDelivery(t, replay)
	oneTapNativeCallbackState(t, ctx, pool, flow.FlowID, grant.Grant.CapabilityID, binding.CommandID, true)
	var sessions int
	if err := pool.Raw().QueryRow(context.Background(), `SELECT count(*) FROM onetap_sessions.session_issuances WHERE tenant_id=$1 AND purpose='identity.oauth.onetap-callback'`, oneTapStartTenant).Scan(&sessions); err != nil || sessions != 1 {
		t.Fatal("generic assertion duplicated its session", err)
	}
}

func oneTapGenericAssertion(t *testing.T, key *rsa.PrivateKey, flow OneTapBrowserStart) []byte {
	t.Helper()
	now := time.Now().UTC()
	payload, err := json.Marshal(map[string]any{"iss": "https://issuer.example", "sub": "stable-generic-subject", "aud": flow.ClientID, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": flow.Nonce})
	if err != nil {
		t.Fatal(err)
	}
	message := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT","kid":"test-key"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(message))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return []byte(message + "." + base64.RawURLEncoding.EncodeToString(signature))
}
