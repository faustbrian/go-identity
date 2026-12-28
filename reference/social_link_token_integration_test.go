//go:build integration

package reference_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresConfiguredOIDCLinkTokenHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCLinkToken: true}, true)
}

// TestReferencePostgresConfiguredOIDCLinkTokenRefusalsHTTP runs the wrong
// nonce, wrong audience and collision rows in their own graph: link start
// spends the network's credential-mutation budget.
func TestReferencePostgresConfiguredOIDCLinkTokenRefusalsHTTP(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCLinkToken: true, socialOIDCLinkTokenRefusals: true}, true)
}

func TestReferenceLinkTokenOptInRefusals(t *testing.T) {
	for _, reject := range []string{"no-start", "no-audience"} {
		t.Run(reject, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, socialOIDCLinkToken: true, socialOIDCLinkTokenReject: reject}, true)
		})
	}
}

// rejectReferenceLinkToken breaks exactly one LinkToken prerequisite so
// composition must refuse it.
func rejectReferenceLinkToken(t *testing.T, c *reference.StoreConfiguration, reject string) {
	t.Helper()
	switch reject {
	case "":
	case "no-start":
		c.HTTPSocialOAuth.LinkStart = false
	case "no-audience":
		c.SocialOAuth.Providers = []oauth.Provider{tokenlessProvider{c.SocialOAuth.Providers[0]}}
	default:
		t.Fatal("unknown link-token refusal row", reject)
	}
}

// The real graph signs the user in with a password session first. That
// session, and a second fresh session of the same user, drive the public
// link-start token mode and link-token routes over HTTPS.
func proveReferenceSocialLinkTokenHTTP(t *testing.T, ctx context.Context, base *http.Client, endpoint, origin string, provider *referenceSocialOIDCIssuer, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), second func() ([]*http.Cookie, string), d reference.ReferenceDependencies, refusalsOnly bool) {
	t.Helper()
	browser := func(session []*http.Cookie) *http.Client {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		target, err := url.Parse(endpoint)
		if err != nil {
			t.Fatal(err)
		}
		jar.SetCookies(target, session)
		client := *base
		client.Jar = jar
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return &client
	}
	post := func(client *http.Client, path, synchronizer string, body any, headers map[string]string) (*http.Response, []byte) {
		t.Helper()
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+path, strings.NewReader(string(encoded)))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", synchronizer)
		for name, value := range headers {
			r.Header.Set(name, value)
		}
		out, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := io.ReadAll(io.LimitReader(out.Body, 16385))
		out.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return out, wire
	}
	owner := browser(cookies)
	startBody := map[string]any{"provider": "reference-oidc", "callback": origin + "/social/complete", "errorCallback": origin + "/social/error", "scopes": []string{"openid", "profile"}, "signupDisabled": true}
	startToken := func(client *http.Client, synchronizer, key string) (string, string, string) {
		t.Helper()
		body := map[string]any{"mode": "token"}
		for name, value := range startBody {
			body[name] = value
		}
		out, wire := post(client, "/v1/account/link-start", synchronizer, body, map[string]string{"Idempotency-Key": key})
		var result struct{ State, Nonce, TransactionID, RedirectURI string }
		if out.StatusCode != 200 || json.Unmarshal(wire, &result) != nil || len(result.State) != 43 || len(result.Nonce) != 43 || result.TransactionID == "" || result.RedirectURI != "" {
			t.Fatal("public token-mode link start failed", key, out.StatusCode, string(wire))
		}
		return result.State, result.Nonce, result.TransactionID
	}
	linkTokenKeyed := func(client *http.Client, synchronizer, key, state string, token []byte) (*http.Response, []byte) {
		t.Helper()
		return post(client, "/v1/account/link-token", synchronizer, map[string]any{"state": state, "idToken": string(token), "audience": referencePlatformAudience}, map[string]string{"Idempotency-Key": key})
	}
	linkToken := func(client *http.Client, synchronizer, state string, token []byte) (*http.Response, []byte) {
		t.Helper()
		return linkTokenKeyed(client, synchronizer, "reference-link-token-attempt", state, token)
	}
	refusal := func(out *http.Response, wire []byte, status int, code, why string) string {
		t.Helper()
		var body struct{ Error string }
		if out.StatusCode != status || json.Unmarshal(wire, &body) != nil || body.Error != code || len(out.Cookies()) != 0 || out.Header.Get("Location") != "" {
			t.Fatal(why, out.StatusCode, string(wire))
		}
		var headers []string
		for _, name := range []string{"Content-Type", "Cache-Control", "Referrer-Policy", "X-Content-Type-Options", "Retry-After"} {
			headers = append(headers, name+"="+out.Header.Get(name))
		}
		return strings.Join(headers, "\n") + "\n" + string(wire)
	}
	transactionState := func(transaction string) (intact, erased bool) {
		t.Helper()
		if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT version=1 AND secrets_erased_at IS NULL AND pkce_ciphertext IS NOT NULL AND state_proof_ciphertext IS NOT NULL, version=2 AND secrets_erased_at IS NOT NULL FROM identity_social.transactions WHERE transaction_id=$1`, transaction).Scan(&intact, &erased); err != nil {
			t.Fatal(err)
		}
		return intact, erased
	}

	state, nonce, transaction := startToken(owner, csrf, "reference-link-token")
	if again, againNonce, againID := startToken(owner, csrf, "reference-link-token"); again != state || againNonce != nonce || againID != transaction {
		t.Fatal("token-mode link start retry replaced its transaction")
	}

	// Link start spends the network's credential-mutation budget, so the
	// refusal probes run in their own graph after a single successful link.
	var rejected string
	if !refusalsOnly {
		// Another fresh session of the same user cannot complete this session's
		// transaction, and nothing about it is consumed.
		otherCookies, otherCSRF := fresh()
		other := browser(otherCookies)
		out, wire := linkToken(other, otherCSRF, state, provider.platformIDToken(t, "token-linked-subject", nonce))
		crossSession := refusal(out, wire, http.StatusForbidden, "denied", "another session completed the link transaction")
		if intact, _ := transactionState(transaction); !intact {
			t.Fatal("refused cross-session attempt consumed the transaction")
		}

		// Another user's fresh session cannot complete it either.
		secondCookies, secondCSRF := second()
		out, wire = linkToken(browser(secondCookies), secondCSRF, state, provider.platformIDToken(t, "token-linked-subject", nonce))
		crossUser := refusal(out, wire, http.StatusForbidden, "denied", "another user completed the link transaction")
		if intact, _ := transactionState(transaction); !intact {
			t.Fatal("refused cross-user attempt consumed the transaction")
		}

		// A redirect-mode link transaction is never completed by a token.
		redirect, redirectWire := post(owner, "/v1/account/link-start", csrf, startBody, map[string]string{"Idempotency-Key": "reference-link-redirect"})
		var redirectStart struct{ RedirectURI, TransactionID string }
		if redirect.StatusCode != 200 || json.Unmarshal(redirectWire, &redirectStart) != nil {
			t.Fatal("public redirect link start failed", redirect.StatusCode)
		}
		authorize, err := url.Parse(redirectStart.RedirectURI)
		if err != nil {
			t.Fatal(err)
		}
		out, wire = linkToken(owner, csrf, authorize.Query().Get("state"), provider.platformIDToken(t, "token-linked-subject", authorize.Query().Get("nonce")))
		crossMode := refusal(out, wire, http.StatusForbidden, "denied", "link-token completed a redirect-mode transaction")
		if intact, _ := transactionState(redirectStart.TransactionID); !intact {
			t.Fatal("refused cross-mode token consumed the redirect transaction")
		}

		// A key-set outage is retryable: it neither links nor burns the state.
		outageState, outageNonce, outageTransaction := startToken(owner, csrf, "reference-link-token-outage")
		provider.keySetOutage.Store(true)
		out, wire = linkToken(owner, csrf, outageState, provider.platformIDToken(t, "token-linked-subject", outageNonce))
		provider.keySetOutage.Store(false)
		refusal(out, wire, http.StatusServiceUnavailable, "unavailable", "key-set outage was not a retryable unavailable outcome")
		if intact, erased := transactionState(outageTransaction); !intact || erased {
			t.Fatal("key-set outage burned the link transaction")
		}

		// A forged token is a definite refusal that closes its transaction; the
		// same token and a corrected one are then replayed.
		forgedState, forgedNonce, forgedTransaction := startToken(owner, csrf, "reference-link-token-forged")
		otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		forged := provider.signPlatformToken(t, platformToken{subject: "token-linked-subject", nonce: forgedNonce, key: otherKey, issuer: "https://other-provider.example"})
		out, wire = linkTokenKeyed(owner, csrf, "reference-link-token-forged-key", forgedState, forged)
		rejected = refusal(out, wire, http.StatusForbidden, "denied", "forged token was not a definite denial")
		if _, erased := transactionState(forgedTransaction); !erased {
			t.Fatal("rejected token left its transaction open")
		}
		// The same key and token replay the original refusal; another token or
		// key is a different request for a consumed transaction.
		out, wire = linkTokenKeyed(owner, csrf, "reference-link-token-forged-key", forgedState, forged)
		if replayedRefusal := refusal(out, wire, http.StatusForbidden, "denied", "same-key forged retry did not replay its refusal"); replayedRefusal != rejected {
			t.Fatal("same-key replay changed the original refusal")
		}
		out, wire = linkTokenKeyed(owner, csrf, "reference-link-token-forged-key", forgedState, provider.platformIDToken(t, "token-linked-subject", forgedNonce))
		refusal(out, wire, http.StatusConflict, "replayed", "corrected token reopened a refused transaction")
		out, wire = linkTokenKeyed(owner, csrf, "reference-link-token-other-key", forgedState, forged)
		refusal(out, wire, http.StatusConflict, "replayed", "another key reopened a refused transaction")

		// Evidence that already lapsed is refused definitely, never left unknown.
		expiredState, expiredNonce, expiredTransaction := startToken(owner, csrf, "reference-link-token-expired")
		out, wire = linkToken(owner, csrf, expiredState, provider.signPlatformToken(t, platformToken{subject: "token-linked-subject", nonce: expiredNonce, expiresAt: time.Now().Add(-20 * time.Second)}))
		if expired := refusal(out, wire, http.StatusForbidden, "denied", "expired evidence was not a definite refusal"); expired != rejected {
			t.Fatal("expired evidence refusal is distinguishable")
		}
		if _, erased := transactionState(expiredTransaction); !erased {
			t.Fatal("expired evidence left its transaction open")
		}

		// The refused responses are indistinguishable to the caller.
		if crossSession != crossMode || crossSession != rejected || crossSession != crossUser {
			t.Fatalf("link-token refusals are distinguishable over HTTPS:\n%s\n---\n%s\n---\n%s\n---\n%s", crossSession, crossMode, rejected, crossUser)
		}
	}

	// The owning session links the verified subject to its own user.
	token := provider.platformIDToken(t, "token-linked-subject", nonce)
	out, wire := linkTokenKeyed(owner, csrf, "reference-link-token-success", state, token)
	var linked struct{ Status, AccountID string }
	if out.StatusCode != 200 || json.Unmarshal(wire, &linked) != nil || linked.Status != "linked" || linked.AccountID == "" || len(out.Cookies()) != 0 {
		t.Fatal("public link-token did not link the account", out.StatusCode, string(wire))
	}
	var owned, vaulted int
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.accounts WHERE tenant_id=$1 AND user_id=$2 AND account_id=$3 AND provider='reference-oidc' AND subject='token-linked-subject' AND linked),(SELECT count(*) FROM identity_social.token_sets WHERE tenant_id=$1 AND account_id=$3)`, otpTenant, user, linked.AccountID).Scan(&owned, &vaulted); err != nil || owned != 1 || vaulted != 0 {
		t.Fatal("token link did not attach exactly one account to the owning user without stored tokens", owned, vaulted, err)
	}
	if _, erased := transactionState(transaction); !erased {
		t.Fatal("token link retained one-use state custody")
	}
	// An exact retry with the same key and token replays the linked outcome
	// without linking again; another key or token is replayed.
	out, wire = linkTokenKeyed(owner, csrf, "reference-link-token-success", state, token)
	var again struct{ Status, AccountID string }
	if out.StatusCode != 200 || json.Unmarshal(wire, &again) != nil || again != linked {
		t.Fatal("same-key retry did not replay the original link", out.StatusCode, string(wire))
	}
	out, wire = linkTokenKeyed(owner, csrf, "reference-link-token-other-key", state, token)
	refusal(out, wire, http.StatusConflict, "replayed", "another key relinked a consumed transaction")
	out, wire = linkTokenKeyed(owner, csrf, "reference-link-token-success", state, provider.platformIDToken(t, "token-linked-subject", nonce))
	refusal(out, wire, http.StatusConflict, "replayed", "another token relinked a consumed transaction")
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.accounts WHERE tenant_id=$1 AND provider='reference-oidc' AND subject='token-linked-subject'`, otpTenant).Scan(&owned); err != nil || owned != 1 {
		t.Fatal("replay created another account", owned, err)
	}

	if !refusalsOnly {
		return
	}
	// A token bound to another nonce, or issued to another platform audience,
	// is a definite refusal that closes its transaction, like a forged one.
	// The probes run as a second user, who has started no link.
	secondCookies, secondCSRF := second()
	probe := browser(secondCookies)
	nonceState, _, nonceTransaction := startToken(probe, secondCSRF, "reference-link-token-wrong-nonce")
	out, wire = linkToken(probe, secondCSRF, nonceState, provider.signPlatformToken(t, platformToken{subject: "token-linked-subject", nonce: "reference-link-token-foreign-nonce"}))
	wrongNonce := refusal(out, wire, http.StatusForbidden, "denied", "a token for another nonce was not a definite denial")
	if _, erased := transactionState(nonceTransaction); !erased {
		t.Fatal("wrong-nonce token left its transaction open")
	}
	audienceState, audienceNonce, audienceTransaction := startToken(probe, secondCSRF, "reference-link-token-wrong-audience")
	out, wire = linkToken(probe, secondCSRF, audienceState, provider.signPlatformToken(t, platformToken{subject: "token-linked-subject", nonce: audienceNonce, extra: map[string]any{"aud": "reference-foreign-platform-client"}}))
	if wrongAudience := refusal(out, wire, http.StatusForbidden, "denied", "a token for another audience was not a definite denial"); wrongAudience != wrongNonce {
		t.Fatal("wrong-audience refusal is distinguishable from wrong-nonce")
	}
	if _, erased := transactionState(audienceTransaction); !erased {
		t.Fatal("wrong-audience token left its transaction open")
	}

	// Another user presenting a provider subject already linked elsewhere is
	// refused like any other definite denial, never revealing the owner, and
	// links nothing.
	secondState, secondNonce, _ := startToken(probe, secondCSRF, "reference-link-token-collision")
	out, wire = linkTokenKeyed(probe, secondCSRF, "reference-link-token-collision-key", secondState, provider.platformIDToken(t, "token-linked-subject", secondNonce))
	if collision := refusal(out, wire, http.StatusForbidden, "denied", "a subject linked to another user was not a definite denial"); collision != wrongNonce {
		t.Fatal("collision refusal is distinguishable from wrong-nonce")
	}
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.accounts WHERE tenant_id=$1 AND provider='reference-oidc' AND subject='token-linked-subject'`, otpTenant).Scan(&owned); err != nil || owned != 1 {
		t.Fatal("a collision linked the subject again", owned, err)
	}
}
