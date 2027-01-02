package oauthhttp

import (
	"context"
	"net/http"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
)

// MFAHandoffCookie carries the reveal-once OAuth MFA challenge bearer from a
// redirect or form-post callback to the oauth http/mfa completion arms, which
// read it when the request body omits the token and clear it on their
// answer. It is host-only, Secure, HttpOnly and SameSite=Lax, and its path
// is the MFA completion routes alone, so neither app script nor any other
// request sees it. Unlike the __Host- flow and device cookies it is
// __Secure-, because __Host- would require Path=/ and send the bearer on
// every identity request; a sibling subdomain could therefore toss a
// same-named cookie, which can only deny this browser's completion (the
// owner binds the bearer to the flow and pre-auth), never sign anyone in.
const (
	MFAHandoffCookie = "__Secure-identity_mfa_handoff"
	MFAHandoffPath   = "/v1/mfa"
)

// callbackMFAHandoff answers a committed OAuth MFA challenge for the
// top-level redirect and form-post callbacks, which cannot carry a bearer:
// the fresh commit's bearer goes into MFAHandoffCookie and the browser is
// redirected to the original validated callback with status=mfa_required,
// the continuation ID, its methods and expiry. Neither the URL nor any body
// carries the bearer. A replayed challenge redirects the same way without a
// cookie. The returned current check keeps the commit inside the challenge.
func callbackMFAHandoff(ctx context.Context, now func() time.Time, challenge oauth.SigninMFAChallenge) ([]string, string, func() bool, error) {
	deny := func() ([]string, string, func() bool, error) { return nil, "", nil, identityhttp.ErrUnavailable }
	if len(challenge.Methods) == 0 || challenge.ContinuationID == "" {
		return deny()
	}
	for _, m := range challenge.Methods {
		if !slicesContains(signinTokenMFAMethods, m) {
			return deny()
		}
	}
	at := now()
	if at.IsZero() || !at.Before(challenge.ExpiresAt) || challenge.ExpiresAt.After(at.Add(5*time.Minute+identity.MaximumStampLead)) {
		return deny()
	}
	target := challenge.Callback.URL()
	if target.Scheme != "https" || target.Host == "" {
		return deny()
	}
	query := target.Query()
	query.Set("status", "mfa_required")
	query.Set("challengeID", string(challenge.ContinuationID))
	query.Set("challengeMethods", strings.Join(challenge.Methods, " "))
	query.Set("challengeExpiresAt", challenge.ExpiresAt.UTC().Format(time.RFC3339))
	if challenge.Replayed {
		query.Set("replayed", "true")
	}
	target.RawQuery = query.Encode()
	current := func() bool {
		return now().Before(challenge.ExpiresAt)
	}
	if challenge.Replayed {
		return nil, target.String(), current, nil
	}
	var token string
	if err := challenge.Proof.Transfer(ctx, func(_ context.Context, wire []byte) error {
		if len(wire) < 32 || len(wire) > 4096 || strings.ContainsAny(string(wire), "\r\n;, ") {
			return identityhttp.ErrUnavailable
		}
		token = string(wire)
		return nil
	}); err != nil {
		return deny()
	}
	maxAge := int(challenge.ExpiresAt.Sub(at) / time.Second)
	if maxAge < 1 {
		return deny()
	}
	cookie := http.Cookie{Name: MFAHandoffCookie, Value: token, Path: MFAHandoffPath, MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if cookie.Valid() != nil {
		return deny()
	}
	return []string{cookie.String()}, target.String(), current, nil
}

func slicesContains(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}
