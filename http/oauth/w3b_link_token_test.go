package oauthhttp_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth"
)

// w3bForeignSource attributes every transaction to another provider.
type w3bForeignSource struct{ *linkTokenOwner }

func (s w3bForeignSource) CallbackRateSource(ctx context.Context, r oauth.CallbackRequest) (oauth.CallbackRateContext, error) {
	out, err := s.linkTokenOwner.CallbackRateSource(ctx, r)
	out.ProviderID = "other"
	return out, err
}

// A non-canonical origin, with a redirect URI on it, is refused.
func TestW3bLinkTokenRefusesANonCanonicalOrigin(t *testing.T) {
	c, _, _, _, _ := linkTokenFixture(t)
	c.Origin, c.Provider.RedirectURI = "https://App.example", "https://App.example/v1/oauth/callback"
	c.CallbackAllowlist = []string{"https://App.example/complete"}
	if _, err := oauthhttp.NewLinkTokenHandler(c); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("a non-canonical origin was admitted", err)
	}
}

// Each refused request clause and budget stage is answered exactly, before
// the native link.
func TestW3bLinkTokenRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate  func(*http.Request)
		plan    []string
		foreign bool
		status  int
		code    string
		retry   string
		sources int
	}{
		"foreign host": {mutate: func(r *http.Request) { r.Host = "other.example" }, status: http.StatusForbidden, code: "denied"},
		"unparsable session": {mutate: func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 42)})
		}, status: http.StatusBadRequest, code: "invalid_request"},
		"malformed body":          {mutate: func(r *http.Request) { r.Body = http.NoBody; r.ContentLength = 0 }, status: http.StatusBadRequest, code: "invalid_request"},
		"IP limited":              {plan: []string{"reject"}, status: http.StatusTooManyRequests, code: "rate_limited", retry: "20"},
		"IP unavailable":          {plan: []string{"fail"}, status: http.StatusServiceUnavailable, code: "unavailable"},
		"foreign provider":        {foreign: true, status: http.StatusForbidden, code: "denied", sources: 1},
		"transaction limited":     {plan: []string{"allow", "reject"}, status: http.StatusTooManyRequests, code: "rate_limited", retry: "30", sources: 1},
		"transaction unavailable": {plan: []string{"allow", "fail"}, status: http.StatusServiceUnavailable, code: "unavailable", sources: 1},
	} {
		t.Run(name, func(t *testing.T) {
			c, _, owner, _, r := linkTokenFixture(t)
			owner.result = linkedResult(t)
			c.Rate, _ = w3bAuthRate(t, c.Now, tc.plan...)
			if tc.foreign {
				c.Source = w3bForeignSource{owner}
			}
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := serveLinkToken(t, c, r)
			w3bRequireRefusal(t, w, tc.status, tc.code, tc.retry)
			if owner.calls != 0 || owner.sources != tc.sources {
				t.Fatal("a refused link-token reached the native owner", owner.calls, owner.sources)
			}
		})
	}
	// Positive control: the same fixture and budget link.
	c, _, owner, _, r := linkTokenFixture(t)
	owner.result = linkedResult(t)
	c.Rate, _ = w3bAuthRate(t, c.Now)
	if w := serveLinkToken(t, c, r); w.Code != http.StatusOK || owner.calls != 1 {
		t.Fatal("the control link was refused", w.Code, w.Body.String())
	}
}

// A native result that is not a link to the configured provider is never
// answered as linked.
func TestW3bLinkTokenRefusesAnUnlinkedNativeResult(t *testing.T) {
	c, _, owner, _, r := linkTokenFixture(t)
	owner.result = oauth.CallbackResult{}
	w := serveLinkToken(t, c, r)
	w3bRequireRefusal(t, w, http.StatusServiceUnavailable, "unavailable", "")
	if owner.calls != 1 {
		t.Fatal("the native link did not run", owner.calls)
	}
}
