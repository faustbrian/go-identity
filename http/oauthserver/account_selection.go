package oauthserverhttp

import (
	"fmt"
	"net/http"
	"strings"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

// AccountSelectionAuthorizationConfig reuses the already selected account-set
// browser cookie profile. This is custody routing only: the native issuer and
// account-set owner authenticate membership, both cookies and synchronizers.
type AccountSelectionAuthorizationConfig struct {
	Audience     string
	BootstrapKey session.DigestKey
	// ImmediateFreshness routes select_account+max_age=0 to the selected native
	// subject profile. It does not enable pairwise or account authority by itself.
	ImmediateFreshness bool
	// PositiveMaximumAge also admits positive max_age for the selected member.
	PositiveMaximumAge bool
}

func (AccountSelectionAuthorizationConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthserverhttp.AccountSelectionAuthorizationConfig(redacted)"))
}
func (AccountSelectionAuthorizationConfig) MarshalJSON() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}
func (AccountSelectionAuthorizationConfig) MarshalText() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}

type accountSelectionHTTPProfile struct {
	audience           string
	codec              *sessionhttp.AccountSetBrowserCookieCodec
	immediateFreshness bool
	positiveMaximumAge bool
}

func newAccountSelectionHTTPProfile(c *AccountSelectionAuthorizationConfig) (*accountSelectionHTTPProfile, error) {
	if c == nil {
		return nil, nil
	}
	if len(c.Audience) == 0 || len(c.Audience) > 128 || strings.TrimSpace(c.Audience) != c.Audience {
		return nil, identityhttp.ErrInvalidInput
	}
	codec, err := sessionhttp.NewAccountSetBrowserCookieCodec(c.BootstrapKey)
	if err != nil {
		return nil, err
	}
	if c.PositiveMaximumAge && !c.ImmediateFreshness {
		return nil, identityhttp.ErrInvalidInput
	}
	return &accountSelectionHTTPProfile{audience: c.Audience, codec: codec, immediateFreshness: c.ImmediateFreshness, positiveMaximumAge: c.PositiveMaximumAge}, nil
}

func (p *accountSelectionHTTPProfile) browser(r *http.Request, facts identityhttp.NetworkFacts, issuer string) (*oauth.AccountSelectionBrowser, error) {
	if p == nil || r == nil || facts.Origin() != issuer {
		return nil, oauth.ErrAccessDenied
	}
	scope := session.SessionSetScope{TenantID: facts.TenantID(), Origin: issuer, Audience: p.audience}
	custody, present, err := p.codec.Read(r, scope)
	if err != nil || !present {
		return nil, oauth.ErrAccessDenied
	}
	scope.ContainerID = custody.ContainerID
	return &oauth.AccountSelectionBrowser{Scope: scope, Credential: custody.Credential}, nil
}

func (p *accountSelectionHTTPProfile) choice(decoder *identityhttp.RequestDecoder, r *http.Request, facts identityhttp.NetworkFacts, issuer string, body humanContinuationBody) (*oauth.AccountSelectionRequest, error) {
	if body.SelectionSlot == nil && body.SelectionSessionID == "" {
		return nil, nil
	}
	if p == nil || body.SelectionSlot == nil || *body.SelectionSlot < 1 || *body.SelectionSlot > 8 || len(body.SelectionSessionID) == 0 || len(body.SelectionSessionID) > 128 || body.Approve == nil || !*body.Approve {
		return nil, oauth.ErrInvalidRequest
	}
	for i := range len(body.SelectionSessionID) {
		if body.SelectionSessionID[i] < 33 || body.SelectionSessionID[i] > 126 {
			return nil, oauth.ErrInvalidRequest
		}
	}
	browser, err := p.browser(r, facts, issuer)
	if err != nil {
		return nil, err
	}
	target, present, err := sessionhttp.ReadAccountSetSlotBearer(decoder, r, *body.SelectionSlot)
	if err != nil || !present {
		return nil, oauth.ErrAccessDenied
	}
	values := r.Header.Values("X-Account-Set-Target-CSRF")
	if len(values) != 1 {
		return nil, oauth.ErrAccessDenied
	}
	token, err := session.ParseCSRFToken(values[0])
	if err != nil {
		return nil, oauth.ErrAccessDenied
	}
	return &oauth.AccountSelectionRequest{Browser: *browser, TargetSessionID: body.SelectionSessionID, TargetSession: target, TargetCSRF: token}, nil
}
