package impersonationhttp

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/impersonation"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
	"github.com/faustbrian/go-identity/session"
)

type cookieIngress struct {
	network      *identityhttp.NetworkResolver
	decoder      *identityhttp.RequestDecoder
	origin       *identityhttp.OriginGuard
	csrf         *identityhttp.CSRFDecoder
	parentCookie string
	duration     time.Duration
}

var errMisdirected = errors.New("impersonation http: not a mapped HTTPS tenant")

func newCookieIngress(config identityhttp.NetworkConfig, origins []identityhttp.Origin, name string, duration time.Duration) (cookieIngress, error) {
	var ingress cookieIngress
	if !validOrdinaryCookie(name, duration) {
		return ingress, identityhttp.ErrInvalidInput
	}
	var err error
	ingress.network, err = identityhttp.NewNetworkResolver(config)
	if err != nil {
		return cookieIngress{}, err
	}
	ingress.decoder, err = identityhttp.NewRequestDecoder(config.Limits)
	if err != nil {
		return cookieIngress{}, err
	}
	ingress.origin, err = identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{
		Network: ingress.network, TrustedOrigins: origins, RefererFallback: identityhttp.RefererFallbackDeny,
	})
	if err != nil {
		return cookieIngress{}, err
	}
	ingress.csrf, err = identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: ingress.origin, FormField: "csrf_token"})
	if err != nil {
		return cookieIngress{}, err
	}
	ingress.parentCookie, ingress.duration = name, duration
	return ingress, nil
}

func (h cookieIngress) facts(r *http.Request) (identityhttp.NetworkFacts, error) {
	facts, err := mappedHTTPSFacts(h.network, r)
	if err != nil {
		return identityhttp.NetworkFacts{}, err
	}
	origin, err := h.origin.Check(r)
	if err != nil {
		return identityhttp.NetworkFacts{}, err
	}
	if string(origin) != facts.Origin() {
		return identityhttp.NetworkFacts{}, identityhttp.OriginError{}
	}
	return facts, nil
}

type terminalCookieIntent struct {
	Authentication  impersonationpg.Authentication
	CommandID       identity.CommandID
	GrantID         impersonation.GrantID
	ExpectedVersion uint64
	Reason          impersonation.Reason
	Network         string
}

// Denial and revocation take the same versioned terminal intent. Their callers
// supply the maximum admitted predecessor for the selected approval profile.
func (h cookieIngress) decodeTerminalIntent(r *http.Request, maximumVersion uint64) (terminalCookieIntent, identityhttp.NetworkFacts, error) {
	var input terminalCookieIntent
	var empty identityhttp.NetworkFacts
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return input, empty, identityhttp.DecodeError{}
	}
	if _, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return input, empty, err
	}
	facts, err := h.facts(r)
	if err != nil {
		return input, empty, err
	}
	actor, _, err := h.decoder.CookieBearer(r, h.parentCookie, identityhttp.HeaderRequired)
	if err != nil {
		return input, empty, err
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return input, empty, err
	}
	var grantID, reason string
	var expected uint64
	if len(fields) != 3 || json.Unmarshal(fields["grantID"], &grantID) != nil ||
		json.Unmarshal(fields["expectedVersion"], &expected) != nil || expected < 1 || expected > maximumVersion ||
		json.Unmarshal(fields["reason"], &reason) != nil {
		return input, empty, identityhttp.DecodeError{}
	}
	grant, err := identity.ParseCommandID(grantID)
	if err != nil {
		return input, empty, identityhttp.DecodeError{}
	}
	private, err := impersonation.NewReason(reason)
	if err != nil {
		return input, empty, err
	}
	csrf, _, err := identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return input, empty, err
	}
	command, err := identity.NewCommandID()
	if err != nil {
		return input, empty, err
	}
	return terminalCookieIntent{
		Authentication: impersonationpg.Authentication{Tenant: facts.TenantID(), Bearer: actor, CSRF: csrf},
		CommandID:      command, GrantID: impersonation.GrantID(grant), ExpectedVersion: expected, Reason: private,
		Network: facts.ClientIP().String(),
	}, facts, nil
}

func validOrdinaryCookie(name string, duration time.Duration) bool {
	return strings.HasPrefix(name, "__Host-") && name != "__Host-" && len(name) <= 128 &&
		name != ChildCookieName && name != ChildCSRFCookieName &&
		(&http.Cookie{Name: name, Value: "x", Path: "/", Secure: true}).Valid() == nil &&
		duration >= time.Millisecond && duration <= 30*time.Second
}

func mappedHTTPSFacts(network *identityhttp.NetworkResolver, r *http.Request) (identityhttp.NetworkFacts, error) {
	facts, err := network.Resolve(r)
	if err != nil && !errors.Is(err, identityhttp.DecodeError{}) {
		return identityhttp.NetworkFacts{}, err
	}
	if err != nil || facts.Scheme() != "https" || facts.TenantID() == "" {
		return identityhttp.NetworkFacts{}, errMisdirected
	}
	return facts, nil
}

func missingOwner(owner any) bool {
	if owner == nil {
		return true
	}
	switch v := reflect.ValueOf(owner); v.Kind() {
	case reflect.Pointer, reflect.Chan, reflect.Func, reflect.Map, reflect.Slice, reflect.Interface:
		return v.IsNil()
	default:
		return false
	}
}

func canonicalCookieOperation(id string, handler http.Handler) (identityhttp.OperationDescriptor, error) {
	return identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/impersonation", OperationID: id, Handler: handler,
		CSRF:                   identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		MaximumSerializedBytes: 16384,
	})
}
