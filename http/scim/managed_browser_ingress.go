package scimhttp

import (
	"errors"
	"net/http"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

type managedBrowserIngress struct {
	network *identityhttp.NetworkResolver
	decoder *identityhttp.RequestDecoder
	origin  *identityhttp.OriginGuard
	csrf    *identityhttp.CSRFDecoder
	cookie  string
}

func newManagedBrowserIngress(networkConfig identityhttp.NetworkConfig, origins []identityhttp.Origin, cookie string, maximum uint64) (managedBrowserIngress, error) {
	network, err := identityhttp.NewNetworkResolver(networkConfig)
	if err != nil {
		return managedBrowserIngress{}, err
	}
	limits := networkConfig.Limits
	limits.MaximumBodyBytes = min(limits.MaximumBodyBytes, maximum)
	limits.MaximumDecodedBytes = min(limits.MaximumDecodedBytes, maximum)
	decoder, err := identityhttp.NewRequestDecoder(limits)
	if err != nil {
		return managedBrowserIngress{}, err
	}
	origin, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{
		Network: network, TrustedOrigins: origins, RefererFallback: identityhttp.RefererFallbackDeny,
	})
	if err != nil {
		return managedBrowserIngress{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origin, FormField: "csrf_token"})
	if err != nil {
		return managedBrowserIngress{}, err
	}
	return managedBrowserIngress{network: network, decoder: decoder, origin: origin, csrf: csrf, cookie: cookie}, nil
}

type managedBrowserInput struct {
	facts          identityhttp.NetworkFacts
	authentication organization.Authentication
	key            identity.IdempotencyKey
}

func (h managedBrowserIngress) read(r *http.Request, path string, keyRule identityhttp.HeaderRequirement) (in managedBrowserInput, err error) {
	if r.URL == nil || r.URL.Path != path || r.URL.EscapedPath() != r.URL.Path {
		return in, managedReadFailure{status: http.StatusNotFound, code: "not_found"}
	}
	if r.Method != http.MethodPost {
		return in, managedReadFailure{status: http.StatusMethodNotAllowed, code: "method_not_allowed"}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return in, identityhttp.ErrInvalidInput
	}
	in.facts, err = h.network.Resolve(r)
	if err != nil {
		return in, err
	}
	if in.facts.Scheme() != "https" || in.facts.Realm() != identityhttp.RealmTenant {
		return in, identity.ForbiddenError{}
	}
	if _, err := h.origin.CheckBound(r, identityhttp.Origin(in.facts.Origin())); err != nil {
		return in, identity.ForbiddenError{}
	}
	if _, _, err := h.decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return in, identityhttp.ErrInvalidInput
	}
	in.key, _, err = h.decoder.IdempotencyKey(r, keyRule)
	if err != nil {
		return in, identityhttp.ErrInvalidInput
	}
	in.authentication.Bearer, _, err = h.decoder.CookieBearer(r, h.cookie, identityhttp.HeaderRequired)
	if err != nil {
		return in, managedReadFailure{status: http.StatusUnauthorized, code: "unauthenticated"}
	}
	in.authentication.TenantID = in.facts.TenantID()
	return in, nil
}

// Invoke after closed JSON decoding so a form/body channel never participates.
// Native Work, not the ingress parser, authenticates the stored synchronizer.
func (h managedBrowserIngress) synchronizer(r *http.Request) (session.CSRFToken, error) {
	token, _, err := identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return session.CSRFToken{}, identity.ForbiddenError{}
	}
	return token, nil
}

func managedBrowserMutationReject(w http.ResponseWriter, r *http.Request, err error) {
	var failure managedReadFailure
	if errors.As(err, &failure) && failure.status == http.StatusUnauthorized {
		// Other managed routes may challenge with Bearer; this one cannot.
		managedReadWrite(w, http.StatusUnauthorized, []byte(`{"error":"unauthenticated"}`))
		return
	}
	managedMutationReject(w, r, err)
}
