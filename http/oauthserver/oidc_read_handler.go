package oauthserverhttp

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	oauth "github.com/faustbrian/go-oauth-server"
)

type oidcReadInput struct {
	facts  identityhttp.NetworkFacts
	bearer oauth.UserInfoBearerRequest
}

func (oidcReadInput) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.oidcReadInput(redacted)"))
}
func (oidcReadInput) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (oidcReadInput) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

func oidcReadPath(action string) string {
	switch action {
	case "discovery-oidc":
		return "/.well-known/openid-configuration"
	case "jwks":
		return "/.well-known/jwks.json"
	case "userinfo":
		return "/oauth2/userinfo"
	default:
		return ""
	}
}

func newOIDCReadHandler(c OIDCReadFeatureConfig, action, issuer string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, rate *transport.Rate) (http.Handler, error) {
	path := oidcReadPath(action)
	if path == "" {
		return nil, identityhttp.ErrInvalidInput
	}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[oidcReadInput]{MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (oidcReadInput, error) {
			var in oidcReadInput
			invalid := transport.Failure{Status: 400, Code: "invalid_request"}
			if r == nil || r.URL == nil || r.URL.Path != path || r.URL.RawPath != "" {
				return in, transport.Failure{Status: 404, Code: "invalid_request"}
			}
			if r.Method != http.MethodGet {
				return in, transport.Failure{Status: 405, Code: "invalid_request"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength != 0 || r.Body != nil && r.Body != http.NoBody {
				return in, invalid
			}
			for name := range r.Header {
				if strings.EqualFold(name, "Content-Type") {
					return in, invalid
				}
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return in, invalid
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Scheme() != "https" || facts.Origin() != issuer {
				return in, transport.Failure{Status: 421, Code: "invalid_request"}
			}
			in.facts = facts
			if action == "userinfo" {
				if retry, err := rate.AdmitUserInfo(r.Context(), facts); err != nil {
					return in, transport.RateFailure(retry, err)
				}
				bearer, present, err := decoder.Bearer(r, identityhttp.HeaderOptional)
				if err != nil {
					return in, invalid
				}
				if !present {
					// RFC6750 section3.1 omits an error code when no credential
					// was supplied. Cookies never supply alternative authority.
					return in, transport.Failure{Status: 401}
				}
				in.bearer.AccessToken = bearer.Token()
			} else if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
				return in, invalid
			}
			return in, nil
		},
		// Native UserInfo owns actual token authentication and current authority
		// immediately before projection; these public stages invent no identity.
		Authenticate: func(_ *http.Request, in oidcReadInput) (oidcReadInput, error) { return in, nil },
		Admit: func(r *http.Request, in oidcReadInput) error {
			if action == "userinfo" {
				return r.Context().Err()
			}
			out, err := c.SafeRate.Admit(r.Context(), in.facts, "identity.oauth-server."+action, "")
			if err != nil {
				return transport.RateFailure(out.RetryAfter, err)
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in oidcReadInput) {
			var out any
			var err error
			switch action {
			case "discovery-oidc":
				out, err = c.Service.Discovery(r.Context())
			case "jwks":
				// The native owner durably publishes before projecting its
				// actual keys. HTTP neither filters nor activates them.
				out, err = c.Service.JWKS(r.Context())
			case "userinfo":
				out, err = c.Service.UserInfoByBearer(r.Context(), in.bearer)
			}
			if err != nil || r.Context().Err() != nil {
				if r.Context().Err() != nil {
					err = r.Context().Err()
				} else if action != "userinfo" {
					// A failed public projection is unavailable, not a request
					// for a bearer credential or a key-policy override.
					err = oauth.ErrUnavailable
				}
				oidcReadReject(w, r, err)
				return
			}
			transport.WriteJSON(w, 200, out)
		}, Reject: oidcReadReject})
}

func oidcReadReject(w http.ResponseWriter, r *http.Request, err error) {
	failure := transport.ProtocolError(err)
	if errors.Is(err, oauth.ErrAccessDenied) || errors.Is(err, oauth.ErrInvalidGrant) || errors.Is(err, oauth.ErrInvalidClient) {
		failure = transport.Failure{Status: 401, Code: "invalid_token"}
	} else if errors.Is(err, oauth.ErrInvalidScope) {
		failure = transport.Failure{Status: 403, Code: "insufficient_scope"}
	}
	if failure.Status == 401 || failure.Code == "insufficient_scope" {
		challenge := `Bearer realm="oauth2"`
		if failure.Code != "" {
			challenge += `, error="` + failure.Code + `"`
		}
		w.Header().Set("WWW-Authenticate", challenge)
	} else if failure.Status == 405 {
		w.Header().Set("Allow", "GET")
	} else {
		transport.Reject(w, r, failure)
		return
	}
	body := map[string]string{}
	if failure.Code != "" {
		body["error"] = failure.Code
	}
	transport.WriteJSON(w, failure.Status, body)
}
