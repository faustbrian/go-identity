package transport

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauth "github.com/faustbrian/go-oauth-server"
)

type protocolInput struct {
	facts      identityhttp.NetworkFacts
	client     string
	credential oauth.ClientAuthentication
	token      oauth.TokenRequest
	key        identity.IdempotencyKey
	devicePoll DevicePoll
	inspect    oauth.IntrospectRequest
	revoke     oauth.RevokeRequest
}

func (*protocolInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthserverhttp.input(redacted)")
}

// Failure is a redacted, bounded transport denial shared with device handlers.
type Failure struct {
	Status int
	Code   string
	Retry  time.Duration
}

func (f Failure) Error() string { return "oauthserverhttp: " + f.Code }

// ProtocolError maps native and HTTP failures to their redacted wire identity.
func ProtocolError(err error) Failure {
	var f Failure
	if errors.As(err, &f) {
		return f
	}
	switch {
	case errors.Is(err, oauth.ErrInvalidClient):
		return Failure{Status: 401, Code: "invalid_client"}
	case errors.Is(err, oauth.ErrUnsupportedGrant):
		return Failure{Status: 400, Code: "unsupported_grant_type"}
	case errors.Is(err, oauth.ErrInvalidScope):
		return Failure{Status: 400, Code: "invalid_scope"}
	case errors.Is(err, oauth.ErrInvalidGrant), errors.Is(err, oauth.ErrAccessDenied):
		return Failure{Status: 400, Code: "invalid_grant"}
	case errors.Is(err, oauth.ErrInvalidRequest), errors.Is(err, identityhttp.ErrInvalidInput):
		return Failure{Status: 400, Code: "invalid_request"}
	default:
		return Failure{Status: 503, Code: "temporarily_unavailable"}
	}
}

// RateFailure maps the shared admission owner's denial without exposing keys.
func RateFailure(retry time.Duration, err error) error {
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return Failure{Status: 429, Code: "temporarily_unavailable", Retry: retry}
	}
	return Failure{Status: 503, Code: "temporarily_unavailable"}
}

// Reject serializes one no-store protocol failure and its required headers.
func Reject(w http.ResponseWriter, _ *http.Request, err error) {
	f := ProtocolError(err)
	if f.Status == 401 {
		w.Header().Set("WWW-Authenticate", `Basic realm="oauth2"`)
	}
	if f.Status == 405 {
		w.Header().Set("Allow", "POST")
	}
	if f.Retry > 0 {
		w.Header().Set("Retry-After", strconv.FormatInt(int64((min(max(f.Retry, time.Second), time.Hour)+time.Second-1)/time.Second), 10))
	}
	WriteJSON(w, f.Status, struct {
		Error string `json:"error"`
	}{f.Code})
}

// WriteJSON bounds serialized output and applies the protocol no-store policy.
func WriteJSON(w http.ResponseWriter, status int, value any) {
	body, err := json.Marshal(value)
	if err != nil || len(body) > 16384 {
		status, body = 503, []byte(`{"error":"temporarily_unavailable"}`)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// NewProtocolHandler retains one strict decode/authentication/admission pipeline.
func NewProtocolHandler(c FeatureConfig, action, issuer string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, rate *Rate, selected DeviceSelection, profile TokenGrantProfile) (http.Handler, error) {
	publicClientAllowed := profile.acceptsPublicClient(action)
	rejectInput := Reject
	if selected != nil {
		if action != "token" || selected.Validate(issuer) != nil || profile != CredentialsGrantProfile {
			return nil, identityhttp.ErrInvalidInput
		}
		rejectInput = selected.Reject
	}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[*protocolInput]{MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (*protocolInput, error) {
			if r == nil || r.URL == nil || r.URL.Path != "/oauth2/"+action || r.URL.RawPath != "" {
				return nil, Failure{Status: 404, Code: "invalid_request"}
			}
			if r.Method != "POST" {
				return nil, Failure{Status: 405, Code: "invalid_request"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || len(r.Trailer) != 0 {
				return nil, oauth.ErrInvalidRequest
			}
			keyPolicy := identityhttp.HeaderForbidden
			if action == "token" && profile.keyedAPIKeyExchange() {
				keyPolicy = identityhttp.HeaderRequired
			}
			key, _, err := decoder.IdempotencyKey(r, keyPolicy)
			if err != nil {
				return nil, oauth.ErrInvalidRequest
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Scheme() != "https" || facts.Origin() != issuer {
				return nil, Failure{Status: 421, Code: "invalid_request"}
			}
			if selected == nil {
				if retry, err := rate.AdmitIP(r.Context(), facts, action); err != nil {
					return nil, RateFailure(retry, err)
				}
			}
			fields, formErr := decoder.Form(r)
			devicePoll := selected != nil && formErr == nil && selected.SelectsToken(fields)
			if selected != nil {
				// A shared path does not share rate budgets between grants.
				// Decode the bounded form once to select the exact IP bucket;
				// native device polling independently enforces its own interval.
				var retry time.Duration
				if devicePoll {
					retry, err = rate.AdmitDevicePoll(r.Context(), facts.ClientIP().String())
				} else {
					retry, err = rate.AdmitIP(r.Context(), facts, action)
				}
				if err != nil {
					return nil, RateFailure(retry, err)
				}
			}
			if formErr != nil {
				return nil, oauth.ErrInvalidRequest
			}
			var headers []string
			var authorizationHeaders int
			for name, values := range r.Header {
				if strings.EqualFold(name, "Proxy-Authorization") {
					return nil, oauth.ErrInvalidRequest
				}
				if strings.EqualFold(name, "Authorization") {
					authorizationHeaders++
					headers = append(headers, values...)
				}
			}
			if devicePoll {
				poll, err := selected.DecodeToken(fields, headers, authorizationHeaders, facts)
				if err != nil {
					return nil, err
				}
				return &protocolInput{facts: facts, devicePoll: poll}, nil
			}
			basicHeader := authorizationHeaders == 1 && len(headers) == 1
			publicForm := publicClientAllowed && authorizationHeaders == 0
			if !basicHeader && !publicForm {
				return nil, oauth.ErrInvalidClient
			}
			in := &protocolInput{facts: facts, key: key}
			raw := fields.Encode()
			switch action {
			case "token":
				if !c.Token {
					return nil, oauth.ErrUnsupportedGrant
				}
				if profile == LegacyUserAPIKeyExchangeGrantProfile {
					in.token, err = oauth.ParseAPIKeyExchangeForm(raw, headers, oauth.APIKeyExchangePolicy{LegacySHA256: true})
				} else {
					in.token, err = oauth.ParseTokenFormWithClientAuthentication(raw, headers)
				}
				workloadExchange := profile == WorkloadExchangeGrantProfile && in.token.GrantType == oauth.TokenExchangeGrant && in.token.SubjectTokenType == oauth.AccessTokenType
				keyedAPIKeyExchange := profile.keyedAPIKeyExchange() && in.token.GrantType == oauth.TokenExchangeGrant &&
					(in.token.SubjectTokenType == oauth.APIKeyTokenType || in.token.SubjectTokenType == oauth.AccessTokenType)
				credentialsGrant := (profile == CredentialsGrantProfile || profile == WorkloadExchangeGrantProfile) && in.token.GrantType == oauth.ClientCredentialsGrant
				humanCodeGrant := profile.humanCode() && (in.token.GrantType == oauth.AuthorizationCodeGrant || in.token.GrantType == oauth.RefreshTokenGrant)
				humanExchangeGrant := profile == ConfidentialCodeAndHumanExchangeGrantProfile && in.token.GrantType == oauth.TokenExchangeGrant && in.token.SubjectTokenType == oauth.AccessTokenType
				if err == nil && !credentialsGrant && !workloadExchange && !keyedAPIKeyExchange && !humanCodeGrant && !humanExchangeGrant {
					return nil, oauth.ErrUnsupportedGrant
				}
				in.client, in.credential, in.token.Network = in.token.ClientID, in.token.ClientAuthentication, facts.ClientIP().String()
			case "introspect":
				in.inspect, err = oauth.ParseIntrospectionForm(raw, headers)
				in.client, in.credential = in.inspect.ClientID, in.inspect.ClientAuthentication
			case "revoke":
				in.revoke, err = oauth.ParseRevocationForm(raw, headers)
				in.client, in.credential, in.revoke.Network = in.revoke.ClientID, in.revoke.ClientAuthentication, facts.ClientIP().String()
			default:
				return nil, oauth.ErrInvalidRequest
			}
			if err != nil {
				return nil, err
			}
			if in.credential.Method() != "client_secret_basic" && !(publicForm && in.credential.Method() == "none") {
				return nil, oauth.ErrInvalidClient
			}
			return in, nil
		},
		Authenticate: func(r *http.Request, in *protocolInput) (*protocolInput, error) {
			if in.devicePoll != nil {
				// Poll reauthenticates the exact device client and atomically
				// enforces native per-device polling policy in its own use case.
				return in, nil
			}
			if err := c.Service.AuthenticateClient(r.Context(), in.client, in.credential); err != nil {
				if errors.Is(err, oauth.ErrInvalidRequest) || errors.Is(err, oauth.ErrAccessDenied) {
					err = oauth.ErrInvalidClient
				}
				return nil, err
			}
			return in, nil
		},
		Admit: func(r *http.Request, in *protocolInput) error {
			if in.devicePoll != nil {
				return r.Context().Err()
			}
			if publicClientAllowed && in.credential.Method() == "none" {
				// The earlier trusted IP debit covers the public form. A
				// registered public ID is not a Basic authentication proof.
				return r.Context().Err()
			}
			retry, err := rate.AdmitClient(r.Context(), in.facts, action, in.client)
			if err != nil {
				return RateFailure(retry, err)
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in *protocolInput) {
			switch action {
			case "token":
				if in.devicePoll != nil {
					in.devicePoll(w, r)
					return
				}
				var out oauth.TokenResult
				var err error
				var issuedType string
				if in.token.GrantType == oauth.TokenExchangeGrant {
					issuedType = oauth.AccessTokenType
					switch profile {
					case WorkloadExchangeGrantProfile:
						out, err = c.Service.ExchangeWorkloadAccess(r.Context(), in.token)
					case ConfidentialCodeAndHumanExchangeGrantProfile:
						out, err = c.Service.ExchangeHumanAccess(r.Context(), in.token)
					case ModernUserAPIKeyExchangeGrantProfile:
						out, err = c.Service.ExchangeModernUserAPIKeyAccessKeyed(r.Context(), in.token, in.key)
					case ModernOrganizationAPIKeyExchangeGrantProfile:
						out, err = c.Service.ExchangeModernOrganizationAPIKeyAccessKeyed(r.Context(), in.token, in.key)
					case LegacyUserAPIKeyExchangeGrantProfile:
						out, err = c.Service.ExchangeLegacyUserAPIKeyAccessKeyed(r.Context(), in.token, in.key)
					default:
						Reject(w, r, oauth.ErrUnsupportedGrant)
						return
					}
				} else {
					out, err = c.Service.Token(r.Context(), in.token)
				}
				if err != nil {
					Reject(w, r, err)
					return
				}
				if profile.keyedAPIKeyExchange() && out.Outcome == identity.CommitOutcomeCommitted && out.Replayed {
					Reject(w, r, oauth.ErrInvalidGrant)
					return
				}
				if profile.humanCode() && in.token.GrantType != oauth.TokenExchangeGrant {
					writeConfidentialCodeToken(w, r, c.Now(), out)
					return
				}
				now := c.Now()
				if r.Context().Err() != nil || now.IsZero() || out.Outcome != identity.CommitOutcomeCommitted || out.Replayed || !now.Before(out.ExpiresAt) || out.RefreshToken != (oauth.Token{}) || out.IDToken != (oauth.IDToken{}) || out.IssuedTokenType != issuedType {
					Reject(w, r, oauth.ErrUnavailable)
					return
				}
				wire, err := out.AccessToken.Reveal()
				if err != nil {
					Reject(w, r, oauth.ErrUnavailable)
					return
				}
				WriteJSON(w, 200, struct {
					AccessToken     string `json:"access_token"`
					TokenType       string `json:"token_type"`
					ExpiresIn       int64  `json:"expires_in"`
					Scope           string `json:"scope"`
					IssuedTokenType string `json:"issued_token_type,omitempty"`
				}{wire, "Bearer", int64(out.ExpiresAt.Sub(now) / time.Second), strings.Join(out.Scopes, " "), issuedType})
			case "introspect":
				out, err := c.Service.Introspect(r.Context(), in.inspect)
				if err != nil || r.Context().Err() != nil {
					if err == nil {
						err = oauth.ErrUnavailable
					}
					Reject(w, r, err)
					return
				}
				WriteJSON(w, 200, out)
			case "revoke":
				out, err := c.Service.Revoke(r.Context(), in.revoke)
				if err != nil || r.Context().Err() != nil || out.Outcome != identity.CommitOutcomeCommitted {
					if err == nil {
						err = oauth.ErrUnavailable
					}
					Reject(w, r, err)
					return
				}
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Pragma", "no-cache")
				w.WriteHeader(200)
			}
		}, Reject: rejectInput})
}
