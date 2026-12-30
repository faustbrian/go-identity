package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// TransferredGetSelection borrows the distinct native target reader for one
// configured HTTPS origin. It cannot grant an ordinary GetResult or make a
// child refreshable. Custom Get middleware is not supported on this selection.
type TransferredGetSelection struct {
	Origin   identityhttp.Origin
	Sessions *session.TransferredSessionService
}

type transferredRead struct {
	input     GetState
	result    session.TransferredSessionGetResult
	principal Principal
}

// transferredDecode decodes a transferred read and refuses any request whose
// resolved origin is not the target, whatever routed it here.
func transferredDecode(decode func(*http.Request) (GetState, error), origin identityhttp.Origin) func(*http.Request) (transferredRead, error) {
	return func(r *http.Request) (transferredRead, error) {
		input, err := decode(r)
		if err == nil && input.facts.Origin() != string(origin) {
			err = getFailure{status: http.StatusMisdirectedRequest, code: "misdirected_request"}
		}
		return transferredRead{input: input}, err
	}
}

func withTransferredTarget(ordinary http.Handler, c GetConfig, target TransferredGetSelection) (http.Handler, error) {
	if target.Sessions == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, err
	}
	if _, err = identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{target.Origin}, RefererFallback: identityhttp.RefererFallbackDeny}); err != nil {
		return nil, err
	}
	c.Transport = session.CredentialBearer
	c.Anonymous, c.Enrichment, c.ReadOnly = nil, nil, nil
	decode, err := newSessionReadDecoder(c, "/v1/session/get")
	if err != nil {
		return nil, err
	}
	reject := func(w http.ResponseWriter, _ *http.Request, err error) {
		failure := getFailure{status: http.StatusServiceUnavailable, code: "unavailable"}
		var specified getFailure
		if errors.As(err, &specified) {
			failure = specified
		} else if errors.Is(err, identityhttp.ErrInvalidInput) {
			failure = getFailure{status: http.StatusBadRequest, code: "invalid_request"}
		}
		if failure.allow != "" {
			w.Header().Set("Allow", failure.allow)
		}
		if failure.retry > 0 {
			refreshRetryAfter(w, failure.retry)
		}
		response(w, failure.status, `{"error":"`+failure.code+`"}`)
	}
	read, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[transferredRead]{
		MaximumDuration: c.MaximumDuration,
		Decode:          transferredDecode(decode, target.Origin),
		Reject:          reject,
		Authenticate: func(r *http.Request, state transferredRead) (transferredRead, error) {
			if !state.input.present {
				return state, nil
			}
			tenant := state.input.facts.TenantID()
			result, err := target.Sessions.Get(r.Context(), session.GetRequest{TenantID: tenant, Credential: state.input.credential}, state.input.facts.Origin())
			if err != nil {
				return state, identityhttp.ErrUnavailable
			}
			state.result = result
			if result.Authenticated() {
				spec, err := result.Record().Bindings()
				if err != nil || spec.TenantID != tenant || result.ValidateAt(state.input.facts.Origin(), c.Now()) != nil {
					return transferredRead{}, identityhttp.ErrUnavailable
				}
				state.principal = Principal{TenantID: spec.TenantID, UserID: spec.UserID}
			}
			return state, nil
		},
		Admit: func(r *http.Request, state transferredRead) error {
			admitted, err := c.Rate.Admit(r.Context(), state.input.facts, "identity.session.get", state.principal.UserID)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return getFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: admitted.RetryAfter}
			}
			if err != nil || !admitted.Allowed {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, state transferredRead) {
			out := GetResponse{}
			if state.result.Authenticated() {
				record := state.result.Record()
				spec, err := record.Bindings()
				now := c.Now()
				lifetime, lifeErr := record.LifetimeAcross(now)
				if err != nil || lifeErr != nil || state.result.ValidateAt(state.input.facts.Origin(), now) != nil {
					reject(w, r, identityhttp.ErrUnavailable)
					return
				}
				out = GetResponse{Authenticated: true, Principal: &state.principal, Session: &Session{ID: spec.SessionID, IssuedAt: spec.IssuedAt.UTC(), LastActivityAt: spec.LastActivityAt.UTC(), ExpiresAt: lifetime.ExpiresAt.UTC(), AbsoluteExpiresAt: lifetime.AbsoluteExpiresAt.UTC()}}
			}
			body, err := json.Marshal(out)
			if err != nil || len(body) > maximumSessionGetResponseBytes {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			delivery, _ := r.Context().Value(readDeliveryKey{}).(*readDelivery)
			delivery.valid = func() bool {
				return r.Context().Err() == nil && (!state.result.Authenticated() || state.result.ValidateAt(state.input.facts.Origin(), c.Now()) == nil)
			}
			response(w, http.StatusOK, string(body))
		},
	})
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		facts, err := network.Resolve(r)
		if err != nil || facts.Origin() != string(target.Origin) {
			ordinary.ServeHTTP(w, r)
			return
		}
		delivery := &readDelivery{}
		r = r.WithContext(context.WithValue(r.Context(), readDeliveryKey{}, delivery))
		serveSessionCookiesChecked(read, w, r, func() []string { return nil }, delivery)
	}), nil
}
