package organizationhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// ActiveTeamSetNative owns original-cookie and stored-synchronizer admission,
// current membership and team resolution, and the sole keyed durable mutation.
// Invoke admit synchronously once with the current actor after cookie/CSRF
// validation and before protected effects or selection disclosure, including
// keyed recovery. Its context must retain the caller's deadline or an earlier
// one; any admission error must prevent execution.
// It must honor ctx, support concurrent calls and retain no borrowed custody.
// Unknown outcomes require the unchanged original request, never redispatch.
type ActiveTeamSetNative interface {
	TeamActiveSet(context.Context, organization.TeamActiveSetRequest, string, func(context.Context, identity.UserID) error) (organization.TeamActiveSetResult, error)
}

// ActiveTeamSetConfig explicitly selects the original ordinary cookie profile.
// Sessions supplies current exact-session actor custody for shared SafeRate;
// Native retains final session, CSRF, membership and persistence authority.
// Owners are borrowed and concurrent-safe; Now must be trusted and prompt.
// MaximumDuration is 1ms..30s and never extends an earlier request deadline.
type ActiveTeamSetConfig struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	SafeRate        *identityhttp.SafeRateLimiter
	Cookie          session.CookiePolicy
	TrustedOrigins  []identityhttp.Origin
	Native          ActiveTeamSetNative
	Now             func() time.Time
	MaximumDuration time.Duration
}

type activeTeamSetState struct {
	request    organization.TeamActiveSetRequest
	credential session.Credential
	facts      identityhttp.NetworkFacts
	observed   session.GetResult
	actor      identity.UserID
}

// NewActiveTeamSetOperation builds only POST /v1/organization/team/active-set,
// without mounting, IO or default feature selection. JSON requires teamID or
// explicit null; tenant, actor and expected session come only from native cookie
// observation. Exact HTTPS Origin, stored-session CSRF and one unchanged key are
// mandatory. No cookie, credential, authority grant or automatic retry is issued.
func NewActiveTeamSetOperation(c ActiveTeamSetConfig) (identityhttp.OperationDescriptor, error) {
	if nilService(c.Native) || !c.Sessions.Configured() || !c.SafeRate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[activeTeamSetState]{
		MaximumDuration: c.MaximumDuration, Reject: reject,
		Decode: func(r *http.Request) (activeTeamSetState, error) {
			return decodeActiveTeamSet(r, cookie.Name, network, decoder, origins, csrf)
		},
		Authenticate: func(r *http.Request, state activeTeamSetState) (activeTeamSetState, error) {
			observed, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: state.request.Authentication.TenantID, Credential: state.credential})
			if err != nil {
				return state, identityhttp.ErrUnavailable
			}
			if !observed.Authenticated || observed.ValidateAt(c.Now()) != nil {
				return state, requestFailure{status: 403, code: "forbidden"}
			}
			source, err := observed.Session.Bindings()
			if err != nil || source.TenantID != state.request.Authentication.TenantID || source.Authentication.Kind == session.AuthenticationAnonymous {
				return state, requestFailure{status: 403, code: "forbidden"}
			}
			state.observed, state.actor, state.request.SessionID = observed, source.UserID, source.SessionID
			if state.request.Validate() != nil {
				return state, identityhttp.ErrUnavailable
			}
			return state, nil
		},
		Admit: func(r *http.Request, state activeTeamSetState) error {
			// The native owner must validate current cookie and stored CSRF
			// before invoking the caller-bound rate admission in Handle.
			if r.Context().Err() != nil || state.observed.ValidateAt(c.Now()) != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, state activeTeamSetState) {
			if r.Context().Err() != nil || state.observed.ValidateAt(c.Now()) != nil {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			var attempted, admitted bool
			var admissionError error
			outerDeadline, bounded := r.Context().Deadline()
			result, err := c.Native.TeamActiveSet(r.Context(), state.request, state.facts.ClientIP().String(), func(ctx context.Context, actor identity.UserID) error {
				if attempted {
					admissionError = identityhttp.ErrUnavailable
					return admissionError
				}
				attempted = true
				if !bounded || ctx == nil || ctx.Err() != nil || r.Context().Err() != nil || actor != state.actor || state.observed.ValidateAt(c.Now()) != nil {
					admissionError = identityhttp.ErrUnavailable
					return admissionError
				}
				if deadline, ok := ctx.Deadline(); !ok || deadline.After(outerDeadline) {
					admissionError = identityhttp.ErrUnavailable
					return admissionError
				}
				rate, err := c.SafeRate.Admit(ctx, state.facts, string(organization.TeamActiveSet), actor)
				if errors.Is(err, identityhttp.ErrRateLimited) {
					admissionError = requestFailure{status: 429, code: "rate_limited", retry: rate.RetryAfter}
				} else if err != nil || !rate.Allowed || ctx.Err() != nil || r.Context().Err() != nil || state.observed.ValidateAt(c.Now()) != nil {
					admissionError = identityhttp.ErrUnavailable
				} else {
					admitted = true
				}
				return admissionError
			})
			if admissionError != nil {
				reject(w, r, admissionError)
				return
			}
			var unknown identity.UnknownCommitError
			if r.Context().Err() != nil || errors.As(err, &unknown) || state.observed.ValidateAt(c.Now()) != nil {
				reject(w, r, requestFailure{status: 503, code: "outcome_unknown"})
				return
			}
			if err != nil {
				status, code := domainFailure(err)
				reject(w, r, requestFailure{status: status, code: code})
				return
			}
			if !admitted {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			selection := result.Selection
			if selection.SessionID != state.request.SessionID || !validActiveTeamResult(selection.TeamID) {
				reject(w, r, identityhttp.ErrUnavailable)
				return
			}
			var team *organization.ID
			if selection.TeamID.Present {
				team = &selection.TeamID.Value
			}
			writeJSON(w, http.StatusOK, struct {
				TeamID *organization.ID `json:"teamID"`
			}{TeamID: team})
		},
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "organization", OperationID: string(organization.TeamActiveSet), Handler: &protectedPipeline{pipeline: pipeline},
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: maximumResponseBytes,
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = activeTeamSetWire(cookie.Name)
	return op, nil
}

func decodeActiveTeamSet(r *http.Request, cookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, origins *identityhttp.OriginGuard, csrf *identityhttp.CSRFDecoder) (activeTeamSetState, error) {
	var state activeTeamSetState
	if r == nil || r.URL == nil {
		return state, identityhttp.ErrInvalidInput
	}
	const path = "/v1/organization/team/active-set"
	if r.URL.Path != path || r.URL.RawPath != "" || r.URL.EscapedPath() != path {
		return state, requestFailure{status: 404, code: "not_found"}
	}
	if r.Method != http.MethodPost {
		return state, requestFailure{status: 405, code: "method_not_allowed", allow: http.MethodPost}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return state, identityhttp.ErrInvalidInput
	}
	key, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	if err != nil {
		return state, identityhttp.ErrInvalidInput
	}
	custody, present, err := decoder.CookieBearer(r, cookie, identityhttp.HeaderOptional)
	if err != nil {
		return state, identityhttp.ErrInvalidInput
	}
	if !present {
		return state, requestFailure{status: 403, code: "forbidden"}
	}
	token, err := session.ParseToken(custody.Token())
	if err != nil {
		return state, identityhttp.ErrInvalidInput
	}
	state.credential, err = session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return state, identityhttp.ErrInvalidInput
	}
	state.facts, err = network.Resolve(r)
	if err != nil {
		return state, networkFailure(err)
	}
	if state.facts.Realm() != identityhttp.RealmTenant {
		return state, requestFailure{status: 421, code: "misdirected_request"}
	}
	if state.facts.Scheme() != "https" {
		return state, identityhttp.ErrInvalidInput
	}
	if _, err := origins.CheckBound(r, identityhttp.Origin(state.facts.Origin())); err != nil {
		return state, requestFailure{status: 403, code: "forbidden"}
	}
	proof, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
	if err != nil {
		return state, requestFailure{status: 403, code: "forbidden"}
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	if err != nil {
		return state, identityhttp.ErrInvalidInput
	}
	team, err := decodeTeamActiveSelection(fields)
	if err != nil {
		return state, err
	}
	correlation, err := identity.NewCommandID()
	if err != nil {
		return state, identityhttp.ErrUnavailable
	}
	state.request = organization.TeamActiveSetRequest{
		Authentication: organization.TeamActiveSetAuthentication{TenantID: state.facts.TenantID(), Cookie: custody, CSRF: proof},
		TeamID:         organization.OptionalTeamID{Present: team != "", Value: team}, IdempotencyKey: key, CorrelationID: string(correlation),
	}
	return state, nil
}

func validActiveTeamResult(team organization.OptionalTeamID) bool {
	if !team.Present {
		return team.Value == ""
	}
	_, err := identity.ParseSubjectID(string(team.Value))
	return err == nil
}

// Format omits borrowed native owners and runtime custody.
func (ActiveTeamSetConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organizationhttp.ActiveTeamSetConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime configuration export.
func (ActiveTeamSetConfig) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText refuses implicit runtime configuration export.
func (ActiveTeamSetConfig) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
