package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const profileGetOperation = "identity.profile.get"
const profileGetPath = "/v1/profile/get"

// Native fields have a 256 KiB aggregate budget; allow JSON escaping overhead
// plus bounded profile metadata without truncating an authorized projection.
const profileGetMaxBytes = 2 << 20

// ProfileGetService reads the authenticated subject's self-service profile under
// current policy. It must remain bounded and safe for concurrent calls.
// Implementations return only native permission-filtered ProfileGetResult
// projections. A repository or an unredacted storage adapter is not this seam.
type ProfileGetService interface {
	ProfileGet(context.Context, identity.ProfileGetRequest) (identity.ProfileGetResult, error)
}

// ProfileGetConfig selects only an HTTPS read of the original cookie user's
// profile. The primary session reader, identity service, safe limiter and
// prompt clock are borrowed for the lifetime of the handler.
type ProfileGetConfig struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Profile         ProfileGetService
	Rate            *identityhttp.SafeRateLimiter
	Cookie          session.CookiePolicy
	PolicyRevision  authorization.Revision
	Now             func() time.Time
	MaximumDuration time.Duration
}

// Format omits the borrowed session and policy owners.
func (ProfileGetConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sessionhttp.ProfileGetConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime configuration export.
func (ProfileGetConfig) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText refuses implicit runtime configuration export.
func (ProfileGetConfig) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

type profileGetInput struct {
	facts      identityhttp.NetworkFacts
	credential session.Credential
	original   session.GetResult
	user       identity.UserID
}

// ProfileView is an explicitly redacted self-service HTTP projection. Versions
// are decimal strings so browser consumers preserve all uint64 values.
type ProfileView struct {
	ID               identity.UserID    `json:"id"`
	Name             string             `json:"name"`
	Image            string             `json:"image"`
	Version          uint64             `json:"version,string"`
	AdditionalFields []ProfileFieldView `json:"additionalFields"`
}

type profileGetFailure struct {
	status int
	code   string
	retry  time.Duration
}

func (e profileGetFailure) Error() string { return e.code }

// NewProfileGetFeature constructs the canonical current-subject GET and its
// OpenAPI contract without I/O. No tenant, target, privileged lifecycle field,
// alternate credential, mutation or implicit registration is exposed.
func NewProfileGetFeature(c ProfileGetConfig) (identityhttp.Feature, error) {
	if !c.Sessions.Configured() || adminStatusMissing(c.Profile) || !c.Rate.Configured() || c.PolicyRevision == 0 || c.Now == nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	h, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[profileGetInput]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (profileGetInput, error) {
			return decodeProfileGet(r, network, decoder, cookie.Name)
		},
		Authenticate: c.authenticateProfileGet,
		Admit:        c.admitProfileGet,
		Handle:       c.serveProfileGet,
		Reject:       rejectProfileGet,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity", OperationID: profileGetOperation, Handler: h,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: profileGetMaxBytes,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = profileGetWire(cookie.Name)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity", Operations: []identityhttp.OperationDescriptor{op}})
}

func decodeProfileGet(r *http.Request, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, cookie string) (input profileGetInput, err error) {
	if r.URL.Path != profileGetPath || r.URL.EscapedPath() != profileGetPath {
		return input, profileGetFailure{status: 404, code: "not_found"}
	}
	if r.Method != http.MethodGet {
		return input, profileGetFailure{status: 405, code: "method_not_allowed"}
	}
	if !localePreferenceEnvelope(r, cookie, false) || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || (r.Body != nil && r.Body != http.NoBody) {
		return input, identityhttp.ErrInvalidInput
	}
	if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return input, identityhttp.ErrInvalidInput
	}
	input.facts, err = network.Resolve(r)
	if err != nil || input.facts.Realm() != identityhttp.RealmTenant || input.facts.Scheme() != "https" {
		return input, profileGetFailure{status: 421, code: "misdirected_request"}
	}
	bearer, present, err := decoder.CookieBearer(r, cookie, identityhttp.HeaderOptional)
	if err != nil {
		return input, identityhttp.ErrInvalidInput
	}
	if !present {
		return input, identity.ForbiddenError{}
	}
	token, err := session.ParseToken(bearer.Token())
	if err != nil {
		return input, identityhttp.ErrInvalidInput
	}
	input.credential, err = session.NewCredential(session.CredentialCookie, token)
	return input, err
}

func (c ProfileGetConfig) authenticateProfileGet(r *http.Request, input profileGetInput) (profileGetInput, error) {
	original, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: input.facts.TenantID(), Credential: input.credential})
	if err != nil {
		return input, err
	}
	if original.ValidateAt(c.Now()) != nil {
		return input, identity.ForbiddenError{}
	}
	bindings, err := original.Session.Bindings()
	if err != nil || bindings.TenantID != input.facts.TenantID() || bindings.Authentication.Kind == session.AuthenticationAnonymous {
		return input, identity.ForbiddenError{}
	}
	input.original, input.user = original, bindings.UserID
	return input, nil
}

func (c ProfileGetConfig) admitProfileGet(r *http.Request, input profileGetInput) error {
	result, err := c.Rate.Admit(r.Context(), input.facts, profileGetOperation, input.user)
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return profileGetFailure{status: 429, code: "rate_limited", retry: result.RetryAfter}
	}
	if err != nil || !result.Allowed || input.original.ValidateAt(c.Now()) != nil {
		return identityhttp.ErrUnavailable
	}
	return nil
}

func (c ProfileGetConfig) serveProfileGet(w http.ResponseWriter, r *http.Request, input profileGetInput) {
	if input.original.ValidateAt(c.Now()) != nil {
		rejectProfileGet(w, r, identityhttp.ErrUnavailable)
		return
	}
	tenant := input.facts.TenantID()
	caller := authorization.DecisionContext{
		PolicyRevision: c.PolicyRevision, CorrelationID: profileGetOperation,
		Request: authorization.Request{
			Tenant: authorization.TenantID(tenant), Action: profileGetOperation,
			Subject:  authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(input.user)},
			Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(input.user)},
		},
	}
	result, err := c.Profile.ProfileGet(r.Context(), identity.ProfileGetRequest{TenantID: tenant, Context: caller})
	if err != nil {
		rejectProfileGet(w, r, err)
		return
	}
	view, err := profileGetView(result, tenant, input.user)
	if err != nil {
		rejectProfileGet(w, r, err)
		return
	}
	body, err := json.Marshal(struct {
		User    ProfileView `json:"user"`
		Version uint64      `json:"version,string"`
	}{User: view, Version: result.Version})
	if err != nil || len(body) > profileGetMaxBytes || r.Context().Err() != nil || input.original.ValidateAt(c.Now()) != nil {
		rejectProfileGet(w, r, identityhttp.ErrUnavailable)
		return
	}
	writeProfileGet(w, http.StatusOK, body)
}

// ProfileFieldView preserves the native scalar/list tag without projecting
// unused union arms. Integer values are decimal strings, times are UTC RFC3339.
// Value is bounded JSON produced by this transport, not arbitrary native JSON.
type ProfileFieldView struct {
	Name  string                 `json:"name"`
	Kind  identity.AttributeKind `json:"kind"`
	Value json.RawMessage        `json:"value"`
}

// Format suppresses personal profile data in diagnostics.
func (ProfileView) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sessionhttp.ProfileView(redacted)"))
}

// Format suppresses personal additional fields in diagnostics.
func (ProfileFieldView) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("sessionhttp.ProfileFieldView(redacted)"))
}

func profileGetView(result identity.ProfileGetResult, tenant identity.TenantID, user identity.UserID) (ProfileView, error) {
	p := result.User
	if p.ID != user || p.TenantID != tenant || result.Version == 0 || p.Version != result.Version || len(p.Name) > 256 || !utf8.ValidString(p.Name) || len(p.Image) > 2048 || !utf8.ValidString(p.Image) || len(p.AdditionalFields) > 123 {
		return ProfileView{}, identityhttp.ErrUnavailable
	}
	view := ProfileView{ID: p.ID, Name: p.Name, Image: p.Image, Version: p.Version, AdditionalFields: make([]ProfileFieldView, 0, len(p.AdditionalFields))}
	budget := 0
	for _, field := range p.AdditionalFields {
		if len(field.Name) == 0 || len(field.Name) > 128 || !utf8.ValidString(field.Name) {
			return ProfileView{}, identityhttp.ErrUnavailable
		}
		for _, prior := range view.AdditionalFields {
			if prior.Name == field.Name {
				return ProfileView{}, identityhttp.ErrUnavailable
			}
		}
		var value any
		switch field.Value.Kind {
		case identity.AttributeString:
			if len(field.Value.Scalar.String) > 4096 || !utf8.ValidString(field.Value.Scalar.String) {
				return ProfileView{}, identityhttp.ErrUnavailable
			}
			value = field.Value.Scalar.String
			budget += len(field.Value.Scalar.String)
		case identity.AttributeBool:
			value = field.Value.Scalar.Bool
		case identity.AttributeInt64:
			value = strconv.FormatInt(field.Value.Scalar.Int64, 10)
		case identity.AttributeTime:
			if field.Value.Scalar.Time.IsZero() {
				return ProfileView{}, identityhttp.ErrUnavailable
			}
			value = field.Value.Scalar.Time.UTC().Format(time.RFC3339Nano)
		case identity.AttributeStringList:
			if len(field.Value.List) > 64 {
				return ProfileView{}, identityhttp.ErrUnavailable
			}
			values := make([]string, 0, len(field.Value.List))
			for _, scalar := range field.Value.List {
				if len(scalar.String) > 4096 || !utf8.ValidString(scalar.String) {
					return ProfileView{}, identityhttp.ErrUnavailable
				}
				values = append(values, scalar.String)
				budget += len(scalar.String)
			}
			value = values
		default:
			return ProfileView{}, identityhttp.ErrUnavailable
		}
		if budget > 256<<10 {
			return ProfileView{}, identityhttp.ErrUnavailable
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return ProfileView{}, identityhttp.ErrUnavailable
		}
		view.AdditionalFields = append(view.AdditionalFields, ProfileFieldView{Name: field.Name, Kind: field.Value.Kind, Value: raw})
	}
	return view, nil
}

func rejectProfileGet(w http.ResponseWriter, _ *http.Request, err error) {
	failure, known := errors.AsType[profileGetFailure](err)
	if !known {
		failure = profileGetFailure{status: 503, code: "unavailable"}
		if _, denied := errors.AsType[identity.ForbiddenError](err); denied {
			failure = profileGetFailure{status: 403, code: "denied"}
		} else if errors.Is(err, identityhttp.ErrInvalidInput) {
			failure = profileGetFailure{status: 400, code: "invalid_request"}
		}
	}
	if failure.status == 405 {
		w.Header().Set("Allow", http.MethodGet)
	}
	if failure.retry > 0 {
		w.Header().Set("Retry-After", strconv.FormatInt(int64((min(failure.retry, time.Hour)+time.Second-1)/time.Second), 10))
	}
	writeProfileGet(w, failure.status, []byte(`{"error":"`+failure.code+`"}`))
}

func writeProfileGet(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
