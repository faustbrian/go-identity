package apikeyhttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	identityhttp "github.com/faustbrian/go-identity/http"
)

const verificationOperation = "identity.apikey.verify"
const verificationPath = "/v1/apikey/verify"

// VerificationConfig borrows the actual native AtomicVerifier and its exact
// trusted active modern, Narrow, unlimited, uncached Configuration. Neither
// tenant nor profile is inferred from the bearer: Network owns tenant selection
// and Configuration owns issuer/environment/audience and revision. The native
// owner must retain current owner/tenant/configuration/permission authority and
// atomic effects; do not supply a consumer-written verifier or authority store.
// Rate is the shared rate.auth owner, not a per-handler budget. Borrowed owners
// and prompt Now support concurrent independent calls and outlive the handler.
// MaximumDuration is 1ms..30s; an earlier inbound deadline always wins.
type VerificationConfig struct {
	Network         identityhttp.NetworkConfig
	Verifier        apikey.AtomicVerifier
	Configuration   apikey.Configuration
	Rate            *identityhttp.AuthRateLimiter
	Now             func() time.Time
	MaximumDuration time.Duration
}

// VerificationFeatureConfig independently opts in only explicit API-key
// verification. False selects no contribution and is rejected by the factory;
// the host must omit construction in that case. No request authenticator,
// session login, management, finite quota, legacy or cache profile is selected.
type VerificationFeatureConfig struct {
	VerificationConfig
	Verify bool
}

// VerificationOwner is the authenticated credential owner, not a key creator
// or a human login. Exactly one ID arm is present according to Kind.
type VerificationOwner struct {
	Kind           string                `json:"kind"`
	Version        uint64                `json:"version"`
	UserID         identity.UserID       `json:"userID,omitempty"`
	OrganizationID apikey.OrganizationID `json:"organizationID,omitempty"`
}

// VerificationPrincipal is a copied observation of one native verification.
// It is not a reusable credential, signed proof, session or transport authority.
// Its original timestamps are never renewed, and Permissions are the current
// narrowed grant, not permission inheritance or a grant to impersonate an owner.
type VerificationPrincipal struct {
	KeyID       apikey.KeyID      `json:"keyID"`
	TenantID    identity.TenantID `json:"tenantID"`
	Owner       VerificationOwner `json:"owner"`
	Permissions []string          `json:"permissions"`
	VerifiedAt  time.Time         `json:"verifiedAt"`
	ValidUntil  time.Time         `json:"validUntil"`
}

// VerificationResponse is the success-only safe projection. Quota is always
// null for this unlimited profile; no token balance or debit is invented.
// Failure responses contain only valid:false and a redacted error code.
type VerificationResponse struct {
	Valid     bool                   `json:"valid"`
	Principal *VerificationPrincipal `json:"principal"`
	Quota     *apikey.QuotaMetadata  `json:"quota"`
}

// NewVerificationFeature builds only canonical POST /v1/apikey/verify and its
// executed wire contract. Management and verification contributions share the
// same owner; a host selecting both combines their Operations into one feature.
// Construction performs no network, native verification or rate admission IO.
func NewVerificationFeature(c VerificationFeatureConfig) (identityhttp.Feature, error) {
	if !c.Verify {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	h, err := NewVerificationHandler(c.VerificationConfig)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/apikey", OperationID: verificationOperation, Handler: h,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: maximumResponseBytes,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = verificationWire()
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/apikey", Operations: []identityhttp.OperationDescriptor{op}})
}

type verificationInput struct {
	facts    identityhttp.NetworkFacts
	secret   apikey.Secret
	required []string
}

// NewVerificationHandler freezes trusted network/profile selection and builds
// the standalone strict Authorization Bearer endpoint. JSON contains exactly a
// non-null requiredPermissions array of at most64 entries. Permissions retain
// their case and bytes, are sorted/deduplicated, then validated by the native
// contract. Cookies never supply authority. Query/body credential or tenant,
// profile, candidate, debit, attempt and idempotency overrides are not accepted.
//
// Each admitted request generates one original native attempt and invokes
// VerifyAndConsume once, with zero quota debit. This non-keyed HTTP operation
// never retries, reconciles, creates a session or rediscloses the bearer. An
// unknown outcome gives no authority; native direct recovery remains separate.
func NewVerificationHandler(c VerificationConfig) (http.Handler, error) {
	spec := c.Configuration.Spec()
	supportedProfile := spec.Algorithm == apikey.AlgorithmModernHMACSHA256 && spec.State == apikey.ConfigurationActive && spec.PermissionReduction == apikey.PermissionReductionNarrow && spec.Quota == apikey.QuotaUnlimited && spec.Cache == apikey.CacheDisabled
	if c.Configuration.Validate() != nil || !supportedProfile {
		return nil, identityhttp.ErrInvalidInput
	}
	if missing(c.Verifier) || !c.Rate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return nil, err
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[*verificationInput]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (*verificationInput, error) {
			if r.URL.Path != verificationPath || r.URL.RawPath != "" || r.URL.EscapedPath() != verificationPath {
				return nil, failure{status: 404, code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return nil, failure{status: 405, code: "method_not_allowed"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return nil, identityhttp.ErrInvalidInput
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return nil, identityhttp.ErrInvalidInput
			}
			bearer, _, err := decoder.Bearer(r, identityhttp.HeaderRequired)
			if err != nil {
				return nil, identityhttp.ErrInvalidInput
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Scheme() != "https" {
				return nil, identityhttp.ErrInvalidInput
			}
			if facts.Realm() != identityhttp.RealmTenant {
				return nil, failure{status: 421, code: "misdirected_request"}
			}
			body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
			if err != nil || len(body) != 1 {
				return nil, identityhttp.ErrInvalidInput
			}
			var required []string
			value, present := body["requiredPermissions"]
			if !present || json.Unmarshal(value, &required) != nil || required == nil || len(required) > 64 {
				return nil, identityhttp.ErrInvalidInput
			}
			slices.Sort(required)
			required = slices.Compact(required)
			secret, err := apikey.ParseSecret(bearer.Token())
			if err != nil {
				return nil, failure{status: 401, code: "invalid_key"}
			}
			if !verificationPermissions(required) {
				return nil, identityhttp.ErrInvalidInput
			}
			return &verificationInput{facts: facts, secret: secret, required: required}, nil
		},
		Authenticate: func(_ *http.Request, in *verificationInput) (*verificationInput, error) {
			// Native authentication and current authorization are one atomic
			// verification after shared admission, not a session lookup here.
			return in, nil
		},
		Admit: func(r *http.Request, in *verificationInput) error {
			result, err := c.Rate.AdmitAPIKeyVerificationIP(r.Context(), in.facts)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return failure{status: 429, code: "rate_limited", retry: result.RetryAfter}
			}
			if err != nil || !result.Allowed {
				return failure{status: 503, code: "unavailable"}
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in *verificationInput) {
			id, err := identity.NewCommandID()
			if err != nil || c.Now().IsZero() {
				verificationReject(w, r, failure{status: 503, code: "unavailable"})
				return
			}
			request := apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(id), TenantID: in.facts.TenantID(), ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Secret: in.secret, RequiredPermissions: in.required}
			if request.Validate(c.Configuration) != nil {
				verificationReject(w, r, identityhttp.ErrInvalidInput)
				return
			}
			out, err := c.Verifier.VerifyAndConsume(r.Context(), request)
			if verificationUnknown(request, out, err) {
				writeJSON(w, http.StatusServiceUnavailable, struct {
					Valid     bool                         `json:"valid"`
					Error     string                       `json:"error"`
					AttemptID apikey.VerificationAttemptID `json:"attemptID"`
				}{Error: "verification_outcome_unknown", AttemptID: request.AttemptID})
				return
			}
			if err != nil {
				if errors.Is(err, apikey.ErrInvalid) || errors.Is(err, apikey.ErrDenied) {
					verificationReject(w, r, failure{status: 401, code: "invalid_key"})
				} else if errors.Is(err, apikey.ErrRetryHorizonExpired) {
					// The exact retry of a purged attempt is final, not an
					// outage, and grants nothing.
					verificationReject(w, r, failure{status: 410, code: "retry_horizon_expired"})
				} else {
					verificationReject(w, r, failure{status: 503, code: "unavailable"})
				}
				return
			}
			now := c.Now()
			if r.Context().Err() != nil || now.IsZero() {
				verificationReject(w, r, failure{status: 503, code: "unavailable"})
				return
			}
			if !verificationAdmits(c.Configuration, request, out, now) {
				verificationReject(w, r, failure{status: 401, code: "invalid_key"})
				return
			}
			owner := out.Result.Owner.Spec()
			kind := "user"
			if owner.Kind == apikey.OwnerOrganization {
				kind = "organization"
			}
			principal := &VerificationPrincipal{KeyID: out.Result.Record.ID, TenantID: owner.TenantID, Owner: VerificationOwner{Kind: kind, Version: owner.Version, UserID: owner.UserID, OrganizationID: owner.OrganizationID}, Permissions: append([]string{}, out.Result.Grant...), VerifiedAt: out.Result.VerifiedAt, ValidUntil: out.Result.ValidUntil}
			writeJSON(w, http.StatusOK, VerificationResponse{Valid: true, Principal: principal})
		},
		Reject: verificationReject,
	})
	if err != nil {
		return nil, err
	}
	return &protectedHandler{pipeline: pipeline}, nil
}

func verificationUnknown(request apikey.AtomicVerificationRequest, out apikey.AtomicVerificationResult, err error) bool {
	if out.Validate() != nil || out.Outcome != identity.CommitOutcomeUnknown || out.Result != nil || out.Quota != nil {
		return false
	}
	if out.AttemptID != request.AttemptID || out.Original.CommandID != identity.CommandID(request.AttemptID) || out.Original.TenantID != request.TenantID || out.Original.OperationID != verificationOperation {
		return false
	}
	var unknown identity.UnknownCommitError
	if errors.As(err, &unknown) {
		return unknown.CommandID == identity.CommandID(request.AttemptID) && out.State == apikey.VerificationAttemptNotDebited
	}
	var debit apikey.ErrDebitOutcomeUnknown
	if errors.As(err, &debit) {
		return debit.AttemptID == request.AttemptID && out.State == apikey.VerificationAttemptPossibleDebit
	}
	return false
}

func verificationAdmits(configuration apikey.Configuration, request apikey.AtomicVerificationRequest, out apikey.AtomicVerificationResult, now time.Time) bool {
	if out.Validate() != nil || out.Result == nil || out.Result.ValidateAt(configuration, now) != nil {
		return false
	}
	if out.State != apikey.VerificationAttemptNotApplicable || out.Outcome != identity.CommitOutcomeCommitted || out.Quota != nil {
		return false
	}
	if out.AttemptID != request.AttemptID || out.Original.TenantID != request.TenantID || out.Result.Owner.Spec().TenantID != request.TenantID {
		return false
	}
	for _, permission := range request.RequiredPermissions {
		if !slices.Contains(out.Result.Grant, permission) {
			return false
		}
	}
	return true
}

// Match apikey's bounded UTF-8 permission grammar before admission; the full
// AtomicVerificationRequest remains validated natively with its actual attempt.
func verificationPermissions(required []string) bool {
	for _, permission := range required {
		if len(permission) == 0 || len(permission) > 128 || !utf8.ValidString(permission) {
			return false
		}
		for _, r := range permission {
			if r <= ' ' || r == 0x7f {
				return false
			}
		}
	}
	return true
}

func verificationReject(w http.ResponseWriter, _ *http.Request, err error) {
	f := failureOf(err)
	if f.status == 405 {
		w.Header().Set("Allow", http.MethodPost)
	}
	if f.retry > 0 {
		retry := min(max(f.retry, time.Second), time.Hour)
		w.Header().Set("Retry-After", strconv.FormatInt(int64((retry+time.Second-1)/time.Second), 10))
	}
	writeJSON(w, f.status, struct {
		Valid bool   `json:"valid"`
		Error string `json:"error"`
	}{Error: f.code})
}

// Format redacts borrowed deployment authority for every formatting verb.
func (VerificationConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikeyhttp.VerificationConfig(redacted)")
}

// MarshalJSON denies implicit deployment authority export.
func (VerificationConfig) MarshalJSON() ([]byte, error) { return nil, apikey.ErrDisclosure }

// MarshalText denies implicit text/map-key authority export.
func (VerificationConfig) MarshalText() ([]byte, error) { return nil, apikey.ErrDisclosure }

// LogValue redacts borrowed deployment authority.
func (VerificationConfig) LogValue() slog.Value {
	return slog.StringValue("apikeyhttp.VerificationConfig(redacted)")
}
