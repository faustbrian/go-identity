package oauthhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const accountUnlinkOperation = "identity.account.unlink"
const accountUnlinkPath = "/v1/account/unlink"

// AccountUnlinkInput passes the original submitted custody and matched stored
// proof to the selected native local unlink owner. It is not a request schema.
type AccountUnlinkInput struct {
	TenantID        identity.TenantID
	UserID          identity.UserID
	AccountID       identity.AccountID
	ExpectedVersion uint64
	IdempotencyKey  identity.IdempotencyKey
	Session         bearer.BearerCredential
	CSRF            session.CSRFToken
	Primary         auth.ReauthenticationProof
	ActorScope      authorization.DecisionContext
	Network         string
}

func (AccountUnlinkInput) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("oauthhttp.AccountUnlinkInput(redacted)"))
}

func (AccountUnlinkInput) MarshalJSON() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }
func (AccountUnlinkInput) MarshalText() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }

// AccountUnlinkService independently authenticates the current owner and owns
// the sole protected mutation and keyed result lookup. A renewed session is
// eligible for recovery only, not for executing the original proof.
type AccountUnlinkService interface {
	UnlinkAccount(context.Context, AccountUnlinkInput) (identity.AccountUnlinkResult, error)
}

// AccountUnlinkConfig explicitly selects the cookie transport. If Revocation
// is nil, only local removal is available. The optional Revocation owner must
// share the exact primary, authentication, and request-key authority with Service.
// Only the deployment origin and its existing synchronizer keys apply.
type AccountUnlinkConfig struct {
	Network         identityhttp.NetworkConfig
	Service         AccountUnlinkService
	Revocation      AccountUnlinkService
	Sessions        *session.SessionService
	Proofs          auth.ReauthenticationSource
	Rate            *identityhttp.KeyedSecretRateLimiter
	Cookie          session.CookiePolicy
	CSRFKeys        []session.CSRFKey
	Origin          identityhttp.Origin
	PolicyRevision  authorization.Revision
	Now             func() time.Time
	MaximumDuration time.Duration
}

func (AccountUnlinkConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("oauthhttp.AccountUnlinkConfig(redacted)"))
}

func (AccountUnlinkConfig) MarshalJSON() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }
func (AccountUnlinkConfig) MarshalText() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }

type accountUnlinkState struct {
	facts   identityhttp.NetworkFacts
	request AccountUnlinkInput
	proofID auth.ProofID
	session session.GetResult
	revoke  bool
}

// NewAccountUnlinkFeature selects POST /v1/account/unlink and its wire contract.
// It adds no route until composed under the existing identity feature owner.
func NewAccountUnlinkFeature(c AccountUnlinkConfig) (identityhttp.Feature, error) {
	if !c.Sessions.Configured() || !c.Rate.Configured() || missing(c.Service) || c.Revocation != nil && missing(c.Revocation) ||
		missing(c.Proofs) || c.PolicyRevision == 0 || c.Now == nil || len(c.CSRFKeys) == 0 || len(c.CSRFKeys) > 4 {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	c.CSRFKeys = slices.Clone(c.CSRFKeys)
	seen := make(map[uint32]bool, len(c.CSRFKeys))
	for _, key := range c.CSRFKeys {
		if key.Version() == 0 || seen[key.Version()] {
			return identityhttp.Feature{}, identityhttp.ErrInvalidInput
		}
		seen[key.Version()] = true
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
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	h, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[accountUnlinkState]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (accountUnlinkState, error) {
			return c.decodeAccountUnlink(r, network, decoder, csrf, cookie.Name)
		},
		Authenticate: c.authenticateAccountUnlink,
		Admit:        c.admitAccountUnlink,
		Handle:       c.serveAccountUnlink,
		Reject:       rejectAccountUnlink,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity", OperationID: accountUnlinkOperation, Handler: h, MaximumSerializedBytes: 16384,
		// #nosec G101 -- CSRF header name and policy, not a credential.
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = accountUnlinkWire(cookie.Name, c.Origin, c.Revocation != nil)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity", Operations: []identityhttp.OperationDescriptor{op}})
}

func (c AccountUnlinkConfig) decodeAccountUnlink(r *http.Request, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, csrf *identityhttp.CSRFDecoder, cookie string) (s accountUnlinkState, err error) {
	if r.Method != http.MethodPost || r.URL.Path != accountUnlinkPath || r.URL.EscapedPath() != accountUnlinkPath || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return s, identityhttp.ErrInvalidInput
	}
	s.facts, err = network.Resolve(r)
	if err != nil || s.facts.Realm() != identityhttp.RealmTenant || s.facts.Origin() != string(c.Origin) {
		return s, identity.ForbiddenError{}
	}
	key, present, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	if err != nil || !present {
		return s, identityhttp.ErrInvalidInput
	}
	if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	original, present, err := decoder.CookieBearer(r, cookie, identityhttp.HeaderOptional)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	if !present {
		return s, identity.ForbiddenError{}
	}
	token, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
	if err != nil {
		return s, identity.ForbiddenError{}
	}
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	if err != nil || len(body) != 4 || len(r.Trailer) != 0 {
		return s, identityhttp.ErrInvalidInput
	}
	switch string(body["revokeProvider"]) {
	case "false":
	case "true":
		if c.Revocation == nil {
			return s, identityhttp.ErrInvalidInput
		}
		s.revoke = true
	default:
		return s, identityhttp.ErrInvalidInput
	}
	var account, proof string
	var version uint64
	if json.Unmarshal(body["accountID"], &account) != nil || json.Unmarshal(body["expectedVersion"], &version) != nil ||
		version == 0 || version == math.MaxUint64 || json.Unmarshal(body["proofID"], &proof) != nil || !validUnlinkProofID(proof) {
		return s, identityhttp.ErrInvalidInput
	}
	id, err := identity.ParseAccountID(account)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	s.proofID = auth.ProofID(proof)
	s.request = AccountUnlinkInput{TenantID: s.facts.TenantID(), AccountID: id, ExpectedVersion: version, IdempotencyKey: key,
		Session: original, CSRF: token, Network: s.facts.ClientIP().String()}
	return s, nil
}

func validUnlinkProofID(id string) bool {
	if len(id) < 22 || len(id) > 128 {
		return false
	}
	for i := range len(id) {
		if id[i] < '!' || id[i] > '~' {
			return false
		}
	}
	return true
}

func (c AccountUnlinkConfig) authenticateAccountUnlink(r *http.Request, s accountUnlinkState) (accountUnlinkState, error) {
	token, err := session.ParseToken(s.request.Session.Token())
	if err != nil {
		return s, identity.ForbiddenError{}
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return s, identity.ForbiddenError{}
	}
	s.session, err = c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.request.TenantID, Credential: credential})
	if err != nil {
		return s, err
	}
	now := c.Now()
	if s.session.ValidateAt(now) != nil {
		return s, identity.ForbiddenError{}
	}
	original := s.session.Session
	b, err := original.Bindings()
	if err != nil || b.TenantID != s.request.TenantID || b.Authentication.Kind == session.AuthenticationAnonymous || !c.checkUnlinkCSRF(original, b, s.request.CSRF) {
		return s, identity.ForbiddenError{}
	}
	s.request.UserID = b.UserID
	s.request.ActorScope = authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{
		Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(b.UserID)},
		Action: accountUnlinkOperation, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)},
		Environment: authorization.Environment{Time: now.UTC()},
	}}
	return s, nil
}

func (c AccountUnlinkConfig) checkUnlinkCSRF(original session.Session, b session.SessionSpec, token session.CSRFToken) bool {
	state := original.CSRFState()
	parts, err := state.Bindings()
	if err != nil {
		return false
	}
	for _, key := range c.CSRFKeys {
		if key.Version() == parts.KeyVersion {
			return state.Check(session.CSRFBinding{TenantID: b.TenantID, SessionID: b.SessionID, SessionVersion: b.Version}, token, key) == nil
		}
	}
	return false
}

func (c AccountUnlinkConfig) admitAccountUnlink(r *http.Request, s accountUnlinkState) error {
	if s.session.ValidateAt(c.Now()) != nil {
		return identity.ForbiddenError{}
	}
	budget, err := c.Rate.Admit(r.Context(), s.facts, identityhttp.KeyedSecretRateRequest{OperationID: accountUnlinkOperation, UserID: s.request.UserID, IdempotencyKey: s.request.IdempotencyKey})
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return providerRateFailure{retry: budget.RetryAfter}
	}
	if err != nil || !budget.Allowed {
		return identityhttp.ErrRateUnavailable
	}
	return nil
}

func (c AccountUnlinkConfig) serveAccountUnlink(w http.ResponseWriter, r *http.Request, s accountUnlinkState) {
	if s.session.ValidateAt(c.Now()) != nil {
		rejectAccountUnlink(w, r, identity.ForbiddenError{})
		return
	}
	record, err := c.Proofs.Reauthentication(r.Context(), s.proofID)
	if err != nil {
		rejectAccountUnlink(w, r, err)
		return
	}
	p := record.Proof
	if p.Proof.ID != s.proofID || p.Proof.Tenant != string(s.request.TenantID) || p.Proof.Subject != string(s.request.UserID) || p.Action != accountUnlinkOperation {
		rejectAccountUnlink(w, r, identity.ForbiddenError{})
		return
	}
	if r.Context().Err() != nil || s.session.ValidateAt(c.Now()) != nil {
		rejectAccountUnlink(w, r, identityhttp.ErrUnavailable)
		return
	}
	s.request.Primary = p
	service, expected, provider := c.Service, identity.ProviderRevocationNotRequested, "not_requested"
	if s.revoke {
		service, expected, provider = c.Revocation, identity.ProviderRevocationPending, "pending"
	}
	result, err := service.UnlinkAccount(r.Context(), s.request)
	if err := providerRefreshOutcomeError(err, r.Context().Err(), s.session.ValidateAt(c.Now()) == nil); err != nil {
		rejectAccountUnlink(w, r, err)
		return
	}
	if result.CommitOutcome != identity.CommitOutcomeCommitted || result.Version == 0 || result.ProviderOutcome != expected {
		rejectAccountUnlink(w, r, identityhttp.ErrUnavailable)
		return
	}
	writeProviderAccountJSON(w, http.StatusOK, struct {
		LocalOutcome    string `json:"localOutcome"`
		ProviderOutcome string `json:"providerOutcome"`
		Version         uint64 `json:"version"`
	}{"unlinked", provider, result.Version})
}

func rejectAccountUnlink(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, auth.ErrInvalidProof) {
		err = identity.ForbiddenError{}
	}
	rejectProviderRefresh(w, r, err)
}
