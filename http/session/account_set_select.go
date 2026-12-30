package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/textproto"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const (
	accountSetSelectOperation  = "identity.session.select-active"
	accountSetSelectPath       = "/v1/session/select-active"
	accountSetCallerSlotHeader = "X-Account-Set-Caller-Slot"
	accountSetTargetCSRFHeader = "X-Account-Set-Target-CSRF"
	accountSetRequestKeyMin    = 16
	accountSetRequestKeyMax    = 128
)

// AccountSetSelectionConfig selects one fully owned HTTPS operation. The
// primary reader yields only the container's structural projection and its
// original deadline. SelectActive must independently prove both original
// sessions and stored synchronizers, including the expected caller locator,
// then delegate to the native journal. These callbacks are borrowed and must
// honor the request context. No cache or alternate authentication is allowed.
type AccountSetSelectionConfig struct {
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	Audience        string
	BootstrapKey    session.DigestKey
	Rate            *identityhttp.KeyedSecretRateLimiter
	Now             func() time.Time
	MaximumDuration time.Duration
	ReadContainer   func(context.Context, session.SessionSetScope, session.SessionSetCredential) (session.SessionSet, time.Time, error)
	SelectActive    func(context.Context, AccountSetSelectionInput) (AccountSetSelectionResult, error)
}

// AccountSetSelectionInput is original request custody, not authentication.
// It must stay in the trusted native adapter and must not be logged or retained.
type AccountSetSelectionInput struct {
	Scope                    session.SessionSetScope
	Credential               session.SessionSetCredential
	Network                  netip.Addr
	Current, Target          session.GetRequest
	CurrentCSRF, TargetCSRF  session.CSRFToken
	ExpectedCurrentSessionID string
	Selection                session.SelectActiveRequest
}

func (AccountSetSelectionInput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sessionhttp.AccountSetSelectionInput(redacted)"))
}
func (AccountSetSelectionInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AccountSetSelectionInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AccountSetSelectionResult is the native commit result, not a credential.
// A replay must contain only the original receipt.
type AccountSetSelectionResult struct {
	Receipt   identity.CommandResult
	Replayed  bool
	Set       session.SessionSet
	Session   session.Session
	ExpiresAt time.Time
}

type accountSetSelectionAttempt struct {
	facts                   identityhttp.NetworkFacts
	scope                   session.SessionSetScope
	credential              session.SessionSetCredential
	callerSlot              uint8
	currentCSRF, targetCSRF session.CSRFToken
	selection               session.SelectActiveRequest
}

// NewAccountSetSelectionOperation describes an explicitly selected route. It
// preserves the caller's original slot across retry and never selects or
// returns a different account by falling back to an ambient session cookie.
func NewAccountSetSelectionOperation(c AccountSetSelectionConfig) (identityhttp.OperationDescriptor, error) {
	if c.ReadContainer == nil || c.SelectActive == nil || c.Now == nil || !c.Rate.Configured() {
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
	guard, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: guard, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	codec, err := NewAccountSetBrowserCookieCodec(c.BootstrapKey)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	if err = codec.validateScope(session.SessionSetScope{TenantID: "configuration", Origin: string(c.Origin), Audience: c.Audience}); err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[accountSetSelectionAttempt]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (accountSetSelectionAttempt, error) {
			return decodeAccountSetSelection(r, c, network, decoder, guard, csrf, codec)
		},
		Authenticate: func(_ *http.Request, in accountSetSelectionAttempt) (accountSetSelectionAttempt, error) {
			return in, nil // Actual admission and both CSRF fences belong to native Work.
		},
		Admit: func(r *http.Request, in accountSetSelectionAttempt) error {
			admission, err := c.Rate.AdmitSessionAccountSetIP(r.Context(), in.facts)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return getFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: admission.RetryAfter}
			}
			if err != nil || !admission.Allowed || r.Context().Err() != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Reject: func(w http.ResponseWriter, _ *http.Request, err error) { rejectAccountSetSelection(w, err) },
		Handle: func(w http.ResponseWriter, r *http.Request, in accountSetSelectionAttempt) {
			handleAccountSetSelection(w, r, c, decoder, in)
		},
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveSessionCookies(pipeline, w, r, func() []string { return nil })
	})
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/session", OperationID: accountSetSelectOperation, Handler: h,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
	if err == nil {
		op.Wire = accountSetSelectionWire()
	}
	return op, err
}

func decodeAccountSetSelection(r *http.Request, c AccountSetSelectionConfig, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, guard *identityhttp.OriginGuard, csrf *identityhttp.CSRFDecoder, codec *AccountSetBrowserCookieCodec) (accountSetSelectionAttempt, error) {
	var zero accountSetSelectionAttempt
	if r.URL.Path != accountSetSelectPath || r.URL.EscapedPath() != accountSetSelectPath {
		return zero, getFailure{status: http.StatusNotFound, code: "not_found"}
	}
	if r.Method != http.MethodPost {
		return zero, getFailure{status: http.StatusMethodNotAllowed, code: "method_not_allowed", allow: http.MethodPost}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	facts, err := network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Origin() != string(c.Origin) {
		return zero, getFailure{status: http.StatusMisdirectedRequest, code: "misdirected_request"}
	}
	if _, err = guard.CheckBound(r, c.Origin); err != nil {
		return zero, getFailure{status: http.StatusForbidden, code: "origin_denied"}
	}
	key, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	keyLength := len(accountSetSingleHeader(r.Header, "Idempotency-Key"))
	if err != nil || keyLength < accountSetRequestKeyMin || keyLength > accountSetRequestKeyMax {
		return zero, identityhttp.ErrInvalidInput
	}
	caller := accountSetSingleHeader(r.Header, accountSetCallerSlotHeader)
	if len(caller) != 1 || caller[0] < '1' || caller[0] > '8' {
		return zero, identityhttp.ErrInvalidInput
	}
	scope := session.SessionSetScope{TenantID: facts.TenantID(), Origin: facts.Origin(), Audience: c.Audience}
	browser, present, err := codec.Read(r, scope)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if !present {
		return zero, session.ErrSessionSetForbidden
	}
	body, err := identityhttp.DecodeJSON[struct {
		ContainerID        string  `json:"containerID"`
		TargetSessionID    string  `json:"targetSessionID"`
		ExpectedSetVersion *uint64 `json:"expectedSetVersion"`
	}](decoder, r)
	if err != nil || body.ExpectedSetVersion == nil || !accountSetSessionLocator(body.TargetSessionID) || len(r.Trailer) != 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	if body.ContainerID != browser.ContainerID {
		return zero, session.ErrSessionSetForbidden
	}
	current, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
	if err != nil {
		return zero, session.ErrCSRFDenied
	}
	target, err := session.ParseCSRFToken(accountSetSingleHeader(r.Header, accountSetTargetCSRFHeader))
	if err != nil {
		return zero, session.ErrCSRFDenied
	}
	scope.ContainerID = browser.ContainerID
	return accountSetSelectionAttempt{facts: facts, scope: scope, credential: browser.Credential, callerSlot: caller[0] - '0', currentCSRF: current, targetCSRF: target,
		selection: session.SelectActiveRequest{ContainerID: scope.ContainerID, TargetSessionID: body.TargetSessionID, ExpectedSetVersion: *body.ExpectedSetVersion, IdempotencyKey: key}}, nil
}

func accountSetSingleHeader(headers http.Header, name string) string {
	canonical := textproto.CanonicalMIMEHeaderKey(name)
	var value string
	for key, values := range headers {
		if !strings.EqualFold(key, canonical) {
			continue
		}
		if key != canonical || len(values) != 1 {
			return ""
		}
		value = values[0]
	}
	return value
}

func accountSetSessionLocator(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := range len(id) {
		if id[i] < 33 || id[i] > 126 {
			return false
		}
	}
	return true
}

func handleAccountSetSelection(w http.ResponseWriter, r *http.Request, c AccountSetSelectionConfig, decoder *identityhttp.RequestDecoder, in accountSetSelectionAttempt) {
	set, expires, err := c.ReadContainer(r.Context(), in.scope, in.credential)
	if err != nil {
		rejectAccountSetSelection(w, err)
		return
	}
	spec, err := set.Bindings()
	if err != nil || spec.Scope() != in.scope || spec.Version == 0 || !accountSetCurrent(c.Now(), expires) {
		rejectAccountSetSelection(w, identityhttp.ErrUnavailable)
		return
	}
	var caller, target session.SessionSetMember
	for _, member := range spec.Members {
		if member.Slot == in.callerSlot {
			caller = member
		}
		if member.SessionID == in.selection.TargetSessionID {
			target = member
		}
	}
	if caller.Slot == 0 || target.Slot == 0 {
		rejectAccountSetSelection(w, session.ErrSessionSetForbidden)
		return
	}
	current, currentPresent, err := readAccountSetSlotCookie(decoder, r, caller.Slot)
	if err != nil {
		rejectAccountSetSelection(w, err)
		return
	}
	selected, targetPresent, err := readAccountSetSlotCookie(decoder, r, target.Slot)
	if err != nil {
		rejectAccountSetSelection(w, err)
		return
	}
	if !currentPresent || !targetPresent {
		rejectAccountSetSelection(w, session.ErrSessionSetForbidden)
		return
	}
	if r.Context().Err() != nil || !accountSetCurrent(c.Now(), expires) {
		rejectAccountSetSelection(w, identityhttp.ErrUnavailable)
		return
	}
	out, err := c.SelectActive(r.Context(), AccountSetSelectionInput{Scope: in.scope, Credential: in.credential, Network: in.facts.ClientIP(),
		Current: session.GetRequest{TenantID: in.scope.TenantID, Credential: current}, Target: session.GetRequest{TenantID: in.scope.TenantID, Credential: selected},
		CurrentCSRF: in.currentCSRF, TargetCSRF: in.targetCSRF, ExpectedCurrentSessionID: caller.SessionID, Selection: in.selection})
	sendAccountSetSelectionResult(w, r.Context(), c.Now, in, caller, target, out, err)
}

func accountSetCurrent(at, expires time.Time) bool {
	return !at.IsZero() && at.Before(expires)
}

type accountSetSelectionResponse struct {
	CommitOutcome string             `json:"commitOutcome"`
	CommandID     identity.CommandID `json:"commandID,omitempty"`
	SessionID     string             `json:"sessionID,omitempty"`
	SetVersion    uint64             `json:"setVersion,omitempty"`
	CookieSlot    uint8              `json:"cookieSlot,omitempty"`
	Error         string             `json:"error,omitempty"`
}

func sendAccountSetSelectionResult(w http.ResponseWriter, ctx context.Context, now func() time.Time, in accountSetSelectionAttempt, caller, target session.SessionSetMember, out AccountSetSelectionResult, err error) {
	receipt := out.Receipt
	id, idErr := identity.ParseCommandID(string(receipt.Binding.CommandID))
	if idErr != nil || receipt.Binding.TenantID != in.scope.TenantID || receipt.Binding.OperationID != accountSetSelectOperation ||
		receipt.Binding.RecordID != in.scope.ContainerID || receipt.Binding.ActorID != identity.ActorID(caller.UserID) || receipt.Binding.UserID != target.UserID {
		if receipt.Binding.CommandID != "" || receipt.Outcome != identity.CommitOutcomeInvalid {
			// The owner answered with a receipt the transport cannot tie to
			// this request, so it may have committed: the outcome is unknown,
			// and the owner's command is not echoed.
			writeAccountSetSelection(w, http.StatusServiceUnavailable, accountSetSelectionResponse{CommitOutcome: logoutOutcome(identity.CommitOutcomeUnknown), Error: "unavailable"})
			return
		}
		rejectAccountSetSelection(w, err)
		return
	}
	result := accountSetSelectionResponse{CommitOutcome: logoutOutcome(receipt.Outcome), CommandID: id}
	if receipt.Outcome == identity.CommitOutcomeInvalid {
		// A receipt bound to this request but without a defined outcome may
		// still describe a commit.
		result.CommitOutcome = logoutOutcome(identity.CommitOutcomeUnknown)
	}
	if receipt.Outcome != identity.CommitOutcomeCommitted || err != nil || ctx.Err() != nil {
		status, code := accountSetSelectionStatus(receipt.Outcome, err)
		result.Error = code
		writeAccountSetSelection(w, status, result)
		return
	}
	if out.Replayed {
		writeAccountSetSelection(w, http.StatusOK, result)
		return
	}
	spec, specErr := out.Set.Bindings()
	selected, sessionErr := out.Session.Bindings()
	at := now()
	if specErr != nil || sessionErr != nil || selected.TenantID != in.scope.TenantID || selected.Audience != in.scope.Audience ||
		selected.UserID != target.UserID || selected.FamilyID != target.FamilyID || selected.SessionID != target.SessionID ||
		spec.Scope() != in.scope || spec.ActiveSessionID != target.SessionID || receipt.Feature == nil || spec.Version != receipt.Feature.AfterVersion ||
		!accountSetCurrent(at, out.ExpiresAt) {
		result.Error = "unavailable"
		writeAccountSetSelection(w, http.StatusServiceUnavailable, result)
		return
	}
	if _, err := out.Session.LifetimeAcross(at); err != nil {
		result.Error = "unavailable"
		writeAccountSetSelection(w, http.StatusServiceUnavailable, result)
		return
	}
	result.SessionID, result.SetVersion, result.CookieSlot = selected.SessionID, spec.Version, target.Slot
	writeAccountSetSelection(w, http.StatusOK, result)
}

func accountSetSelectionStatus(outcome identity.CommitOutcome, err error) (int, string) {
	switch outcome {
	case identity.CommitOutcomeInProgress:
		return http.StatusConflict, "in_progress"
	case identity.CommitOutcomeConflict:
		return http.StatusConflict, "conflict"
	case identity.CommitOutcomeCommitted, identity.CommitOutcomeUnknown:
		return http.StatusServiceUnavailable, "unavailable"
	}
	var forbidden identity.ForbiddenError
	var unauthenticated identity.UnauthenticatedError
	switch {
	case errors.Is(err, session.ErrSessionSetForbidden), errors.Is(err, session.ErrCSRFDenied), errors.Is(err, session.ErrUnauthenticated), errors.As(err, &forbidden), errors.As(err, &unauthenticated):
		return http.StatusForbidden, "selection_denied"
	case errors.Is(err, session.ErrSessionSetConflict):
		return http.StatusConflict, "conflict"
	case errors.Is(err, identityhttp.ErrInvalidInput), errors.Is(err, session.ErrInvalidInput), errors.Is(err, session.ErrInvalidToken):
		// A slot cookie that is not a canonical token is the client's error.
		return http.StatusBadRequest, "invalid_request"
	}
	return http.StatusServiceUnavailable, "unavailable"
}

func rejectAccountSetSelection(w http.ResponseWriter, err error) {
	status, code := accountSetSelectionStatus(0, err)
	var rejection getFailure
	if errors.As(err, &rejection) {
		status, code = rejection.status, rejection.code
		if rejection.allow != "" {
			w.Header().Set("Allow", rejection.allow)
		}
		if rejection.retry > 0 {
			refreshRetryAfter(w, rejection.retry)
		}
	}
	writeAccountSetSelection(w, status, accountSetSelectionResponse{CommitOutcome: "none", Error: code})
}

func writeAccountSetSelection(w http.ResponseWriter, status int, out accountSetSelectionResponse) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}
