package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const (
	accountSetEnrollOperation   = "identity.session.container-enroll"
	accountSetEnrollPath        = "/v1/session/container/enroll"
	accountSetCurrentCSRFHeader = "X-Account-Set-Current-CSRF"
)

// AccountSetEnrollmentConfig selects the exact HTTPS password-cookie profile.
// ReadContainer is the primary structural reader. Enroll must authenticate
// both original sessions and stored synchronizers when present and commit the
// next set through the native owner. Callbacks are borrowed, not authentication
// alternatives, and must honor the request context.
type AccountSetEnrollmentConfig struct {
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	Audience        string
	BootstrapKey    session.DigestKey
	SessionCookie   session.CookiePolicy
	Rate            *identityhttp.KeyedSecretRateLimiter
	Now             func() time.Time
	MaximumDuration time.Duration
	ReadContainer   func(context.Context, session.SessionSetScope, session.SessionSetCredential) (session.SessionSet, time.Time, error)
	Enroll          func(context.Context, AccountSetEnrollmentInput) (AccountSetEnrollmentResult, error)
}

// AccountSetEnrollmentInput carries request-local original custody. The native
// owner must verify the exact named sessions before disclosing any command
// history or making a durable change. Do not retain, log or serialize it.
type AccountSetEnrollmentInput struct {
	Scope                                              session.SessionSetScope
	Credential                                         session.SessionSetCredential
	Network                                            netip.Addr
	Current, Joining                                   session.GetRequest
	CurrentCSRF, JoiningCSRF                           session.CSRFToken
	ExpectedCurrentSessionID, ExpectedJoiningSessionID string
	ExpectedSetVersion                                 uint64
	IdempotencyKey                                     identity.IdempotencyKey
}

func (AccountSetEnrollmentInput) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("sessionhttp.AccountSetEnrollmentInput(redacted)"))
}
func (AccountSetEnrollmentInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AccountSetEnrollmentInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AccountSetEnrollmentResult contains the original receipt and, only on fresh
// committed enrollment, the primary projection for the joined original.
type AccountSetEnrollmentResult struct {
	Receipt   identity.CommandResult
	Replayed  bool
	Set       session.SessionSet
	Session   session.Session
	ExpiresAt time.Time
}

type accountSetEnrollAttempt struct {
	facts   identityhttp.NetworkFacts
	input   AccountSetEnrollmentInput
	joining session.Token
	caller  uint8
}

// NewAccountSetEnrollmentOperation adds an original session to its browser
// container without minting another session. Only an acknowledged fresh
// commit projects that original into its native-assigned cookie slot.
func NewAccountSetEnrollmentOperation(c AccountSetEnrollmentConfig) (identityhttp.OperationDescriptor, error) {
	cookie, err := c.SessionCookie.DeletionAttributes()
	if err != nil || c.ReadContainer == nil || c.Enroll == nil || c.Now == nil || !c.Rate.Configured() ||
		cookie.Name == accountSetBrowserCookieName || strings.HasPrefix(cookie.Name, "__Host-identity-account-slot-") {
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
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[accountSetEnrollAttempt]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (accountSetEnrollAttempt, error) {
			return decodeAccountSetEnrollment(r, c, cookie.Name, network, decoder, guard, csrf, codec)
		},
		Authenticate: func(_ *http.Request, in accountSetEnrollAttempt) (accountSetEnrollAttempt, error) { return in, nil },
		Admit: func(r *http.Request, in accountSetEnrollAttempt) error {
			admission, err := c.Rate.AdmitSessionAccountEnrollIP(r.Context(), in.facts)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return getFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: admission.RetryAfter}
			}
			if err != nil || !admission.Allowed || r.Context().Err() != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Reject: func(w http.ResponseWriter, _ *http.Request, err error) { rejectAccountSetEnrollment(w, err) },
		Handle: func(w http.ResponseWriter, r *http.Request, in accountSetEnrollAttempt) {
			handleAccountSetEnrollment(w, r, c, decoder, in)
		},
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/session", OperationID: accountSetEnrollOperation, Handler: protectAccountSetSlotDelivery(pipeline),
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
	if err == nil {
		op.Wire = accountSetEnrollmentWire(cookie.Name)
	}
	return op, err
}

func decodeAccountSetEnrollment(r *http.Request, c AccountSetEnrollmentConfig, ordinaryCookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, guard *identityhttp.OriginGuard, csrf *identityhttp.CSRFDecoder, codec *AccountSetBrowserCookieCodec) (accountSetEnrollAttempt, error) {
	var zero accountSetEnrollAttempt
	if r.URL.Path != accountSetEnrollPath || r.URL.EscapedPath() != accountSetEnrollPath {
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
	body, err := identityhttp.DecodeJSON[struct {
		JoiningSessionID   string  `json:"joiningSessionID"`
		ExpectedSetVersion *uint64 `json:"expectedSetVersion"`
	}](decoder, r)
	if err != nil || body.ExpectedSetVersion == nil || *body.ExpectedSetVersion == ^uint64(0) || !accountSetSessionLocator(body.JoiningSessionID) || len(r.Trailer) != 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	in := AccountSetEnrollmentInput{Scope: session.SessionSetScope{TenantID: facts.TenantID(), Origin: facts.Origin(), Audience: c.Audience}, Network: facts.ClientIP(),
		ExpectedJoiningSessionID: body.JoiningSessionID, ExpectedSetVersion: *body.ExpectedSetVersion, IdempotencyKey: key}
	browser, present, err := codec.Read(r, in.Scope)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if !present {
		return zero, session.ErrSessionSetForbidden
	}
	in.Scope.ContainerID, in.Credential = browser.ContainerID, browser.Credential
	in.JoiningCSRF, _, err = identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
	if err != nil {
		return zero, session.ErrCSRFDenied
	}
	var caller uint8
	if in.ExpectedSetVersion == 0 {
		for name := range r.Header {
			if strings.EqualFold(name, accountSetCallerSlotHeader) || strings.EqualFold(name, accountSetCurrentCSRFHeader) {
				return zero, identityhttp.ErrInvalidInput
			}
		}
	} else {
		value := accountSetSingleHeader(r.Header, accountSetCallerSlotHeader)
		if len(value) != 1 || value[0] < '1' || value[0] > '8' {
			return zero, identityhttp.ErrInvalidInput
		}
		caller = value[0] - '0'
		in.CurrentCSRF, err = session.ParseCSRFToken(accountSetSingleHeader(r.Header, accountSetCurrentCSRFHeader))
		if err != nil {
			return zero, session.ErrCSRFDenied
		}
	}
	wire, found, err := decoder.CookieBearer(r, ordinaryCookie, identityhttp.HeaderOptional)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if !found {
		return zero, session.ErrSessionSetForbidden
	}
	original, err := session.ParseToken(wire.Token())
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	joining, err := session.NewCredential(session.CredentialCookie, original)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	in.Joining = session.GetRequest{TenantID: in.Scope.TenantID, Credential: joining}
	return accountSetEnrollAttempt{facts: facts, input: in, joining: original, caller: caller}, nil
}

func handleAccountSetEnrollment(w http.ResponseWriter, r *http.Request, c AccountSetEnrollmentConfig, decoder *identityhttp.RequestDecoder, attempt accountSetEnrollAttempt) {
	in := attempt.input
	var current session.SessionSetMember
	var originalExpiry time.Time
	if attempt.caller != 0 {
		set, expires, err := c.ReadContainer(r.Context(), in.Scope, in.Credential)
		if err != nil {
			rejectAccountSetEnrollment(w, err)
			return
		}
		spec, err := set.Bindings()
		if err != nil || spec.Scope() != in.Scope || spec.Version == 0 || !accountSetCurrent(c.Now(), expires) || r.Context().Err() != nil {
			rejectAccountSetEnrollment(w, identityhttp.ErrUnavailable)
			return
		}
		for _, member := range spec.Members {
			if member.Slot == attempt.caller {
				current = member
				break
			}
		}
		if current.Slot == 0 {
			rejectAccountSetEnrollment(w, session.ErrSessionSetForbidden)
			return
		}
		credential, present, err := readAccountSetSlotCookie(decoder, r, current.Slot)
		if err != nil {
			rejectAccountSetEnrollment(w, err)
			return
		}
		if !present {
			rejectAccountSetEnrollment(w, session.ErrSessionSetForbidden)
			return
		}
		in.ExpectedCurrentSessionID = current.SessionID
		in.Current = session.GetRequest{TenantID: in.Scope.TenantID, Credential: credential}
		originalExpiry = expires
	}
	out, err := c.Enroll(r.Context(), in)
	sendAccountSetEnrollment(w, r.Context(), c.Now, in, attempt.joining, current, originalExpiry, out, err)
}

type accountSetEnrollResponse struct {
	CommitOutcome string             `json:"commitOutcome"`
	CommandID     identity.CommandID `json:"commandID,omitempty"`
	ContainerID   string             `json:"containerID,omitempty"`
	SessionID     string             `json:"sessionID,omitempty"`
	SetVersion    uint64             `json:"setVersion,omitempty"`
	CookieSlot    uint8              `json:"cookieSlot,omitempty"`
	Error         string             `json:"error,omitempty"`
}

func sendAccountSetEnrollment(w http.ResponseWriter, ctx context.Context, now func() time.Time, in AccountSetEnrollmentInput, token session.Token, current session.SessionSetMember, originalExpiry time.Time, out AccountSetEnrollmentResult, err error) {
	receipt := out.Receipt
	id, idErr := identity.ParseCommandID(string(receipt.Binding.CommandID))
	if idErr != nil || receipt.Binding.TenantID != in.Scope.TenantID || receipt.Binding.OperationID != accountSetEnrollOperation || receipt.Binding.RecordID != in.Scope.ContainerID ||
		(current.Slot == 0 && receipt.Binding.ActorID != identity.ActorID(receipt.Binding.UserID)) || (current.Slot != 0 && receipt.Binding.ActorID != identity.ActorID(current.UserID)) {
		if receipt.Binding.CommandID != "" || receipt.Outcome != identity.CommitOutcomeInvalid {
			// The owner answered with a receipt the transport cannot tie to
			// this request, so it may have committed: the outcome is unknown,
			// and the owner's command is not echoed.
			writeAccountSetEnrollment(w, http.StatusServiceUnavailable, accountSetEnrollResponse{CommitOutcome: logoutOutcome(identity.CommitOutcomeUnknown), Error: "unavailable"})
			return
		}
		rejectAccountSetEnrollment(w, err)
		return
	}
	result := accountSetEnrollResponse{CommitOutcome: logoutOutcome(receipt.Outcome), CommandID: id}
	if receipt.Outcome == identity.CommitOutcomeInvalid {
		// A receipt bound to this request but without a defined outcome may
		// still describe a commit.
		result.CommitOutcome = logoutOutcome(identity.CommitOutcomeUnknown)
	}
	if receipt.Outcome != identity.CommitOutcomeCommitted || err != nil || ctx.Err() != nil {
		status, code := accountSetEnrollmentStatus(receipt.Outcome, err)
		result.Error = code
		writeAccountSetEnrollment(w, status, result)
		return
	}
	if out.Replayed {
		writeAccountSetEnrollment(w, http.StatusOK, result)
		return
	}
	unavailable := func() {
		result.Error = "unavailable"
		writeAccountSetEnrollment(w, http.StatusServiceUnavailable, result)
	}
	set, setErr := out.Set.Bindings()
	joined, sessionErr := out.Session.Bindings()
	if setErr != nil || sessionErr != nil || set.Scope() != in.Scope || joined.TenantID != in.Scope.TenantID || joined.Audience != in.Scope.Audience ||
		joined.SessionID != in.ExpectedJoiningSessionID || receipt.Binding.UserID != joined.UserID || receipt.Feature == nil ||
		receipt.Feature.BeforeVersion != in.ExpectedSetVersion || set.Version != in.ExpectedSetVersion+1 || set.Version != receipt.Feature.AfterVersion ||
		(!originalExpiry.IsZero() && !out.ExpiresAt.Equal(originalExpiry)) {
		unavailable()
		return
	}
	var slot uint8
	for _, member := range set.Members {
		if member.SessionID == joined.SessionID && member.UserID == joined.UserID && member.FamilyID == joined.FamilyID {
			slot = member.Slot
			break
		}
	}
	delivery, ok := ctx.Value(accountSetSlotDeliveryKey{}).(*accountSetSlotDelivery)
	at := now()
	if !ok || slot == 0 || !accountSetCurrent(at, out.ExpiresAt) || ctx.Err() != nil {
		unavailable()
		return
	}
	cookie, err := renderAccountSetSlotCookie(slot, token, out.Session, at)
	if err != nil {
		unavailable()
		return
	}
	result.ContainerID, result.SessionID, result.SetVersion, result.CookieSlot = in.Scope.ContainerID, joined.SessionID, set.Version, slot
	delivery.cookie = cookie.String()
	delivery.check.valid = func() bool {
		at := now()
		_, err := out.Session.LifetimeAcross(at)
		return ctx.Err() == nil && err == nil && accountSetCurrent(at, out.ExpiresAt)
	}
	delivery.check.refusal, _ = json.Marshal(accountSetEnrollResponse{CommitOutcome: result.CommitOutcome, CommandID: id, Error: "unavailable"})
	writeAccountSetEnrollment(w, http.StatusOK, result)
}

func accountSetEnrollmentStatus(outcome identity.CommitOutcome, err error) (int, string) {
	if outcome == 0 {
		var conflict identity.ConflictError
		switch {
		case errors.Is(err, session.ErrSessionSetFull):
			return http.StatusConflict, "account_set_full"
		case errors.As(err, &conflict):
			return http.StatusConflict, "conflict"
		}
	}
	status, code := accountSetSelectionStatus(outcome, err)
	if code == "selection_denied" {
		code = "enrollment_denied"
	}
	return status, code
}

func rejectAccountSetEnrollment(w http.ResponseWriter, err error) {
	status, code := accountSetEnrollmentStatus(0, err)
	var rejected getFailure
	if errors.As(err, &rejected) {
		status, code = rejected.status, rejected.code
		if rejected.allow != "" {
			w.Header().Set("Allow", rejected.allow)
		}
		if rejected.retry > 0 {
			refreshRetryAfter(w, rejected.retry)
		}
	}
	writeAccountSetEnrollment(w, status, accountSetEnrollResponse{CommitOutcome: "none", Error: code})
}

func writeAccountSetEnrollment(w http.ResponseWriter, status int, out accountSetEnrollResponse) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
}
