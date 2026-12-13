package session

import (
	"context"
	"fmt"
	"io"
)

// CSRFRevokeSetExecutor is the explicit transactional cookie-CSRF profile for
// self-service revoke-other/all. It authenticates original opaque caller/token
// custody, selects its own trusted eligible state-named key, and checks exact
// active primary state under the existing source/user mutation fences before
// mutation in the sole protected transaction. Failure aborts that transaction;
// raw tokens/keys never enter intents, audit or recovery. Context, original
// freshness, outcomes and recovery follow RevokeSetExecutor. A legacy executor
// cannot serve as a browser backend without this explicit owned profile.
type CSRFRevokeSetExecutor interface {
	ExecuteRevokeSetWithCSRF(context.Context, RevokeSetRequest) (RevokeSetExecutionResult, error)
}

// CookieSetRevocationService borrows a set-revocation service and freezes 1..4
// eligible dedicated CSRF keys for strict cookie self-service. Dependencies
// must outlive calls; immutable instances are safe for concurrent calls. It
// creates no stores, transactions, goroutines or alternate workflow journals.
type CookieSetRevocationService struct {
	base *SetRevocationService
	keys []CSRFKey
}

// Configured reports immutable strict-cookie composition, not current key
// eligibility, authentication, health or admission. Nil/zero returns false.
func (s *CookieSetRevocationService) Configured() bool {
	return s != nil && s.base != nil && s.base.sessions != nil && !issuerNil(s.base.executor) && len(s.keys) > 0
}

// NewCookieSetRevocationService validates composition without IO and copies
// distinct positive-version keys; their eligibility is trusted deployment
// policy, not caller input. The base executor must implement same-transaction
// CSRF admission. Use the owned native factory, not application transaction glue.
// The ordinary SetRevocationService remains the trusted direct/bearer profile.
func NewCookieSetRevocationService(base *SetRevocationService, keys []CSRFKey) (*CookieSetRevocationService, error) {
	if base == nil || base.sessions == nil || issuerNil(base.executor) || len(keys) < 1 || len(keys) > 4 {
		return nil, ErrInvalidInput
	}
	strict, ok := base.executor.(CSRFRevokeSetExecutor)
	if !ok || issuerNil(strict) {
		return nil, ErrInvalidInput
	}
	for i, key := range keys {
		if key.Version() == 0 {
			return nil, ErrInvalidCSRF
		}
		for _, previous := range keys[:i] {
			if previous.Version() == key.Version() {
				return nil, ErrInvalidCSRF
			}
		}
	}
	return &CookieSetRevocationService{base: base, keys: append([]CSRFKey(nil), keys...)}, nil
}

// RevokeOther accepts cookie transport and the exact session-bound CSRF token
// only. HTTP must enforce trusted origin, strict cookie parsing and a single
// canonical CSRF channel first. Prechecking is not transaction admission: the
// executor must recheck original primary state under its mutation fences. All
// original freshness, bounded execution, outcome and recovery semantics remain.
func (s *CookieSetRevocationService) RevokeOther(ctx context.Context, r RevokeOtherInput, token CSRFToken) (RevokeSetResult, error) {
	if !s.Configured() || ctx == nil || r.Credential.kind != CredentialCookie {
		return RevokeSetResult{}, ErrInvalidInput
	}
	return s.base.revoke(ctx, r, false, false, 0, token, s.keys)
}

// RevokeAll retains RevokeAllInput's exact user-authority CAS and explicit
// source disposition under the same strict cookie/CSRF contract as RevokeOther.
// No new credential, authority, freshness or replacement mutation is created.
func (s *CookieSetRevocationService) RevokeAll(ctx context.Context, r RevokeAllInput, token CSRFToken) (RevokeSetResult, error) {
	if !s.Configured() || ctx == nil || r.Credential.kind != CredentialCookie {
		return RevokeSetResult{}, ErrInvalidInput
	}
	return s.base.revoke(ctx, RevokeOtherInput{r.TenantID, r.Credential, r.CommandID, r.CorrelationID}, true, r.IncludeCurrent, r.ExpectedSubjectVersion, token, s.keys)
}

// PrepareRevokeSetWithCSRF preserves original private admission and the earlier
// original authority/freshness deadline, adding synchronizer-token custody only
// for a cookie-authenticated caller. The key must be the exact eligible
// state-named key from trusted policy. This no-IO precheck is not admission:
// the executor must select its own trusted key and check original primary state
// under mutation fences in the original protected transaction before mutation.
// Raw tokens/keys must never enter durable intents, audit or recovery records.
func (s *SessionService) PrepareRevokeSetWithCSRF(caller GetResult, command SessionCommand, token CSRFToken, key CSRFKey) (RevokeSetRequest, error) {
	request, err := s.PrepareRevokeSet(caller, command)
	if err != nil {
		return RevokeSetRequest{}, err
	}
	spec, _ := caller.Session.Bindings()
	if caller.validity.transport != CredentialCookie || caller.Session.CSRFState().Check(CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, token, key) != nil {
		return RevokeSetRequest{}, ErrCSRFDenied
	}
	request.state.csrf = token
	return request, nil
}

// CSRFToken returns optional opaque custody for native primary admission, not
// a validity proof or serialization projection. Zero and legacy requests return
// zero,false. Copies share original Reveal custody; admission must not Reveal it.
// Key selection remains the executor's trusted policy.
func (r RevokeSetRequest) CSRFToken() (CSRFToken, bool) {
	if r.state == nil || r.state.csrf.token.state == nil {
		return CSRFToken{}, false
	}
	return r.state.csrf, true
}

// Format prevents traversal of borrowed services and key-selection metadata.
func (CookieSetRevocationService) Format(s fmt.State, _ rune) {
	io.WriteString(s, "session.CookieSetRevocationService(redacted)")
}

// MarshalJSON denies implicit runtime composition export.
func (CookieSetRevocationService) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies text/map-key disclosure of runtime composition.
func (CookieSetRevocationService) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
