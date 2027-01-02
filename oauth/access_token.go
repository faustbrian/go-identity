package oauth

import (
	"context"
	"fmt"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// RefreshPolicy is an explicit access-token retrieval policy, not provider or
// refresh authority. Zero and unsupported values are invalid. The only selected
// policy is StoredAccessTokenOnly; it permits no provider contact.
type RefreshPolicy struct{ storedOnly bool }

// StoredAccessTokenOnly selects retrieval of the same eligible stored access
// credential, without refreshing it or selecting a successor grant generation.
func StoredAccessTokenOnly() RefreshPolicy { return RefreshPolicy{storedOnly: true} }

// AccessTokenRequest selects an owned account and exact held scope set. Scopes
// uses the existing explicit selection: zero is invalid; constructed empty is
// an exact empty set, never omitted/default/full scope authority. The native
// owner authenticates the current subject, account/grant, freshness, policy and
// expiry before any disclosure, including retries. Validate grants no authority.
// Do not mutate requests concurrently with use; ScopeSet itself is immutable.
type AccessTokenRequest struct {
	Account        identity.AccountID
	Scopes         ScopeSet
	Refresh        RefreshPolicy
	IdempotencyKey identity.IdempotencyKey
}

// AccessTokenInvalidRequestError classifies malformed or unsupported retrieval
// input without exposing account, retry key, scopes or secret material.
type AccessTokenInvalidRequestError struct{}

func (AccessTokenInvalidRequestError) Error() string { return "oauth: invalid access-token request" }

// Unwrap preserves the package's existing InvalidInput classification.
func (AccessTokenInvalidRequestError) Unwrap() error { return failure(InvalidInput, nil) }

// Validate checks bounded shape only, with no I/O, authorization, grant lookup,
// refresh, durable command issuance or secret disclosure.
func (r AccessTokenRequest) Validate() error {
	if _, err := identity.ParseAccountID(string(r.Account)); err != nil {
		return AccessTokenInvalidRequestError{}
	}
	if !r.Scopes.Valid() || !r.Refresh.storedOnly || r.IdempotencyKey == (identity.IdempotencyKey{}) {
		return AccessTokenInvalidRequestError{}
	}
	return nil
}

// CanonicalScopes returns a detached bytewise-sorted scope selection for native
// exact-set comparison and canonical intent binding. It preserves nil for an
// omitted set and nonnil empty for an explicit empty set. It neither upgrades
// the request nor changes ScopeSet's established exact-order representation.
func (r AccessTokenRequest) CanonicalScopes() []string {
	values := r.Scopes.Values()
	slices.Sort(values)
	return values
}

// AccessTokenBytes is an access-only synchronous borrowed projection. Bytes
// exposes its mutable exact-capacity slice deliberately; the callback must not
// retain/copy it or use it asynchronously. All bytes are cleared on return.
// The opaque representation prevents nested diagnostics from traversing bytes.
type AccessTokenBytes struct{ value func() []byte }

// Bytes returns the borrowed access bytes, or nil for the invalid zero value.
// The slice is valid only inside the admitted AccessTokenResult.Use callback.
// Explicit transport encoding may convert it to a string there; implicit
// serialization is forbidden and Go cannot erase immutable string copies.
func (b AccessTokenBytes) Bytes() []byte {
	if b.value == nil {
		return nil
	}
	return b.value()
}

// AccessTokenResult owns only access-token bytes and detached immutable original
// expiry, scopes and completion. Copies share single-borrow admission and terminal
// destruction. No refresh or ID token can be projected. Zero is invalid. The
// injected trusted Clock is required and remains caller-owned, concurrent-safe,
// nonblocking and panic-free; there is no ambient-clock fallback.
type AccessTokenResult struct {
	tokens     TokenSet
	expiresAt  time.Time
	scopes     []string
	completion identity.CommitOutcome
	clock      Clock
}

// NewAccessTokenResult copies 1..32768 printable ASCII bytes after native current
// owner/grant, exact held scopes and committed command checks. It validates shape
// only, not those authorities. Expiry must be known, within years 1..9999 and
// strictly after the injected clock. The only successful completion is the root
// identity.CommitOutcomeCommitted; unknown/noncommitted outcomes carry no token.
// The caller owns clearing its decrypted source; Destroy is required on every
// exit. Go cannot guarantee erasure of compiler/runtime copies.
//
// A keyed retry must freshly reauthorize and reconstruct this value from the
// same eligible stored generation and original durable command, scopes and
// expiry. Never cache disclosure, use a successor, renew expiry or persist
// plaintext. This constructor does not implement native replay or a token vault.
func NewAccessTokenResult(value []byte, expiresAt time.Time, scopes ScopeSet, completion identity.CommitOutcome, clock Clock) (AccessTokenResult, error) {
	if len(value) < 1 || len(value) > 32768 {
		return AccessTokenResult{}, AccessTokenInvalidRequestError{}
	}
	for _, b := range value {
		if b < 0x20 || b > 0x7e {
			return AccessTokenResult{}, AccessTokenInvalidRequestError{}
		}
	}
	if !scopes.Valid() || completion != identity.CommitOutcomeCommitted || clock == nil || !accessTokenTime(expiresAt) {
		return AccessTokenResult{}, AccessTokenInvalidRequestError{}
	}
	now := clock.Now()
	if !accessTokenTime(now) || !now.Before(expiresAt) {
		return AccessTokenResult{}, AccessTokenInvalidRequestError{}
	}
	// Reuse existing access-only TokenSet storage/admission/clearing. No refresh
	// or ID material enters this result, including through its public callback.
	access := make([]byte, len(value))
	copy(access, value)
	owner := &tokenOwner{access: access}
	canonical := scopes.Values()
	slices.Sort(canonical)
	return AccessTokenResult{
		tokens:    TokenSet{owner: func() *tokenOwner { return owner }},
		expiresAt: expiresAt.UTC(), scopes: canonical, completion: completion, clock: clock,
	}, nil
}

// accessTokenTime bounds the UTC year, because ExpiresAt is held and
// encoded in UTC.
func accessTokenTime(value time.Time) bool {
	u := value.UTC()
	return !value.IsZero() && u.Year() >= 1 && u.Year() <= 9999
}

// ExpiresAt returns the original exclusive provider expiry, never renewed by use.
func (r AccessTokenResult) ExpiresAt() time.Time { return r.expiresAt }

// Scopes returns a detached canonical exact held scope set. Nil means invalid;
// a constructed empty result remains an explicit nonnil empty set.
func (r AccessTokenResult) Scopes() []string { return slices.Clone(r.scopes) }

// Completion returns the root durable completion observation; zero is invalid.
func (r AccessTokenResult) Completion() identity.CommitOutcome { return r.completion }

// Destroy terminally clears retained access bytes across aliases, without
// waiting for an already admitted private borrow. It is idempotent and safe
// during Use; admitted copies are cleared when their callback returns.
func (r AccessTokenResult) Destroy() { r.tokens.Destroy() }

// Use lends access bytes only, synchronously, after rechecking the original
// exclusive expiry immediately before callback invocation. Observed expiry
// terminally destroys retained custody. Already admitted callbacks must obey
// context and expiry; Use cannot revoke bytes during caller work.
// Nil/cancelled context, nil callback, zero/destroyed/concurrent/reentrant use
// deny. No callback runs under a lock and no goroutine starts. Callback panics
// are suppressed and errors preserve errors.Is/As behind redacted diagnostics.
func (r AccessTokenResult) Use(ctx context.Context, fn func(context.Context, AccessTokenBytes) error) error {
	if r.clock == nil || fn == nil {
		return failure(InvalidInput, ctx)
	}
	return r.tokens.Use(ctx, func(ctx context.Context, tokens TokenBytes) error {
		now := r.clock.Now()
		if !accessTokenTime(now) || !now.Before(r.expiresAt) {
			r.Destroy()
			return failure(InvalidInput, ctx)
		}
		return fn(ctx, AccessTokenBytes{value: func() []byte { return tokens.AccessToken }})
	})
}

// Format redacts the selected account, scope intent and retry key.
func (AccessTokenRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.AccessTokenRequest(redacted)"))
}

// MarshalJSON refuses implicit request/correlation export.
func (AccessTokenRequest) MarshalJSON() ([]byte, error) { return nil, AccessTokenInvalidRequestError{} }

// MarshalText refuses implicit request/correlation export.
func (AccessTokenRequest) MarshalText() ([]byte, error) { return nil, AccessTokenInvalidRequestError{} }

// Format redacts the complete access-only result.
func (AccessTokenResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.AccessTokenResult(redacted)"))
}

// MarshalJSON requires explicit authorized wire projection within Use.
func (AccessTokenResult) MarshalJSON() ([]byte, error) { return nil, AccessTokenInvalidRequestError{} }

// MarshalText refuses implicit secret persistence.
func (AccessTokenResult) MarshalText() ([]byte, error) { return nil, AccessTokenInvalidRequestError{} }

// Format redacts borrowed access bytes, including ordinary nested formatting.
func (AccessTokenBytes) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.AccessTokenBytes(redacted)"))
}

// MarshalJSON refuses implicit borrowed-secret serialization.
func (AccessTokenBytes) MarshalJSON() ([]byte, error) { return nil, AccessTokenInvalidRequestError{} }

// MarshalText refuses implicit borrowed-secret serialization.
func (AccessTokenBytes) MarshalText() ([]byte, error) { return nil, AccessTokenInvalidRequestError{} }
