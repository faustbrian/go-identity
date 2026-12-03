package session

import (
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"slices"
	"sync/atomic"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// CookieUpdateExecutor is the explicit transactional synchronizer profile.
// It must match the configured successor key and validate the original proof
// and exact stored source under the mutation fence. Raw proof and key material
// must never enter durable command intent, audit or recovery.
type CookieUpdateExecutor interface {
	UpdateExecutor
	CookieUpdateConfigured() bool
}

// CookieSessionUpdater is the protected same-session label owner. It borrows
// the existing updater and freezes selected synchronizer key custody. It owns
// no transaction, journal, session issuer or lifetime changes.
type CookieSessionUpdater struct {
	base *SessionUpdater
	key  CSRFKey
	keys []CSRFKey
}

// NewCookieSessionUpdater selects the current issue key and 1..16 eligible
// verification keys, including the identical current key. An unprotected
// executor is not eligible. The adapter independently rechecks trusted keys
// and primary state; constructing this owner performs no IO.
func NewCookieSessionUpdater(base *SessionUpdater, issue CSRFKey, keys []CSRFKey) (*CookieSessionUpdater, error) {
	if base == nil || base.sessions == nil || issue.Version() == 0 || len(keys) == 0 || len(keys) > 16 {
		return nil, ErrInvalidInput
	}
	executor, ok := base.executor.(CookieUpdateExecutor)
	if !ok || issuerNil(executor) || !executor.CookieUpdateConfigured() {
		return nil, ErrInvalidInput
	}
	issued := false
	for i, key := range keys {
		if key.Version() == 0 {
			return nil, ErrInvalidCSRF
		}
		for _, earlier := range keys[:i] {
			if key.Version() == earlier.Version() {
				return nil, ErrInvalidCSRF
			}
		}
		if sameCookieUpdateKey(key, issue) {
			issued = true
		}
	}
	if !issued {
		return nil, ErrInvalidCSRF
	}
	return &CookieSessionUpdater{base: base, key: issue, keys: slices.Clone(keys)}, nil
}

func sameCookieUpdateKey(a, b CSRFKey) bool {
	return a.Version() != 0 && a.Version() == b.Version() && a.key.state.size == b.key.state.size &&
		subtle.ConstantTimeCompare(a.key.state.material[:], b.key.state.material[:]) == 1
}

// PreparedCookieUpdate keeps one exact attempt and both opaque proofs out of
// serialization and recovery. Copies share the local attempt claim; durable
// idempotency remains owned by the configured adapter.
type PreparedCookieUpdate struct{ state *preparedCookieUpdateState }

type preparedCookieUpdateState struct {
	owner       *CookieSessionUpdater
	request     UpdateCommandRequest
	replacement CSRFToken
	attempted   atomic.Bool
}

// Prepare checks same-reader original cookie custody and its exact current
// proof before preparing a replacement for version +1 of that session. It
// performs no IO or mutation and does not authorize the protected command.
func (s *CookieSessionUpdater) Prepare(caller GetResult, input UpdatePreparation, proof CSRFToken) (out PreparedCookieUpdate, err error) {
	defer func() {
		if recover() != nil {
			out, err = PreparedCookieUpdate{}, ErrUnavailable
		}
	}()
	if s == nil || s.base == nil || caller.validity == nil || caller.validity.owner != s.base.sessions || caller.validity.transport != CredentialCookie {
		return out, ErrUnauthenticated
	}
	if err = caller.ValidateAt(s.base.sessions.config.Clock.Now()); err != nil {
		return out, err
	}
	if !checkCookieUpdateProof(caller.Session.CSRFState(), proof, s.keys) {
		return out, ErrCSRFDenied
	}
	legacy, err := s.base.Prepare(caller, input)
	if err != nil {
		return out, err
	}
	command, _ := legacy.Command()
	update, _ := command.Update()
	replacement, successor, err := prepareCSRFRecord(update.Successor, s.key)
	if err != nil {
		return out, err
	}
	command, err = NewUpdateCommandWithCSRF(update.Binding, update.Source, update.DeviceLabel, successor.CSRFState())
	if err != nil {
		return out, err
	}
	request, err := s.base.sessions.prepareUpdate(caller, command, &cookieUpdateAdmission{proof: proof, issue: s.key})
	if err != nil {
		return out, err
	}
	return PreparedCookieUpdate{state: &preparedCookieUpdateState{owner: s, request: request, replacement: replacement}}, nil
}

func checkCookieUpdateProof(state CSRFState, proof CSRFToken, keys []CSRFKey) bool {
	bound, err := state.Bindings()
	if err != nil {
		return false
	}
	for _, key := range keys {
		if key.Version() == bound.KeyVersion {
			return state.Check(bound.Binding, proof, key) == nil
		}
	}
	return false
}

// CookieUpdateResult can deliver the ephemeral issue result only after an
// exact fresh, error-free commit within original custody. It is not a new
// session admission. Do not retain this result as recovery state.
type CookieUpdateResult struct {
	UpdateResult
	proof CSRFToken
	until time.Time
}

// Synchronizer exposes the new proof from this fresh commit only; failures,
// historical replay and recovery never carry raw proof.
func (r CookieUpdateResult) Synchronizer() (CSRFToken, error) {
	if r.proof.token.state == nil || r.until.IsZero() {
		return CSRFToken{}, ErrInvalidCSRF
	}
	return r.proof, nil
}

// DeliveryValidUntil is the unchanged exclusive original custody cutoff for
// committing a protected response. Zero means no delivery is authorized.
func (r CookieUpdateResult) DeliveryValidUntil() time.Time { return r.until }

// Update executes one exact prepared command. The only fresh acknowledged
// commit projects its privately prepared replacement for delivery. A replay
// returns historical outcome only, even if a copy retains candidate bytes.
func (s *CookieSessionUpdater) Update(ctx context.Context, p PreparedCookieUpdate) (out CookieUpdateResult, err error) {
	defer func() {
		if recover() != nil {
			out.Session, out.Device, out.proof, out.until = Session{}, Device{}, CSRFToken{}, time.Time{}
			err = ErrUnavailable
		}
	}()
	if s == nil || p.state == nil || p.state.owner != s || ctx == nil {
		return CookieUpdateResult{}, ErrInvalidInput
	}
	if !p.state.attempted.CompareAndSwap(false, true) {
		return CookieUpdateResult{}, ErrInvalidSessionCommand
	}
	result, err := s.base.Update(ctx, p.state.request)
	out.UpdateResult = result
	if err != nil || result.Replayed || result.CommitOutcome != identity.CommitOutcomeCommitted {
		out.Session, out.Device = Session{}, Device{}
		return out, err
	}
	if ctx.Err() != nil {
		out.Session, out.Device = Session{}, Device{}
		return out, sessionReadFailure(ctx)
	}
	if err := p.state.request.Validate(s.base.sessions, s.base.sessions.config.Clock.Now()); err != nil {
		out.Session, out.Device = Session{}, Device{}
		return out, err
	}
	if ctx.Err() != nil {
		out.Session, out.Device = Session{}, Device{}
		return out, sessionReadFailure(ctx)
	}
	return CookieUpdateResult{UpdateResult: result, proof: p.state.replacement, until: p.state.request.ValidUntil()}, nil
}

// Recover observes only the original outcome through the selected native
// result-access policy. The original proof need not remain the current one;
// recovery never authenticates, applies the change, or redelivers the proof.
func (s *CookieSessionUpdater) Recover(ctx context.Context, p PreparedCookieUpdate) (UpdateResult, error) {
	if s == nil || p.state == nil || p.state.owner != s {
		return UpdateResult{}, ErrInvalidInput
	}
	return s.base.Recover(ctx, p.state.request)
}

func (CookieSessionUpdater) Format(w fmt.State, _ rune) {
	io.WriteString(w, "session.CookieSessionUpdater(redacted)")
}
func (PreparedCookieUpdate) Format(w fmt.State, _ rune) {
	io.WriteString(w, "session.PreparedCookieUpdate(redacted)")
}
func (CookieUpdateResult) Format(w fmt.State, _ rune) {
	io.WriteString(w, "session.CookieUpdateResult(redacted)")
}

func (CookieSessionUpdater) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
func (CookieSessionUpdater) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
func (PreparedCookieUpdate) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
func (PreparedCookieUpdate) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
func (CookieUpdateResult) MarshalJSON() ([]byte, error)   { return nil, ErrSecretSerialization }
func (CookieUpdateResult) MarshalText() ([]byte, error)   { return nil, ErrSecretSerialization }
