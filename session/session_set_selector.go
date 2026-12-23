package session

import (
	"fmt"
	"io"
	"slices"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
)

// SelectActiveRequest selects an exact member and expected version. The sole
// native coordinator owns idempotency identity and retries. Zero expected
// version can be represented; it does not match an already enrolled set.
type SelectActiveRequest struct {
	ContainerID        string
	TargetSessionID    string
	ExpectedSetVersion uint64
	IdempotencyKey     identity.IdempotencyKey
}

// SessionSetAuthorization is one original ordinary cookie admission and its
// own current synchronizer. Neither makes the container a credential. The
// transport must present the exact effective origin and the durable owner
// must separately authenticate the original container credential.
type SessionSetAuthorization struct {
	Admission    GetResult
	Synchronizer CSRFToken
}

// Format withholds session and synchronizer material.
func (SessionSetAuthorization) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "session.SessionSetAuthorization(redacted)")
}

// MarshalJSON prevents inadvertent export of credential custody.
func (SessionSetAuthorization) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText prevents inadvertent text export of credential custody.
func (SessionSetAuthorization) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }

// ActiveSessionSelector prepares exact original-session transitions. It makes
// no I/O, chooses no cookies and owns no transaction, journal or cache. All
// admissions must come from the same configured ordinary primary reader. The
// selected profile is verified-email single-factor password cookie sessions;
// alternate authentication profiles are not implicitly accepted.
type ActiveSessionSelector struct {
	owner   *SessionService
	keys    []CSRFKey
	maximum MaximumSessionsPolicy
}

// NewActiveSessionSelector borrows the ordinary session reader, freezes the
// selected synchronizer key versions and copies the membership ceiling. No
// eager read or registration occurs. Dependencies must outlive the selector.
func NewActiveSessionSelector(owner *SessionService, keys []CSRFKey, maximum MaximumSessionsPolicy) (*ActiveSessionSelector, error) {
	if !owner.Configured() || maximum.maximum == 0 || maximum.maximum > maxSessionSetMembers || len(keys) == 0 || len(keys) > 4 {
		return nil, ErrInvalidInput
	}
	seen := make(map[uint32]bool, len(keys))
	for _, key := range keys {
		if key.Version() == 0 || seen[key.Version()] {
			return nil, ErrInvalidInput
		}
		seen[key.Version()] = true
	}
	return &ActiveSessionSelector{owner: owner, keys: slices.Clone(keys), maximum: maximum}, nil
}

// SessionSetTransition stores immutable before/after plans and original
// admission custody. A transition is not a commit, and Target is only a
// structural record. The durable owner must authenticate the container,
// lock and recheck set version, exact sessions and owner/CSRF state, then
// persist the local selection, receipt, audit and effects in the same Work.
type SessionSetTransition struct{ state *sessionSetTransitionState }

type sessionSetTransitionState struct {
	before, next   SessionSet
	caller, target GetResult
}

// Before returns the exact primary set projection this plan consumes.
func (p SessionSetTransition) Before() SessionSet {
	if p.state == nil {
		return SessionSet{}
	}
	return p.state.before
}

// Next returns the planned set, not a committed or authenticated result.
func (p SessionSetTransition) Next() SessionSet {
	if p.state == nil {
		return SessionSet{}
	}
	return p.state.next
}

// Caller returns the original caller record, not primary authority.
func (p SessionSetTransition) Caller() Session {
	if p.state == nil {
		return Session{}
	}
	return p.state.caller.Session
}

// Target returns the exact original admitted record being enrolled or selected.
func (p SessionSetTransition) Target() Session {
	if p.state == nil {
		return Session{}
	}
	return p.state.target.Session
}

// ValidUntil returns the earlier original exclusive deadline. It does not
// renew the evidence or replace the durable owner's final current check.
func (p SessionSetTransition) ValidUntil() time.Time {
	if p.state == nil {
		return time.Time{}
	}
	a, b := p.state.caller.ValidUntil(), p.state.target.ValidUntil()
	if b.Before(a) {
		return b
	}
	return a
}

// ValidateAt rejects a zero, expired or changed preparation from the original
// custody. Revalidating is read-only and never extends either deadline.
func (p SessionSetTransition) ValidateAt(now time.Time) error {
	if p.state == nil || p.state.caller.ValidateAt(now) != nil || p.state.target.ValidateAt(now) != nil {
		return ErrUnauthenticated
	}
	return nil
}

// Validate is ValidateAt with each original admission judged on the clock of
// the service that accepted it, as GetResult.Validate does. A zero preparation
// returns ErrUnauthenticated, and a clock panic ErrUnavailable. Judge Caller
// and Target against another clock's reading with Session.LifetimeAcross.
func (p SessionSetTransition) Validate() error {
	if p.state == nil {
		return ErrUnauthenticated
	}
	if err := p.state.caller.Validate(); err != nil {
		return err
	}
	return p.state.target.Validate()
}

// PrepareEnrollment enrolls the first admitted original session or an
// independently admitted second account. A non-empty set requires its exact
// active session with its own synchronizer, as well as the joining session's
// distinct admission and synchronizer. The first free slot is selected;
// existing members and the active selection are not silently replaced.
func (s *ActiveSessionSelector) PrepareEnrollment(set SessionSet, origin string, active, joining SessionSetAuthorization) (out SessionSetTransition, err error) {
	defer func() {
		if recover() != nil {
			out, err = SessionSetTransition{}, ErrUnavailable
		}
	}()
	now, before, err := s.openPlan(set, origin)
	if err != nil {
		return out, err
	}
	var caller GetResult
	if before.Version == 0 {
		if active != (SessionSetAuthorization{}) {
			return out, ErrSessionSetForbidden
		}
		caller = joining.Admission
	} else {
		current, err := s.check(before, active, now)
		if err != nil {
			return out, err
		}
		if before.ActiveSessionID != current.SessionID || !set.includes(current) {
			return out, ErrSessionSetForbidden
		}
		caller = active.Admission
	}
	target, err := s.check(before, joining, now)
	if err != nil {
		return out, err
	}
	var occupied [maxSessionSetMembers + 1]bool
	for _, member := range before.Members {
		if member.UserID == target.UserID || member.SessionID == target.SessionID || member.FamilyID == target.FamilyID {
			return out, ErrSessionSetConflict
		}
		occupied[member.Slot] = true
	}
	if len(before.Members) >= int(s.maximum.maximum) {
		return out, ErrSessionSetFull
	}
	if before.Version == ^uint64(0) {
		return out, ErrSessionSetConflict
	}
	for slot := uint8(1); slot <= maxSessionSetMembers; slot++ {
		if !occupied[slot] {
			before.Members = append(before.Members, SessionSetMember{SessionID: target.SessionID, FamilyID: target.FamilyID, UserID: target.UserID, Slot: slot})
			break
		}
	}
	if before.Version == 0 {
		before.ActiveSessionID = target.SessionID
	}
	before.Version++
	return newSessionSetTransition(set, before, caller, joining.Admission)
}

// PrepareSelection checks original credentials for both the current active
// account and the exact named target member. It compares membership before
// reporting a stale version and changes only the active locator. Selecting the
// current account is a no-op; it still requires original current custody.
func (s *ActiveSessionSelector) PrepareSelection(set SessionSet, origin string, request SelectActiveRequest, active, target SessionSetAuthorization) (SessionSetTransition, error) {
	return s.prepareSelection(set, origin, request, active, target, false)
}

// PrepareSelfSelection prepares an explicit choice of the caller's own
// retained session, including after a different active member signed out.
// Both admissions must name the same exact current original. This never
// authenticates the previous member, chooses a sibling or replaces a session.
func (s *ActiveSessionSelector) PrepareSelfSelection(set SessionSet, origin string, request SelectActiveRequest, caller, target SessionSetAuthorization) (SessionSetTransition, error) {
	return s.prepareSelection(set, origin, request, caller, target, true)
}

func (s *ActiveSessionSelector) prepareSelection(set SessionSet, origin string, request SelectActiveRequest, active, target SessionSetAuthorization, requireSameMember bool) (out SessionSetTransition, err error) {
	defer func() {
		if recover() != nil {
			out, err = SessionSetTransition{}, ErrUnavailable
		}
	}()
	if !validSessionSetID(request.ContainerID) || !authorityKey(request.TargetSessionID, 128) || request.IdempotencyKey == (identity.IdempotencyKey{}) {
		return out, ErrInvalidInput
	}
	now, before, err := s.openPlan(set, origin)
	if err != nil {
		return out, err
	}
	if before.ContainerID != request.ContainerID {
		return out, ErrSessionSetForbidden
	}
	current, err := s.check(before, active, now)
	if err != nil {
		return out, err
	}
	chosen, err := s.check(before, target, now)
	if err != nil {
		return out, err
	}
	if chosen.SessionID != request.TargetSessionID || !set.includes(current) || !set.includes(chosen) {
		return out, ErrSessionSetForbidden
	}
	if requireSameMember {
		if current.SessionID != chosen.SessionID || current.Version != chosen.Version || current.FamilyVersion != chosen.FamilyVersion {
			return out, ErrSessionSetForbidden
		}
	} else if before.ActiveSessionID != current.SessionID {
		return out, ErrSessionSetForbidden
	}
	if before.Version != request.ExpectedSetVersion {
		return out, ErrSessionSetConflict
	}
	if before.ActiveSessionID == chosen.SessionID {
		return SessionSetTransition{state: &sessionSetTransitionState{set, set, active.Admission, target.Admission}}, nil
	}
	if before.Version == ^uint64(0) {
		return out, ErrSessionSetConflict
	}
	before.Version++
	before.ActiveSessionID = chosen.SessionID
	return newSessionSetTransition(set, before, active.Admission, target.Admission)
}

func newSessionSetTransition(before SessionSet, proposed SessionSetSpec, caller, target GetResult) (SessionSetTransition, error) {
	next, err := NewSessionSet(proposed)
	if err != nil {
		return SessionSetTransition{}, err
	}
	return SessionSetTransition{state: &sessionSetTransitionState{before, next, caller, target}}, nil
}

func (s *ActiveSessionSelector) openPlan(set SessionSet, origin string) (time.Time, SessionSetSpec, error) {
	if s == nil || !s.owner.Configured() {
		return time.Time{}, SessionSetSpec{}, ErrInvalidInput
	}
	before, err := set.Bindings()
	if err != nil {
		return time.Time{}, SessionSetSpec{}, err
	}
	if before.Origin != origin || before.Audience != s.owner.config.Audience {
		return time.Time{}, SessionSetSpec{}, ErrSessionSetForbidden
	}
	now := s.owner.config.Clock.Now()
	if !validTime(now) {
		return time.Time{}, SessionSetSpec{}, ErrUnavailable
	}
	return now, before, nil
}

func (s *ActiveSessionSelector) check(set SessionSetSpec, auth SessionSetAuthorization, now time.Time) (SessionSpec, error) {
	r := auth.Admission
	if r.validity == nil || r.validity.owner != s.owner || r.validity.transport != CredentialCookie || r.ValidateAt(now) != nil {
		return SessionSpec{}, ErrUnauthenticated
	}
	record, err := r.Session.Bindings()
	if err != nil || record.TenantID != set.TenantID || record.Audience != set.Audience {
		return SessionSpec{}, ErrSessionSetForbidden
	}
	vector, err := record.Authority.Bindings()
	_, continued := r.Session.CredentialContinuation()
	m := record.Authentication
	if err != nil || vector.Organization.Present || vector.Factor.Present || vector.Passkey.Present || continued ||
		m.Kind != AuthenticationVerified || m.Proof.Method != "password" || m.Proof.Purpose != "session-issue" || m.Proof.Assurance != authentication.AssuranceSingleFactor {
		return SessionSpec{}, ErrSessionSetForbidden
	}
	csrf := r.Session.CSRFState()
	stored, err := csrf.Bindings()
	if err != nil {
		return SessionSpec{}, ErrCSRFDenied
	}
	for _, key := range s.keys {
		if key.Version() == stored.KeyVersion {
			if csrf.Check(CSRFBinding{TenantID: record.TenantID, SessionID: record.SessionID, SessionVersion: record.Version}, auth.Synchronizer, key) != nil {
				return SessionSpec{}, ErrCSRFDenied
			}
			return record, nil
		}
	}
	return SessionSpec{}, ErrCSRFDenied
}
