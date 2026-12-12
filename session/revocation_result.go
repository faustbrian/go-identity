package session

import (
	"errors"
	"fmt"
	"io"
	"log/slog"

	identity "github.com/faustbrian/go-identity"
)

// ErrInvalidRevocationResult rejects incomplete or contradictory observations
// without disclosing their command binding.
var ErrInvalidRevocationResult = errors.New("session: invalid revocation result")

// RevocationResultSpec is the exact original command's bounded historical
// observation. It contains no subject, resource, credential, or affected count.
// CommandID is canonical and grants no authority. A committed result requires
// Pending or Completed and a positive authoritative revocation version. Unknown
// requires RevocationUnknown and no version. NotCommitted, Conflict and
// InProgress have no propagation observation: Status and AuthorityVersion are
// zero. Those absences never establish that an uncertain effect rolled back.
type RevocationResultSpec struct {
	CommandID        identity.CommandID
	Outcome          identity.CommitOutcome
	Status           identity.RevocationStatus
	AuthorityVersion uint64
}

// RevocationResult owns an immutable observation of exactly one revocation.
// Its zero value is invalid. Copies are safe for concurrent reads and retain
// the same historical observation indefinitely; they do not track later
// propagation, establish current authority, or revoke a session themselves.
// Recovery must obtain a new authoritative observation for the same command.
type RevocationResult struct{ state *revocationResultState }

type revocationResultState struct{ spec RevocationResultSpec }

// NewRevocationResult validates and freezes an owner's original observation.
// The caller remains responsible for authoritative provenance and exact scope;
// successful construction is structural custody, not proof of a commit or
// permission to revoke. Unknown completion must remain unknown after a lost
// response, cancellation or timeout, not be replaced with NotCommitted.
func NewRevocationResult(spec RevocationResultSpec) (RevocationResult, error) {
	if _, err := identity.ParseCommandID(string(spec.CommandID)); err != nil {
		return RevocationResult{}, ErrInvalidRevocationResult
	}
	switch spec.Outcome {
	case identity.CommitOutcomeCommitted:
		if spec.AuthorityVersion == 0 || (spec.Status != identity.RevocationPending && spec.Status != identity.RevocationCompleted) {
			return RevocationResult{}, ErrInvalidRevocationResult
		}
	case identity.CommitOutcomeUnknown:
		if spec.Status != identity.RevocationUnknown || spec.AuthorityVersion != 0 {
			return RevocationResult{}, ErrInvalidRevocationResult
		}
	case identity.CommitOutcomeNotCommitted, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress:
		if spec.Status != 0 || spec.AuthorityVersion != 0 {
			return RevocationResult{}, ErrInvalidRevocationResult
		}
	default:
		return RevocationResult{}, ErrInvalidRevocationResult
	}
	return RevocationResult{state: &revocationResultState{spec: spec}}, nil
}

// Bindings returns a caller-owned scalar copy of the exact observation. It
// does not refresh propagation, prove provenance, or authorize any operation.
// A zero value returns no projection and ErrInvalidRevocationResult.
func (r RevocationResult) Bindings() (RevocationResultSpec, error) {
	if r.state == nil {
		return RevocationResultSpec{}, ErrInvalidRevocationResult
	}
	return r.state.spec, nil
}

// Format withholds the command binding from implicit diagnostics.
func (RevocationResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "session.RevocationResult(redacted)")
}

// LogValue exposes only a fixed diagnostic marker.
func (RevocationResult) LogValue() slog.Value {
	return slog.StringValue("session.RevocationResult(redacted)")
}

// MarshalJSON denies implicit observation export; use Bindings explicitly.
func (RevocationResult) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies implicit text and map-key export.
func (RevocationResult) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }

// Format withholds the command binding from implicit diagnostics.
func (RevocationResultSpec) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "session.RevocationResultSpec(redacted)")
}

// LogValue exposes only a fixed diagnostic marker.
func (RevocationResultSpec) LogValue() slog.Value {
	return slog.StringValue("session.RevocationResultSpec(redacted)")
}

// MarshalJSON denies implicit binding export.
func (RevocationResultSpec) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies implicit text and map-key export.
func (RevocationResultSpec) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
