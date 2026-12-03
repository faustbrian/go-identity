package session

import (
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// LastLoginMethodPreferenceKind distinguishes granting consent, withdrawing
// consent and clearing an observation while retaining consent.
type LastLoginMethodPreferenceKind uint8

const (
	LastLoginMethodOptIn LastLoginMethodPreferenceKind = iota + 1
	LastLoginMethodWithdraw
	LastLoginMethodClear
)

// Operation names the exact durable self-preference command. The target is a
// scoped user preference, not a version change to the authenticating session.
// The native owner must bind that exact session and privacy scope in its intent.
func (k LastLoginMethodPreferenceKind) Operation() (identity.FeatureOperation, bool) {
	var name string
	switch k {
	case LastLoginMethodOptIn:
		name = "identity.session.last-method-durable-opt-in"
	case LastLoginMethodWithdraw:
		name = "identity.session.last-method-durable-withdraw"
	case LastLoginMethodClear:
		name = "identity.session.last-method-durable-clear"
	default:
		return identity.FeatureOperation{}, false
	}
	return identity.FeatureOperation{
		Owner: "identity/session", OperationID: name, SchemaID: "session-last-login-method-preference",
		SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted,
	}, true
}

// LastLoginMethodPreferenceSpec describes the exact source and selected privacy
// scope for native mapping. It is not command authorization or proof of consent.
type LastLoginMethodPreferenceSpec struct {
	Binding       identity.CommandBinding
	Kind          LastLoginMethodPreferenceKind
	Source        Session
	Namespace     string
	NoticeVersion string
}

// LastLoginMethodPreference retains original cookie admission and opaque CSRF
// input for one exact preference command. Copies never extend validity. The
// native executor must independently select the policy and key, authorize the
// current self, and fence the exact source authority and CSRF in its same Work.
type LastLoginMethodPreference struct{ state *lastLoginPreferenceState }

type lastLoginPreferenceState struct {
	spec   LastLoginMethodPreferenceSpec
	caller GetResult
	proof  CSRFToken
}

// PrepareLastLoginMethodPreference freezes the original self-owned browser
// request without I/O, authorization, reservation or mutation. Policy and key
// come from trusted composition; the caller must not provide either. The
// native owner rechecks all current authority and deadline before committing.
func (s *SessionService) PrepareLastLoginMethodPreference(caller GetResult, binding identity.CommandBinding, kind LastLoginMethodPreferenceKind, policy LastLoginMethodPolicy, proof CSRFToken, key CSRFKey) (out LastLoginMethodPreference, err error) {
	defer func() {
		if recover() != nil {
			out, err = LastLoginMethodPreference{}, ErrUnavailable
		}
	}()
	if !s.Configured() {
		return out, ErrInvalidInput
	}
	if caller.validity == nil || caller.validity.owner != s || caller.validity.transport != CredentialCookie || caller.ValidateAt(s.config.Clock.Now()) != nil {
		return out, ErrUnauthenticated
	}
	source, err := caller.Session.Bindings()
	if err != nil || source.Authentication.Kind == AuthenticationAnonymous {
		return out, ErrUnauthenticated
	}
	operation, ok := kind.Operation()
	if !ok || binding.ValidateFor(operation) != nil {
		return out, ErrInvalidSessionCommand
	}
	if binding.TenantID != source.TenantID || binding.UserID != source.UserID || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(source.UserID) {
		return out, ErrUnauthenticated
	}
	privacy, err := policy.Bindings()
	if err != nil {
		return out, ErrInvalidInput
	}
	csrf := CSRFBinding{TenantID: source.TenantID, SessionID: source.SessionID, SessionVersion: source.Version}
	if caller.Session.CSRFState().Check(csrf, proof, key) != nil {
		return out, ErrCSRFDenied
	}
	return LastLoginMethodPreference{state: &lastLoginPreferenceState{
		spec: LastLoginMethodPreferenceSpec{
			Binding: cloneCommandBinding(binding), Kind: kind, Source: caller.Session,
			Namespace: privacy.Namespace, NoticeVersion: privacy.NoticeVersion,
		},
		caller: caller, proof: proof,
	}}, nil
}

// Bindings returns immutable trusted-adapter projections. Zero is invalid.
func (p LastLoginMethodPreference) Bindings() (LastLoginMethodPreferenceSpec, error) {
	if p.state == nil {
		return LastLoginMethodPreferenceSpec{}, ErrInvalidSessionCommand
	}
	return p.state.spec, nil
}

// Validate checks original private admission against the exact configured
// service and trusted now, not a renewed read or current state authorization.
func (p LastLoginMethodPreference) Validate(service *SessionService, now time.Time) error {
	if p.state == nil || service == nil || p.state.caller.validity.owner != service {
		return ErrUnauthenticated
	}
	return p.state.caller.ValidateAt(now)
}

// ValidUntil reports the original admission cutoff; zero is invalid.
func (p LastLoginMethodPreference) ValidUntil() time.Time {
	if p.state == nil {
		return time.Time{}
	}
	return p.state.caller.ValidUntil()
}

// CSRFToken returns opaque input for the trusted native protection check.
// This does not confer authority to reveal or persist the proof.
func (p LastLoginMethodPreference) CSRFToken() CSRFToken {
	if p.state == nil {
		return CSRFToken{}
	}
	return p.state.proof
}

func (LastLoginMethodPreference) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "session.LastLoginMethodPreference(redacted)")
}

func (LastLoginMethodPreference) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

func (LastLoginMethodPreference) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
