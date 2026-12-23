package session

import (
	"slices"
	"time"
)

// LastLoginMethodPolicyConfig selects durable, advisory display for one
// application-controlled privacy namespace and exact notice. Sharing a
// namespace across origins requires an explicit common policy and consent;
// a request cannot select a namespace. Retention is 1s..365 days in whole
// seconds. Methods contains 1..64 distinct configured IDs. DefaultMethod is
// optional and must be in Methods; it is never an observed signin.
type LastLoginMethodPolicyConfig struct {
	Namespace, NoticeVersion string
	Retention                time.Duration
	Methods                  []LoginMethodID
	DefaultMethod            LoginMethodID
}

// LastLoginMethodPolicy is immutable display policy, not consent, session
// authority or a credential verifier. Zero disables the durable profile.
type LastLoginMethodPolicy struct{ state *lastLoginMethodPolicyState }

type lastLoginMethodPolicyState struct {
	binding       LastLoginMethodPolicyBinding
	methods       map[LoginMethodID]struct{}
	defaultMethod LoginMethodID
}

// LastLoginMethodPolicyBinding identifies the durable consent row and the
// current maximum retention. The owning transaction must check the actual
// user consent; this configuration alone never grants it.
type LastLoginMethodPolicyBinding struct {
	Namespace, NoticeVersion string
	Retention                time.Duration
}

// NewLastLoginMethodPolicy validates and freezes an explicit durable profile.
func NewLastLoginMethodPolicy(c LastLoginMethodPolicyConfig) (LastLoginMethodPolicy, error) {
	if !authorityKey(c.Namespace, 128) || !authorityKey(c.NoticeVersion, 128) || c.Retention < time.Second || c.Retention > 365*lastLoginMethodDay || c.Retention%time.Second != 0 || len(c.Methods) == 0 || len(c.Methods) > 64 {
		return LastLoginMethodPolicy{}, ErrInvalidPolicy
	}
	allowed := make(map[LoginMethodID]struct{}, len(c.Methods))
	for _, method := range c.Methods {
		if _, present := allowed[method]; !validLoginMethod(method) || present {
			return LastLoginMethodPolicy{}, ErrInvalidPolicy
		}
		allowed[method] = struct{}{}
	}
	if _, present := allowed[c.DefaultMethod]; c.DefaultMethod != "" && !present {
		return LastLoginMethodPolicy{}, ErrInvalidPolicy
	}
	binding := LastLoginMethodPolicyBinding{Namespace: c.Namespace, NoticeVersion: c.NoticeVersion, Retention: c.Retention}
	return LastLoginMethodPolicy{state: &lastLoginMethodPolicyState{binding: binding, methods: allowed, defaultMethod: c.DefaultMethod}}, nil
}

// Bindings exposes only the immutable policy scope and configured retention.
func (p LastLoginMethodPolicy) Bindings() (LastLoginMethodPolicyBinding, error) {
	if p.state == nil {
		return LastLoginMethodPolicyBinding{}, ErrInvalidPolicy
	}
	return p.state.binding, nil
}

// Allows reports selection, not whether the user consented or signed in.
func (p LastLoginMethodPolicy) Allows(method LoginMethodID) bool {
	if p.state == nil || !validLoginMethod(method) {
		return false
	}
	_, allowed := p.state.methods[method]
	return allowed
}

// Methods returns the configured method IDs in sorted order, so a composition
// can confirm that every one has a recording owner. Zero returns nil.
func (p LastLoginMethodPolicy) Methods() []LoginMethodID {
	if p.state == nil {
		return nil
	}
	methods := make([]LoginMethodID, 0, len(p.state.methods))
	for method := range p.state.methods {
		methods = append(methods, method)
	}
	slices.Sort(methods)
	return methods
}

// LastLoginMethodObservation is a storage projection of one successful
// authentication's advisory method and its original exclusive retention.
// Constructing one cannot authenticate anybody, confer consent or permit IO.
type LastLoginMethodObservation struct {
	Namespace, NoticeVersion   string
	Method                     LoginMethodID
	AuthenticatedAt, ExpiresAt time.Time
}

// Observe prepares a non-authorizing projection using the original trusted
// successful authentication time. The native owner may persist it only within
// that signin's transaction after checking the exact active consent, which
// must predate authentication. Never call it for failures, challenges, legacy
// recovery or proof refresh. It writes nothing and does not establish success.
func (p LastLoginMethodPolicy) Observe(method LoginMethodID, authenticatedAt time.Time) (LastLoginMethodObservation, error) {
	scope, err := p.Bindings()
	if err != nil {
		return LastLoginMethodObservation{}, err
	}
	if !p.Allows(method) || !validTime(authenticatedAt) || !validTime(authenticatedAt.Add(scope.Retention)) {
		return LastLoginMethodObservation{}, ErrLastLoginMethodUnavailable
	}
	return LastLoginMethodObservation{Namespace: scope.Namespace, NoticeVersion: scope.NoticeVersion, Method: method, AuthenticatedAt: authenticatedAt.UTC(), ExpiresAt: authenticatedAt.Add(scope.Retention).UTC()}, nil
}

// LastLoginMethodResolution distinguishes a stored observation from an
// optional static display default. Neither may authorize any operation.
type LastLoginMethodResolution struct {
	Method   LoginMethodID
	Observed bool
}

// Matches compares only an actual observed method, never the default hint.
func (r LastLoginMethodResolution) Matches(method LoginMethodID) bool {
	return r.Observed && method != "" && r.Method == method
}

// Resolve projects a read from the exact selected notice and privacy namespace.
// The adapter must supply zero for missing, withdrawn or inaccessible consent,
// and must have already scoped the row to the authorized tenant and subject.
// Invalid, future, expired and out-of-policy observations yield no observation.
// A shorter policy may reduce visibility; a longer policy never extends the
// stored expiry. Resolve never mutates or renews the stored value.
func (p LastLoginMethodPolicy) Resolve(now time.Time, observation LastLoginMethodObservation) (LastLoginMethodResolution, error) {
	scope, err := p.Bindings()
	if err != nil {
		return LastLoginMethodResolution{}, err
	}
	if !validTime(now) {
		return LastLoginMethodResolution{}, ErrInvalidTime
	}
	if observation.Namespace == scope.Namespace && observation.NoticeVersion == scope.NoticeVersion && p.Allows(observation.Method) &&
		validTime(observation.AuthenticatedAt) && validTime(observation.ExpiresAt) && !now.Before(observation.AuthenticatedAt) &&
		now.Before(observation.ExpiresAt) && now.Before(observation.AuthenticatedAt.Add(scope.Retention)) {
		return LastLoginMethodResolution{Method: observation.Method, Observed: true}, nil
	}
	return LastLoginMethodResolution{Method: p.state.defaultMethod}, nil
}
