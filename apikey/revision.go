package apikey

import "time"

// ConfigurationRevisionPolicy selects one current active modern revision and
// optionally one older verify-only/deprecated revision for the same stored ID.
// It is immutable trusted configuration, not current authority or a store. Zero
// denies. Durable owners must still resolve/fence real stored configuration,
// owner, tenant, key and policy state; they must never fall back on a miss.
type ConfigurationRevisionPolicy struct {
	current  Configuration
	retained Configuration
	until    time.Time
}

// NewConfigurationRevisionPolicy retains exactly one explicitly compatible old
// modern revision until an exclusive absolute UTC/microsecond deadline. Zero
// retained plus zero deadline selects current-only behavior. Every policy field
// except revision/state must match; this finite profile does not infer migration
// compatibility for changed quotas, lifetimes, digest or issuer bindings.
// Construction has no I/O, clock read or callback and cannot select legacy SHA.
func NewConfigurationRevisionPolicy(current, retained Configuration, verifyUntil time.Time) (ConfigurationRevisionPolicy, error) {
	if current.Validate() != nil || current.spec.Algorithm != AlgorithmModernHMACSHA256 || !current.AllowsIssuance() || !current.verificationUntil.IsZero() {
		return ConfigurationRevisionPolicy{}, ErrInvalid
	}
	if retained == (Configuration{}) && verifyUntil.IsZero() {
		return ConfigurationRevisionPolicy{current: current}, nil
	}
	if retained.Validate() != nil || retained.spec.Algorithm != AlgorithmModernHMACSHA256 || !retainedModernState(retained.spec.State) || !retained.verificationUntil.IsZero() || retained.spec.ID != current.spec.ID || retained.spec.Revision >= current.spec.Revision || !revisionDeadline(verifyUntil) {
		return ConfigurationRevisionPolicy{}, ErrInvalid
	}
	currentPolicy, oldPolicy := current.spec, retained.spec
	currentPolicy.Revision, oldPolicy.Revision = 0, 0
	currentPolicy.State, oldPolicy.State = ConfigurationUnspecified, ConfigurationUnspecified
	if currentPolicy != oldPolicy {
		return ConfigurationRevisionPolicy{}, ErrInvalid
	}
	return ConfigurationRevisionPolicy{current: current, retained: retained, until: verifyUntil.UTC()}, nil
}

// IssuanceConfiguration returns only the selected current active modern
// revision. It never substitutes the retained revision or supplies durable
// authority to create/reveal a credential.
func (p ConfigurationRevisionPolicy) IssuanceConfiguration() (Configuration, error) {
	if p.current.Validate() != nil || p.current.spec.Algorithm != AlgorithmModernHMACSHA256 || !p.current.AllowsIssuance() {
		return Configuration{}, ErrDenied
	}
	return p.current, nil
}

// ResolveVerification uses exact stored metadata, never token text/prefix.
// A retained result carries its original private deadline; copying, Validate or
// resolving it again cannot extend that deadline. Missing/disabled/incompatible
// selections deny. now must be the authoritative caller clock, not a retained
// proof timestamp. The result is only effective configuration, not authentication.
func (p ConfigurationRevisionPolicy) ResolveVerification(storedID string, storedRevision uint64, now time.Time) (Configuration, error) {
	current, err := p.IssuanceConfiguration()
	if err != nil || storedID != current.spec.ID || storedRevision == 0 || !verificationClock(now) {
		return Configuration{}, ErrDenied
	}
	if storedRevision == current.spec.Revision {
		return current, nil
	}
	if p.retained.Validate() != nil || storedRevision != p.retained.spec.Revision || !revisionDeadline(p.until) || !now.Before(p.until) {
		return Configuration{}, ErrDenied
	}
	selected := p.retained
	selected.verificationUntil = p.until
	return selected, nil
}

// AllowsVerificationAt checks structural selection and the original exclusive
// migration deadline at actual authoritative now. It does not check credential,
// owner, tenant or current stored configuration authority.
func (c Configuration) AllowsVerificationAt(now time.Time) bool {
	return c.AllowsVerification() && verificationClock(now) && (c.verificationUntil.IsZero() || now.Before(c.verificationUntil))
}

// VerificationDeadline returns the selected immutable migration limit, or zero
// for ordinary active/legacy profiles. Owners must cap original result/source
// ValidUntil to this limit without resetting their original timestamps.
func (c Configuration) VerificationDeadline() time.Time { return c.verificationUntil }

func retainedModernState(state ConfigurationState) bool {
	return state == ConfigurationVerifyOnly || state == ConfigurationDeprecated
}

func revisionDeadline(at time.Time) bool {
	return verificationClock(at) && at.Nanosecond()%1000 == 0
}

func verificationClock(at time.Time) bool {
	return !at.IsZero() && at.UTC().Year() >= 1 && at.UTC().Year() <= 9999
}

func (c Configuration) boundsVerification(until time.Time) bool {
	return c.verificationUntil.IsZero() || !until.After(c.verificationUntil)
}
