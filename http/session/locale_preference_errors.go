package sessionhttp

import "time"

// LocalePreferenceInputError denotes native-invalid preference input without IO.
type LocalePreferenceInputError struct{}

func (LocalePreferenceInputError) Error() string                { return "identity.http.i18n.invalid_request" }
func (LocalePreferenceInputError) localePreferenceCode() string { return "invalid_request" }

// LocalePreferenceNotFoundError is authoritative absence, not a default locale.
type LocalePreferenceNotFoundError struct{}

func (LocalePreferenceNotFoundError) Error() string                { return "identity.http.i18n.preference_absent" }
func (LocalePreferenceNotFoundError) localePreferenceCode() string { return "preference_absent" }

// LocalePreferenceDeniedError is a current primary-session/policy denial.
type LocalePreferenceDeniedError struct{}

func (LocalePreferenceDeniedError) Error() string                { return "identity.http.i18n.denied" }
func (LocalePreferenceDeniedError) localePreferenceCode() string { return "denied" }

// LocalePreferenceConflictError promises this attempt committed no new write.
type LocalePreferenceConflictError struct{}

func (LocalePreferenceConflictError) Error() string                { return "identity.http.i18n.conflict" }
func (LocalePreferenceConflictError) localePreferenceCode() string { return "conflict" }

// LocalePreferenceUnavailableError denies an unavailable read or proved no-write
// mutation. Provider diagnostics must never be embedded in this safe category.
type LocalePreferenceUnavailableError struct{}

func (LocalePreferenceUnavailableError) Error() string                { return "identity.http.i18n.unavailable" }
func (LocalePreferenceUnavailableError) localePreferenceCode() string { return "unavailable" }

// LocalePreferenceOutcomeUnknownError requires reconciliation with exactly the
// original Idempotency-Key and command, never an inferred rollback or new key.
type LocalePreferenceOutcomeUnknownError struct{}

func (LocalePreferenceOutcomeUnknownError) Error() string {
	return "identity.http.i18n.outcome_unknown"
}
func (LocalePreferenceOutcomeUnknownError) localePreferenceCode() string { return "outcome_unknown" }

// LocalePreferenceRateLimitedError borrows the native shared rate owner's safe
// retry hint. Only 1..60 whole seconds can be projected; no automatic retry runs.
type LocalePreferenceRateLimitedError struct{ RetryAfter time.Duration }

func (LocalePreferenceRateLimitedError) Error() string                          { return "identity.http.i18n.rate_limited" }
func (LocalePreferenceRateLimitedError) localePreferenceCode() string           { return "rate_limited" }
func (e LocalePreferenceRateLimitedError) localePreferenceRetry() time.Duration { return e.RetryAfter }
