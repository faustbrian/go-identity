package postgres

import (
	"bytes"
	"encoding/json"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// The core bounds every nested receipt before encoding. This conservative
// limit includes escaped scalar/list attributes and their typed JSON overhead.
// This is protected replay storage, never an HTTP response or diagnostic.
const maxJournalResultBytes = 8 << 20

func encodeJournalResult(q claimRequest, r identity.CommandResult) ([]byte, error) {
	return encodeJournalResultFailure(q, r, 0, "")
}

// Anonymous embedding conserves exact legacy bytes when the finite code is
// omitted, without adding fields to either public root receipt struct.
type journalResultWire struct {
	identity.CommandResult
	FeatureFailure FeatureFailureCode `json:",omitempty"`
	// RetryAt is set only with FeatureFailurePreparationThrottled.
	RetryAt *time.Time `json:",omitempty"`
}

func encodeJournalResultFailure(q claimRequest, r identity.CommandResult, code FeatureFailureCode, class string) ([]byte, error) {
	return encodeJournalResultRetry(q, r, code, class, time.Time{})
}

// encodeJournalResultRetry is encodeJournalResultFailure that also retains
// a pre-start throttle's end instant, which it requires exactly then.
func encodeJournalResultRetry(q claimRequest, r identity.CommandResult, code FeatureFailureCode, class string, retryAt time.Time) ([]byte, error) {
	if (code == FeatureFailurePreparationThrottled) != !retryAt.IsZero() || !retryAt.IsZero() && (!postgresExactTime(retryAt) || retryAt.Location() != time.UTC) {
		return nil, identity.InvalidInputError{Field: "feature_failure"}
	}
	if r.UserAnonymize != nil {
		receipt := *r.UserAnonymize
		r.UserAnonymize = &receipt
	}
	if r.Validate() != nil || (r.Outcome != identity.CommitOutcomeCommitted && r.Outcome != identity.CommitOutcomeNotCommitted) || !matchesResultFeature(q, r) || !matchesPrivacyResultIntent(q, r) || !matchesDirectoryUserImportResultIntent(q, r) || !matchesGlobalAuthorityAdvanceResultIntent(q, r) || !matchesUserAnonymizeResultIntent(q, r) || !bytes.Equal(q.safeFields, commandSafeFields(r.Binding, q.feature)) {
		return nil, identity.InvalidInputError{Field: "command_result"}
	}
	if !validFeatureFailureResult(q, r, code, class) {
		return nil, identity.InvalidInputError{Field: "feature_failure"}
	}
	if r.Profile != nil {
		profile := *r.Profile
		profile.AdditionalFields = slices.Clone(profile.AdditionalFields)
		for i := range profile.AdditionalFields {
			value := &profile.AdditionalFields[i].Value
			if value.Kind == identity.AttributeTime {
				if !postgresExactTime(value.Scalar.Time) {
					return nil, identity.InvalidInputError{Field: "command_result_time"}
				}
				// JSON offsets have minute precision. UTC preserves instants from
				// historical or custom second-offset zones without caller mutation.
				value.Scalar.Time = value.Scalar.Time.UTC()
			}
		}
		r.Profile = &profile
	}
	wire := journalResultWire{CommandResult: r, FeatureFailure: code}
	if !retryAt.IsZero() {
		wire.RetryAt = &retryAt
	}
	b, e := json.Marshal(wire)
	if e != nil || len(b) > maxJournalResultBytes {
		return nil, identity.UnavailableError{}
	}
	return b, nil
}

func matchesResultFeature(q claimRequest, r identity.CommandResult) bool {
	if q.feature == nil {
		return r.Feature == nil
	}
	return r.Feature != nil && r.Feature.Operation == *q.feature
}

func matchesDirectoryUserImportResultIntent(q claimRequest, r identity.CommandResult) bool {
	if r.DirectoryUserImport == nil || q.source == nil {
		return true
	}
	c, ok := q.source.ImportDirectoryUser()
	if !ok {
		return false
	}
	return r.ExpectedVersion == c.ExpectedUserVersion && r.DirectoryUserImport.SourceVersion == c.Snapshot.SourceVersion &&
		r.DirectoryUserImport.State == c.Snapshot.State
}

func matchesGlobalAuthorityAdvanceResultIntent(q claimRequest, r identity.CommandResult) bool {
	if r.GlobalAuthorityAdvance == nil || q.source == nil {
		return true
	}
	s, ok := q.source.GlobalAuthorityAdvance()
	return ok && s.Binding == r.Binding && s.ExpectedVersion == r.GlobalAuthorityAdvance.BeforeVersion
}

func matchesUserAnonymizeResultIntent(q claimRequest, r identity.CommandResult) bool {
	if r.UserAnonymize == nil || q.source == nil {
		return true
	}
	s, ok := q.source.UserAnonymize()
	p := r.UserAnonymize
	return ok && s.Binding == r.Binding && s.ExpectedUserVersion == p.PreviousUserVersion &&
		s.ExpectedAuthorityVersion == p.PreviousAuthorityVersion && s.ExpectedPrivacyEpoch == p.PreviousPrivacyEpoch &&
		s.ExpectedLegalHoldVersion == p.LegalHoldVersion && s.RetentionPolicyVersion == p.RetentionPolicyVersion &&
		s.ConsumerManifestSHA256 == p.ConsumerManifestSHA256
}

// Request-bearing admission/replay retains the exact intent, not just its
// public scope. Scope-only journal observation stays structural: the service
// separately verifies the recorded snapshot MAC against its retained key.
// This comparison must not require a live proof or renew its lifetime.
func matchesPrivacyResultIntent(q claimRequest, r identity.CommandResult) bool {
	if r.PrivacyExport == nil || q.source == nil {
		return true
	}
	c, ok := q.source.RequestPrivacyExport()
	if !ok {
		return false
	}
	p := r.PrivacyExport
	digest, err := identity.PrivacyExportIntentDigest(c)
	if err != nil || r.Binding != c.Binding || p.IntentDigest != digest || p.ExpectedAuthorityVersion != c.ExpectedAuthorityVersion || p.ExpectedPrivacyEpoch != c.ExpectedPrivacyEpoch || p.Snapshot.IdentityVersion != c.ExpectedIdentityVersion || p.MaximumBytes != c.MaximumBytes || p.ArtifactTTL != c.ArtifactTTL || len(p.Snapshot.Contributors) != len(c.Projections) {
		return false
	}
	for i, projection := range c.Projections {
		if p.Snapshot.Contributors[i].ContributorID != projection.ContributorID || p.Snapshot.Contributors[i].ProjectionID != projection.ProjectionID {
			return false
		}
	}
	return true
}

func decodeJournalResult(q claimRequest, b []byte) (identity.CommandResult, error) {
	r, code, err := decodeJournalResultFailure(q, b, "")
	if err != nil || code != 0 {
		return identity.CommandResult{}, identity.UnavailableError{}
	}
	return r, nil
}

func decodeJournalResultFailure(q claimRequest, b []byte, class string) (identity.CommandResult, FeatureFailureCode, error) {
	r, code, _, err := decodeJournalResultRetry(q, b, class)
	return r, code, err
}

func decodeJournalResultRetry(q claimRequest, b []byte, class string) (identity.CommandResult, FeatureFailureCode, time.Time, error) {
	if len(b) == 0 || len(b) > maxJournalResultBytes {
		return identity.CommandResult{}, 0, time.Time{}, identity.UnavailableError{}
	}
	var wire journalResultWire
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&wire) != nil {
		return identity.CommandResult{}, 0, time.Time{}, identity.UnavailableError{}
	}
	var retryAt time.Time
	if wire.RetryAt != nil {
		retryAt = wire.RetryAt.UTC()
	}
	canonical, e := encodeJournalResultRetry(q, wire.CommandResult, wire.FeatureFailure, class, retryAt)
	// Require the owned representation exactly: duplicate keys, trailing values,
	// unknown fields, lossy JSON numbers and alternate spellings fail closed.
	if e != nil || !bytes.Equal(b, canonical) {
		return identity.CommandResult{}, 0, time.Time{}, identity.UnavailableError{}
	}
	return wire.CommandResult, wire.FeatureFailure, retryAt, nil
}
