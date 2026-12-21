package apikey_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

func revisionRecord(t *testing.T, c apikey.Configuration) (apikey.Record, apikey.CurrentAuthority) {
	t.Helper()
	owner, err := apikey.NewOwner(apikey.OwnerSpec{TenantID: "tenant-a", Kind: apikey.OwnerUser, UserID: "user-a", Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	spec := c.Spec()
	record := apikey.Record{ID: "AQEBAQEBAQEBAQEBAQEBAQ", Owner: owner, Version: 1, AuthorityVersion: 1, RootID: "AQEBAQEBAQEBAQEBAQEBAQ", RootVersion: 1, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Status: apikey.KeyActive, Grant: []string{"invoice.read"}, CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Issuer: spec.Issuer, Environment: spec.Environment, Audience: spec.Audience}
	authority := apikey.CurrentAuthority{Owner: owner, OwnerActive: true, TenantActive: true, Permissions: []string{"invoice.read"}, PolicyVersion: 4, ConfigurationAuthority: apikey.ConfigurationAuthorityBinding{TenantID: "tenant-a", ConfigurationID: spec.ID, Version: 7}, ReadStartedAt: now, VerifiedAt: now.Add(time.Millisecond), ValidUntil: now.Add(15 * time.Second)}
	return record, authority
}

func selectedRevision(t *testing.T, state apikey.ConfigurationState) (apikey.ConfigurationRevisionPolicy, apikey.Configuration, apikey.Configuration, apikey.Record, apikey.CurrentAuthority, time.Time) {
	t.Helper()
	old := configuration(t)
	record, authority := revisionRecord(t, old)
	currentSpec := old.Spec()
	currentSpec.Revision++
	current, err := apikey.NewConfiguration(currentSpec)
	if err != nil {
		t.Fatal(err)
	}
	retainedSpec := old.Spec()
	retainedSpec.State = state
	retained, err := apikey.NewConfiguration(retainedSpec)
	if err != nil {
		t.Fatal(err)
	}
	deadline := authority.ReadStartedAt.Add(5 * time.Second)
	policy, err := apikey.NewConfigurationRevisionPolicy(current, retained, deadline)
	if err != nil {
		t.Fatal("explicit compatible modern migration rejected", err)
	}
	return policy, current, retained, record, authority, deadline
}

func TestConfigurationRevisionPolicyUsesStoredRevisionAndOriginalDigest(t *testing.T) {
	policy, current, retained, record, authority, deadline := selectedRevision(t, apikey.ConfigurationVerifyOnly)
	selected, err := policy.ResolveVerification(record.ConfigurationID, record.ConfigurationRevision, authority.VerifiedAt)
	if err != nil || selected.Spec() != retained.Spec() || selected.VerificationDeadline() != deadline || selected.AllowsIssuance() {
		t.Fatal("stored old revision did not select its exact bounded non-issuing profile", err)
	}
	if grant, err := (apikey.ScopePolicy{}).Authorize(record, authority, selected, []string{"invoice.read"}, authority.VerifiedAt); err != nil || !slices.Equal(grant, record.Grant) {
		t.Fatal("compatible retained revision could not authorize current bounded use", err)
	}
	issuer, err := policy.IssuanceConfiguration()
	if err != nil || issuer != current || !issuer.AllowsIssuance() || !issuer.VerificationDeadline().IsZero() {
		t.Fatal("new issuance did not select only the configured current revision", err)
	}
	currentRecord := record
	currentRecord.ConfigurationRevision = current.Spec().Revision
	resolvedCurrent, err := policy.ResolveVerification(currentRecord.ConfigurationID, currentRecord.ConfigurationRevision, deadline)
	if err != nil || resolvedCurrent != current {
		t.Fatal("expired old migration disabled the exact current revision", err)
	}
	if _, err := (apikey.ScopePolicy{}).Authorize(currentRecord, authority, resolvedCurrent, currentRecord.Grant, deadline); err != nil {
		t.Fatal("current active revision lost ordinary verification", err)
	}
	secret, _ := apikey.GenerateSecret()
	issued, err := apikey.NewIssuanceResult(issuer, issuanceReceipt(identity.CommitOutcomeCommitted), &currentRecord, secret)
	if err != nil {
		t.Fatal("current revision lost original issuance", err)
	}
	if _, err := issued.Reveal(); err != nil {
		t.Fatal("current revision lost original reveal", err)
	}
	if _, err := apikey.NewIssuanceResult(selected, issuanceReceipt(identity.CommitOutcomeCommitted), &record, secret); err == nil {
		t.Fatal("bounded retained resolution enabled fresh issuance custody")
	}
	pepper, err := apikey.NewPepper(1, bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	// This verifies unchanged digest framing, not a second authentication owner.
	original, err := secret.Digest(pepper, "tenant-a", configuration(t))
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := secret.Digest(pepper, "tenant-a", selected)
	if err != nil || !original.Equal(resolved) {
		t.Fatal("bounded state selection changed stored revision digest framing", err)
	}
	newRevision, err := secret.Digest(pepper, "tenant-a", current)
	if err != nil || original.Equal(newRevision) {
		t.Fatal("current revision fallback matched an older stored digest")
	}
	before, _ := json.Marshal(retained.Spec())
	copy := selected
	if copy.Validate() != nil || copy.VerificationDeadline() != deadline {
		t.Fatal("copy/Validate discarded or renewed the original migration bound")
	}
	after, _ := json.Marshal(copy.Spec())
	if string(before) != string(after) {
		t.Fatal("selected private deadline changed retained configuration fingerprint")
	}
	if _, err := apikey.NewConfigurationRevisionPolicy(current, copy, deadline.Add(time.Hour)); !errors.Is(err, apikey.ErrInvalid) {
		t.Fatal("copying a resolved profile rearmed its migration deadline", err)
	}
	bare, err := apikey.NewConfiguration(copy.Spec())
	if err != nil || bare.AllowsVerification() {
		t.Fatal("reconstructing stored profile bytes retained migration selection", err)
	}
	for _, change := range []func(*apikey.Record){
		func(r *apikey.Record) { r.ConfigurationID += "-different" },
		func(r *apikey.Record) { r.ConfigurationRevision++ },
	} {
		wrong := record
		change(&wrong)
		if _, err := (apikey.ScopePolicy{}).Authorize(wrong, authority, selected, record.Grant, authority.VerifiedAt); !errors.Is(err, apikey.ErrDenied) {
			t.Fatal("bounded selection authenticated different stored configuration", err)
		}
	}
	for _, missing := range []struct {
		id       string
		revision uint64
	}{{"", 1}, {record.ConfigurationID + "-other", 1}, {record.ConfigurationID, 0}, {record.ConfigurationID, 99}} {
		if _, err := policy.ResolveVerification(missing.id, missing.revision, authority.VerifiedAt); !errors.Is(err, apikey.ErrDenied) {
			t.Fatal("missing/wrong stored revision fell back to a configured profile", err)
		}
	}
	currentOnly, err := apikey.NewConfigurationRevisionPolicy(current, apikey.Configuration{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := currentOnly.ResolveVerification(record.ConfigurationID, record.ConfigurationRevision, authority.VerifiedAt); !errors.Is(err, apikey.ErrDenied) {
		t.Fatal("old revision verified without selected migration", err)
	}
}

func TestConfigurationRevisionDeadlineFencesReusedAuthority(t *testing.T) {
	for _, state := range []apikey.ConfigurationState{apikey.ConfigurationVerifyOnly, apikey.ConfigurationDeprecated} {
		t.Run(map[apikey.ConfigurationState]string{apikey.ConfigurationVerifyOnly: "verify-only", apikey.ConfigurationDeprecated: "deprecated"}[state], func(t *testing.T) {
			policy, _, _, record, authority, deadline := selectedRevision(t, state)
			selected, err := policy.ResolveVerification(record.ConfigurationID, record.ConfigurationRevision, authority.VerifiedAt)
			if err != nil {
				t.Fatal(err)
			}
			verified := apikey.VerificationResult{Record: record, Owner: record.Owner, Grant: slices.Clone(record.Grant), PolicyVersion: authority.PolicyVersion, ConfigurationAuthority: authority.ConfigurationAuthority, ReadStartedAt: authority.ReadStartedAt, VerifiedAt: authority.VerifiedAt, ValidUntil: deadline}
			binding, err := apikey.NewSourceAuthorityBinding(verified, selected, authority.VerifiedAt)
			if err != nil {
				t.Fatal("bounded retained verification cannot bind its source", err)
			}
			observed := apikey.SourceAuthorityObservation{Binding: binding, Record: record, Owner: record.Owner, Grant: slices.Clone(record.Grant), PolicyVersion: authority.PolicyVersion, ConfigurationAuthority: authority.ConfigurationAuthority, GlobalVersion: 1, TenantVersion: 1, UserVersion: 1, UserAuthorityVersion: 1, AuthorizationVersion: 1, ReadStartedAt: authority.ReadStartedAt, VerifiedAt: authority.VerifiedAt, ValidUntil: deadline}
			if verified.ValidateAt(selected, authority.VerifiedAt) != nil || observed.Validate(binding, selected, authority.VerifiedAt) != nil {
				t.Fatal("bounded retained proof rejected before migration deadline")
			}
			for _, at := range []time.Time{deadline, deadline.Add(time.Microsecond), time.Time{}, authority.ReadStartedAt} {
				if _, err := (apikey.ScopePolicy{}).Authorize(record, authority, selected, record.Grant, at); !errors.Is(err, apikey.ErrDenied) {
					t.Error("scope reused retained configuration outside actual clock/freshness", at, err)
				}
				if verified.ValidateAt(selected, at) == nil || observed.Validate(binding, selected, at) == nil {
					t.Error("result/source reused expired or future retained proof", at)
				}
				if _, err := apikey.NewSourceAuthorityBinding(verified, selected, at); err == nil {
					t.Error("source constructor renewed retained verification", at)
				}
			}
			for _, at := range []time.Time{deadline, deadline.Add(time.Microsecond), time.Time{}} {
				if _, err := policy.ResolveVerification(record.ConfigurationID, record.ConfigurationRevision, at); !errors.Is(err, apikey.ErrDenied) {
					t.Error("resolver ignored exclusive original migration deadline/clock", at, err)
				}
			}
			overlong := verified
			overlong.ValidUntil = authority.ValidUntil
			if overlong.ValidateAt(selected, authority.VerifiedAt) == nil {
				t.Error("retained result claimed validity beyond migration deadline")
			}
			observed.ValidUntil = authority.ValidUntil
			if observed.Validate(binding, selected, authority.VerifiedAt) == nil {
				t.Error("retained source observation claimed validity beyond migration deadline")
			}
			refreshed := authority
			refreshed.ReadStartedAt, refreshed.VerifiedAt, refreshed.ValidUntil = deadline, deadline.Add(time.Millisecond), deadline.Add(10*time.Second)
			if _, err := (apikey.ScopePolicy{}).Authorize(record, refreshed, selected, record.Grant, refreshed.VerifiedAt); !errors.Is(err, apikey.ErrDenied) {
				t.Error("fresh primary evidence reset an expired migration window", err)
			}
			expired := record
			expired.ExpiresAt = authority.VerifiedAt
			if _, err := (apikey.ScopePolicy{}).Authorize(expired, authority, selected, record.Grant, authority.VerifiedAt); !errors.Is(err, apikey.ErrDenied) {
				t.Error("migration revived an expired credential", err)
			}
		})
	}
}

func TestConfigurationRevisionPolicyRejectsUnboundedAndIncompatibleSelection(t *testing.T) {
	_, current, retained, _, authority, deadline := selectedRevision(t, apikey.ConfigurationVerifyOnly)
	for _, change := range []func(*apikey.ConfigurationSpec){
		func(s *apikey.ConfigurationSpec) { s.ID += "-different" },
		func(s *apikey.ConfigurationSpec) { s.Revision = current.Spec().Revision },
		func(s *apikey.ConfigurationSpec) { s.Revision = current.Spec().Revision + 1 },
		func(s *apikey.ConfigurationSpec) { s.State = apikey.ConfigurationActive },
		func(s *apikey.ConfigurationSpec) { s.State = apikey.ConfigurationDisabled },
		func(s *apikey.ConfigurationSpec) { s.Algorithm = apikey.AlgorithmLegacySHA256V1 },
		func(s *apikey.ConfigurationSpec) { s.Issuer += "/changed" },
		func(s *apikey.ConfigurationSpec) { s.Environment = "different" },
		func(s *apikey.ConfigurationSpec) { s.Audience = "different" },
		func(s *apikey.ConfigurationSpec) { s.MaximumLifetime += time.Hour },
		func(s *apikey.ConfigurationSpec) { s.MaximumRead += time.Second },
		func(s *apikey.ConfigurationSpec) { s.ClockUncertainty += time.Second },
		func(s *apikey.ConfigurationSpec) { s.PermissionReduction = apikey.PermissionReductionRevoke },
		func(s *apikey.ConfigurationSpec) {
			s.Quota = apikey.QuotaTokenBucket
			s.TokenBucket = apikey.TokenBucketPolicy{Capacity: 10, RefillAmount: 1, RefillInterval: time.Hour}
		},
	} {
		spec := retained.Spec()
		change(&spec)
		changed, err := apikey.NewConfiguration(spec)
		if err != nil {
			t.Fatal("incompatible profile fixture is not independently representable", err)
		}
		if _, err := apikey.NewConfigurationRevisionPolicy(current, changed, deadline); !errors.Is(err, apikey.ErrInvalid) {
			t.Fatal("incompatible/disabled/legacy retained revision selected", err)
		}
	}
	for _, until := range []time.Time{time.Time{}, deadline.Add(time.Nanosecond), time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)} {
		if _, err := apikey.NewConfigurationRevisionPolicy(current, retained, until); !errors.Is(err, apikey.ErrInvalid) {
			t.Fatal("unbounded or noncanonical migration deadline selected", err)
		}
	}
	disabledSpec := current.Spec()
	disabledSpec.State = apikey.ConfigurationDisabled
	disabled, _ := apikey.NewConfiguration(disabledSpec)
	if _, err := apikey.NewConfigurationRevisionPolicy(disabled, retained, deadline); !errors.Is(err, apikey.ErrInvalid) {
		t.Fatal("disabled current revision authorized retained verification", err)
	}
	var zero apikey.ConfigurationRevisionPolicy
	if _, err := apikey.NewConfigurationRevisionPolicy(apikey.Configuration{}, apikey.Configuration{}, time.Time{}); !errors.Is(err, apikey.ErrInvalid) {
		t.Fatal("zero current configuration constructed revision selection", err)
	}
	if _, err := zero.ResolveVerification(retained.Spec().ID, retained.Spec().Revision, authority.VerifiedAt); !errors.Is(err, apikey.ErrDenied) {
		t.Fatal("zero revision policy authenticated")
	}
	if _, err := zero.IssuanceConfiguration(); !errors.Is(err, apikey.ErrDenied) {
		t.Fatal("zero revision policy issued")
	}
}

func TestModernRetainedStatesNeedExplicitRevisionSelection(t *testing.T) {
	for _, state := range []apikey.ConfigurationState{apikey.ConfigurationVerifyOnly, apikey.ConfigurationDeprecated} {
		t.Run(map[apikey.ConfigurationState]string{apikey.ConfigurationVerifyOnly: "verify-only", apikey.ConfigurationDeprecated: "deprecated"}[state], func(t *testing.T) {
			spec := configuration(t).Spec()
			spec.State = state
			retained, err := apikey.NewConfiguration(spec)
			if err != nil {
				t.Fatal("modern retained revision cannot be represented", err)
			}
			if retained.AllowsIssuance() || retained.AllowsVerification() {
				t.Fatal("bare modern retained state bypassed bounded revision selection")
			}
			record, authority := revisionRecord(t, retained)
			if _, err := (apikey.ScopePolicy{}).Authorize(record, authority, retained, []string{"invoice.read"}, authority.VerifiedAt); !errors.Is(err, apikey.ErrDenied) {
				t.Fatal("bare modern retained state authenticated without migration", err)
			}
		})
	}
}

func TestRevisionStatesGateFreshIssuanceButPreserveHistoricalStatus(t *testing.T) {
	for _, state := range []apikey.ConfigurationState{apikey.ConfigurationActive, apikey.ConfigurationVerifyOnly, apikey.ConfigurationDeprecated, apikey.ConfigurationDisabled} {
		t.Run(map[apikey.ConfigurationState]string{apikey.ConfigurationActive: "active", apikey.ConfigurationVerifyOnly: "verify-only", apikey.ConfigurationDeprecated: "deprecated", apikey.ConfigurationDisabled: "disabled"}[state], func(t *testing.T) {
			spec := configuration(t).Spec()
			spec.State = state
			selected, err := apikey.NewConfiguration(spec)
			if err != nil {
				t.Fatal("modern revision state rejected before issuance policy", err)
			}
			record, _ := revisionRecord(t, selected)
			secret, err := apikey.GenerateSecret()
			if err != nil {
				t.Fatal(err)
			}
			fresh, err := apikey.NewIssuanceResult(selected, issuanceReceipt(identity.CommitOutcomeCommitted), &record, secret)
			if state == apikey.ConfigurationActive {
				if err != nil || !selected.AllowsIssuance() {
					t.Fatal("current active revision lost fresh issuance", err)
				}
				if _, err := fresh.Reveal(); err != nil {
					t.Fatal("current active original reveal denied", err)
				}
			} else if err == nil {
				t.Fatal("non-issuing revision accepted invocation-local fresh secret")
			}
			historical, err := apikey.NewIssuanceResult(selected, issuanceReceipt(identity.CommitOutcomeCommitted), &record, apikey.Secret{})
			if err != nil {
				t.Fatal("revision state erased code-free original status recovery", err)
			}
			if receipt, err := historical.Receipt(); err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("historical revision lost original committed receipt", err)
			}
			if _, err := historical.Reveal(); !errors.Is(err, apikey.ErrDisclosure) {
				t.Fatal("historical revision status recreated secret custody", err)
			}
			for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeUnknown, identity.CommitOutcomeNotCommitted, identity.CommitOutcomeConflict} {
				unproven, err := apikey.NewIssuanceResult(selected, issuanceReceipt(outcome), nil, secret)
				if err != nil {
					t.Fatal("non-issuing state erased unknown/noncommit while discarding transient custody", err)
				}
				if receipt, err := unproven.Receipt(); err != nil || receipt.Outcome != outcome {
					t.Fatal("revision selection changed original unproven outcome", err)
				}
				if _, err := unproven.Reveal(); !errors.Is(err, apikey.ErrDisclosure) {
					t.Fatal("unproven revision outcome revealed transient secret", err)
				}
			}
		})
	}
}
