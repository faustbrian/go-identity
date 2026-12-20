package apikeyvalkey

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

// This source records the public dispatch contract only. The Reference consumer
// separately proves imported bare-key verification against native PostgreSQL.
type legacyDispatchSource struct {
	admissionSource
	requests []apikey.AtomicVerificationRequest
	queries  []apikey.VerificationReconcileQuery
	result   apikey.AtomicVerificationResult
	failure  error
}

func (s *legacyDispatchSource) VerifyAndConsume(_ context.Context, r apikey.AtomicVerificationRequest) (apikey.AtomicVerificationResult, error) {
	s.requests = append(s.requests, r)
	return s.result, s.failure
}

func (s *legacyDispatchSource) ReconcileVerifyAndConsume(_ context.Context, q apikey.VerificationReconcileQuery) (apikey.AtomicVerificationResult, error) {
	s.queries = append(s.queries, q)
	return s.result, s.failure
}

func legacyDispatchFixture(t *testing.T) (*Cache, *legacyDispatchSource, apikey.AtomicVerificationRequest) {
	t.Helper()
	cache, _, request := admissionFixture(t)
	spec := cache.state.projection.Configuration.Spec()
	spec.ID, spec.Revision = "historical-keys", 7
	spec.Algorithm, spec.State = apikey.AlgorithmLegacySHA256V1, apikey.ConfigurationVerifyOnly
	legacy, err := apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	cache.state.config.LegacyConfiguration = legacy
	request.ConfigurationID, request.ConfigurationRevision = spec.ID, spec.Revision
	request.Secret = apikey.Secret{}
	request.LegacySecret, err = apikey.ParseLegacySecret("existing-bare-key-without-modern-prefix")
	if err != nil || request.Validate(legacy) != nil {
		t.Fatal("invalid selected legacy dispatch fixture", err)
	}
	now := time.Now().UTC()
	owner, err := apikey.NewOwner(apikey.OwnerSpec{TenantID: request.TenantID, Kind: apikey.OwnerUser, UserID: "user-a", Version: 2})
	if err != nil {
		t.Fatal(err)
	}
	record := apikey.Record{ID: "historical-key", Owner: owner, Version: 3, AuthorityVersion: 2, RootID: "historical-key", RootVersion: 2, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Status: apikey.KeyActive, Grant: []string{"invoice.read"}, CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Issuer: spec.Issuer, Environment: spec.Environment, Audience: spec.Audience}
	principal := &apikey.VerificationResult{Record: record, Owner: owner, Grant: []string{"invoice.read"}, PolicyVersion: 4, ConfigurationAuthority: apikey.ConfigurationAuthorityBinding{TenantID: request.TenantID, ConfigurationID: spec.ID, Version: 1}, ReadStartedAt: now.Add(-time.Millisecond), VerifiedAt: now, ValidUntil: now.Add(18 * time.Second)}
	source := &legacyDispatchSource{result: apikey.AtomicVerificationResult{AttemptID: request.AttemptID, State: apikey.VerificationAttemptNotApplicable, Outcome: identity.CommitOutcomeCommitted, Fingerprint: sha256.Sum256([]byte(request.AttemptID)), Original: identity.RecoveryQuery{CommandID: identity.CommandID(request.AttemptID), TenantID: request.TenantID, UserID: "user-a", ActorID: "historical-key", ActorKind: authorization.SubjectAPIKey, OperationID: "identity.apikey.verify"}, Result: principal}}
	if source.result.Validate() != nil || principal.ValidateAt(legacy, now) != nil {
		t.Fatal("invalid original legacy source result")
	}
	cache.state.projection.Verifier = source
	cache.state.codec, err = apikey.NewPositiveProjectionCodec(cache.state.projection)
	if err != nil {
		t.Fatal(err)
	}
	return cache, source, request
}

func TestSelectedLegacyDispatchPreservesSourceResultAndOriginalReplay(t *testing.T) {
	cache, source, request := legacyDispatchFixture(t)
	for range 2 {
		out, err := cache.VerifyAndConsume(t.Context(), request)
		if err != nil || out != source.result {
			t.Fatal("selected legacy result changed or failed before its native source", err)
		}
	}
	if len(source.requests) != 2 || source.requests[0].AttemptID != request.AttemptID || source.requests[1].AttemptID != request.AttemptID || source.requests[0].LegacySecret != request.LegacySecret || source.requests[0].ConfigurationRevision != 7 {
		t.Fatal("legacy replay changed the original request or source invocation count")
	}
	query := apikey.VerificationReconcileQuery{AttemptID: request.AttemptID, TenantID: request.TenantID, Fingerprint: source.result.Fingerprint, Original: source.result.Original}
	out, err := cache.ReconcileVerifyAndConsume(t.Context(), query)
	if err != nil || out != source.result || len(source.queries) != 1 || source.queries[0] != query || len(source.requests) != 2 {
		t.Fatal("legacy original recovery changed source custody or performed verification", err)
	}
}

func TestSelectedLegacyDispatchPreservesDenialAndPossibleDebit(t *testing.T) {
	for name, state := range map[string]apikey.VerificationAttemptState{"denied": apikey.VerificationAttemptNotDebited, "possible-debit": apikey.VerificationAttemptPossibleDebit} {
		t.Run(name, func(t *testing.T) {
			cache, source, request := legacyDispatchFixture(t)
			query := apikey.VerificationReconcileQuery{AttemptID: request.AttemptID, TenantID: request.TenantID, Fingerprint: source.result.Fingerprint, Original: source.result.Original}
			source.result = apikey.AtomicVerificationResult{AttemptID: request.AttemptID, State: state, Outcome: identity.CommitOutcomeNotCommitted}
			source.failure = apikey.ErrDenied
			if state == apikey.VerificationAttemptPossibleDebit {
				source.result.Outcome = identity.CommitOutcomeUnknown
				source.failure = apikey.ErrDebitOutcomeUnknown{AttemptID: request.AttemptID}
			}
			out, err := cache.VerifyAndConsume(t.Context(), request)
			if !errors.Is(err, source.failure) || out != source.result || len(source.requests) != 1 {
				t.Fatal("legacy source denial/uncertainty was hidden, retried or replaced", err)
			}
			recovered, recoveryErr := cache.ReconcileVerifyAndConsume(t.Context(), query)
			if !errors.Is(recoveryErr, source.failure) || recovered != source.result || len(source.queries) != 1 || source.queries[0] != query || len(source.requests) != 1 {
				t.Fatal("legacy original recovery hid uncertainty or performed another attempt", recoveryErr)
			}
		})
	}
}

func TestSelectedLegacyDoesNotFallbackAfterModernDenial(t *testing.T) {
	cache, source, request := legacyDispatchFixture(t)
	modern := cache.state.projection.Configuration.Spec()
	request.ConfigurationID, request.ConfigurationRevision = modern.ID, modern.Revision
	request.LegacySecret = apikey.LegacySecret{}
	request.Secret, _ = apikey.GenerateSecret()
	source.result = apikey.AtomicVerificationResult{AttemptID: request.AttemptID, State: apikey.VerificationAttemptNotDebited, Outcome: identity.CommitOutcomeNotCommitted}
	source.failure = apikey.ErrDenied
	out, err := cache.VerifyAndConsume(t.Context(), request)
	if !errors.Is(err, source.failure) || out != source.result || len(source.requests) != 1 || source.requests[0].ConfigurationID != modern.ID || source.requests[0].LegacySecret != (apikey.LegacySecret{}) {
		t.Fatal("modern failure fell back to the selected legacy source profile", err)
	}
}

func TestLegacyConfigurationRejectsDisabledModernAndCrossScopeSelection(t *testing.T) {
	cache, _, _ := legacyDispatchFixture(t)
	modern := cache.state.projection.Configuration
	if cache.state.config.validateLegacyConfiguration(modern) != nil {
		t.Fatal("valid explicit legacy profile rejected")
	}
	for _, change := range []func(*apikey.ConfigurationSpec){
		func(s *apikey.ConfigurationSpec) { s.State = apikey.ConfigurationDisabled },
		func(s *apikey.ConfigurationSpec) {
			s.Algorithm, s.State = apikey.AlgorithmModernHMACSHA256, apikey.ConfigurationActive
		},
		func(s *apikey.ConfigurationSpec) { s.ID = modern.Spec().ID },
		func(s *apikey.ConfigurationSpec) { s.Issuer = "https://other.example" },
		func(s *apikey.ConfigurationSpec) { s.Environment = "other" },
		func(s *apikey.ConfigurationSpec) { s.Audience = "other-resource" },
	} {
		config := cache.state.config
		spec := config.LegacyConfiguration.Spec()
		change(&spec)
		var err error
		config.LegacyConfiguration, err = apikey.NewConfiguration(spec)
		if err != nil {
			t.Fatal("invalid rejection fixture", err)
		}
		if config.validateLegacyConfiguration(modern) == nil {
			t.Fatal("disabled, modern or cross-scope profile admitted as legacy pass-through")
		}
	}
}

func TestLegacyDispatchRejectsUnselectedAndMismatchedProfiles(t *testing.T) {
	for _, change := range []func(*Cache, *apikey.AtomicVerificationRequest){
		func(c *Cache, _ *apikey.AtomicVerificationRequest) {
			c.state.config.LegacyConfiguration = apikey.Configuration{}
		},
		func(_ *Cache, r *apikey.AtomicVerificationRequest) { r.ConfigurationRevision++ },
		func(_ *Cache, r *apikey.AtomicVerificationRequest) { r.ConfigurationID = "other-legacy" },
		func(_ *Cache, r *apikey.AtomicVerificationRequest) { r.TenantID = "other-tenant" },
		func(_ *Cache, r *apikey.AtomicVerificationRequest) { r.Secret, _ = apikey.GenerateSecret() },
	} {
		cache, source, request := legacyDispatchFixture(t)
		change(cache, &request)
		out, err := cache.VerifyAndConsume(t.Context(), request)
		if err == nil || out.Result != nil || len(source.requests) != 0 {
			t.Fatal("unselected legacy configuration reached the source or became fallback")
		}
	}
}
