package apikeyvalkey

import (
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

// retainedDispatchFixture projects revision 2 of the configuration and
// selects revision 1 as its retained revision. The source records the public
// dispatch contract; native retained verification is proven in PostgreSQL.
func retainedDispatchFixture(t *testing.T) (*Cache, *legacyDispatchSource, apikey.AtomicVerificationRequest) {
	t.Helper()
	cache, _, request := admissionFixture(t)
	spec := cache.state.projection.Configuration.Spec()
	retainedSpec := spec
	retainedSpec.State = apikey.ConfigurationVerifyOnly
	retained, err := apikey.NewConfiguration(retainedSpec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Revision = retainedSpec.Revision + 1
	current, err := apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	cache.state.projection.Configuration = current
	cache.state.config.RetainedConfiguration = retained
	if cache.state.config.validateRetainedConfiguration(current) != nil {
		t.Fatal("valid retained revision rejected")
	}
	request.ConfigurationID, request.ConfigurationRevision = retainedSpec.ID, retainedSpec.Revision
	if request.Validate(retained) != nil {
		t.Fatal("invalid retained dispatch request")
	}
	now := time.Now().UTC()
	owner, err := apikey.NewOwner(apikey.OwnerSpec{TenantID: request.TenantID, Kind: apikey.OwnerUser, UserID: "user-a", Version: 2})
	if err != nil {
		t.Fatal(err)
	}
	record := apikey.Record{ID: "retained-key", Owner: owner, Version: 3, AuthorityVersion: 2, RootID: "retained-key", RootVersion: 2, ConfigurationID: retainedSpec.ID, ConfigurationRevision: retainedSpec.Revision, Status: apikey.KeyActive, Grant: []string{"invoice.read"}, CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Issuer: retainedSpec.Issuer, Environment: retainedSpec.Environment, Audience: retainedSpec.Audience}
	principal := &apikey.VerificationResult{Record: record, Owner: owner, Grant: []string{"invoice.read"}, PolicyVersion: 4, ConfigurationAuthority: apikey.ConfigurationAuthorityBinding{TenantID: request.TenantID, ConfigurationID: retainedSpec.ID, Version: 1}, ReadStartedAt: now.Add(-time.Millisecond), VerifiedAt: now, ValidUntil: now.Add(18 * time.Second)}
	source := &legacyDispatchSource{result: apikey.AtomicVerificationResult{AttemptID: request.AttemptID, State: apikey.VerificationAttemptNotApplicable, Outcome: identity.CommitOutcomeCommitted, Fingerprint: sha256.Sum256([]byte(request.AttemptID)), Original: identity.RecoveryQuery{CommandID: identity.CommandID(request.AttemptID), TenantID: request.TenantID, UserID: "user-a", ActorID: "retained-key", ActorKind: authorization.SubjectAPIKey, OperationID: "identity.apikey.verify"}, Result: principal}}
	if source.result.Validate() != nil {
		t.Fatal("invalid original retained source result")
	}
	cache.state.projection.Verifier = source
	cache.state.codec, err = apikey.NewPositiveProjectionCodec(cache.state.projection)
	if err != nil {
		t.Fatal(err)
	}
	return cache, source, request
}

// A request at the selected retained revision reaches the native verifier
// exactly once per call with the original attempt, and its result, denial or
// possible debit returns unchanged; it is never cached or revalidated against
// the projected revision.
func TestSelectedRetainedDispatchPassesTheNativeOutcomeThrough(t *testing.T) {
	cache, source, request := retainedDispatchFixture(t)
	for range 2 {
		out, err := cache.VerifyAndConsume(t.Context(), request)
		if err != nil || out != source.result {
			t.Fatal("selected retained result changed or failed before its native source", err)
		}
	}
	if len(source.requests) != 2 || !reflect.DeepEqual(source.requests[0], request) || !reflect.DeepEqual(source.requests[1], request) {
		t.Fatal("retained dispatch changed the original request or source invocation count")
	}
	for name, state := range map[string]apikey.VerificationAttemptState{"denied": apikey.VerificationAttemptNotDebited, "possible-debit": apikey.VerificationAttemptPossibleDebit} {
		t.Run(name, func(t *testing.T) {
			cache, source, request := retainedDispatchFixture(t)
			source.result = apikey.AtomicVerificationResult{AttemptID: request.AttemptID, State: state, Outcome: identity.CommitOutcomeNotCommitted}
			source.failure = apikey.ErrDenied
			if state == apikey.VerificationAttemptPossibleDebit {
				source.result.Outcome = identity.CommitOutcomeUnknown
				source.failure = apikey.ErrDebitOutcomeUnknown{AttemptID: request.AttemptID}
			}
			out, err := cache.VerifyAndConsume(t.Context(), request)
			if !errors.Is(err, source.failure) || out != source.result || len(source.requests) != 1 {
				t.Fatal("retained source denial or uncertainty was hidden, retried or replaced", err)
			}
		})
	}
}

// Only the exact selected retained revision, tenant and modern credential
// arm are routed; anything else never reaches the source through retained
// dispatch.
func TestRetainedDispatchRejectsUnselectedAndMismatchedRequests(t *testing.T) {
	for name, change := range map[string]func(*Cache, *apikey.AtomicVerificationRequest){
		"unselected": func(c *Cache, _ *apikey.AtomicVerificationRequest) {
			c.state.config.RetainedConfiguration = apikey.Configuration{}
		},
		"older-revision": func(_ *Cache, r *apikey.AtomicVerificationRequest) { r.ConfigurationRevision = 0 },
		"other-tenant":   func(_ *Cache, r *apikey.AtomicVerificationRequest) { r.TenantID = "other-tenant" },
		"legacy-arm": func(_ *Cache, r *apikey.AtomicVerificationRequest) {
			r.Secret = apikey.Secret{}
			r.LegacySecret, _ = apikey.ParseLegacySecret("existing-bare-key-without-modern-prefix")
		},
	} {
		t.Run(name, func(t *testing.T) {
			cache, source, request := retainedDispatchFixture(t)
			change(cache, &request)
			out, err := cache.VerifyAndConsume(t.Context(), request)
			if err == nil || out.Result != nil || len(source.requests) != 0 {
				t.Fatal("an unselected or mismatched retained request reached the source")
			}
		})
	}
}

// The retained revision follows the native compatibility rule against the
// projected configuration: every incompatible case constructs and is refused
// by the rule itself.
func TestRetainedConfigurationFollowsTheNativeRevisionRule(t *testing.T) {
	cache, _, _ := retainedDispatchFixture(t)
	current := cache.state.projection.Configuration
	cases := map[string]func(*apikey.ConfigurationSpec){
		"active":       func(s *apikey.ConfigurationSpec) { s.State = apikey.ConfigurationActive },
		"disabled":     func(s *apikey.ConfigurationSpec) { s.State = apikey.ConfigurationDisabled },
		"same":         func(s *apikey.ConfigurationSpec) { s.Revision = current.Spec().Revision },
		"newer":        func(s *apikey.ConfigurationSpec) { s.Revision = current.Spec().Revision + 1 },
		"other-id":     func(s *apikey.ConfigurationSpec) { s.ID = "other-keys" },
		"other-policy": func(s *apikey.ConfigurationSpec) { s.Audience = "other-resource" },
		"legacy": func(s *apikey.ConfigurationSpec) {
			s.Algorithm = apikey.AlgorithmLegacySHA256V1
		},
	}
	refused := 0
	for name, change := range cases {
		config := cache.state.config
		spec := config.RetainedConfiguration.Spec()
		change(&spec)
		var err error
		if config.RetainedConfiguration, err = apikey.NewConfiguration(spec); err != nil {
			t.Fatal("an incompatible retained case did not construct", name, err)
		}
		if config.validateRetainedConfiguration(current) == nil {
			t.Fatal("an incompatible retained revision was admitted", name)
		}
		refused++
	}
	if refused != len(cases) {
		t.Fatal("not every incompatible case reached the revision rule", refused, len(cases))
	}
}

// With a retained revision selected, a current-revision request still takes
// the projection codec: the source answers with a retained-revision
// principal, which pass-through would return unchanged and the codec refuses.
func TestRetainedDispatchLeavesCurrentRevisionOnTheCodec(t *testing.T) {
	cache, source, request := retainedDispatchFixture(t)
	request.ConfigurationRevision = cache.state.projection.Configuration.Spec().Revision
	out, err := cache.VerifyAndConsume(t.Context(), request)
	if len(source.requests) != 1 || source.requests[0].ConfigurationRevision != request.ConfigurationRevision {
		t.Fatal("the current-revision request did not reach its source exactly once")
	}
	if err == nil || out.Result != nil || reflect.DeepEqual(out, source.result) {
		t.Fatal("a current-revision request bypassed the projection codec through retained dispatch")
	}
}

// The retained revision rule is owner-neutral: USER and organization caches
// accept the same compatible retained revision.
func TestRetainedConfigurationIsOwnerNeutral(t *testing.T) {
	cache, _, _ := retainedDispatchFixture(t)
	projected := cache.state.projection.Configuration
	if err := cache.state.config.validateDispatch(projected); err != nil {
		t.Fatal("a compatible retained revision was refused", err)
	}
	unselected := cache.state.config
	unselected.RetainedConfiguration = apikey.Configuration{}
	if err := unselected.validateDispatch(projected); err != nil {
		t.Fatal("a cache without a retained revision was refused", err)
	}
}

// An organization cache routes a retained-revision request to the native
// verifier exactly as a USER cache does: the organization-owned principal,
// a denial and a possible debit all return unchanged, nothing is cached, and
// a mismatched tenant never reaches the source.
func TestOrganizationRetainedDispatchPassesTheNativeOutcomeThrough(t *testing.T) {
	organizationFixture := func(t *testing.T) (*Cache, *legacyDispatchSource, apikey.AtomicVerificationRequest) {
		t.Helper()
		cache, source, request := retainedDispatchFixture(t)
		cache.state.organization = true
		owner, err := apikey.NewOwner(apikey.OwnerSpec{TenantID: request.TenantID, Kind: apikey.OwnerOrganization, OrganizationID: "organization-a", Version: 2})
		if err != nil {
			t.Fatal(err)
		}
		principal := *source.result.Result
		principal.Owner, principal.Record.Owner = owner, owner
		source.result.Result = &principal
		return cache, source, request
	}
	cache, source, request := organizationFixture(t)
	for range 2 {
		out, err := cache.VerifyAndConsume(t.Context(), request)
		if err != nil || !reflect.DeepEqual(out, source.result) || out.Result.Owner.Spec().Kind != apikey.OwnerOrganization {
			t.Fatal("organization retained result changed or failed before its native source", err)
		}
	}
	if len(source.requests) != 2 || !reflect.DeepEqual(source.requests[0], request) || !reflect.DeepEqual(source.requests[1], request) {
		t.Fatal("organization retained dispatch changed the request or was answered from the cache")
	}
	cache, source, request = organizationFixture(t)
	source.result = apikey.AtomicVerificationResult{AttemptID: request.AttemptID, State: apikey.VerificationAttemptNotDebited, Outcome: identity.CommitOutcomeNotCommitted}
	source.failure = apikey.ErrDenied
	if out, err := cache.VerifyAndConsume(t.Context(), request); !errors.Is(err, apikey.ErrDenied) || out != source.result || len(source.requests) != 1 {
		t.Fatal("organization retained denial was hidden, retried or replaced", err)
	}
	cache, source, request = organizationFixture(t)
	source.result = apikey.AtomicVerificationResult{AttemptID: request.AttemptID, State: apikey.VerificationAttemptPossibleDebit, Outcome: identity.CommitOutcomeUnknown}
	source.failure = apikey.ErrDebitOutcomeUnknown{AttemptID: request.AttemptID}
	var possible apikey.ErrDebitOutcomeUnknown
	if out, err := cache.VerifyAndConsume(t.Context(), request); !errors.As(err, &possible) || out != source.result || len(source.requests) != 1 {
		t.Fatal("organization retained possible debit was hidden, retried or replaced", err)
	}
	cache, source, request = organizationFixture(t)
	request.TenantID = "other-tenant"
	if out, err := cache.VerifyAndConsume(t.Context(), request); err == nil || out.Result != nil || len(source.requests) != 0 {
		t.Fatal("a foreign-tenant organization retained request reached the source")
	}
}
