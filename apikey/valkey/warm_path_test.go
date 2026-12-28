package apikeyvalkey

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	valkey "github.com/valkey-io/valkey-go"
)

// positiveSource is a trusted primary stand-in returning one positive
// verification for a USER or an organization owner, with matching current
// authority, so admissions are cacheable. It is a contract fixture only;
// real native ownership and quota are proven by the integration rows.
type positiveSource struct {
	configuration apikey.Configuration
	organization  bool
	mu            sync.Mutex
	now           time.Time
	last          apikey.AtomicVerificationResult
	// zeroAfter makes Now return the zero time from that read on, and
	// expireAfter an instant past every validity window, when set.
	zeroAfter, expireAfter, reads int
}

func (s *positiveSource) Now() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	if s.zeroAfter > 0 && s.reads >= s.zeroAfter {
		return time.Time{}
	}
	if s.expireAfter > 0 && s.reads >= s.expireAfter {
		return s.now.Add(time.Hour)
	}
	return s.now
}

func (s *positiveSource) owner(tenant identity.TenantID) apikey.Owner {
	spec := apikey.OwnerSpec{TenantID: tenant, Kind: apikey.OwnerUser, UserID: "user-a", Version: 2}
	if s.organization {
		spec = apikey.OwnerSpec{TenantID: tenant, Kind: apikey.OwnerOrganization, OrganizationID: "organization-a", Version: 2}
	}
	owner, _ := apikey.NewOwner(spec)
	return owner
}

func (s *positiveSource) VerifyAndConsume(_ context.Context, r apikey.AtomicVerificationRequest) (apikey.AtomicVerificationResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.configuration.Spec()
	owner := s.owner(r.TenantID)
	record := apikey.Record{ID: "key-a", Owner: owner, Version: 3, AuthorityVersion: 2, RootID: "key-a", RootVersion: 2, ConfigurationID: c.ID, ConfigurationRevision: c.Revision, Status: apikey.KeyActive, Grant: []string{"invoice.read", "invoice.write"}, CreatedAt: s.now.Add(-time.Hour), ExpiresAt: s.now.Add(30 * 24 * time.Hour), Issuer: c.Issuer, Environment: c.Environment, Audience: c.Audience}
	result := apikey.VerificationResult{Record: record, Owner: owner, Grant: slices.Clone(record.Grant), PolicyVersion: 4, ConfigurationAuthority: apikey.ConfigurationAuthorityBinding{TenantID: r.TenantID, ConfigurationID: c.ID, Version: 7}, ReadStartedAt: s.now.Add(-time.Millisecond), VerifiedAt: s.now, ValidUntil: s.now.Add(18*time.Second - time.Millisecond)}
	original := identity.RecoveryQuery{CommandID: identity.CommandID(r.AttemptID), TenantID: r.TenantID, UserID: "user-a", ActorID: "key-a", ActorKind: authorization.SubjectAPIKey, OperationID: "identity.apikey.verify"}
	if s.organization {
		original.UserID, original.AnonymousFlowID = "", string(r.AttemptID)
	}
	s.last = apikey.AtomicVerificationResult{AttemptID: r.AttemptID, Fingerprint: sha256.Sum256([]byte(r.AttemptID)), Original: original, State: apikey.VerificationAttemptNotApplicable, Outcome: identity.CommitOutcomeCommitted, Result: &result}
	return s.last, nil
}

func (s *positiveSource) ObserveSourceAuthority(_ context.Context, b apikey.SourceAuthorityBinding) (apikey.SourceAuthorityObservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.last.Result
	return apikey.SourceAuthorityObservation{Binding: b, Record: r.Record, Owner: r.Owner, Grant: slices.Clone(r.Grant), PolicyVersion: 4, ConfigurationAuthority: b.ConfigurationAuthority, GlobalVersion: 1, TenantVersion: 1, UserVersion: 3, UserAuthorityVersion: 2, AuthorizationVersion: 1, ReadStartedAt: r.ReadStartedAt, VerifiedAt: s.now, ValidUntil: r.ValidUntil}, nil
}

func (s *positiveSource) ObserveOrganizationSourceAuthority(_ context.Context, b apikey.OrganizationSourceAuthorityBinding) (apikey.OrganizationSourceAuthorityObservation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.last.Result
	return apikey.OrganizationSourceAuthorityObservation{Binding: b, Record: r.Record, Owner: r.Owner, Grant: slices.Clone(r.Grant), PolicyVersion: 4, ConfigurationAuthority: b.ConfigurationAuthority, GlobalVersion: 1, TenantVersion: 1, OrganizationVersion: 3, OrganizationCredentialVersion: b.Owner.Version(), ReadStartedAt: r.ReadStartedAt, VerifiedAt: s.now, ValidUntil: r.ValidUntil, OrganizationReadStartedAt: r.ReadStartedAt.Add(-time.Millisecond), OrganizationVerifiedAt: r.ReadStartedAt, OrganizationValidUntil: r.ValidUntil}, nil
}

func (*positiveSource) ReconcileVerifyAndConsume(context.Context, apikey.VerificationReconcileQuery) (apikey.AtomicVerificationResult, error) {
	return apikey.AtomicVerificationResult{}, apikey.ErrInvalid
}
func (*positiveSource) ApplyPermissionReduction(context.Context, apikey.PermissionReductionDecision) (apikey.PermissionReductionResult, error) {
	return apikey.PermissionReductionResult{}, apikey.ErrInvalid
}
func (*positiveSource) ReconcilePermissionReduction(context.Context, apikey.PermissionReductionReconcileQuery) (apikey.PermissionReductionResult, error) {
	return apikey.PermissionReductionResult{}, apikey.ErrInvalid
}

// warmCache constructs a real USER or organization cache over the fake
// server with a positive source and returns a request it admits.
func warmCache(t *testing.T, organization bool, reply func([]string) string, edit func(*positiveSource)) (*Cache, *fakeValkey, *positiveSource, apikey.AtomicVerificationRequest) {
	t.Helper()
	configuration, err := apikey.NewConfiguration(apikey.ConfigurationSpec{
		ID: "automation", Revision: 1, State: apikey.ConfigurationActive,
		Issuer: "https://issuer.example", Environment: "test", Audience: "resource-api",
		PermissionReduction: apikey.PermissionReductionNarrow,
		MaximumLifetime:     90 * 24 * time.Hour, MaximumRead: time.Second,
		ClockUncertainty: time.Second, DecisionRaceBudget: time.Second,
		Quota: apikey.QuotaUnlimited, Cache: apikey.CacheDisabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	source := &positiveSource{configuration: configuration, organization: organization, now: time.Now().UTC().Truncate(time.Millisecond)}
	var wrapping [32]byte
	if _, err := rand.Read(wrapping[:]); err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{"projection-v1": wrapping[:]})
	clear(wrapping[:])
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	projection := apikey.PositiveProjectionConfig{Configuration: configuration, TenantID: "tenant-a", Store: source, Verifier: source, Authority: source, Crypto: crypto, Clock: source, Namespace: "warm", DeploymentEpoch: 1, KeyReference: "projection-v1", MaximumDuration: time.Second, MaximumBytes: 65536}
	server := startFakeValkey(t, reply)
	config := constructionConfig(t)
	config.Endpoint, config.TrustPEM = server.endpoint, server.trust
	var cache *Cache
	if organization {
		projection.Authority = nil
		cache, err = NewOrganization(context.Background(), config, projection, source)
	} else {
		cache, err = New(context.Background(), config, projection)
	}
	if err != nil {
		t.Fatal("warm cache construction failed", err)
	}
	t.Cleanup(cache.Close)
	if edit != nil {
		edit(source)
	}
	secret, err := apikey.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	request := apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(id), TenantID: "tenant-a", ConfigurationID: "automation", ConfigurationRevision: 1, Secret: secret, RequiredPermissions: []string{"invoice.read"}}
	return cache, server, source, request
}

// keysWritten returns the keys of every SET the server received.
func (f *fakeValkey) keysWritten() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var keys []string
	for _, command := range f.commands {
		if strings.EqualFold(command[0], "SET") && len(command) > 1 {
			keys = append(keys, command[1])
		}
	}
	return keys
}

func TestWarmPathReadsAndPublishesUnderTheOwnersAddress(t *testing.T) {
	for name, tc := range map[string]struct {
		organization bool
		prefix       string
		kind         apikey.OwnerKind
	}{
		"user":         {false, "identity:apikey:p:v1:", apikey.OwnerUser},
		"organization": {true, "identity:apikey:organization:p:v1:", apikey.OwnerOrganization},
	} {
		t.Run(name, func(t *testing.T) {
			cache, server, _, request := warmCache(t, tc.organization, healthyReply, nil)
			out, err := cache.VerifyAndConsume(context.Background(), request)
			if err != nil || out.Result == nil || out.Result.Owner.Spec().Kind != tc.kind {
				t.Fatal("a cacheable positive verification was not returned", err)
			}
			keys := server.keysWritten()
			if len(keys) != 1 || !strings.HasPrefix(keys[0], tc.prefix) || !slices.Contains(server.seen(), "GETRANGE") {
				t.Fatal("the projection was not read and published under the owner's address", keys)
			}
		})
	}
}

func TestWarmPathWithholdsAPrincipalThatExpiredBeforeTheFinalCheck(t *testing.T) {
	cache, server, _, request := warmCache(t, false, healthyReply, func(s *positiveSource) { s.expireAfter = s.reads + 5 })
	out, err := cache.VerifyAndConsume(context.Background(), request)
	if !errors.Is(err, apikey.ErrDenied) || out.Result != nil || len(server.keysWritten()) != 1 {
		t.Fatal("a principal past its validity window was returned", err)
	}
}

func TestTransportPanicIsUnavailable(t *testing.T) {
	cache, _, _, _ := warmCache(t, false, healthyReply, nil)
	err := cache.withClient(context.Background(), func(context.Context, valkey.Client) error { panic("synthetic driver failure") })
	if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrUnsupportedTopology) {
		t.Fatal("a driver panic was not contained as unavailable", err)
	}
	// The panicking exchange released its client: the cache still serves.
	if _, err := cache.read(context.Background(), "identity:apikey:p:v1:00"); err != nil {
		t.Fatal("the cache did not recover after a contained driver panic", err)
	}
}

func TestWarmPathFailsClosedWhenTheClockFails(t *testing.T) {
	// After construction the source clock is read once by Begin, twice by
	// Complete, once by publish and once by the final check. Zeroing it from
	// a given read on fails that step and every later one. These rows count
	// exact reads, so a change to how often the codec or cache reads the
	// clock moves them; re-derive the counts rather than widen the rows.
	for name, tc := range map[string]struct {
		read      int
		cause     error
		published bool
	}{
		// Complete cannot place the admission in its window.
		"during completion": {2, apikey.ErrDenied, false},
		// Publication and the final check both see the zero clock.
		"at publication": {4, ErrUnavailable, false},
		// Only the final check: the projection is published, but the
		// principal is withheld.
		"at the final check": {5, ErrUnavailable, true},
	} {
		t.Run(name, func(t *testing.T) {
			cache, server, _, request := warmCache(t, false, healthyReply, func(s *positiveSource) { s.zeroAfter = s.reads + tc.read })
			out, err := cache.VerifyAndConsume(context.Background(), request)
			if !errors.Is(err, tc.cause) || out.Result != nil {
				t.Fatal("a principal survived a failed clock", err)
			}
			if published := len(server.keysWritten()) == 1; published != tc.published {
				t.Fatal("publication did not follow the clock", published)
			}
		})
	}
}
