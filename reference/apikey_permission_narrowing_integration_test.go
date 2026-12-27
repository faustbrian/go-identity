//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

const narrowingActor = "reference-key-narrowing-worker"
const narrowingNamespace = "reference-key-narrowing"

// TestReferencePostgresAPIKeyPermissionNarrowingWorker issues a key, withdraws
// one of its permissions from the owner's current policy, and proves one
// scheduled worker page narrows the stored grant without anyone calling a
// reduction, while the key still verifies for what remains.
func TestReferencePostgresAPIKeyPermissionNarrowingWorker(t *testing.T) {
	fixture := &referenceAPIKeyNarrowingFixture{policy: &referenceAPIKeyNarrowingPolicy{}}
	t.Cleanup(func() {
		if !fixture.proved {
			t.Error("API-key permission narrowing proof was not completed")
		}
	})
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{apiKey: true, apiKeyNarrowing: fixture, postgresBaseline: true})
}

// TestReferencePostgresAPIKeyPermissionNarrowingWorkerRetainedRevision runs
// the same journey with a retained revision adopted after issuance: the
// scheduled worker narrows the retained key under its own revision, which
// keeps verifying there with what remains.
func TestReferencePostgresAPIKeyPermissionNarrowingWorkerRetainedRevision(t *testing.T) {
	fixture := &referenceAPIKeyNarrowingFixture{policy: &referenceAPIKeyNarrowingPolicy{}, retained: true}
	t.Cleanup(func() {
		if !fixture.proved {
			t.Error("retained API-key permission narrowing proof was not completed")
		}
	})
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{apiKey: true, apiKeyNarrowing: fixture, postgresBaseline: true})
}

type referenceAPIKeyNarrowingFixture struct {
	policy *referenceAPIKeyNarrowingPolicy
	// retained adopts a retained revision after issuance, so the swept key
	// sits at the retained revision under a current revision.
	retained bool
	proved   bool
}

// referenceAPIKeyNarrowingPolicy grants invoice.write on the API-key
// configuration until withdrawn, standing in for a role change, and admits
// the narrowing actor exactly as a fixed-owner reduction store would need.
type referenceAPIKeyNarrowingPolicy struct{ withdrawn atomic.Bool }

func (p *referenceAPIKeyNarrowingPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	allow := func() (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: c.PolicyRevision}, nil
	}
	if string(r.Tenant) == otpTenant && r.Subject.Kind == authorization.SubjectUser && r.Action == "invoice.write" && r.Resource.Type == "api-key" && r.Resource.ID == "reference-automation" && !p.withdrawn.Load() {
		return allow()
	}
	if string(r.Tenant) == otpTenant && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == narrowingActor && r.Action == "identity.apikey.update" {
		if r.Resource.Type == "identity.user" || r.Resource.Type == "identity.request-admission" && r.Resource.ID == "identity.apikey.update" {
			return allow()
		}
		if r.Resource.Type == "api-key" && r.Resource.ID == "reference-automation" {
			if namespace, ok := r.Resource.Attributes["api-key.actor-policy-namespace"].String(); ok && namespace == narrowingNamespace {
				return allow()
			}
		}
		return authorization.Decision{Outcome: authorization.Deny, Revision: c.PolicyRevision}, nil
	}
	return (referenceAPIKeyPolicy{}).Decide(ctx, c)
}

// proveReferenceAPIKeyNarrowingRefusesLegacy refuses narrowing beside a
// legacy configuration, whose keys the sweep never converges.
func proveReferenceAPIKeyNarrowingRefusesLegacy(t *testing.T, c reference.StoreConfiguration, deps reference.ReferenceDependencies) {
	t.Helper()
	candidate, keys := c, *c.APIKey
	spec := keys.Configuration.Spec()
	spec.ID, spec.Algorithm, spec.State = "reference-legacy", apikey.AlgorithmLegacySHA256V1, apikey.ConfigurationVerifyOnly
	legacy, err := apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	keys.LegacyConfiguration = legacy
	keys.ValidateCanonicalKeyID = func(ctx context.Context, _ apikey.KeyID) error { return ctx.Err() }
	candidate.APIKey = &keys
	graph, err := reference.ComposeStores(candidate, deps)
	if err == nil {
		bounded, stop := context.WithTimeout(context.Background(), time.Second)
		_ = graph.Close(bounded)
		stop()
		t.Fatal("narrowing composed beside a legacy configuration")
	}
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "reference_api_key_permission_narrowing" {
		t.Fatalf("legacy narrowing refusal: %v", err)
	}
}

func configureReferenceAPIKeyNarrowing(c *reference.StoreConfiguration) {
	c.APIKey.PermissionNarrowing = &reference.APIKeyPermissionNarrowingConfiguration{ActorID: narrowingActor, ActorPolicyNamespace: narrowingNamespace}
}

// narrowingGraph composes a bearer graph like composeReferenceAPIKeyGraph and
// also returns its workers.
func narrowingGraph(t *testing.T, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig) (reference.StoreSet, reference.FeatureSet, reference.WorkerSet) {
	t.Helper()
	stores, err := reference.ComposeStores(c, deps)
	if err != nil {
		invalid, _ := errors.AsType[identity.InvalidInputError](err)
		t.Fatal("narrowing graph composition", err, invalid.Field)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := stores.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(stores, providers, workerConfigs...)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	return stores, features, workers
}

func (fixture *referenceAPIKeyNarrowingFixture) prove(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, origin string, user identity.UserID) {
	t.Helper()
	if !fixture.retained {
		proveReferenceAPIKeyNarrowingRefusesLegacy(t, c, deps)
	}
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	c.HTTPAPIKeyVerify = false
	stores, features, workers := narrowingGraph(t, c, deps, workerConfigs)
	request := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres", "identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity", "identity/apikey/postgres"})
	request.CommandID = "migration_apikey_narrowing_0001"
	request.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("apply-api-key-narrowing"))
	if out, err := stores.ReferenceMigrationApply(ctx, request); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("narrowing migration", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("narrowing startup", err)
	}
	if _, err := authority.InitializeAuthority(ctx, f.pool.Raw(), authority.AuthorityScope{TenantID: otpTenant, PolicyNamespace: narrowingNamespace, SubjectID: narrowingActor}, time.Second); err != nil {
		t.Fatal("narrowing actor authority", err)
	}
	owner, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	caller := referenceAPIKeyBearer(t, ctx, features, c, origin, user)
	key, _ := identity.NewIdempotencyKey([]byte("reference-narrowing-key"))
	issued, err := owner.Create(ctx, apikey.CreateRequest{Authentication: caller, IdempotencyKey: key, Name: "Reference narrowing", Permissions: []string{"invoice.read", "invoice.write"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("narrowing key issuance", err)
	}
	record, _ := issued.Record()
	wire, err := issued.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := apikey.ParseSecret(wire)
	if err != nil {
		t.Fatal(err)
	}
	if fixture.retained {
		c = referenceRetainedSelection(t, c, time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond))
		var retainedStores reference.StoreSet
		retainedStores, features, workers = narrowingGraph(t, c, deps, workerConfigs)
		adoptReferenceRetained(t, ctx, f, retainedStores, features, c, "narrowing")
		if owner, err = features.APIKeys(); err != nil {
			t.Fatal(err)
		}
		if record.ConfigurationRevision != c.APIKey.RetainedRevision.Configuration.Spec().Revision {
			t.Fatal("the narrowing key is not at the retained revision")
		}
	}
	stored := func() (apikey.KeyStatus, uint64, []string) {
		t.Helper()
		var raw []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT record FROM identity_api_keys.keys WHERE tenant_id=$1 AND key_id=$2`, otpTenant, string(record.ID)).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var decoded struct {
			Status  apikey.KeyStatus
			Version uint64
			Grant   []string
		}
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatal(err)
		}
		return decoded.Status, decoded.Version, decoded.Grant
	}
	// Before the change the sweep has nothing to narrow.
	if page, err := workers.NarrowAPIKeyPermissions(ctx, apikeypg.PermissionNarrowingCursor{}, 16); err != nil || page.Narrowed != 0 || !page.Done {
		t.Fatalf("sweep before the change: %+v err=%v", page, err)
	}
	fixture.policy.withdrawn.Store(true)
	page, err := workers.NarrowAPIKeyPermissions(ctx, apikeypg.PermissionNarrowingCursor{}, 16)
	if err != nil || page.Narrowed != 1 || !page.Done || len(page.Failed) != 0 {
		t.Fatalf("scheduled sweep after the change: %+v err=%v", page, err)
	}
	if status, version, grant := stored(); status != apikey.KeyActive || version != record.Version+1 || !slices.Equal(grant, []string{"invoice.read"}) {
		t.Fatalf("stored grant not narrowed: status=%d version=%d grant=%v", status, version, grant)
	}
	verified, err := owner.VerifyAndConsume(ctx, apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandIDForReference(t)), TenantID: otpTenant, ConfigurationID: record.ConfigurationID, ConfigurationRevision: record.ConfigurationRevision, Candidate: record.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}})
	if err != nil || verified.Result == nil || !slices.Equal(verified.Result.Grant, []string{"invoice.read"}) {
		t.Fatal("narrowed key no longer verifies for its remaining permission", err)
	}
	if _, err := workers.NarrowAPIKeyPermissions(ctx, apikeypg.PermissionNarrowingCursor{}, 0); !errors.Is(err, apikey.ErrInvalid) {
		t.Fatal("empty page accepted", err)
	}
	fixture.proved = true
}
