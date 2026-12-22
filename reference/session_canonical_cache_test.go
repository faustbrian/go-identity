package reference

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func canonicalSessionCacheEvent(t *testing.T, tenant identity.TenantID) identity.LifecycleEnvelopeV1 {
	t.Helper()
	event, err := identity.NewLifecycleEnvelopeV1(identity.LifecycleEnvelopeSpecV1{
		EventID: "AQEBAQEBAQEBAQEBAQEBAQ", CommandID: "AgICAgICAgICAgICAgICAg",
		TenantID: tenant, Schema: identity.LifecycleSessionRevokedV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateSessionV1, AggregateID: "AwMDAwMDAwMDAwMDAwMDAw", AggregateVersion: 2,
		Actor:         identity.LifecycleActorV1{Kind: authorization.SubjectUser, ID: "BAQEBAQEBAQEBAQEBAQEBA"},
		PolicyVersion: 1, CorrelationID: "BQUFBQUFBQUFBQUFBQUFBQ", OccurredAtMicroseconds: time.Now().UnixMicro(),
		SessionRevoked: identity.LifecycleSessionRevokedPayloadV1{BeforeVersion: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	return event
}

func TestCanonicalSessionCacheUnselectedCannotObtainHandle(t *testing.T) {
	for _, state := range []*storeState{nil, {}, {features: &featureState{composed: true}}, {features: &featureState{composed: true, session: &sessionState{cache: &sessionCacheState{}}}}} {
		if handle, err := (FeatureSet{state: state}).CanonicalSessionCache(); err == nil || handle != nil {
			t.Fatal("ordinary/unselected cache exposed canonical consumer", err)
		}
	}
	for _, handle := range []*CanonicalSessionCacheService{nil, {}} {
		if out, err := handle.Apply(t.Context(), canonicalSessionCacheEvent(t, "BgYGBgYGBgYGBgYGBgYGBg")); err == nil || out != (sessionpg.CanonicalSessionCacheProgress{}) {
			t.Fatal("nil graph handle applied event")
		}
	}
}

func TestCanonicalSessionCacheSelectionIsFrozenWithoutIO(t *testing.T) {
	config, native, primary, keys, reader := sessionCacheTestConfiguration(t)
	config.CanonicalLifecycle = true
	owner, err := composeSessionCache(&config, native, primary, keys)
	if err != nil || owner == nil || !owner.canonicalLifecycle || reader.calls != 0 {
		t.Fatal("selected consumer composition reached primary or lost selection", err)
	}
	config.CanonicalLifecycle = false
	if !owner.canonicalLifecycle {
		t.Fatal("caller mutation disabled frozen selected consumer")
	}
}

func TestCanonicalSessionCacheMigrationSourceRequiresRetainedOwner(t *testing.T) {
	for _, stores := range []StoreSet{{}, {state: &storeState{features: &featureState{session: &sessionState{}}}}} {
		if steps, err := stores.CanonicalSessionCacheMigrationSource().Load(t.Context()); err == nil || len(steps) != 0 {
			t.Fatal("unselected graph exposed native expansion")
		}
	}
	stores := StoreSet{state: &storeState{features: &featureState{session: &sessionState{canonicalCacheHistory: true, canonicalCacheRepository: sessionpg.Config{Schema: "session_store"}}}}}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if steps, err := stores.CanonicalSessionCacheMigrationSource().Load(cancelled); err == nil || len(steps) != 0 {
		t.Fatal("cancelled native expansion returned runnable steps")
	}
	if steps, err := stores.CanonicalSessionCacheMigrationSource().Load(t.Context()); err != nil || len(steps) != 2 {
		t.Fatal("retained history depended on active cache or HTTP selection", err)
	}
}

func TestCanonicalSessionCacheMigrationCatalogComposesOriginalPublication(t *testing.T) {
	stores := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{
		migrations: featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "preauth_store", signinSchema: "session_store", passwordSigninSchema: "session_store", global: "deployment", singleSessionRevocation: true},
		session:    &sessionState{canonicalLifecycleHistory: true, canonicalCacheHistory: true, canonicalCacheRepository: sessionpg.Config{Schema: "session_store"}},
	}}}
	if _, err := stores.migrationCatalog(t.Context()); err != nil {
		t.Fatal("selected original publication/checkpoint catalog cannot load before discovery", err)
	}
}

func TestCanonicalSessionCacheRepositorySurvivesExecutionRedaction(t *testing.T) {
	repository := sessionpg.Config{Schema: "session_store", MaximumDuration: 2 * time.Second}
	owner := &sessionState{canonicalLifecycleHistory: true, canonicalCacheHistory: true, canonicalCacheRepository: repository,
		config: sessionpg.SignOutServiceConfig{MaximumDuration: 3 * time.Second},
	}
	stores := StoreSet{state: &storeState{features: &featureState{session: owner}}}
	if steps, err := stores.CanonicalSessionCacheMigrationSource().Load(t.Context()); err != nil || len(steps) != 2 {
		t.Fatal("original graph redaction removed selected native migration schema", err)
	}
	if _, err := stores.canonicalSessionCacheMigrationCatalog(t.Context(), nil); err != nil {
		t.Fatal("selected checkpoint catalog depends on redacted execution graph", err)
	}
	if owner.config.Execution.Repository != (sessionpg.Config{}) {
		t.Fatal("checkpoint source restored a caller-owned execution graph")
	}
}

func TestCanonicalSessionCacheSelectionRequiresPublishedRouteAndRetainedHistories(t *testing.T) {
	selected := func() StoreConfiguration {
		return StoreConfiguration{Session: &SessionConfiguration{CanonicalLifecycleHistory: true, CanonicalCacheHistory: true, Cache: &SessionCacheConfiguration{CanonicalLifecycle: true}}, HTTPSession: &HTTPSessionConfiguration{SelfRevoke: true, CanonicalSelfRevokeLifecycle: true}}
	}
	if err := validateCanonicalSessionCacheSelection(selected()); err != nil {
		t.Fatal("complete selected profile denied", err)
	}
	for name, change := range map[string]func(*StoreConfiguration){
		"canonical route":     func(c *StoreConfiguration) { c.HTTPSession.CanonicalSelfRevokeLifecycle = false },
		"native caller route": func(c *StoreConfiguration) { c.HTTPSession.SelfRevoke = false },
		"outbox history":      func(c *StoreConfiguration) { c.Session.CanonicalLifecycleHistory = false },
		"checkpoint history":  func(c *StoreConfiguration) { c.Session.CanonicalCacheHistory = false },
		"HTTP owner":          func(c *StoreConfiguration) { c.HTTPSession = nil },
	} {
		t.Run(name, func(t *testing.T) {
			c := selected()
			change(&c)
			if err := validateCanonicalSessionCacheSelection(c); err == nil {
				t.Fatal("incomplete canonical cache profile selected")
			}
		})
	}
	c := selected()
	c.Session.Cache.CanonicalLifecycle = false
	c.HTTPSession = nil
	if err := validateCanonicalSessionCacheSelection(c); err != nil || !c.Session.CanonicalCacheHistory {
		t.Fatal("disabling consumer removed retained checkpoint history", err)
	}
	c.Session.Cache = nil
	if err := validateCanonicalSessionCacheSelection(c); err != nil {
		t.Fatal("retained history acquired a cache dependency", err)
	}
	c.Session.CanonicalLifecycleHistory = false
	if err := validateCanonicalSessionCacheSelection(c); err == nil {
		t.Fatal("checkpoint history discarded its original publication history")
	}
}

func TestCanonicalSessionCacheRetainedHandleChecksOriginalGraphAdmission(t *testing.T) {
	lifetime, cancel := context.WithCancel(context.Background())
	defer cancel()
	tenant := identity.TenantID("BgYGBgYGBgYGBgYGBgYGBg")
	state := &storeState{lifetime: lifetime, tenants: map[string]*tenantRecovery{string(tenant): {}}, features: &featureState{composed: true, timeout: time.Second, session: &sessionState{canonicalLifecycleHistory: true, canonicalCacheHistory: true, cache: &sessionCacheState{canonicalLifecycle: true}}}}
	handle, err := (FeatureSet{state: state}).CanonicalSessionCache()
	if err != nil || handle == nil {
		t.Fatal("selected lazy handle unavailable", err)
	}
	event := canonicalSessionCacheEvent(t, tenant)
	assertDenied := func(ctx context.Context, e identity.LifecycleEnvelopeV1) {
		t.Helper()
		if result, err := handle.Apply(ctx, e); err == nil || result.CheckpointVersion != 0 || result.MutationVersion != 0 {
			t.Fatal("guarded apply reached native effect", result, err)
		}
		if result, err := handle.Status(ctx, e); err == nil || result.CheckpointVersion != 0 || result.MutationVersion != 0 {
			t.Fatal("guarded status disclosed checkpoint", result, err)
		}
		if state.active != 0 {
			t.Fatal("failed consumer admission leaked graph custody")
		}
	}
	assertDenied(t.Context(), event) // Uninitialized graph.
	state.features.ready = true
	assertDenied(t.Context(), event) // No initialized concrete projection.
	assertDenied(t.Context(), canonicalSessionCacheEvent(t, "BwcHBwcHBwcHBwcHBwcHBw"))
	cancelled, stop := context.WithCancel(t.Context())
	stop()
	assertDenied(cancelled, event)
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	assertDenied(nil, event)
	assertDenied(t.Context(), identity.LifecycleEnvelopeV1{})
	state.closed = true
	assertDenied(t.Context(), event)
	if _, err := (FeatureSet{state: state}).CanonicalSessionCache(); err == nil {
		t.Fatal("closed graph returned another consumer handle")
	}
	if got := fmt.Sprintf("%#v", handle); got != "reference.CanonicalSessionCacheService(redacted)" {
		t.Fatal("consumer diagnostics traversed graph custody")
	}
	if _, err := json.Marshal(handle); err == nil {
		t.Fatal("consumer graph custody serialized")
	}
}
