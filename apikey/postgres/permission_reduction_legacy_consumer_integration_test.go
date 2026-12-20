//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/sha256"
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
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
)

type legacyReductionConsumerPolicy struct {
	base   authorization.Service
	user   identity.UserID
	denied *atomic.Bool
}

func (p legacyReductionConsumerPolicy) Evaluate(ctx context.Context, r authorization.Request) (authorization.Decision, error) {
	if r.Subject.Kind != authorization.SubjectServiceAccount || r.Subject.ID != reductionActor {
		return p.base.Decide(ctx, authorization.DecisionContext{PolicyRevision: 9, Request: r})
	}
	allow := ctx.Err() == nil && !p.denied.Load() && r.Tenant == baselineTenant && r.Action == "identity.apikey.update"
	if allow {
		allow = r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(p.user) || r.Resource.Type == "identity.request-admission" && r.Resource.ID == "identity.apikey.update"
		if r.Resource.Type == "api-key" && r.Resource.ID == "legacy" {
			owner, _ := r.Resource.Attributes["api-key.owner-user-id"].String()
			configuration, _ := r.Resource.Attributes["api-key.configuration-id"].String()
			namespace, _ := r.Resource.Attributes["api-key.actor-policy-namespace"].String()
			allow = owner == string(p.user) && configuration == "legacy" && namespace == reductionNamespace
		}
	}
	outcome := authorization.Deny
	if allow {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome}, ctx.Err()
}

func TestNativeLegacyUSERPermissionReductionOriginalOwnerAndRetry(t *testing.T) {
	f := setupNativeConsumer(t)
	var denied atomic.Bool
	snapshot, err := authorization.NewSnapshot(9, authorization.DenyOverrides, authorization.PolicyDefinition{ID: "legacy-maintenance-consumer", Revision: 9, Evaluator: legacyReductionConsumerPolicy{base: f.config.Authorization, user: f.user, denied: &denied}})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := authorization.NewEngine(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := authorization.NewDecisionService(engine)
	if err != nil {
		t.Fatal(err)
	}
	c := f.config
	c.Authorization = policy
	query, admission := *c.Coordinator.QueryPolicy, *c.Coordinator.AdmissionPolicy
	query.Authorization, admission.Authorization = policy, policy
	c.Coordinator.QueryPolicy, c.Coordinator.AdmissionPolicy = &query, &admission
	c.RequestKeys.Policy.Authorization = policy
	spec := c.Configuration.Spec()
	spec.ID, spec.Algorithm, spec.State, spec.AllowLegacyNoExpiry = "legacy", apikey.AlgorithmLegacySHA256V1, apikey.ConfigurationVerifyOnly, true
	c.LegacyConfiguration, err = apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	const keyID apikey.KeyID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	c.ValidateCanonicalKeyID = func(ctx context.Context, id apikey.KeyID) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if id != keyID {
			return apikey.ErrInvalid
		}
		return nil
	}
	backend, err := migrationpg.New(f.db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("identity_api_keys")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(apikeypg.LegacyMigrationSource{Base: apikeypg.MigrationSource{Version: 7100}, Version: 7101}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal(err)
	}
	primary, err := apikeypg.NewService(f.pool, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	if err := primary.InitializeLegacyConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	directory, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	status, err := directory.GetStatus(f.ctx, identity.UserStatusQuery{TenantID: baselineTenant, UserID: f.user})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := apikey.NewOwner(apikey.OwnerSpec{TenantID: baselineTenant, Kind: apikey.OwnerUser, UserID: f.user, Version: status.AuthorityVersion})
	if err != nil {
		t.Fatal(err)
	}
	bare := "retained-legacy-maintenance-" + string(commandID(t))
	digest, err := apikey.NewLegacyDigest(sha256.Sum256([]byte(bare)))
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("legacy-maintenance-original-import"))
	if err != nil {
		t.Fatal(err)
	}
	record := apikey.Record{ID: keyID, Owner: owner, Version: 3, AuthorityVersion: 2, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Status: apikey.KeyActive, Grant: []string{"invoice.read", "invoice.write"}, CreatedAt: time.Now().UTC().Add(-500 * 24 * time.Hour).Truncate(time.Microsecond), RootID: keyID, RootVersion: 2, Issuer: spec.Issuer, Environment: spec.Environment, Audience: spec.Audience}
	imported, err := primary.Import(f.ctx, apikey.ImportRequest{Authentication: f.caller, IdempotencyKey: key, Record: record, Digest: digest, SourceID: "authenticated-source", SourceVersion: 7, Network: "192.0.2.11"})
	if err != nil || imported.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine digest-only import", err)
	}
	secret, err := apikey.ParseLegacySecret(bare)
	bare = ""
	if err != nil {
		t.Fatal(err)
	}
	verify := func(required string) (apikey.AtomicVerificationResult, error) {
		return primary.VerifyAndConsume(f.ctx, apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandID(t)), TenantID: baselineTenant, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, LegacySecret: secret, RequiredPermissions: []string{required}})
	}
	verified, err := verify("invoice.write")
	if err != nil || verified.Result == nil {
		t.Fatal("actual original bare verification", err)
	}
	binding, err := apikey.NewSourceAuthorityBinding(*verified.Result, c.LegacyConfiguration, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	f.deniedGrant.Store(true)
	observed, err := primary.ObserveSourceAuthority(f.ctx, binding)
	if err != nil || !slices.Equal(observed.Grant, []string{"invoice.read"}) {
		t.Fatal("current actual owner policy did not remove write", err)
	}
	current := apikey.CurrentAuthority{Owner: observed.Owner, OwnerActive: true, TenantActive: true, Permissions: slices.Clone(observed.Grant), PolicyVersion: observed.PolicyVersion, ConfigurationAuthority: observed.ConfigurationAuthority, ReadStartedAt: observed.ReadStartedAt, VerifiedAt: observed.VerifiedAt, ValidUntil: observed.ValidUntil}
	decision, err := (apikey.ScopePolicy{}).DecidePermissionReduction(commandID(t), observed.Record, current, c.LegacyConfiguration, observed.VerifiedAt)
	if err != nil {
		t.Fatal(err)
	}
	actorScope := authority.AuthorityScope{TenantID: baselineTenant, PolicyNamespace: reductionNamespace, SubjectID: reductionActor}
	if _, err := authority.InitializeAuthority(f.ctx, f.pool.Raw(), actorScope, time.Second); err != nil {
		t.Fatal(err)
	}
	fixed := apikeypg.PermissionReductionStoreConfig{TenantID: baselineTenant, UserID: f.user, ActorID: reductionActor, ActorPolicyNamespace: reductionNamespace}
	modernOnly, err := apikeypg.NewService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	if selected, err := apikeypg.NewLegacyPermissionReductionStore(modernOnly, fixed); !errors.Is(err, apikey.ErrInvalid) || selected != nil {
		t.Fatal("absent server-selected legacy profile silently became modern maintenance")
	}
	store, err := apikeypg.NewLegacyPermissionReductionStore(primary, fixed)
	if err != nil {
		t.Fatal("missing selected legacy Store profile", err)
	}
	modernStore, err := apikeypg.NewPermissionReductionStore(primary, fixed)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := modernStore.ApplyPermissionReduction(f.ctx, decision); err == nil || out.Record != nil {
		t.Fatal("default modern Store silently accepted legacy selection")
	}
	foreign := fixed
	foreign.ActorID = "other-maintenance-actor"
	if _, err := authority.InitializeAuthority(f.ctx, f.pool.Raw(), authority.AuthorityScope{TenantID: baselineTenant, PolicyNamespace: reductionNamespace, SubjectID: authorization.SubjectID(foreign.ActorID)}, time.Second); err != nil {
		t.Fatal(err)
	}
	foreignStore, err := apikeypg.NewLegacyPermissionReductionStore(primary, foreign)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := foreignStore.ApplyPermissionReduction(f.ctx, decision); !errors.Is(err, apikey.ErrDenied) || out.Record != nil {
		t.Fatal("actually provisioned foreign service actor became mutation authority", err)
	}
	for _, change := range []func(*apikey.PermissionReductionDecision){
		func(d *apikey.PermissionReductionDecision) { d.ExpectedKeyVersion++ },
		func(d *apikey.PermissionReductionDecision) {
			d.ConfigurationAuthority.ConfigurationID = c.Configuration.Spec().ID
		},
		func(d *apikey.PermissionReductionDecision) {
			x := d.Owner.Spec()
			x.UserID = "other-user"
			changed, err := apikey.NewOwner(x)
			if err != nil {
				t.Fatal(err)
			}
			d.Owner = changed
		},
	} {
		wrong := decision
		wrong.CommandID = commandID(t)
		change(&wrong)
		if out, err := store.ApplyPermissionReduction(f.ctx, wrong); err == nil || out.Record != nil || out.ConfigurationAuthority != nil {
			t.Fatal("caller-supplied foreign/stale decision became authority")
		}
	}
	rejectMutationAudit(t, f.ctx, f.pool, "identity.api_key.update", func() {
		rolled := decision
		rolled.CommandID = commandID(t)
		if out, err := store.ApplyPermissionReduction(f.ctx, rolled); err == nil || out.Record != nil {
			t.Fatal("required audit failure published legacy reduction")
		}
	})
	committed, err := store.ApplyPermissionReduction(f.ctx, decision)
	if err != nil || committed.Validate(c.LegacyConfiguration) != nil || committed.Outcome != identity.CommitOutcomeCommitted || committed.Record == nil {
		t.Fatal("selected durable reduction failed", err)
	}
	reduced := *committed.Record
	if reduced.Status != apikey.KeyActive || reduced.Version != record.Version+1 || reduced.AuthorityVersion != record.AuthorityVersion+1 || reduced.RootVersion != record.RootVersion+1 || reduced.Name != record.Name || !reduced.ExpiresAt.IsZero() || !reduced.Owner.SameIdentity(record.Owner) || !slices.Equal(reduced.Grant, []string{"invoice.read"}) {
		t.Fatal("reduction changed original ownership/profile/lifetime or failed strict grant")
	}
	var originalWire, originalDigest, fingerprint []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT record,lookup_digest FROM identity_api_keys.keys WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, string(baselineTenant), spec.ID, string(keyID)).Scan(&originalWire, &originalDigest); err != nil {
		t.Fatal(err)
	}
	expectedDigest := digest.Sum()
	if !bytes.Equal(originalDigest, expectedDigest[:]) {
		t.Fatal("permission maintenance changed legacy digest")
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT fingerprint FROM identity_api_keys.command_effects WHERE command_id=$1`, string(decision.CommandID)).Scan(&fingerprint); err != nil || len(fingerprint) != 32 {
		t.Fatal("original effect fingerprint missing", err)
	}
	q := apikey.PermissionReductionReconcileQuery{CommandID: decision.CommandID, TenantID: baselineTenant}
	copy(q.Fingerprint[:], fingerprint)
	retry, err := store.ApplyPermissionReduction(f.ctx, decision)
	if err != nil || retry.Record == nil || retry.Record.Version != reduced.Version {
		t.Fatal("original retry reissued reduction", err)
	}
	recovered, err := store.ReconcilePermissionReduction(f.ctx, q)
	if err != nil || recovered.Record == nil || recovered.Record.Version != reduced.Version {
		t.Fatal("original inquiry lost retained effect", err)
	}
	wrong := q
	wrong.Fingerprint[0] ^= 0xff
	if out, err := store.ReconcilePermissionReduction(f.ctx, wrong); err == nil || out.Record != nil {
		t.Fatal("foreign original fingerprint disclosed reduction")
	}
	var afterWire []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT record FROM identity_api_keys.keys WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, string(baselineTenant), spec.ID, string(keyID)).Scan(&afterWire); err != nil || !bytes.Equal(originalWire, afterWire) {
		t.Fatal("metadata-only retry changed stored key", err)
	}
	if out, err := verify("invoice.write"); err == nil || out.Result != nil {
		t.Fatal("original bare key retained removed permission")
	}
	if out, err := verify("invoice.read"); err != nil || out.Result == nil || !out.Result.Record.ExpiresAt.IsZero() {
		t.Fatal("remaining original bare authority or no-expiry import changed", err)
	}
	denied.Store(true)
	if out, err := store.ApplyPermissionReduction(f.ctx, decision); !errors.Is(err, apikey.ErrDenied) || out.Record != nil {
		t.Fatal("withdrawn actual maintainer recovered or mutated", err)
	}
	if out, err := store.ReconcilePermissionReduction(f.ctx, q); !errors.Is(err, apikey.ErrDenied) || out.Record != nil {
		t.Fatal("withdrawn actual maintainer disclosed history", err)
	}
	secret = apikey.LegacySecret{}
	t.Log("genuine imported USER legacy permission-reduction proof completed")
}
