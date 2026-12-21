//go:build integration

package sessionvalkey_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	authentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	goclock "github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	native "github.com/faustbrian/go-identity/session/postgres"
	cache "github.com/faustbrian/go-identity/session/valkey"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type canonicalCachePolicy struct{}

func (canonicalCachePolicy) Decide(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
	return authorization.Decision{Outcome: authorization.Allow, Revision: 1}, nil
}

type canonicalCacheNative struct {
	pool      *database.Pool
	primary   *session.SessionService
	codec     *session.EncryptedCacheCodec
	executor  *native.RevokeOneExecutor
	lookup    session.DigestKey
	tenant    identity.TenantID
	user      identity.UserID
	profile   native.IssueAdmissionConfig
	policyKey string
}

// Existing primaryFixture uses intentionally legacy directory strings. This
// separate selected fixture uses the canonical event's opaque-ID profile while
// retaining official migrations and genuine native reader/executor admission.
func newCanonicalCacheNative(t *testing.T, ctx context.Context) *canonicalCacheNative {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	parsed, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || parsed.Host != "127.0.0.1" {
		t.Fatal("explicit disposable loopback TEST_DATABASE_URL required")
	}
	parsed.Database = ownedDatabase(t, ctx, dsn)
	db := stdlib.OpenDB(*parsed)
	t.Cleanup(func() { _ = db.Close() })
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	f := &canonicalCacheNative{tenant: "AQEBAQEBAQEBAQEBAQEBAQ", user: "AgICAgICAgICAgICAgICAg"}
	f.profile = native.IssueAdmissionConfig{GlobalAuthorityID: "canonical-cache-deployment", PolicyNamespace: "users", Audience: "service-a", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	var all []migrations.Migration
	for _, source := range []migrations.Source{
		kernel.DirectoryAuthorityMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 12, GlobalAuthorityID: f.profile.GlobalAuthorityID, TenantIDs: []identity.TenantID{f.tenant}},
		native.RevokeOneMigrationSource{Base: native.RevocationMigrationSource{Base: native.MigrationSource{Schema: "session_store", Version: 20}, Version: 21}, Version: 22},
		native.CanonicalSessionCacheMigrationSource{Schema: "session_store", Version: 25, ValidationVersion: 26},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, steps...)
	}
	policySQL, err := authority.AuthoritySchemaMigration(24)
	if err != nil {
		t.Fatal(err)
	}
	policyStep, err := migrations.NewMigration(24, policySQL.Name, migrations.TransactionModeDefault, policySQL.Up, policySQL.Down)
	if err != nil {
		t.Fatal(err)
	}
	all = append(all, policyStep)
	slices.SortFunc(all, func(a, b migrations.Migration) int { return cmp.Compare(a.Version(), b.Version()) })
	runner, err := migrations.NewRunner(history(all), backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("official canonical session migration history", err)
	}
	f.pool, err = database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 4, Configure: func(c *database.PoolConfig) error { c.ConnConfig.Database = parsed.Database; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := f.pool.Close(cleanup); err != nil {
			t.Error("owned primary cleanup", err)
		}
	})
	install, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer install.Rollback(ctx)
	if _, err := install.Exec(ctx, `SET LOCAL search_path=public,pg_catalog`); err != nil {
		t.Fatal(err)
	}
	if _, err := install.Exec(ctx, auditpg.FreshInstallPreflightSQL()); err != nil {
		t.Fatal("audit role ownership", err)
	}
	for _, files := range []fs.FS{auditpg.Migrations(), outboxpg.Migrations()} {
		entries, err := fs.ReadDir(files, ".")
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			data, err := fs.ReadFile(files, entry.Name())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := install.Exec(ctx, strings.Split(string(data), "-- +migrations Down")[0]); err != nil {
				t.Fatal("official effect migration", err)
			}
		}
	}
	if err := install.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	outboxBackend, err := backend.ForNamespace("identity_outbox")
	if err != nil {
		t.Fatal(err)
	}
	runner, err = migrations.NewRunner(identityoutbox.CanonicalLifecycleMigrationSource{}, outboxBackend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("official canonical outbox history", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, string(f.tenant), string(f.user)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,'password',1,'identity/password',1,true)`, string(f.tenant), string(f.user)); err != nil {
		t.Fatal(err)
	}
	scope := authority.AuthorityScope{TenantID: authorization.TenantID(f.tenant), PolicyNamespace: f.profile.PolicyNamespace, SubjectID: authorization.SubjectID(f.user)}
	if _, err := authority.InitializeAuthority(ctx, f.pool.Raw(), scope, time.Second); err != nil {
		t.Fatal(err)
	}
	f.policyKey, err = scope.Key()
	if err != nil {
		t.Fatal(err)
	}
	f.lookup, err = session.NewDigestKey(1, bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.primary, err = native.NewSessionService(f.pool, native.SessionServiceConfig{Repository: native.Config{Schema: "session_store", MaximumDuration: time.Second}, Profile: native.IdentifierAdmissionConfig(f.profile), Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "service-a", Clock: goclock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{f.lookup}}})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{"canonical-cache": bytes.Repeat([]byte{13}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	f.codec, err = session.NewEncryptedCacheCodec(f.primary, crypto, session.EncryptedCacheConfig{Issuer: "issuer", Environment: "canonical-integration", DeploymentEpoch: 1, KeyReference: "canonical-cache", MaximumAge: 20 * time.Second, MaximumBytes: 32768})
	if err != nil {
		t.Fatal(err)
	}
	execution := native.IssueExecutorConfig{Repository: native.Config{Schema: "session_store", MaximumDuration: time.Second}, Profile: f.profile, Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}, Authorization: canonicalCachePolicy{}, Clock: goclock.System{}, PolicyID: "cache-policy", PolicyVersion: 1, AuditRetentionVersion: 1}
	f.executor, err = native.NewRevokeOneExecutor(f.pool, native.RevokeOneExecutorConfig{Execution: execution, Sessions: f.primary, CanonicalCacheCheckpoint: true})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *canonicalCacheNative) seed(t *testing.T, ctx context.Context) (session.GetRequest, session.GetResult) {
	t.Helper()
	sessionID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	familyID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	lookup, err := credential.Digest(f.lookup, string(f.tenant))
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	k, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: f.profile.GlobalAuthorityID, TenantID: f.tenant}, f.user)
	if err != nil {
		t.Fatal(err)
	}
	s, err := native.SessionAuthorityKeys(f.tenant, f.user, string(familyID), string(sessionID))
	if err != nil {
		t.Fatal(err)
	}
	binding := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	vector, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: binding(k.Global), Tenant: binding(k.Tenant), User: binding(k.User), Identifier: binding(k.Identifier), Credential: binding(k.Credential), SessionFamily: binding(s.Family), Session: binding(s.Session), Authorization: binding(f.policyKey)})
	if err != nil {
		t.Fatal(err)
	}
	metadata := session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: authentication.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: string(f.tenant), Subject: string(f.user), Method: "password", Assurance: authentication.AssuranceSingleFactor, Purpose: "session-issue", Audience: "service-a", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password", CredentialVersion: 1}
	spec := session.SessionSpec{SessionID: string(sessionID), FamilyID: string(familyID), TenantID: f.tenant, UserID: f.user, Audience: "service-a", Version: 1, FamilyVersion: 1, Remember: remember, Authority: vector, Lookup: lookup, Authentication: metadata, IssuedAt: now, LastActivityAt: now}
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	lifetime, err := record.Lifetime(now)
	if err != nil {
		t.Fatal(err)
	}
	rp, _ := remember.Bindings()
	ap, _ := vector.Bindings()
	payload, err := json.Marshal(struct {
		Schema                   uint32
		SessionID, FamilyID      string
		TenantID                 identity.TenantID
		UserID                   identity.UserID
		Audience                 string
		Version, FamilyVersion   uint64
		Remember                 session.RememberPolicySpec
		Authority                session.AuthoritySnapshotSpec
		Lookup                   session.TokenDigest
		Authentication           session.AuthenticationMetadata
		IssuedAt, LastActivityAt time.Time
	}{1, spec.SessionID, spec.FamilyID, spec.TenantID, spec.UserID, spec.Audience, 1, 1, rp, ap, lookup, metadata, now, now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,1,'active',$4)`, string(f.tenant), spec.FamilyID, string(f.user), now.Format("2006-01-02T15:04:05.000000000Z")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,1,1,'active',1,$5,$6,$7::jsonb)`, string(f.tenant), spec.SessionID, string(f.user), spec.FamilyID, lookup.Sum[:], lifetime.ExpiresAt.Format("2006-01-02T15:04:05.000000000Z"), payload); err != nil {
		t.Fatal(err)
	}
	request := session.GetRequest{TenantID: f.tenant, Credential: credential}
	result, err := f.primary.Get(ctx, request)
	if err != nil || !result.Authenticated {
		t.Fatal("genuine native caller admission", err)
	}
	return request, result
}

func (f *canonicalCacheNative) revoke(t *testing.T, ctx context.Context, original session.GetResult) identity.LifecycleEnvelopeV1 {
	t.Helper()
	spec, err := original.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	correlation, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	eventID, err := identity.NewLifecycleEventID()
	if err != nil {
		t.Fatal(err)
	}
	op := session.CanonicalRevokeOneOperation()
	binding := identity.CommandBinding{CommandID: commandID, TenantID: f.tenant, UserID: f.user, ActorID: identity.ActorID(f.user), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, PolicyID: "cache-policy", PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, CorrelationID: string(correlation), RecordID: spec.SessionID}
	command, err := session.NewCanonicalRevokeOneCommand(binding, original.Session, eventID)
	if err != nil {
		t.Fatal(err)
	}
	request, err := f.primary.PrepareCanonicalRevokeOne(original, command)
	if err != nil {
		t.Fatal(err)
	}
	result, err := f.executor.ExecuteRevokeOne(ctx, request)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original native canonical revocation", err)
	}
	id, err := base64.RawURLEncoding.DecodeString(string(commandID))
	if err != nil {
		t.Fatal(err)
	}
	var payload []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT m.payload FROM public.outbox_messages m JOIN public.identity_outbox_bindings b ON b.effect_id=m.id WHERE b.command_id=$1`, id).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	event, err := identity.ParseLifecycleEnvelopeV1(payload)
	if err != nil || event.Record().EventID != eventID {
		t.Fatal("actual original canonical event", err)
	}
	return event
}

func TestNativeTLSCanonicalSessionConsumer(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 45*time.Second)
	defer stop()
	f := newCanonicalCacheNative(t, ctx)
	ca, err := os.ReadFile(os.Getenv("VALKEY_TLS_CA_FILE"))
	if err != nil {
		t.Fatal("explicit owned TLS CA", err)
	}
	password, err := os.ReadFile(os.Getenv("VALKEY_TLS_PASSWORD_FILE"))
	if err != nil {
		t.Fatal("explicit owned TLS credential", err)
	}
	defer clear(password)
	secret, err := cache.NewSecret(bytes.TrimSuffix(password, []byte("\n")))
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := cache.NewSecret(bytes.Repeat([]byte{81}, 32))
	if err != nil {
		t.Fatal(err)
	}
	configuration := cache.Config{Profile: "positive-cache", Topology: "standalone", Endpoint: os.Getenv("VALKEY_TLS_ENDPOINT"), Username: "default", Password: secret, Namespace: "canonical-consumer", NamespaceKey: namespace, TrustPEM: ca, DeploymentEpoch: 1, LookupKeys: []session.DigestKey{f.lookup}, MaximumDuration: 2 * time.Second, CacheTimeout: 300 * time.Millisecond, MaximumConcurrent: 4, MaximumScopes: 128, MaximumPayloadBytes: 32768}
	selected, err := cache.New(ctx, configuration, f.codec, goclock.System{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(selected.Close)
	consumer, err := native.NewCanonicalSessionCacheInvalidator(f.pool, native.Config{Schema: "session_store", MaximumDuration: 2 * time.Second}, selected)
	if err != nil {
		t.Fatal(err)
	}
	request, original := f.seed(t, ctx)
	positive, err := selected.Get(ctx, request)
	if err != nil || !positive.Authenticated {
		t.Fatal("actual positive admission", err)
	}
	stale, err := selected.Checkpoint(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	event := f.revoke(t, ctx, original)
	if result, err := f.primary.Get(ctx, request); err != nil || result.Authenticated {
		t.Fatal("primary failed to deny revoked session", err)
	}
	assertCached := func(t *testing.T) {
		t.Helper()
		result, err := selected.Get(ctx, request)
		if err != nil || !result.Authenticated || !result.ValidUntil().Equal(positive.ValidUntil()) {
			t.Fatal("original bounded positive must remain before valid invalidation", err)
		}
	}
	assertCached(t)
	for name, change := range map[string]func(*identity.LifecycleEnvelopeSpecV1){
		"changed event": func(s *identity.LifecycleEnvelopeSpecV1) { s.EventID, _ = identity.NewLifecycleEventID() },
		"changed wire":  func(s *identity.LifecycleEnvelopeSpecV1) { s.OccurredAtMicroseconds++ },
		"foreign tenant": func(s *identity.LifecycleEnvelopeSpecV1) {
			id, _ := identity.NewSubjectID()
			s.TenantID = identity.TenantID(id)
		},
		"version gap": func(s *identity.LifecycleEnvelopeSpecV1) { s.SessionRevoked.BeforeVersion++; s.AggregateVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			s := event.Record()
			change(&s)
			altered, err := identity.NewLifecycleEnvelopeV1(s)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := consumer.Invalidate(ctx, altered); err == nil || got != (native.CanonicalSessionCacheProgress{}) {
				t.Fatal("conflicting event confirmed", got, err)
			}
			assertCached(t)
		})
	}

	// This actual primary commit fault occurs after the real cache effect. An
	// uncertain confirmation must retain pending and safely repeat that effect.
	if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION session_store.canonical_cache_commit_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.cache_confirmed_at IS NOT NULL THEN RAISE EXCEPTION 'fixture confirmation commit failure'; END IF; RETURN NEW; END $$;
CREATE CONSTRAINT TRIGGER canonical_cache_commit_fault AFTER UPDATE ON session_store.session_revocations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION session_store.canonical_cache_commit_fault()`); err != nil {
		t.Fatal(err)
	}
	if got, err := consumer.Invalidate(ctx, event); !errors.Is(err, native.ErrCanonicalSessionCacheOutcomeUnknown) || got != (native.CanonicalSessionCacheProgress{}) {
		t.Fatal("unknown confirmation returned progress", got, err)
	}
	if got, err := consumer.Status(ctx, event); err != nil || got != (native.CanonicalSessionCacheProgress{MutationVersion: 2}) {
		t.Fatal("unknown confirmation did not remain pending", got, err)
	}
	if result, err := selected.Get(ctx, request); err != nil || result.Authenticated {
		t.Fatal("actual cache effect failed to discard revoked positive", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER canonical_cache_commit_fault ON session_store.session_revocations; DROP FUNCTION session_store.canonical_cache_commit_fault()`); err != nil {
		t.Fatal(err)
	}
	want := native.CanonicalSessionCacheProgress{CheckpointVersion: 1, MutationVersion: 2}
	if got, err := consumer.Invalidate(ctx, event); err != nil || got != want {
		t.Fatal("same-event retry did not confirm", got, err)
	}
	if filled, err := selected.Fill(ctx, stale, positive); err != nil || filled {
		t.Fatal("stale pre-revocation fill won", err)
	}

	// A duplicate confirmation must not bump the tenant fill barrier again.
	otherRequest, otherAdmission := f.seed(t, ctx)
	otherCheckpoint, err := selected.Checkpoint(ctx, otherRequest)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := cache.New(ctx, configuration, f.codec, goclock.System{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rebuilt.Close)
	restarted, err := native.NewCanonicalSessionCacheInvalidator(f.pool, native.Config{Schema: "session_store", MaximumDuration: 2 * time.Second}, rebuilt)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restarted.Invalidate(ctx, event); err != nil || got != want {
		t.Fatal("reconstructed exact consumer lost confirmation", got, err)
	}
	if filled, err := selected.Fill(ctx, otherCheckpoint, otherAdmission); err != nil || !filled {
		t.Fatal("confirmed duplicate invalidated unrelated in-flight fill", err)
	}
	if result, err := selected.Get(ctx, otherRequest); err != nil || !result.Authenticated || !result.ValidUntil().Equal(otherAdmission.ValidUntil()) {
		t.Fatal("cached admission changed the original authoritative deadline", err)
	}

	control, err := newFixtureControl()
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	if err := control.Do(ctx, control.B().Flushdb().Build()).Error(); err != nil {
		t.Fatal("owned cache eviction", err)
	}
	if got, err := restarted.Status(ctx, event); err != nil || got != want {
		t.Fatal("cache loss replaced durable checkpoint", got, err)
	}
	if got, err := restarted.Invalidate(ctx, event); err != nil || got != want {
		t.Fatal("cache loss changed historical confirmation", got, err)
	}
	if result, err := rebuilt.Get(ctx, request); err != nil || result.Authenticated {
		t.Fatal("cache loss restored revoked authority", err)
	}
	t.Run("canonical family consumer", func(t *testing.T) {
		testNativeTLSCanonicalFamilyConsumer(t, ctx, f, configuration)
	})
}
