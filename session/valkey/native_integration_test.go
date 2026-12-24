//go:build integration

package sessionvalkey_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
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
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	valkey "github.com/valkey-io/valkey-go"
)

// ownedDatabase creates one uniquely named database on the disposable server
// for a single fixture, so fixtures never share seeded primary rows. Cleanup
// forces remaining connections closed before dropping it.
func ownedDatabase(t *testing.T, ctx context.Context, dsn string) string {
	t.Helper()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("disposable PostgreSQL unavailable")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		_ = admin.Close(cleanup)
	})
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "session_valkey_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("owned database creation failed")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted+" WITH (FORCE)"); err != nil {
			t.Error("owned database cleanup failed")
		}
	})
	return name
}

// newFixtureControl opens a direct client to the disposable TLS Valkey
// primary, verifying its certificate for localhost.
func newFixtureControl() (valkey.Client, error) {
	ca, err := os.ReadFile(os.Getenv("VALKEY_TLS_CA_FILE"))
	if err != nil {
		return nil, err
	}
	password, err := os.ReadFile(os.Getenv("VALKEY_TLS_PASSWORD_FILE"))
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid fixture CA")
	}
	return valkey.NewClient(valkey.ClientOption{InitAddress: []string{os.Getenv("VALKEY_TLS_ADDRESS")}, Username: "default", Password: string(password), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "localhost", RootCAs: roots}, ForceSingleClient: true, DisableCache: true, DisableRetry: true})
}

// restartFixtureServer restarts the disposable Valkey server process in place
// with DEBUG RESTART. A changed run_id proves an actual restart rather than a
// reconnect. Every saved key that cannot expire during the restart must come
// back, so a later miss comes from the new run_id rather than from an empty
// server. Keys close to their TTL may lawfully expire meanwhile and are not
// counted either way.
func restartFixtureServer(t *testing.T, ctx context.Context, control valkey.Client) {
	t.Helper()
	before, err := control.Do(ctx, control.B().Info().Section("server").Build()).ToString()
	if err != nil || runID(before) == "" {
		t.Fatal("fixture run_id unavailable before restart", err)
	}
	saved, err := control.Do(ctx, control.B().Keys().Pattern("*").Build()).AsStrSlice()
	if err != nil || len(saved) == 0 {
		t.Fatal("fixture has no saved keys to restore", len(saved), err)
	}
	expiries := make(map[string]time.Time, len(saved))
	for _, key := range saved {
		ttl, err := control.Do(ctx, control.B().Pttl().Key(key).Build()).AsInt64()
		if err != nil {
			t.Fatal("fixture key TTL unavailable", err)
		}
		switch {
		case ttl == -1:
			expiries[key] = time.Time{}
		case ttl > 0:
			expiries[key] = time.Now().Add(time.Duration(ttl) * time.Millisecond)
		}
	}
	// The server drops this connection when it restarts; only an error reply
	// means it refused to restart.
	if refused, ok := valkey.IsValkeyErr(control.Do(ctx, control.B().Arbitrary("DEBUG").Args("RESTART").Build()).Error()); ok {
		t.Fatal("fixture refused DEBUG RESTART", refused)
	}
	for {
		probe, err := newFixtureControl()
		if err == nil {
			after, infoErr := probe.Do(ctx, probe.B().Info().Section("server").Build()).ToString()
			if infoErr == nil && runID(after) != "" && runID(after) != runID(before) {
				func() {
					// Deferred so a failed check still closes the probe.
					defer probe.Close()
					requireRestoredKeys(t, ctx, probe, expiries)
				}()
				return
			}
			probe.Close()
		}
		select {
		case <-ctx.Done():
			t.Fatal("fixture restart deadline")
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// requireRestoredKeys checks every key that was persistent, or that still had
// at least a second to live when the restarted server answered, and requires
// at least one such key so the check cannot pass vacuously.
func requireRestoredKeys(t *testing.T, ctx context.Context, probe valkey.Client, expiries map[string]time.Time) {
	t.Helper()
	horizon := time.Now().Add(time.Second)
	checked := 0
	for key, expiry := range expiries {
		if !expiry.IsZero() && expiry.Before(horizon) {
			continue
		}
		checked++
		exists, err := probe.Do(ctx, probe.B().Exists().Key(key).Build()).AsInt64()
		if err != nil || exists != 1 {
			t.Fatal("restart did not restore a saved key", exists, err)
		}
	}
	if checked == 0 {
		t.Fatal("no saved key outlives the restart, so restoration is unproven")
	}
}

// awaitPauseEnd keeps a test that issued CLIENT PAUSE from finishing while the
// pause still blocks the shared fixture. Valkey defers even CLIENT UNPAUSE
// until a pause ends, so cleanup waits for one authenticated PING instead.
func awaitPauseEnd(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		probe, err := newFixtureControl()
		if err != nil {
			t.Error("fixture pause cleanup connection failed")
			return
		}
		defer probe.Close()
		if err := probe.Do(ctx, probe.B().Ping().Build()).Error(); err != nil {
			t.Error("fixture pause did not end", err)
		}
	})
}

func runID(info string) string {
	for line := range strings.SplitSeq(info, "\n") {
		if value, found := strings.CutPrefix(strings.TrimSpace(line), "run_id:"); found {
			return value
		}
	}
	return ""
}

type trustedClock struct{ nanos atomic.Int64 }

func (c *trustedClock) Now() time.Time    { return time.Unix(0, c.nanos.Load()).UTC() }
func (c *trustedClock) set(now time.Time) { c.nanos.Store(now.UnixNano()) }

type history []migrations.Migration

func (h history) Load(context.Context) ([]migrations.Migration, error) {
	return append(history(nil), h...), nil
}

// This fixture installs official immutable migrations with the owned Runner,
// seeds primary projections, then gets private custody only through the real
// native primary reader. It is not a SessionReader double or issuance proof.
func primaryFixture(t *testing.T, ctx context.Context) (*database.Pool, *session.SessionService, *session.EncryptedCacheCodec, session.GetRequest, *trustedClock, session.DigestKey, session.Credential) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	parsed, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || parsed.Host != "127.0.0.1" {
		t.Fatal("explicit disposable loopback TEST_DATABASE_URL required")
	}
	parsed.Database = ownedDatabase(t, ctx, dsn)
	db := stdlib.OpenDB(*parsed)
	t.Cleanup(func() { _ = db.Close() })
	source := kernel.DirectoryAuthorityMigrationSource{Base: kernel.IdentifierNormalizationMigrationSource{Base: kernel.IdentifierMutationMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 12}, Version: 13}, Version: 14, GlobalAuthorityID: "cache-deployment", TenantIDs: []identity.TenantID{"tenant-a"}}
	all, err := source.Load(ctx)
	if err != nil {
		t.Fatal("kernel migration source", err)
	}
	child, err := (native.MigrationSource{Schema: "session_store", Version: 15}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	all = append(all, child...)
	policy, err := authority.AuthoritySchemaMigration(16)
	if err != nil {
		t.Fatal(err)
	}
	pm, err := migrations.NewMigration(16, policy.Name, migrations.TransactionModeDefault, policy.Up, policy.Down)
	if err != nil {
		t.Fatal(err)
	}
	all = append(all, pm)
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(history(all), backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = runner.Up(ctx); err != nil {
		t.Fatal("official migration runner", err)
	}
	pool, err := database.New(ctx, database.Config{DSN: dsn, MaxConns: 4, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = parsed.Database
		return nil
	}})
	if err != nil {
		t.Fatal("isolated primary unavailable")
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if e := pool.Close(cleanup); e != nil {
			t.Error("primary cleanup failed")
		}
	})
	if _, err = pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','user-a','active',1); INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES('tenant-a','user-a','password',1,'identity/password',1,true)`); err != nil {
		t.Fatal(err)
	}
	policyScope := authority.AuthorityScope{TenantID: "tenant-a", PolicyNamespace: "users", SubjectID: "user-a"}
	if _, err = authority.InitializeAuthority(ctx, pool.Raw(), policyScope, time.Second); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	clock := &trustedClock{}
	clock.set(now)
	key, err := session.NewDigestKey(1, bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	lookup, err := credential.Digest(key, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.PersistentSession, AbsoluteTTL: 24 * time.Hour, IdleTTL: time.Hour, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	kk, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: "cache-deployment", TenantID: "tenant-a"}, "user-a")
	if err != nil {
		t.Fatal(err)
	}
	sk, err := native.SessionAuthorityKeys("tenant-a", "user-a", "family-a", "session-a")
	if err != nil {
		t.Fatal(err)
	}
	pk, err := policyScope.Key()
	if err != nil {
		t.Fatal(err)
	}
	b := func(k string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: k, Version: 1} }
	auth, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: b(kk.Global), Tenant: b(kk.Tenant), User: b(kk.User), Identifier: b(kk.Identifier), Credential: b(kk.Credential), SessionFamily: b(sk.Family), Session: b(sk.Session), Authorization: b(pk)})
	if err != nil {
		t.Fatal(err)
	}
	metadata := session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: authentication.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: "tenant-a", Subject: "user-a", Method: "password", Assurance: authentication.AssuranceSingleFactor, Purpose: "session-issue", Audience: "service-a", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password", CredentialVersion: 1}
	spec := session.SessionSpec{SessionID: "session-a", FamilyID: "family-a", TenantID: "tenant-a", UserID: "user-a", Audience: "service-a", Version: 1, FamilyVersion: 1, Remember: remember, Authority: auth, Lookup: lookup, Authentication: metadata, IssuedAt: now, LastActivityAt: now}
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	lifetime, err := record.Lifetime(now)
	if err != nil {
		t.Fatal(err)
	}
	rp, _ := remember.Bindings()
	ap, _ := auth.Bindings()
	// Schema-1 native record fixture: no private admission, ciphertext or bearer.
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
	if _, err = pool.Raw().Exec(ctx, `INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES('tenant-a','family-a','user-a',1,'active',$1)`, now.Format("2006-01-02T15:04:05.000000000Z")); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES('tenant-a','session-a','user-a','family-a',1,1,'active',$1,$2,$3,$4)`, int64(lookup.KeyVersion), lookup.Sum[:], lifetime.ExpiresAt.Format("2006-01-02T15:04:05.000000000Z"), payload); err != nil {
		t.Fatal(err)
	}
	service, err := native.NewSessionService(pool, native.SessionServiceConfig{Repository: native.Config{Schema: "session_store", MaximumDuration: time.Second}, Profile: native.IdentifierAdmissionConfig{GlobalAuthorityID: "cache-deployment", PolicyNamespace: "users", Audience: "service-a", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}, Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "service-a", Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{"cache-v1": bytes.Repeat([]byte{13}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	codec, err := session.NewEncryptedCacheCodec(service, crypto, session.EncryptedCacheConfig{Issuer: "issuer", Environment: "integration", DeploymentEpoch: 1, KeyReference: "cache-v1", MaximumAge: 20 * time.Second, MaximumBytes: 32768})
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	return pool, service, codec, session.GetRequest{TenantID: "tenant-a", Credential: credential}, clock, key, cookie
}

func TestNativeTLSValkey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	pool, primary, codec, request, clock, key, cookie := primaryFixture(t, ctx)
	ca, err := os.ReadFile(os.Getenv("VALKEY_TLS_CA_FILE"))
	if err != nil {
		t.Fatal("explicit TLS CA required")
	}
	password, err := os.ReadFile(os.Getenv("VALKEY_TLS_PASSWORD_FILE"))
	if err != nil {
		t.Fatal("explicit TLS password required")
	}
	secret, err := cache.NewSecret(password)
	if err != nil {
		t.Fatal(err)
	}
	namespaceKey, err := cache.NewSecret(bytes.Repeat([]byte{99}, 32))
	if err != nil {
		t.Fatal(err)
	}
	config := cache.Config{Profile: "positive-cache", Topology: "standalone", Endpoint: os.Getenv("VALKEY_TLS_ENDPOINT"), Username: "default", Password: secret, Namespace: "native-integration", NamespaceKey: namespaceKey, TrustPEM: ca, DeploymentEpoch: 1, LookupKeys: []session.DigestKey{key}, MaximumDuration: 2 * time.Second, CacheTimeout: 300 * time.Millisecond, MaximumConcurrent: 4, MaximumScopes: 2, MaximumPayloadBytes: 32768}
	if got, e := cache.New(ctx, config, nil, clock); got != nil || e == nil {
		t.Fatal("nil codec accepted")
	}
	if got, e := cache.New(ctx, config, codec, nil); got != nil || e == nil {
		t.Fatal("nil clock accepted")
	}
	var absentClock *trustedClock
	if got, e := cache.New(ctx, config, codec, absentClock); got != nil || e == nil {
		t.Fatal("typed nil clock accepted")
	}
	if got, e := cache.New(nil, config, codec, clock); got != nil || e == nil {
		t.Fatal("nil constructor context accepted")
	}
	for _, change := range []func(*cache.Config){
		func(c *cache.Config) { c.Profile = "authoritative" }, func(c *cache.Config) { c.Topology = "cluster" }, func(c *cache.Config) { c.Endpoint = "redis://localhost:6379" }, func(c *cache.Config) { c.Endpoint = "rediss://user:password@localhost:6379" }, func(c *cache.Config) { c.TrustPEM = []byte("not a certificate") }, func(c *cache.Config) { c.LookupKeys = []session.DigestKey{{}} }, func(c *cache.Config) { c.LookupKeys = []session.DigestKey{key, key} }, func(c *cache.Config) { c.MaximumPayloadBytes = 32769 }, func(c *cache.Config) { c.MaximumScopes = 4097 }, func(c *cache.Config) { c.CacheTimeout = c.MaximumDuration },
	} {
		bad := config
		change(&bad)
		if got, e := cache.New(ctx, bad, codec, clock); got != nil || e == nil {
			t.Fatal("malformed profile accepted")
		}
	}
	wrongHost := config
	wrongHost.Endpoint = strings.Replace(config.Endpoint, "localhost", "127.0.0.1", 1)
	if got, e := cache.New(ctx, wrongHost, codec, clock); e == nil || got != nil {
		t.Fatal("TLS hostname verification bypassed")
	}
	wrongPassword := config
	wrongPassword.Password, _ = cache.NewSecret(bytes.Repeat([]byte{7}, 32))
	if got, e := cache.New(ctx, wrongPassword, codec, clock); got != nil || e == nil {
		t.Fatal("wrong TLS server credential accepted")
	}
	c, err := cache.New(ctx, config, codec, clock)
	if err != nil {
		t.Fatal("real TLS construction", err)
	}
	defer c.Close()
	positive, err := c.Get(ctx, request)
	if err != nil || !positive.Authenticated || positive.ValidateAt(clock.Now()) != nil {
		t.Fatal("native admission/fill", err)
	}
	original := positive.ValidUntil()
	if original.Sub(clock.Now()) > 20*time.Second {
		t.Fatal("freshness exceeded original twenty seconds")
	}
	setActive := func(active bool) {
		t.Helper()
		state := "revoked"
		if active {
			state = "active"
		}
		if _, e := pool.Raw().Exec(ctx, `UPDATE session_store.families SET state=$1`, state); e != nil {
			t.Fatal(e)
		}
	}
	denied := func(c *cache.Cache, request session.GetRequest) {
		t.Helper()
		got, e := c.Get(ctx, request)
		if e == nil && got.Authenticated {
			t.Fatal("cache granted withdrawn/foreign authority")
		}
	}
	checkpoint, err := c.Checkpoint(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	setActive(false)
	if got, e := primary.Get(ctx, request); e != nil || got.Authenticated {
		t.Fatal("fixture did not withdraw actual primary", e)
	}
	clock.set(clock.Now().Add(2 * time.Second))
	hit, err := c.Get(ctx, request)
	if err != nil || !hit.Authenticated || !hit.ValidUntil().Equal(original) {
		t.Fatal("cache hit renewed/lost original admission", err)
	}
	restarted, err := cache.New(ctx, config, codec, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	hit, err = restarted.Get(ctx, request)
	if err != nil || !hit.Authenticated || !hit.ValidUntil().Equal(original) {
		t.Fatal("adapter restart renewed evidence", err)
	}
	foreign := request
	foreign.TenantID = "tenant-b"
	denied(c, foreign)
	otherToken, _ := session.NewToken(32)
	foreign = request
	foreign.Credential, _ = session.NewCredential(session.CredentialBearer, otherToken)
	denied(c, foreign)
	foreign = request
	foreign.Credential = cookie
	denied(c, foreign)
	for _, change := range []func(*cache.Config){func(c *cache.Config) { c.Namespace = "other" }, func(c *cache.Config) { c.DeploymentEpoch++ }, func(c *cache.Config) { c.NamespaceKey, _ = cache.NewSecret(bytes.Repeat([]byte{101}, 32)) }} {
		isolated := config
		change(&isolated)
		foreignCache, e := cache.New(ctx, isolated, codec, clock)
		if e != nil {
			t.Fatal(e)
		}
		denied(foreignCache, request)
		if filled, e := foreignCache.Fill(ctx, checkpoint, positive); e == nil || filled {
			t.Fatal("foreign cache accepted checkpoint custody")
		}
		foreignCache.Close()
	}
	// The organization deletion cache consumer invalidates exactly the
	// revoked sessions it is given, then acknowledges applied.
	deletionKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{67})
	if err != nil {
		t.Fatal(err)
	}
	deletion, err := cache.NewOrganizationDeletionCacheConsumer(c, deletionKey)
	if err != nil {
		t.Fatal(err)
	}
	deletionCascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	sessionAck, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: deletionCascade, Generation: 1, ConsumerID: "identity/session", ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", EventSchemaMajor: 1, CheckpointVersion: 2, MutationVersion: 2, Status: identity.LifecycleAcknowledgementApplied}, deletionKey)
	if err != nil {
		t.Fatal(err)
	}
	pages := [][]string{{"session-a"}, nil}
	ack, err := deletion.Apply(ctx, cache.OrganizationDeletionCacheScope{TenantID: "tenant-a", ContractVersion: 1, SessionAcknowledgement: sessionAck},
		func(context.Context, string) ([]string, error) { page := pages[0]; pages = pages[1:]; return page, nil })
	if err != nil || !ack.Valid() || ack.Record().ConsumerID != cache.OrganizationDeletionCacheConsumerID {
		t.Fatal("the organization deletion cache consumer did not invalidate and acknowledge", err)
	}
	if filled, e := c.Fill(ctx, checkpoint, positive); e != nil || filled {
		t.Fatal("stale first-fill won exact invalidation", e)
	}
	denied(c, request)
	setActive(true)
	positive, err = c.Get(ctx, request)
	if err != nil || !positive.Authenticated {
		t.Fatal("primary miss fallback", err)
	}
	checkpoint, err = c.Checkpoint(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	setActive(false)
	var wg sync.WaitGroup
	var fillErr, invalidateErr error
	wg.Add(2)
	go func() { defer wg.Done(); _, fillErr = c.Fill(ctx, checkpoint, positive) }()
	go func() { defer wg.Done(); invalidateErr = c.InvalidateFamily(ctx, "tenant-a", "family-a") }()
	wg.Wait()
	if fillErr != nil || invalidateErr != nil {
		t.Fatal("bounded concurrent fill/invalidation", fillErr, invalidateErr)
	}
	denied(c, request)
	// Capacity reset is conservative; it must not resurrect earlier generations.
	if err = c.Invalidate(ctx, "tenant-a", "other-session"); err != nil {
		t.Fatal(err)
	}
	if err = c.InvalidateFamily(ctx, "tenant-a", "other-family"); err != nil {
		t.Fatal(err)
	}
	if filled, e := c.Fill(ctx, checkpoint, positive); e != nil || filled {
		t.Fatal("capacity reset resurrected checkpoint", e)
	}
	setActive(true)
	positive, err = c.Get(ctx, request)
	if err != nil || !positive.Authenticated {
		t.Fatal(err)
	}
	// A real server flush loses markers; an old checkpoint cannot recreate them.
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	control, err := valkey.NewClient(valkey.ClientOption{InitAddress: []string{os.Getenv("VALKEY_TLS_ADDRESS")}, Username: "default", Password: string(password), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "localhost", RootCAs: roots}, ForceSingleClient: true, DisableCache: true, DisableRetry: true})
	if err != nil {
		t.Fatal("fixture control unavailable")
	}
	defer control.Close()
	storedKeys, e := control.Do(ctx, control.B().Keys().Pattern("session-positive-v1:*").Build()).AsStrSlice()
	if e != nil || len(storedKeys) > 32 {
		t.Fatal("fixture cache namespace inspection failed")
	}
	seenEnvelope := false
	for _, key := range storedKeys {
		if strings.Contains(key, "tenant-a") || strings.Contains(key, "session-a") || strings.Contains(key, "family-a") {
			t.Fatal("plaintext scope entered keyspace")
		}
		fields, e := control.Do(ctx, control.B().Hgetall().Key(key).Build()).AsStrMap()
		if e != nil {
			t.Fatal("fixture entry inspection failed")
		}
		if blob, ok := fields["blob"]; ok {
			seenEnvelope = true
			if len(blob) == 0 || len(blob) > 32768 {
				t.Fatal("payload bound changed")
			}
			if _, e = envelope.ParseEnvelope([]byte(blob)); e != nil {
				t.Fatal("entry was not an owned encrypted envelope")
			}
			ttl, e := control.Do(ctx, control.B().Pttl().Key(key).Build()).ToInt64()
			if e != nil || ttl <= 0 || ttl > positive.ValidUntil().Sub(clock.Now()).Milliseconds() {
				t.Fatal("physical TTL exceeded original remaining evidence")
			}
		}
	}
	if !seenEnvelope {
		t.Fatal("no genuine encrypted fill persisted")
	}
	// Restore INFO even if this test stops early; every later test shares the
	// fixture and its cache script needs INFO.
	t.Cleanup(func() {
		restore, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		probe, err := newFixtureControl()
		if err != nil {
			t.Error("fixture ACL cleanup connection failed")
			return
		}
		defer probe.Close()
		if err := probe.Do(restore, probe.B().Arbitrary("ACL").Args("SETUSER", "default", "+info").Build()).Error(); err != nil {
			t.Error("fixture ACL cleanup failed", err)
		}
	})
	if err = control.Do(ctx, control.B().Arbitrary("ACL").Args("SETUSER", "default", "-info").Build()).Error(); err != nil {
		t.Fatal("fixture ACL change", err)
	}
	if _, e := c.Checkpoint(ctx, request); e == nil {
		t.Fatal("missing script INFO permission accepted")
	}
	if got, e := c.Get(ctx, request); e != nil || !got.Authenticated {
		t.Fatal("ACL denial did not use healthy primary", e)
	}
	if err = control.Do(ctx, control.B().Arbitrary("ACL").Args("SETUSER", "default", "+info").Build()).Error(); err != nil {
		t.Fatal("fixture ACL restoration", err)
	}
	checkpoint, err = c.Checkpoint(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if err = control.Do(ctx, control.B().Flushdb().Build()).Error(); err != nil {
		t.Fatal("real flush", err)
	}
	if filled, e := c.Fill(ctx, checkpoint, positive); e != nil || filled {
		t.Fatal("flush recreated old marker", e)
	}
	positive, err = c.Get(ctx, request)
	if err != nil || !positive.Authenticated {
		t.Fatal("flush did not use healthy primary", err)
	}
	// The harness restarts the exact isolated server after SAVE. Persisted
	// ciphertext/markers are deliberately restored; server run_id must invalidate
	// them atomically rather than trusting a restored process-generation marker.
	checkpoint, err = c.Checkpoint(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	setActive(false)
	if err = control.Do(ctx, control.B().Save().Build()).Error(); err != nil {
		t.Fatal("fixture SAVE", err)
	}
	restartFixtureServer(t, ctx, control)
	if filled, e := c.Fill(ctx, checkpoint, positive); e != nil || filled {
		t.Fatal("server restart restored old checkpoint", e)
	}
	denied(c, request)
	setActive(true)
	positive, err = c.Get(ctx, request)
	if err != nil || !positive.Authenticated {
		t.Fatal("restart miss did not use primary", err)
	}
	control.Close()
	control, err = valkey.NewClient(valkey.ClientOption{InitAddress: []string{os.Getenv("VALKEY_TLS_ADDRESS")}, Username: "default", Password: string(password), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "localhost", RootCAs: roots}, ForceSingleClient: true, DisableCache: true, DisableRetry: true})
	if err != nil {
		t.Fatal("restarted fixture control unavailable")
	}
	defer control.Close()
	// A real server pause exceeds the cache budget; the request still uses the
	// existing healthy primary and cannot turn timeout into a stale allow.
	awaitPauseEnd(t)
	if err = control.Do(ctx, control.B().Arbitrary("CLIENT").Args("PAUSE", "800", "ALL").Build()).Error(); err != nil {
		t.Fatal("fixture pause", err)
	}
	if got, e := c.Get(ctx, request); e != nil || !got.Authenticated {
		t.Fatal("cache timeout did not use healthy primary", e)
	}
	setActive(false)
	clock.set(positive.ValidUntil())
	denied(c, request)
	// The original <=20s ceiling denies even when every invalidation is lost.
	if clock.Now().Sub(original) > 30*time.Second {
		t.Fatal("fixture exceeded denial budget")
	}
	setActive(true)
	positive, err = c.Get(ctx, request)
	if err != nil || !positive.Authenticated {
		t.Fatal(err)
	}
	if err = pool.Close(ctx); err != nil {
		t.Fatal("primary outage setup failed")
	}
	hit, err = c.Get(ctx, request)
	if err != nil || !hit.Authenticated || !hit.ValidUntil().Equal(positive.ValidUntil()) {
		t.Fatal("primary outage lost still-valid encrypted hit", err)
	}
	clock.set(positive.ValidUntil())
	denied(c, request)
}
