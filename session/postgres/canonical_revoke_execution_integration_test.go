//go:build integration

package postgres

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	policy "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type canonicalRevokeSessionFixture struct {
	caller session.GetResult
	csrf   session.CSRFToken
	input  session.GetRequest
	token  session.Token
}

// These are existing-session fixtures, not a second issuer or authentication
// authority. Real native readers admit the complete seeded original records;
// real owners enforce every current authority and same-Work execution check.
func canonicalRevokeExecutionDatabase(t *testing.T) (context.Context, *database.Pool, *session.SessionService, IssueExecutorConfig, session.CSRFKey, func(*testing.T, bool) canonicalRevokeSessionFixture) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	t.Cleanup(cancel)
	dsn := os.Getenv("IDENTITY_SESSION_POSTGRES_TEST_DSN")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" || config.Database != "identity_test" {
		t.Fatal("explicit disposable loopback identity_test required")
	}
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("isolated PostgreSQL unavailable")
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := admin.Close(bounded); err != nil {
			t.Error("admin cleanup")
		}
	})
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "canonical_session_revoke_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal("fixture database creation", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := admin.Exec(bounded, "DROP DATABASE "+quoted); err != nil {
			t.Error("fixture database cleanup")
		}
	})
	config.Database = name
	db := stdlib.OpenDB(*config)
	t.Cleanup(func() { _ = db.Close() })
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	tenant := identity.TenantID("AQEBAQEBAQEBAQEBAQEBAQ")
	user := identity.UserID("AgICAgICAgICAgICAgICAg")
	profile := IssueAdmissionConfig{GlobalAuthorityID: "canonical-revoke-deployment", PolicyNamespace: "users", Audience: "service-a", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	var history []migrations.Migration
	for _, source := range []migrations.Source{
		kernel.DirectoryAuthorityMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 12, GlobalAuthorityID: profile.GlobalAuthorityID, TenantIDs: []identity.TenantID{tenant}},
		RevokeOneMigrationSource{Base: RevocationMigrationSource{Base: MigrationSource{Schema: "session_store", Version: 20}, Version: 21}, Version: 22},
		CSRFMigrationSource{Schema: "session_store", Version: 23},
	} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, steps...)
	}
	policySQL, err := policy.AuthoritySchemaMigration(24)
	if err != nil {
		t.Fatal(err)
	}
	policyStep, err := migrations.NewMigration(24, policySQL.Name, migrations.TransactionModeDefault, policySQL.Up, policySQL.Down)
	if err != nil {
		t.Fatal(err)
	}
	history = append(history, policyStep)
	slices.SortFunc(history, func(a, b migrations.Migration) int { return cmp.Compare(a.Version(), b.Version()) })
	runner, err := migrations.NewRunner(fixtureSource(history), backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("native session/authority migration", err)
	}
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 3, Configure: func(c *database.PoolConfig) error { c.ConnConfig.Database = name; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.ResolveIssuancePrivacy(ctx, pool); err != nil {
		t.Fatal("resolve issuance privacy", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := pool.Close(bounded); err != nil {
			t.Error("pool cleanup")
		}
	})
	install, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer install.Rollback(ctx)
	if _, err := install.Exec(ctx, `SET LOCAL search_path=public,pg_catalog`); err != nil {
		t.Fatal(err)
	}
	if _, err := install.Exec(ctx, idempotentAuditRolesSQL); err != nil {
		t.Fatal(err)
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
				t.Fatal("dependency migration", err)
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
		t.Fatal("canonical outbox migration", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, string(tenant), string(user)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,'password',1,'identity/password',1,true)`, string(tenant), string(user)); err != nil {
		t.Fatal(err)
	}
	scope := policy.AuthorityScope{TenantID: authorization.TenantID(tenant), PolicyNamespace: profile.PolicyNamespace, SubjectID: authorization.SubjectID(user)}
	policyRecord, err := policy.InitializeAuthority(ctx, pool.Raw(), scope, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	lookupKey, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, err := session.NewCSRFKey(1, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	owned := IssueExecutorConfig{Repository: Config{Schema: "session_store", MaximumDuration: time.Second}, Profile: profile, Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}, Authorization: revokeQueryPolicy{}, Clock: clock.System{}, PolicyID: "session-policy", PolicyVersion: 1, AuditRetentionVersion: 1}
	reader, err := NewSessionService(pool, SessionServiceConfig{Repository: owned.Repository, Profile: IdentifierAdmissionConfig(profile), Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: profile.Audience, Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookupKey}}})
	if err != nil {
		t.Fatal(err)
	}
	seed := func(t *testing.T, cookie bool) canonicalRevokeSessionFixture {
		t.Helper()
		record, _, _ := identifierSessionFixture(t)
		spec, _ := record.Bindings()
		sessionID, _ := identity.NewSubjectID()
		familyID, _ := identity.NewSubjectID()
		now := time.Now().UTC().Truncate(time.Microsecond)
		spec.TenantID, spec.UserID, spec.SessionID, spec.FamilyID, spec.Version, spec.FamilyVersion = tenant, user, string(sessionID), string(familyID), 7, 1
		spec.IssuedAt, spec.LastActivityAt = now.Add(-time.Minute), now
		spec.Authentication.Proof.Tenant, spec.Authentication.Proof.Subject = string(tenant), string(user)
		spec.Authentication.Proof.IssuedAt, spec.Authentication.Proof.ExpiresAt = now.Add(-2*time.Minute), now.Add(-time.Minute)
		spec.Authentication.CredentialID, spec.Authentication.CredentialVersion = "password", 1
		spec.Authentication.ProofVersion = 1
		token, err := session.NewToken(32)
		if err != nil {
			t.Fatal(err)
		}
		spec.Lookup, err = token.Digest(lookupKey, string(tenant))
		if err != nil {
			t.Fatal(err)
		}
		keys, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: profile.GlobalAuthorityID, TenantID: tenant}, user)
		if err != nil {
			t.Fatal(err)
		}
		sk, err := SessionAuthorityKeys(tenant, user, spec.FamilyID, spec.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		pk, err := scope.Key()
		if err != nil {
			t.Fatal(err)
		}
		binding := func(key string, version uint64) session.AuthorityBinding {
			return session.AuthorityBinding{ScopeKey: key, Version: version}
		}
		spec.Authority, err = session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: binding(keys.Global, 1), Tenant: binding(keys.Tenant, 1), User: binding(keys.User, 1), Identifier: binding(keys.Identifier, 1), Credential: binding(keys.Credential, 1), Session: binding(sk.Session, spec.Version), SessionFamily: binding(sk.Family, spec.FamilyVersion), Authorization: binding(pk, policyRecord.Version)})
		if err != nil {
			t.Fatal(err)
		}
		record, err = session.NewSession(spec)
		if err != nil {
			t.Fatal(err)
		}
		var csrf session.CSRFToken
		if cookie {
			csrf, err = session.NewCSRFToken()
			if err != nil {
				t.Fatal(err)
			}
			state, err := csrf.Digest(csrfKey, session.CSRFBinding{TenantID: tenant, SessionID: spec.SessionID, SessionVersion: spec.Version})
			if err != nil {
				t.Fatal(err)
			}
			record, err = session.NewSessionWithCSRF(spec, state)
			if err != nil {
				t.Fatal(err)
			}
		}
		payload, expiry, err := encodeRecord(record)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,1,'active',$4)`, string(tenant), spec.FamilyID, string(user), spec.IssuedAt.UTC().Format(storedTimeLayout)); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,7,1,'active',1,$5,$6,$7::jsonb)`, string(tenant), spec.SessionID, string(user), spec.FamilyID, spec.Lookup.Sum[:], expiry, payload); err != nil {
			t.Fatal(err)
		}
		transport := session.CredentialBearer
		if cookie {
			transport = session.CredentialCookie
		}
		credential, err := session.NewCredential(transport, token)
		if err != nil {
			t.Fatal(err)
		}
		input := session.GetRequest{TenantID: tenant, Credential: credential}
		caller, err := reader.Get(ctx, input)
		if err != nil || !caller.Authenticated {
			t.Fatal("real native original-session admission", err)
		}
		return canonicalRevokeSessionFixture{caller: caller, csrf: csrf, input: input, token: token}
	}
	return ctx, pool, reader, owned, csrfKey, seed
}

func TestCanonicalRevokeOneOwnedNativeExecution(t *testing.T) {
	ctx, pool, reader, config, key, seed := canonicalRevokeExecutionDatabase(t)
	executor, err := NewRevokeOneExecutor(pool, RevokeOneExecutorConfig{Execution: config, Sessions: reader})
	if err != nil {
		t.Fatal(err)
	}
	prepare := func(t *testing.T, source canonicalRevokeSessionFixture, target session.Session, selected bool, previous *session.CanonicalRevokeOneCommandSpec) session.RevokeOneRequest {
		t.Helper()
		spec, _ := target.Bindings()
		binding := revokeBinding()
		binding.CommandID, _ = identity.NewCommandID()
		correlation, _ := identity.NewCommandID()
		binding.TenantID, binding.UserID, binding.ActorID, binding.RecordID, binding.CorrelationID = spec.TenantID, spec.UserID, identity.ActorID(spec.UserID), spec.SessionID, string(correlation)
		op := session.RevokeOneOperation()
		if selected {
			op = session.CanonicalRevokeOneOperation()
		}
		binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
		var command session.SessionCommand
		var err error
		if selected {
			event, _ := identity.NewLifecycleEventID()
			if previous != nil {
				binding, target, event = previous.Binding, previous.Session, previous.EventID
			}
			command, err = session.NewCanonicalRevokeOneCommand(binding, target, event)
		} else {
			command, err = session.NewRevokeOneCommand(binding, target)
		}
		if err != nil {
			t.Fatal(err)
		}
		var request session.RevokeOneRequest
		if selected && source.csrf != (session.CSRFToken{}) {
			request, err = reader.PrepareCanonicalRevokeOneWithCSRF(source.caller, command, source.csrf, key)
		} else if selected {
			request, err = reader.PrepareCanonicalRevokeOne(source.caller, command)
		} else {
			request, err = reader.PrepareRevokeOne(source.caller, command)
		}
		if err != nil {
			t.Fatal(err)
		}
		return request
	}
	assertState := func(t *testing.T, original session.Session, revoked bool) {
		t.Helper()
		spec, _ := original.Bindings()
		stored, err := executor.owned.native.Get(ctx, spec.TenantID, spec.SessionID)
		if err != nil || stored.Revoked != revoked || stored.FamilyRevoked || stored.CurrentFamilyVersion != spec.FamilyVersion {
			t.Fatal("wrong native session/family state", err)
		}
		a, _, _ := encodeRecord(original)
		b, _, _ := encodeRecord(stored.Session)
		if string(a) != string(b) {
			t.Fatal("original complete session record/version was rewritten")
		}
	}
	assertEffects := func(t *testing.T, request session.RevokeOneRequest, want int) {
		t.Helper()
		command, _ := request.Command()
		one, _ := revokeOneCommandScope(command)
		var native, audits, events int
		err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.session_revocations WHERE command_id=$1),(SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$1 AND r.outcome=$2),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, mustCommandBytes(t, one.binding.CommandID), int64(audit.OutcomeSucceeded)).Scan(&native, &audits, &events)
		if err != nil || native != want || audits != want || events != want {
			t.Fatal("non-atomic/duplicate native/audit/outbox effects", native, audits, events, err)
		}
	}
	t.Run("legacy-only writer refuses selected plan before reservation", func(t *testing.T) {
		domain, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: config.Coordinator.MaximumDuration})
		if err != nil {
			t.Fatal(err)
		}
		auditing, err := auditpg.NewIdentityContributor(auditpg.Config{})
		if err != nil {
			t.Fatal(err)
		}
		writer, err := identityoutbox.NewContributor()
		if err != nil {
			t.Fatal(err)
		}
		// Remove only the new typed capability; the real scalar writer and
		// original descriptor still participate on the coordinator's same Work.
		legacyOnly := struct{ kernel.LifecycleContributor }{writer}
		registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, executor.owned.native, auditing, legacyOnly})
		if err != nil {
			t.Fatal(err)
		}
		coordinatorConfig := config.Coordinator
		coordinatorConfig.QueryPolicy = &kernel.CommandQueryPolicy{Authorization: config.Authorization, Clock: config.Clock, PolicyVersion: config.PolicyVersion}
		coordinator, err := kernel.NewCoordinator(pool, registry, coordinatorConfig)
		if err != nil {
			t.Fatal(err)
		}
		owned := *executor.owned
		owned.registry, owned.coordinator = registry, coordinator
		limited := &RevokeOneExecutor{owned: &owned, sessions: reader}
		source, target := seed(t, false), seed(t, false)
		request := prepare(t, source, target.caller.Session, true, nil)
		if result, err := limited.ExecuteRevokeOne(ctx, request); err == nil || result.Outcome != identity.CommitOutcomeInvalid {
			t.Fatal("legacy-only writer admitted canonical publication", err)
		}
		command, _ := request.Command()
		one, _ := command.CanonicalRevokeOne()
		var claims int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.identity_command_id_claims WHERE command_id=$1`, mustCommandBytes(t, one.Binding.CommandID)).Scan(&claims); err != nil || claims != 0 {
			t.Fatal("unsupported writer reserved selected command", err)
		}
		assertState(t, target.caller.Session, false)
		assertEffects(t, request, 0)
	})
	t.Run("canonical commit reconstructed replay event conflict and recovery", func(t *testing.T) {
		source, target := seed(t, false), seed(t, false)
		request := prepare(t, source, target.caller.Session, true, nil)
		result, err := executor.ExecuteRevokeOne(ctx, request)
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.Operation != session.CanonicalRevokeOneOperation() || result.Feature.BeforeVersion != 7 || result.Feature.AfterVersion != 8 {
			t.Fatal("selected native revocation", err)
		}
		assertState(t, source.caller.Session, false)
		assertState(t, target.caller.Session, true)
		command, _ := request.Command()
		one, _ := command.CanonicalRevokeOne()
		reconstructed := prepare(t, source, target.caller.Session, true, &one)
		for _, input := range []session.RevokeOneRequest{request, reconstructed} {
			replayed, err := executor.ExecuteRevokeOne(ctx, input)
			if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || replayed.Binding != result.Binding || replayed.AuditEventID != result.AuditEventID || replayed.Feature == nil || *replayed.Feature != *result.Feature {
				t.Fatal("exact/reconstructed replay changed terminal result", err)
			}
		}
		changed := one
		changed.EventID, _ = identity.NewLifecycleEventID()
		conflict, err := executor.ExecuteRevokeOne(ctx, prepare(t, source, target.caller.Session, true, &changed))
		if err == nil || conflict.Outcome != identity.CommitOutcomeConflict {
			t.Fatal("changed original event reused command identity", err)
		}
		assertEffects(t, request, 1)
		var payload []byte
		var event, transport string
		if err := pool.Raw().QueryRow(ctx, `SELECT m.payload,b.canonical_event_id,b.effect_id FROM public.outbox_messages m JOIN public.identity_outbox_bindings b ON b.effect_id=m.id WHERE b.command_id=$1`, mustCommandBytes(t, one.Binding.CommandID)).Scan(&payload, &event, &transport); err != nil {
			t.Fatal(err)
		}
		envelope, err := identity.ParseLifecycleEnvelopeV1(payload)
		if err != nil {
			t.Fatal("native outbox did not capture canonical envelope", err)
		}
		wire := envelope.Record()
		if event != string(one.EventID) || transport == event || wire.EventID != one.EventID || wire.CommandID != one.Binding.CommandID || wire.TenantID != one.Binding.TenantID || wire.AggregateID != identity.SubjectID(one.Binding.RecordID) || wire.Schema != identity.LifecycleSessionRevokedV1 || wire.AggregateVersion != 8 || wire.SessionRevoked.BeforeVersion != 7 || wire.Actor.ID != identity.SubjectID(one.Binding.ActorID) || wire.CorrelationID != identity.CommandID(one.Binding.CorrelationID) {
			t.Fatal("canonical envelope changed original identity/transition/scope")
		}
		query, caller := revokeRecoveryInput(one.Binding)
		restarted, err := NewRevokeOneExecutor(pool, RevokeOneExecutorConfig{Execution: config, Sessions: reader})
		if err != nil {
			t.Fatal(err)
		}
		history, err := restarted.RecoverRevokeOneCommand(ctx, query, caller)
		if err != nil || history.Outcome != identity.CommitOutcomeCommitted || history.Binding != result.Binding || history.Feature == nil || *history.Feature != session.CanonicalRevokeOneOperation() {
			t.Fatal("restart lost exact canonical historical receipt", err)
		}
		var before, after string
		if err := pool.Raw().QueryRow(ctx, `SELECT before_version::text,after_version::text FROM session_store.session_revocations WHERE command_id=$1`, mustCommandBytes(t, one.Binding.CommandID)).Scan(&before, &after); err != nil || before != "7" || after != "8" {
			t.Fatal("original journal successor changed", err)
		}
	})
	t.Run("cookie self revoke retains exact selected CSRF and event", func(t *testing.T) {
		source := seed(t, true)
		request := prepare(t, source, source.caller.Session, true, nil)
		strict, err := NewCookieRevokeOneExecutor(pool, RevokeOneExecutorConfig{Execution: config, Sessions: reader}, []session.CSRFKey{key})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := executor.ExecuteRevokeOne(ctx, request); !errors.Is(err, session.ErrCSRFDenied) {
			t.Fatal("direct executor accepted cookie custody", err)
		}
		result, err := strict.ExecuteRevokeOneWithCSRF(ctx, request)
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.Operation != session.CanonicalRevokeOneOperation() {
			t.Fatal("selected strict self-revocation", err)
		}
		assertState(t, source.caller.Session, true)
		assertEffects(t, request, 1)
	})
	t.Run("current policy denies before reservation", func(t *testing.T) {
		source, target := seed(t, false), seed(t, false)
		request := prepare(t, source, target.caller.Session, true, nil)
		denied := config
		denied.Authorization = issueDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{Outcome: authorization.Deny, Revision: 1}, nil
		})
		e, err := NewRevokeOneExecutor(pool, RevokeOneExecutorConfig{Execution: denied, Sessions: reader})
		if err != nil {
			t.Fatal(err)
		}
		if result, err := e.ExecuteRevokeOne(ctx, request); !errors.As(err, new(identity.ForbiddenError)) || result.Outcome != identity.CommitOutcomeInvalid {
			t.Fatal("current policy denial executed", err)
		}
		command, _ := request.Command()
		one, _ := command.CanonicalRevokeOne()
		var claims int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.identity_command_id_claims WHERE command_id=$1`, mustCommandBytes(t, one.Binding.CommandID)).Scan(&claims); err != nil || claims != 0 {
			t.Fatal("denied command reserved", err)
		}
		assertState(t, target.caller.Session, false)
		assertEffects(t, request, 0)
	})
	t.Run("original source revocation denies sibling target", func(t *testing.T) {
		source, target := seed(t, false), seed(t, false)
		request := prepare(t, source, target.caller.Session, true, nil)
		spec, _ := source.caller.Session.Bindings()
		if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`, string(spec.TenantID), spec.SessionID); err != nil {
			t.Fatal(err)
		}
		if result, err := executor.ExecuteRevokeOne(ctx, request); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("revoked original source authorized selected transition", err)
		}
		assertState(t, target.caller.Session, false)
		assertEffects(t, request, 0)
	})
	for _, phase := range []string{"audit", "outbox", "deadline"} {
		t.Run(phase+" failure rolls back same Work", func(t *testing.T) {
			source, target := seed(t, false), seed(t, false)
			request := prepare(t, source, target.caller.Session, true, nil)
			table := "audit.identity_command_bindings"
			body := "RAISE EXCEPTION 'synthetic rollback';"
			if phase == "outbox" {
				table = "public.outbox_messages"
			}
			selected := executor
			if phase == "deadline" {
				body = "PERFORM pg_sleep(0.15);"
				short := config
				short.Clock = issueTestClock{now: request.ValidUntil().Add(-50 * time.Millisecond)}
				selected, err = NewRevokeOneExecutor(pool, RevokeOneExecutorConfig{Execution: short, Sessions: reader})
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.canonical_revoke_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN `+body+` RETURN NEW; END $$; CREATE TRIGGER canonical_revoke_fault BEFORE INSERT ON `+table+` FOR EACH ROW EXECUTE FUNCTION public.canonical_revoke_fault()`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER canonical_revoke_fault ON `+table+`;DROP FUNCTION public.canonical_revoke_fault()`); err != nil {
					t.Error("fault cleanup")
				}
			})
			result, err := selected.ExecuteRevokeOne(ctx, request)
			if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("failed selected effect committed", err)
			}
			assertState(t, target.caller.Session, false)
			assertEffects(t, request, 0)
		})
	}
	t.Run("legacy scalar profile remains unchanged", func(t *testing.T) {
		source, target := seed(t, false), seed(t, false)
		request := prepare(t, source, target.caller.Session, false, nil)
		result, err := executor.ExecuteRevokeOne(ctx, request)
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.Operation != session.RevokeOneOperation() {
			t.Fatal("legacy revocation changed", err)
		}
		var payload []byte
		if err := pool.Raw().QueryRow(ctx, `SELECT m.payload FROM public.outbox_messages m JOIN public.identity_outbox_bindings b ON b.effect_id=m.id WHERE b.command_id=$1`, mustCommandBytes(t, result.Binding.CommandID)).Scan(&payload); err != nil || !strings.Contains(string(payload), `"profile":"identity-lifecycle-v1"`) || !strings.Contains(string(payload), `"before_version":"7"`) || !strings.Contains(string(payload), `"after_version":"8"`) {
			t.Fatal("legacy scalar payload changed", err)
		}
		assertEffects(t, request, 1)
		assertState(t, target.caller.Session, true)
	})
	t.Run("canonical cache checkpoint", func(t *testing.T) {
		testCanonicalSessionCacheNativeCheckpoint(t, ctx, pool, reader, config, seed)
	})
	t.Run("canonical-family-revocation", func(t *testing.T) {
		testCanonicalFamilyNativeCheckpoint(t, ctx, pool, reader, config, seed)
	})
}
