//go:build integration

package reference_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"os"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePendingVelocityRecoveryUsesActualPostgresAndTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	f := newLiveStores(t, ctx)
	if err := f.stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	config := f.config
	config.Velocity.LeaseDuration, config.Velocity.RecoveryTimeout = 2*time.Second, 1500*time.Millisecond
	config.Velocity.Tenants = nil
	for range 2 {
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		config.Velocity.Tenants = append(config.Velocity.Tenants, string(id))
	}
	config.Velocity.PublicationLifecycle = &reference.VelocityPublicationLifecycleConfiguration{WorkerActorID: "AgICAgICAgICAgICAgICAg", PolicyID: "AwMDAwMDAwMDAwMDAwMDAw"}
	compose := func() reference.StoreSet {
		t.Helper()
		stores, err := reference.ComposeStores(config, reference.ReferenceDependencies{PostgreSQL: f.pool})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			if err := stores.Close(bounded); err != nil {
				t.Error(err)
			}
		})
		return stores
	}
	stores := compose()
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, auditpg.FreshInstallPreflightSQL()); err != nil {
		t.Fatal(err)
	}
	for _, owner := range []struct {
		namespace string
		source    migrations.Source
	}{
		{"audit", referenceVelocityFiles(t, auditpg.Migrations())},
		{"outbox", referenceVelocityFiles(t, outboxpg.Migrations())},
		{"identity_outbox", identityoutbox.CanonicalLifecycleMigrationSource{}},
		{reference.VelocityPublicationLifecycleMigrationNamespace, stores.VelocityPublicationLifecycleMigrationSource()},
	} {
		namespaced, err := backend.ForNamespace(owner.namespace)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := migrations.NewRunner(owner.source, namespaced)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("selected actual migration owner", err)
		}
	}
	for _, tenant := range config.Velocity.Tenants {
		if store, err := stores.RecoverVelocity(ctx, tenant); err == nil || store != nil {
			t.Fatal("fresh origin fabricated current coverage")
		}
	}
	// Historical empty-cut age alone is seeded. Original expiry and all current
	// lease, cut, canonical publication, acknowledgement and activation are real.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '61 minutes' WHERE state='replaying'`); err != nil {
		t.Fatal(err)
	}
	var expiry, now time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT max(lease_expires_at),clock_timestamp() FROM risk_store.velocity_epochs`).Scan(&expiry, &now); err != nil {
		t.Fatal(err)
	}
	wait(ctx, t, expiry.Sub(now)+20*time.Millisecond)
	first, err := stores.RecoverVelocity(ctx, config.Velocity.Tenants[0])
	if err != nil {
		t.Fatal("selected original activation", err)
	}
	second, err := stores.RecoverVelocity(ctx, config.Velocity.Tenants[1])
	if err != nil {
		t.Fatal("independent current topology control activation", err)
	}
	prepare := func(store risk.CounterStore, tenant, attempt, network string) risk.CounterCommand {
		t.Helper()
		coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: config.Velocity.Native.Policy, Keys: config.Velocity.Native.Keys, Store: store, Clock: func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		c, err := coordinator.Prepare(risk.Context{Tenant: tenant, Operation: "identity.password.signin", Attempt: attempt}, risk.Subject{Network: network, Device: "configured-device", IdentifierDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, risk.BeforeCredential)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	replayIdentity, err := risk.NewVelocityReplayIdentity(config.Velocity.Native.Namespace, config.Velocity.Native.ReplaySecret)
	if err != nil {
		t.Fatal(err)
	}
	row := func(command risk.CounterCommand) (int64, string, int) {
		t.Helper()
		digest, err := replayIdentity.Attempt(command)
		if err != nil {
			t.Fatal(err)
		}
		var sequence int64
		var outcome string
		var snapshots int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT a.sequence,a.outcome,(SELECT count(*) FROM risk_store.velocity_snapshots s WHERE s.sequence=a.sequence) FROM risk_store.velocity_attempts a WHERE a.tenant_id=$1 AND a.attempt_digest=$2`, command.Bindings().Tenant, digest[:]).Scan(&sequence, &outcome, &snapshots); err != nil {
			t.Fatal(err)
		}
		return sequence, outcome, snapshots
	}
	exact := func(command risk.CounterCommand, result risk.CounterResult, want []risk.Counter) {
		t.Helper()
		outcome, snapshot, err := result.Declaration(command)
		if err != nil || outcome != risk.CounterCommitted || !sameCounters(snapshot, want) {
			t.Fatal("original complete count/time/window changed", err)
		}
	}
	tenant := config.Velocity.Tenants[0]
	command := prepare(first, tenant, "reference-known-commit-pending", "192.0.2.1")
	if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION risk_store.reject_reference_pending_snapshot() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'injected terminal retention rollback'; END$$; CREATE TRIGGER reject_reference_pending_snapshot BEFORE INSERT ON risk_store.velocity_snapshots FOR EACH ROW EXECUTE FUNCTION risk_store.reject_reference_pending_snapshot()`); err != nil {
		t.Fatal(err)
	}
	original, err := first.Mutate(ctx, command)
	outcome, snapshot, declarationErr := original.Declaration(command)
	if err == nil || declarationErr != nil || outcome != risk.CounterCommitted || len(snapshot) != 4 {
		t.Fatal("real native commit not conserved after actual primary rollback", err)
	}
	for _, counter := range snapshot {
		if counter.Value != 1 {
			t.Fatal("first original native debit not one")
		}
	}
	sequence, state, count := row(command)
	if state != "pending" || count != 0 {
		t.Fatal("terminal rollback left snapshots or declared commit")
	}
	if result, err := first.Mutate(ctx, command); err == nil || result != (risk.CounterResult{}) {
		t.Fatal("ordinary pending replay resent or promoted")
	}
	known, err := stores.RecoverPendingVelocityCounter(ctx, command)
	if err == nil {
		t.Fatal("Reference recovery ignored durable retention failure")
	}
	exact(command, known, snapshot)
	if same, state, count := row(command); same != sequence || state != "pending" || count != 0 {
		t.Fatal("errored recovery altered original row")
	}
	if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER reject_reference_pending_snapshot ON risk_store.velocity_snapshots; DROP FUNCTION risk_store.reject_reference_pending_snapshot()`); err != nil {
		t.Fatal(err)
	}
	recovered, err := stores.RecoverPendingVelocityCounter(ctx, command)
	if err != nil {
		t.Fatal("configured Reference original retention recovery", err)
	}
	exact(command, recovered, snapshot)
	if same, state, count := row(command); same != sequence || state != "committed" || count != 4 {
		t.Fatal("Reference recovery replaced intent or complete receipt")
	}
	replayed, err := stores.RecoverPendingVelocityCounter(ctx, command)
	if err != nil {
		t.Fatal(err)
	}
	exact(command, replayed, snapshot)
	replayed, err = first.Mutate(ctx, command)
	if err != nil {
		t.Fatal(err)
	}
	exact(command, replayed, snapshot)
	next := prepare(first, tenant, "next-after-reference-recovery", "192.0.2.1")
	nextResult, err := first.Mutate(ctx, next)
	if err != nil {
		t.Fatal(err)
	}
	nextOutcome, nextSnapshot, err := nextResult.Declaration(next)
	if err != nil || nextOutcome != risk.CounterCommitted || len(nextSnapshot) != 4 {
		t.Fatal("next actual post-state missing", err)
	}
	for _, counter := range nextSnapshot {
		if counter.Value != 2 {
			t.Fatal("Reference recovery/replay caused another debit")
		}
	}
	changed := prepare(first, tenant, "reference-known-commit-pending", "192.0.2.2")
	if result, err := stores.RecoverPendingVelocityCounter(ctx, changed); err == nil || result != (risk.CounterResult{}) {
		t.Fatal("changed original command promoted a receipt")
	}
	foreign := compose()
	if result, err := foreign.RecoverPendingVelocityCounter(ctx, command); err == nil || result != (risk.CounterResult{}) {
		t.Fatal("foreign configured graph adopted original activated custody")
	}
	// This controlled primary fixture change establishes loss of current native
	// authority, not a lifecycle API claim. It does not erase the original result.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE risk_store.velocity_epochs SET state='unavailable',healthy_at=NULL WHERE tenant_id=$1 AND state='healthy'`, tenant); err != nil {
		t.Fatal(err)
	}
	if result, err := stores.RecoverPendingVelocityCounter(ctx, command); err == nil || result != (risk.CounterResult{}) {
		t.Fatal("Reference accepted invalidated primary current authority")
	}
	secondCommand := prepare(second, config.Velocity.Tenants[1], "native-topology-control", "192.0.2.1")
	secondResult, err := second.Mutate(ctx, secondCommand)
	if err != nil {
		t.Fatal(err)
	}
	_, secondSnapshot, err := secondResult.Declaration(secondCommand)
	if err != nil {
		t.Fatal(err)
	}
	secondRecovered, err := stores.RecoverPendingVelocityCounter(ctx, secondCommand)
	if err != nil {
		t.Fatal("current topology control failed before deliberate invalidation", err)
	}
	exact(secondCommand, secondRecovered, secondSnapshot)
	invalidatePendingRecoveryFixtureTopology(t, ctx, config)
	if result, err := stores.RecoverPendingVelocityCounter(ctx, secondCommand); err == nil || result != (risk.CounterResult{}) {
		t.Fatal("invalid actual native profile promoted terminal history")
	}
	if _, state, count := row(secondCommand); state != "committed" || count != 4 {
		t.Fatal("topology denial rewrote original committed result")
	}
	var attempts, events int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM risk_store.velocity_attempts),(SELECT count(*) FROM public.outbox_messages)`).Scan(&attempts, &events); err != nil || attempts != 3 || events != 2 {
		t.Fatal("replay/denial created replacement intent or canonical event", err)
	}
}

// Only this owned disposable server is changed, after the positive control.
// A noeviction profile is required by the production native owner; changing it
// must deny even though the complete original counter receipt is still present.
func invalidatePendingRecoveryFixtureTopology(t *testing.T, ctx context.Context, c reference.StoreConfiguration) {
	t.Helper()
	endpoint, err := url.Parse(c.Velocity.Native.Endpoint)
	if err != nil || endpoint.Scheme != "rediss" || endpoint.Hostname() != "localhost" {
		t.Fatal("owned loopback TLS fixture required")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(c.Velocity.Native.TrustPEM) {
		t.Fatal("owned fixture trust unavailable")
	}
	path := os.Getenv("IDENTITY_REFERENCE_PASSWORD_FILE")
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128 {
		t.Fatal("bounded owned fixture credential required")
	}
	password, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("owned fixture credential unavailable")
	}
	password = bytes.TrimSpace(password)
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	connection, err := (&tls.Dialer{NetDialer: &net.Dialer{Timeout: time.Second}, Config: &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS13, RootCAs: roots}}).DialContext(bounded, "tcp", endpoint.Host)
	if err != nil {
		t.Fatal("owned fixture control connection unavailable")
	}
	defer connection.Close()
	deadline, _ := bounded.Deadline()
	if connection.SetDeadline(deadline) != nil {
		t.Fatal("owned fixture control deadline failed")
	}
	reader := bufio.NewReaderSize(connection, 256)
	for _, command := range [][][]byte{{[]byte("AUTH"), []byte("default"), password}, {[]byte("CONFIG"), []byte("SET"), []byte("maxmemory-policy"), []byte("allkeys-lru")}} {
		var wire bytes.Buffer
		fmt.Fprintf(&wire, "*%d\r\n", len(command))
		for _, field := range command {
			fmt.Fprintf(&wire, "$%d\r\n", len(field))
			wire.Write(field)
			wire.WriteString("\r\n")
		}
		if _, err := connection.Write(wire.Bytes()); err != nil {
			t.Fatal("owned fixture control write failed")
		}
		reply, err := reader.ReadSlice('\n')
		if err != nil || !bytes.Equal(reply, []byte("+OK\r\n")) {
			t.Fatal("owned fixture control refused exact transition")
		}
	}
}
