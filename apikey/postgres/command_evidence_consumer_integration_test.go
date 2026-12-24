//go:build integration

package postgres_test

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
)

type evidenceFixture struct {
	f nativeConsumerFixture
	s *apikeypg.Service
}

func setupCommandEvidence(t *testing.T) evidenceFixture {
	t.Helper()
	f := setupNativeConsumer(t)
	backend, err := migrationpg.New(f.db)
	if err != nil {
		t.Fatal(err)
	}
	if backend, err = backend.ForNamespace("identity_api_keys_command_evidence"); err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(apikeypg.CommandEvidenceMigrationSource{Version: 1}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("command evidence migration", err)
	}
	s, err := apikeypg.NewService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InitializeConfiguration(f.ctx, f.caller.TenantID); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckCommandEvidenceSchema(f.ctx); err != nil {
		t.Fatal("command evidence schema", err)
	}
	return evidenceFixture{f: f, s: s}
}

func (x evidenceFixture) create(t *testing.T, label string) (apikey.CreateRequest, apikey.Record, apikey.Secret) {
	t.Helper()
	key, _ := identity.NewIdempotencyKey([]byte("evidence-" + label))
	create := apikey.CreateRequest{Authentication: x.f.caller, IdempotencyKey: key, Name: label, Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), CorrelationID: "evidence-" + label, Network: "192.0.2.1"}
	issued, err := x.s.Create(x.f.ctx, create)
	if err != nil {
		t.Fatal("create", label, err)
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
	return create, record, secret
}

func (x evidenceFixture) attempt(t *testing.T, secret apikey.Secret) apikey.AtomicVerificationRequest {
	t.Helper()
	spec := x.f.config.Configuration.Spec()
	return apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandID(t)), TenantID: x.f.caller.TenantID, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Secret: secret, RequiredPermissions: []string{"invoice.read"}}
}

// age moves every evidence row of this tenant back by d.
func (x evidenceFixture) age(t *testing.T, d time.Duration) {
	t.Helper()
	if _, err := x.f.pool.Raw().Exec(x.f.ctx, `UPDATE identity_api_keys.command_effects SET committed_at=committed_at - $2::bigint * interval '1 microsecond' WHERE tenant_id=$1`, string(x.f.caller.TenantID), d.Microseconds()); err != nil {
		t.Fatal(err)
	}
}

func (x evidenceFixture) evidence(t *testing.T) int {
	t.Helper()
	var n int
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT count(*) FROM identity_api_keys.command_effects WHERE tenant_id=$1`, string(x.f.caller.TenantID)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (x evidenceFixture) commands(t *testing.T) int {
	t.Helper()
	var n int
	if err := x.f.pool.Raw().QueryRow(x.f.ctx, `SELECT count(*) FROM identity.commands`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// An exact retry of a purged create, verification attempt or revoke never
// re-executes and reports ErrRetryHorizonExpired, never unknown or
// unavailable; the key keeps the state its original commands left.
func TestCommandEvidencePurgedRetryReportsHorizon(t *testing.T) {
	x := setupCommandEvidence(t)
	create, record, secret := x.create(t, "horizon")
	attempt := x.attempt(t, secret)
	if out, err := x.s.VerifyAndConsume(x.f.ctx, attempt); err != nil || out.Result == nil {
		t.Fatal("original verification", err)
	}
	revokeKey, _ := identity.NewIdempotencyKey([]byte("evidence-horizon-revoke"))
	revoke := apikey.Revocation{Authentication: x.f.caller, IdempotencyKey: revokeKey, KeyID: record.ID, ExpectedVersion: record.Version, Network: "192.0.2.1"}
	if out, err := x.s.Revoke(x.f.ctx, revoke); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original revoke", err)
	}
	x.age(t, apikeypg.MinimumRetryHorizon+time.Hour)
	if n, err := x.s.PurgeCommandEvidence(x.f.ctx, apikeypg.MinimumRetryHorizon, 1024); err != nil || n != 3 {
		t.Fatal("purge", n, err)
	}
	before := x.commands(t)
	if out, err := x.s.VerifyAndConsume(x.f.ctx, attempt); !errors.Is(err, apikeypg.ErrRetryHorizonExpired) || out.Result != nil {
		t.Errorf("purged verification retry: %v", err)
	}
	if out, err := x.s.Create(x.f.ctx, create); !errors.Is(err, apikeypg.ErrRetryHorizonExpired) || out.DeliveryOutcome() == apikey.IssuanceCommittedAndRevealed {
		t.Errorf("purged create retry: %v", err)
	}
	if _, err := x.s.Revoke(x.f.ctx, revoke); !errors.Is(err, apikeypg.ErrRetryHorizonExpired) {
		t.Errorf("purged revoke retry: %v", err)
	}
	if after := x.commands(t); after != before {
		t.Fatal("a purged retry started a command", before, after)
	}
	assertStoredKeyState(t, x.f.ctx, x.f.pool, x.f.caller.TenantID, record.ID, apikey.KeyRevoked, record.Version+1, record.AuthorityVersion+1)
}

// The purge deletes only evidence older than the horizon, oldest first and at
// most limit rows per call, refuses a horizon below the minimum and an
// out-of-range limit, and leaves an in-horizon exact retry replaying the
// original result.
func TestCommandEvidencePurgeHorizonAndBound(t *testing.T) {
	x := setupCommandEvidence(t)
	for _, label := range []string{"old-a", "old-b", "old-c"} {
		x.create(t, label)
	}
	x.age(t, 48*time.Hour)
	recent, _, secret := x.create(t, "recent")
	attempt := x.attempt(t, secret)
	original, err := x.s.VerifyAndConsume(x.f.ctx, attempt)
	if err != nil || original.Result == nil {
		t.Fatal("recent verification", err)
	}
	for _, bad := range []struct {
		horizon time.Duration
		limit   int
	}{{apikeypg.MinimumRetryHorizon - time.Second, 1}, {apikeypg.MinimumRetryHorizon, 0}, {apikeypg.MinimumRetryHorizon, 1025}} {
		if _, err := x.s.PurgeCommandEvidence(x.f.ctx, bad.horizon, bad.limit); !errors.Is(err, apikey.ErrInvalid) {
			t.Fatal("out-of-range purge accepted", bad.horizon, bad.limit, err)
		}
	}
	total := x.evidence(t)
	if n, err := x.s.PurgeCommandEvidence(x.f.ctx, apikeypg.MinimumRetryHorizon, 2); err != nil || n != 2 {
		t.Fatal("bounded purge", n, err)
	}
	if n, err := x.s.PurgeCommandEvidence(x.f.ctx, apikeypg.MinimumRetryHorizon, 2); err != nil || n != 1 {
		t.Fatal("remaining old evidence", n, err)
	}
	if n, err := x.s.PurgeCommandEvidence(x.f.ctx, apikeypg.MinimumRetryHorizon, 2); err != nil || n != 0 {
		t.Fatal("purge reached in-horizon evidence", n, err)
	}
	if left := x.evidence(t); left != total-3 {
		t.Fatalf("evidence left %d, want %d", left, total-3)
	}
	replayed, err := x.s.VerifyAndConsume(x.f.ctx, attempt)
	if err != nil || replayed.Result == nil || replayed.Fingerprint != original.Fingerprint {
		t.Fatal("in-horizon verification retry", err)
	}
	if out, err := x.s.Create(x.f.ctx, recent); err != nil || out.DeliveryOutcome() == apikey.IssuanceCommittedAndRevealed {
		t.Fatal("in-horizon create retry", err)
	}
}
