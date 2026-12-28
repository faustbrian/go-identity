//go:build integration

package postgres_test

import (
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
)

type evidenceFixture struct {
	f nativeConsumerFixture
	s *apikeypg.Service
}

// installCommandEvidence runs CommandEvidenceMigrationSource on f's database.
func installCommandEvidence(t *testing.T, f nativeConsumerFixture) {
	t.Helper()
	backend, err := migrationpg.New(f.db)
	if err != nil {
		t.Fatal(err)
	}
	if backend, err = backend.ForNamespace("identity_api_keys_command_evidence"); err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(apikeypg.CommandEvidenceMigrationSource{Version: 1, IndexVersion: 2}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("command evidence migration", err)
	}
}

// purgeAgedEvidence ages every evidence row past the minimum horizon and
// purges all of them through s, returning the purged count.
func purgeAgedEvidence(t *testing.T, f nativeConsumerFixture, s *apikeypg.Service) int64 {
	t.Helper()
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_api_keys.command_effects SET committed_at=committed_at - interval '25 hours'`); err != nil {
		t.Fatal(err)
	}
	var total int64
	for {
		n, err := s.PurgeCommandEvidence(f.ctx, apikeypg.MinimumRetryHorizon, 1024)
		if err != nil {
			t.Fatal("purge", err)
		}
		total += n
		if n < 1024 {
			return total
		}
	}
}

func journalCommands(t *testing.T, f nativeConsumerFixture) int {
	t.Helper()
	var n int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func setupCommandEvidence(t *testing.T) evidenceFixture {
	t.Helper()
	f := setupNativeConsumer(t)
	installCommandEvidence(t, f)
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
	return journalCommands(t, x.f)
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
	}{{apikeypg.MinimumRetryHorizon - time.Second, 1}, {apikeypg.MaximumRetryHorizon + time.Second, 1}, {time.Duration(1<<63 - 1), 1}, {apikeypg.MinimumRetryHorizon, 0}, {apikeypg.MinimumRetryHorizon, 1025}} {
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

// expectHorizon asserts a purged exact retry reports the horizon and starts no
// command.
func expectHorizon(t *testing.T, f nativeConsumerFixture, name string, before int, err error) {
	t.Helper()
	if !errors.Is(err, apikeypg.ErrRetryHorizonExpired) {
		t.Errorf("purged %s retry: %v", name, err)
	}
	if after := journalCommands(t, f); after != before {
		t.Errorf("purged %s retry started a command: %d -> %d", name, before, after)
	}
}

func TestCommandEvidencePurgedRotateRetry(t *testing.T) {
	x := setupCommandEvidence(t)
	_, record, _ := x.create(t, "rotate")
	key, _ := identity.NewIdempotencyKey([]byte("evidence-rotate-original"))
	rotation := apikey.Rotation{Authentication: x.f.caller, IdempotencyKey: key, KeyID: record.ID, ExpectedVersion: record.Version, CorrelationID: "evidence-rotate", Network: "192.0.2.1"}
	if _, err := x.s.Rotate(x.f.ctx, rotation); err != nil {
		t.Fatal("original rotation", err)
	}
	purgeAgedEvidence(t, x.f, x.s)
	before := x.commands(t)
	out, err := x.s.Rotate(x.f.ctx, rotation)
	expectHorizon(t, x.f, "rotate", before, err)
	if out.DeliveryOutcome() == apikey.IssuanceCommittedAndRevealed {
		t.Error("purged rotation retry revealed a secret")
	}
}

// A purged plain update's exact retry is the final horizon with its committed
// receipt, never Unavailable, and starts no command.
func TestCommandEvidencePurgedUpdateRetry(t *testing.T) {
	x := setupCommandEvidence(t)
	_, record, _ := x.create(t, "update")
	request := apikey.UpdateRequest{Authentication: x.f.caller, IdempotencyKey: updateKey(t, "evidence-update-original"), KeyID: record.ID, ExpectedVersion: record.Version, Name: "renamed", Permissions: slices.Clone(record.Grant), Network: "192.0.2.1"}
	original, err := x.s.Update(x.f.ctx, request)
	if err != nil {
		t.Fatal("original update", err)
	}
	purgeAgedEvidence(t, x.f, x.s)
	before := x.commands(t)
	out, err := x.s.Update(x.f.ctx, request)
	expectHorizon(t, x.f, "update", before, err)
	if out.Receipt.Outcome != identity.CommitOutcomeCommitted || out.Receipt.Binding != original.Receipt.Binding || out.Record != nil || out.ConfigurationAuthority != nil {
		t.Error("purged update retry lost its committed receipt or disclosed a result", out.Receipt.Outcome)
	}
}

func TestCommandEvidencePurgedQuotaUpdateRetry(t *testing.T) {
	f := setupNativeConsumer(t)
	installQuota(t, f)
	installCommandEvidence(t, f)
	c := quotaConfiguration(t, f.config, apikey.TokenBucketPolicy{Capacity: 5, RefillAmount: 1, RefillInterval: time.Hour})
	s, record, _ := quotaKey(t, f, c)
	request := apikey.UpdateRequest{Authentication: f.caller, IdempotencyKey: updateKey(t, "evidence-quota-original"), KeyID: record.ID, ExpectedVersion: record.Version, Name: record.Name, Permissions: slices.Clone(record.Grant), QuotaCapacity: new(uint64(2)), Network: "192.0.2.44"}
	if _, err := s.Update(f.ctx, request); err != nil {
		t.Fatal("original quota update", err)
	}
	purgeAgedEvidence(t, f, s)
	before := journalCommands(t, f)
	out, err := s.Update(f.ctx, request)
	expectHorizon(t, f, "quota update", before, err)
	if out.Record != nil || out.Quota != nil {
		t.Error("purged quota update retry disclosed a result")
	}
}

// Legacy import provenance survives the purge: a legacy_imports row keeps its
// evidence, so the batch commits and re-importing still replays the original.
// A purged DeleteExpired page reports the horizon.
func TestCommandEvidenceKeepsImportProvenanceAndPurgesDeleteExpired(t *testing.T) {
	f := setupNativeConsumer(t)
	installCommandEvidence(t, f)
	service, c := expiryLegacyService(t, f)
	imported := evidenceImportRequest(t, f, c, "01ARZ3NDEKTSV4RRFFQ69G5FAV", time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond))
	original, err := service.Import(f.ctx, imported)
	if err != nil || original.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original import", err)
	}
	request := apikey.DeleteExpiredRequest{Authentication: f.caller, IdempotencyKey: expiryKey(t, "evidence-delete-expired"), Limit: 8}
	if out, err := service.DeleteExpired(f.ctx, request); err != nil || out.Deleted != 1 {
		t.Fatal("original delete-expired page", err)
	}
	if n := purgeAgedEvidence(t, f, service); n == 0 {
		t.Fatal("nothing purged")
	}
	var imports, provenance int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*), count(e.command_id) FROM identity_api_keys.legacy_imports l LEFT JOIN identity_api_keys.command_effects e ON e.command_id=l.command_id`).Scan(&imports, &provenance); err != nil || imports == 0 || provenance != imports {
		t.Fatal("import provenance was purged", imports, provenance, err)
	}
	before := journalCommands(t, f)
	out, err := service.DeleteExpired(f.ctx, request)
	expectHorizon(t, f, "delete-expired", before, err)
	if out.Deleted != 0 {
		t.Error("purged delete-expired retry disclosed a count")
	}
	// The exact re-import replays the original import from its kept
	// provenance, and a new import still commits past the deferred key.
	replayed, err := service.Import(f.ctx, imported)
	if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || replayed.Binding != original.Binding {
		t.Fatal("exact re-import after purge did not replay the original", err)
	}
	if after := journalCommands(t, f); after != before {
		t.Fatal("exact re-import started a command", before, after)
	}
	expiryImport(t, f, service, c, f.caller, f.user, "01ARZ3NDEKTSV4RRFFQ69G5FAW", time.Now().UTC().Add(48*time.Hour).Truncate(time.Microsecond), false)
}

// evidenceImportRequest builds one fixed legacy import request, so sending
// it twice is an exact retry.
func evidenceImportRequest(t *testing.T, f nativeConsumerFixture, c apikeypg.ServiceConfig, id string, expires time.Time) apikey.ImportRequest {
	t.Helper()
	return evidenceImportRequestFor(t, f, c, f.caller, f.user, id, expires)
}

// evidenceImportRequestFor builds the fixed import request for a given owner.
func evidenceImportRequestFor(t *testing.T, f nativeConsumerFixture, c apikeypg.ServiceConfig, caller apikey.Authentication, user identity.UserID, id string, expires time.Time) apikey.ImportRequest {
	t.Helper()
	directory, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	status, err := directory.GetStatus(f.ctx, identity.UserStatusQuery{TenantID: baselineTenant, UserID: user})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := apikey.NewOwner(apikey.OwnerSpec{TenantID: baselineTenant, Kind: apikey.OwnerUser, UserID: user, Version: status.AuthorityVersion})
	if err != nil {
		t.Fatal(err)
	}
	spec := c.LegacyConfiguration.Spec()
	record := apikey.Record{ID: apikey.KeyID(id), Owner: owner, Version: 3, AuthorityVersion: 2, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Name: "historical evidence specimen", Status: apikey.KeyActive, Grant: []string{"invoice.read"}, CreatedAt: time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Microsecond), ExpiresAt: expires, RootID: apikey.KeyID(id), RootVersion: 2, PreviousID: "retained-predecessor", Issuer: spec.Issuer, Environment: spec.Environment, Audience: spec.Audience}
	digest, _ := apikey.NewLegacyDigest(sha256.Sum256([]byte("evidence-historical-" + id)))
	return apikey.ImportRequest{Authentication: caller, IdempotencyKey: expiryKey(t, "evidence-import-"+id), Record: record, Digest: digest, SourceID: "authenticated-source", SourceVersion: 1, Network: "192.0.2.44"}
}

func TestCommandEvidencePurgedPermissionReductionRetry(t *testing.T) {
	f, c, store, decision, _ := setupReductionConsumer(t, nil)
	installCommandEvidence(t, f)
	if out, err := store.ApplyPermissionReduction(f.ctx, decision); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original reduction", err)
	}
	s, err := apikeypg.NewService(f.pool, c)
	if err != nil {
		t.Fatal(err)
	}
	purgeAgedEvidence(t, f, s)
	before := journalCommands(t, f)
	out, err := store.ApplyPermissionReduction(f.ctx, decision)
	expectHorizon(t, f, "permission reduction", before, err)
	if out.Record != nil {
		t.Error("purged reduction retry disclosed a record")
	}
}

func TestCommandEvidencePurgedOrganizationArchiveRetry(t *testing.T) {
	x := setupOrganizationArchive(t)
	installCommandEvidence(t, x.native)
	x.issue(t, "evidence-archive")
	x.setState(t, "archived")
	command := commandID(t)
	if out, err := x.revoke(t, command, 0); err != nil || out.State != apikeypg.OrganizationArchiveComplete {
		t.Fatal("original archive batch", err)
	}
	purgeAgedEvidence(t, x.native, x.primary)
	before := journalCommands(t, x.native)
	_, err := x.revoke(t, command, 0)
	expectHorizon(t, x.native, "organization archive", before, err)
}
