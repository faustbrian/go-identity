//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
)

type expiryAdministratorPolicy struct{ administrator identity.UserID }

func (p expiryAdministratorPolicy) Evaluate(ctx context.Context, r authorization.Request) (authorization.Decision, error) {
	d, err := (&baselineEvaluator{}).Evaluate(ctx, r)
	if r.Action == "identity.apikey.delete-expired" {
		allowed := r.Tenant == baselineTenant && r.Subject.Kind == authorization.SubjectUser && string(r.Subject.ID) == string(p.administrator)
		allowed = allowed && (r.Resource.Type == "api-key-expiry-batch" && r.Resource.ID == baselineTenant || r.Resource.Type == "identity.request-admission" && r.Resource.ID == "identity.apikey.delete-expired" || r.Resource.Type == "identity.user" && string(r.Resource.ID) == string(p.administrator))
		d.Outcome = authorization.Deny
		if allowed {
			d.Outcome = authorization.Allow
		}
	}
	return d, err
}

func expiryConfig(t *testing.T, f nativeConsumerFixture) apikeypg.ServiceConfig {
	t.Helper()
	c := f.config
	snapshot, err := authorization.NewSnapshot(9, authorization.DenyOverrides, authorization.PolicyDefinition{ID: "expiry-administrator", Revision: 9, Evaluator: expiryAdministratorPolicy{administrator: f.user}})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := authorization.NewEngine(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	c.Authorization, err = authorization.NewDecisionService(engine)
	if err != nil {
		t.Fatal(err)
	}
	query, admission := *c.Coordinator.QueryPolicy, *c.Coordinator.AdmissionPolicy
	query.Authorization, admission.Authorization = c.Authorization, c.Authorization
	c.Coordinator.QueryPolicy, c.Coordinator.AdmissionPolicy = &query, &admission
	c.RequestKeys.Policy.Authorization = c.Authorization
	return c
}

func expiryKey(t *testing.T, text string) identity.IdempotencyKey {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func expiryLegacyService(t *testing.T, f nativeConsumerFixture) (*apikeypg.Service, apikeypg.ServiceConfig) {
	t.Helper()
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
	c := expiryConfig(t, f)
	spec := c.Configuration.Spec()
	spec.ID, spec.Algorithm, spec.State, spec.AllowLegacyNoExpiry = "legacy", apikey.AlgorithmLegacySHA256V1, apikey.ConfigurationVerifyOnly, true
	c.LegacyConfiguration, err = apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	c.ValidateCanonicalKeyID = func(ctx context.Context, id apikey.KeyID) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := apikey.ParseKeyID(string(id))
		return err
	}
	s, err := apikeypg.NewService(f.pool, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	if err := s.InitializeLegacyConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	return s, c
}

func expiryImport(t *testing.T, f nativeConsumerFixture, service *apikeypg.Service, c apikeypg.ServiceConfig, authentication apikey.Authentication, user identity.UserID, id string, expires time.Time, terminal bool) apikey.Record {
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
	record := apikey.Record{ID: apikey.KeyID(id), Owner: owner, Version: 3, AuthorityVersion: 2, ConfigurationID: spec.ID, ConfigurationRevision: spec.Revision, Name: "historical cleanup specimen", Status: apikey.KeyActive, Grant: []string{"invoice.read"}, CreatedAt: time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Microsecond), ExpiresAt: expires, RootID: apikey.KeyID(id), RootVersion: 2, PreviousID: "retained-predecessor", Issuer: spec.Issuer, Environment: spec.Environment, Audience: spec.Audience}
	if terminal {
		record.Status, record.Grant = apikey.KeyRevoked, []string{}
	}
	digest, _ := apikey.NewLegacyDigest(sha256.Sum256([]byte("cleanup-historical-" + id)))
	out, err := service.Import(f.ctx, apikey.ImportRequest{Authentication: authentication, IdempotencyKey: expiryKey(t, "cleanup-import-"+id), Record: record, Digest: digest, SourceID: "authenticated-source", SourceVersion: 1, Network: "192.0.2.44"})
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine historical import", err)
	}
	return record
}

func expiryStored(t *testing.T, f nativeConsumerFixture, id apikey.KeyID) []byte {
	t.Helper()
	var wire []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT record FROM identity_api_keys.keys WHERE tenant_id=$1 AND key_id=$2`, baselineTenant, string(id)).Scan(&wire); err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestDeleteExpiredEmptyAdministratorPageCommitsNativeCommand(t *testing.T) {
	f := setupNativeConsumer(t)
	service, _ := expiryLegacyService(t, f)
	request := apikey.DeleteExpiredRequest{Authentication: f.caller, IdempotencyKey: expiryKey(t, "cleanup-empty-administrator-page"), Limit: 1}
	out, err := service.DeleteExpired(f.ctx, request)
	if err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted || out.Deleted != 0 || out.NextCursor != "" {
		t.Fatal("empty administrator page did not commit its native command", err)
	}
	assertAttemptAudit(t, f.ctx, f.pool, out.Receipt.Binding.CommandID, "identity.api_key.delete_expired", audit.OutcomeSucceeded)
}

func TestDeleteExpiredLargeCanonicalRecordsStayWithinNativeReadBudget(t *testing.T) {
	f := setupNativeConsumer(t)
	service, c := expiryLegacyService(t, f)
	template := expiryImport(t, f, service, c, f.caller, f.user, "expiry-large-template", time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond), false)
	original := expiryStored(t, f, template.ID)
	grants := make([]string, 64)
	for i := range grants {
		grants[i] = fmt.Sprintf("%02d%s", i, strings.Repeat("&", 126))
	}
	encoded, err := json.Marshal(grants)
	if err != nil {
		t.Fatal(err)
	}
	large := bytes.Replace(original, []byte(`"Grant":["invoice.read"]`), append([]byte(`"Grant":`), encoded...), 1)
	large = bytes.Replace(large, []byte(`"Name":"historical cleanup specimen"`), []byte(`"Name":"canonical ☃ \u0026 budget"`), 1)
	if len(large) < 48<<10 || len(large) > 64<<10 {
		t.Fatal("large fixture missed the canonical native record bounds")
	}
	// Like the plan fixture, clones supply scale only. The genuine public
	// import above establishes the owner; no cloned row supplies admission.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_api_keys.keys(tenant_id,configuration_id,key_id,user_id,pepper_version,lookup_digest,record)
 SELECT tenant_id,configuration_id,'large-'||lpad(n::text,22,'0'),user_id,pepper_version,
 decode(md5(n::text)||md5(n::text),'hex'),
 convert_to(replace(convert_from($4::bytea,'UTF8'),$3,'large-'||lpad(n::text,22,'0')),'UTF8')
 FROM identity_api_keys.keys CROSS JOIN generate_series(1,30) n
 WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, baselineTenant, "legacy", string(template.ID), large); err != nil {
		t.Fatal(err)
	}
	var stored, projected []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT record,convert_from(record,'UTF8') FROM identity_api_keys.keys WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, baselineTenant, "legacy", "large-0000000000000000000001").Scan(&stored, &projected); err != nil || !bytes.Equal(stored, projected) {
		t.Fatal("text projection changed canonical UTF-8 bytes", err)
	}
	request := apikey.DeleteExpiredRequest{Authentication: f.caller, IdempotencyKey: expiryKey(t, "expiry-large-native-page"), Limit: 30}
	out, err := service.DeleteExpired(f.ctx, request)
	if err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted || out.Deleted != 30 || out.NextCursor == "" {
		t.Fatal("valid large canonical records exceeded a native subread budget", err)
	}
	replayed, err := service.DeleteExpired(f.ctx, request)
	if err != nil || replayed.Receipt.Binding != out.Receipt.Binding || replayed.Deleted != out.Deleted || replayed.NextCursor != out.NextCursor {
		t.Fatal("large canonical page replay changed its original result", err)
	}
	assertAttemptAudit(t, f.ctx, f.pool, out.Receipt.Binding.CommandID, "identity.api_key.delete_expired", audit.OutcomeSucceeded)
}

func TestDeleteExpiredGenuineAdministratorPagesAndExactReplay(t *testing.T) {
	f := setupNativeConsumer(t)
	service, c := expiryLegacyService(t, f)
	modern := metadataIssue(t, f, service, f.caller, "cleanup-unexpired-modern")
	other, otherUser := f.register()
	past := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	expired := expiryImport(t, f, service, c, f.caller, f.user, "a-expired", past, false)
	future := expiryImport(t, f, service, c, f.caller, f.user, "b-future", past.Add(48*time.Hour), false)
	noExpiry := expiryImport(t, f, service, c, f.caller, f.user, "c-no-expiry", time.Time{}, false)
	foreignOwner := expiryImport(t, f, service, c, other, otherUser, "d-other-owner-expired", past, false)
	terminal := expiryImport(t, f, service, c, f.caller, f.user, "e-existing-tombstone", past, true)
	unchanged := make(map[apikey.KeyID][]byte)
	for _, record := range []apikey.Record{modern, future, noExpiry, terminal} {
		unchanged[record.ID] = expiryStored(t, f, record.ID)
	}
	request := apikey.DeleteExpiredRequest{Authentication: f.caller, IdempotencyKey: expiryKey(t, "cleanup-first-modern-page"), Limit: 1}
	first, err := service.DeleteExpired(f.ctx, request)
	if err != nil || first.Receipt.Outcome != identity.CommitOutcomeCommitted || first.Deleted != 0 || first.NextCursor == "" {
		t.Fatal("zero-deletion page did not make bounded progress", err)
	}
	replayed, err := service.DeleteExpired(f.ctx, request)
	if err != nil || replayed.Receipt.Binding != first.Receipt.Binding || replayed.Deleted != first.Deleted || replayed.NextCursor != first.NextCursor {
		t.Fatal("original empty page replay changed its result", err)
	}
	denied := request
	denied.Authentication, denied.IdempotencyKey = other, expiryKey(t, "non-administrator-cleanup")
	if _, err := service.DeleteExpired(f.ctx, denied); !errors.Is(err, apikey.ErrDenied) {
		t.Fatal("ordinary key owner received tenant-wide cleanup authority", err)
	}
	conflict := request
	conflict.Limit++
	var conflictError identity.ConflictError
	if _, err := service.DeleteExpired(f.ctx, conflict); !errors.As(err, &conflictError) {
		t.Fatal("changed original batch intent did not conflict", err)
	}
	request.Cursor, request.IdempotencyKey = first.NextCursor, expiryKey(t, "cleanup-first-expired-page")
	second, err := service.DeleteExpired(f.ctx, request)
	if err != nil || second.Deleted != 1 || second.NextCursor == "" {
		t.Fatal("first expired page failed", err)
	}
	replayed, err = service.DeleteExpired(f.ctx, request)
	if err != nil || replayed.Receipt.Binding != second.Receipt.Binding || replayed.Deleted != second.Deleted || replayed.NextCursor != second.NextCursor {
		t.Fatal("committed expired page replay repeated or changed effects", err)
	}
	deleted := second.Deleted
	cursor := second.NextCursor
	for page := 0; cursor != "" && page < 8; page++ {
		request.Cursor, request.IdempotencyKey = cursor, expiryKey(t, fmt.Sprintf("cleanup-continuation-%d", page))
		out, err := service.DeleteExpired(f.ctx, request)
		if err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("native continuation failed", err)
		}
		deleted += out.Deleted
		cursor = out.NextCursor
	}
	if cursor != "" || deleted != 2 {
		t.Fatal("batch skipped or repeated an original expired credential")
	}
	for id, before := range unchanged {
		if !bytes.Equal(before, expiryStored(t, f, id)) {
			t.Fatal("future/no-expiry/terminal credential was changed", id)
		}
	}
	for _, original := range []apikey.Record{expired, foreignOwner} {
		var got struct {
			Status                                 apikey.KeyStatus
			Version, AuthorityVersion, RootVersion uint64
			PreviousID                             apikey.KeyID
			Owner                                  struct{ UserID identity.UserID }
			Grant                                  []string
		}
		if json.Unmarshal(expiryStored(t, f, original.ID), &got) != nil || got.Status != apikey.KeyRevoked || got.Version != original.Version+1 || got.AuthorityVersion != original.AuthorityVersion+1 || got.RootVersion != original.RootVersion+1 || got.PreviousID != original.PreviousID || got.Owner.UserID != original.Owner.Spec().UserID || len(got.Grant) != 0 {
			t.Fatal("cleanup did not preserve the genuine deny-all tombstone and owner lineage")
		}
	}
	assertAttemptAudit(t, f.ctx, f.pool, second.Receipt.Binding.CommandID, "identity.api_key.delete_expired", audit.OutcomeSucceeded)
	var count int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_api_keys.command_effects WHERE command_id=$1`, string(second.Receipt.Binding.CommandID)).Scan(&count); err != nil || count != 1 {
		t.Fatal("keyed replay duplicated the original effect")
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_api_keys.keys`).Scan(&count); err != nil || count != 6 {
		t.Fatal("cleanup physically removed credential history")
	}
}

func TestDeleteExpiredUnknownCommitReplaysOriginalCountWithoutAnotherMutation(t *testing.T) {
	f := setupNativeConsumer(t)
	service, c := expiryLegacyService(t, f)
	record := expiryImport(t, f, service, c, f.caller, f.user, "unknown-expired", time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond), false)
	fault := &legacyCommitFault{marker: []byte("INSERT INTO identity_api_keys.command_effects")}
	original := f.pool.Raw().Config().ConnConfig
	pool, err := database.Connect(f.ctx, database.Config{DSN: original.ConnString(), MaxConns: 4, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Database = original.Database
		config.ConnConfig.DialFunc = fault.dial
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error(err)
		}
	}()
	faulting, err := apikeypg.NewService(pool, c)
	if err != nil {
		t.Fatal(err)
	}
	request := apikey.DeleteExpiredRequest{Authentication: f.caller, IdempotencyKey: expiryKey(t, "expiry-lost-acknowledgement"), Limit: 500}
	out, err := faulting.DeleteExpired(f.ctx, request)
	var unknown identity.UnknownCommitError
	if !errors.As(err, &unknown) || !fault.hit.Load() || out.Deleted != 0 || out.NextCursor != "" {
		t.Fatal("lost commit acknowledgement exposed a guessed successful page", err)
	}
	before := expiryStored(t, f, record.ID)
	replayed, err := faulting.DeleteExpired(f.ctx, request)
	if err != nil || replayed.Receipt.Outcome != identity.CommitOutcomeCommitted || replayed.Deleted != 1 || replayed.NextCursor != "" || !bytes.Equal(before, expiryStored(t, f, record.ID)) {
		t.Fatal("unknown original recovery changed count/cursor or mutated the key twice", err)
	}
}
