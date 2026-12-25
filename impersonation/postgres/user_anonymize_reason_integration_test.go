//go:build integration

package impersonationpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// TestUserAnonymizeReasonWaitsForLiveGrantsThenErases proves the consumer
// keeps a live grant pending, keeps a grant with a held participant pending
// and held, erases every terminal grant naming the subject, leaves other
// grants alone, and converges to one Applied acknowledgement once the live
// grant becomes terminal.
func TestUserAnonymizeReasonWaitsForLiveGrantsThenErases(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	original := reasonAnonymizationFixture(t, ctx, pool)
	m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES
 ('m24-tenant','anon-user','active',1),('m24-tenant','support-admin','active',1),('m24-tenant','revoker','active',1),
 ('m24-tenant','other-user','active',1)`)
	now := time.Now().UTC().Truncate(time.Microsecond)
	grant := func(number uint64, requester, target identity.UserID, at time.Time) grantRecord {
		g := storageTestGrant(number)
		g.tenant, g.requester, g.target = "m24-tenant", requester, target
		g.requestedAt, g.expiresAt = at, at.Add(impersonation.ApprovalLifetime)
		m24Exec(t, ctx, pool, grantInsertSQL, grantInsertArgs(g)...)
		return g
	}
	past := now.Add(-time.Hour)
	expired := grant(1, "support-admin", "anon-user", past)
	revokedByAnon := grant(2, "other-user", "support-admin", past)
	m24Exec(t, ctx, pool, revocationTestInsertSQL, append(revocationTestArgs(revokedByAnon, 1)[:3], append([]any{"anon-user"}, revocationTestArgs(revokedByAnon, 1)[4:]...)...)...)
	live := grant(3, "support-admin", "anon-user", now)
	neighbor := grant(4, "support-admin", "other-user", past)

	config := reasonAnonymizationConfig(t)
	scope := reasonAnonymizationAdmission(t, ctx, pool, "anon-user", original, config)
	installReasonAnonymization(t, ctx, pool)
	worker := m24Must(NewUserAnonymizeReasonContributor(pool, config))
	if err := worker.CheckSchema(ctx); err != nil {
		t.Fatal("installed schema refused", err)
	}
	// A predicate replaced without the anonymization branch is refused.
	m24Exec(t, ctx, pool, `ALTER FUNCTION identity_impersonation.reject_empty_reason_insert() RENAME TO displaced_reject_empty_reason_insert`)
	if err := worker.CheckSchema(ctx); err == nil {
		t.Fatal("a missing reason predicate passed the schema check")
	}
	m24Exec(t, ctx, pool, `ALTER FUNCTION identity_impersonation.displaced_reject_empty_reason_insert() RENAME TO reject_empty_reason_insert`)
	payload := func(g grantRecord) int {
		t.Helper()
		var bytes int
		if err := pool.Raw().QueryRow(ctx, `SELECT octet_length(encrypted_payload) FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id=$2`,
			string(g.tenant), string(g.id)).Scan(&bytes); err != nil {
			t.Fatal(err)
		}
		return bytes
	}

	// The live grant keeps the consumer pending without a hold; every terminal
	// grant naming the subject is already erased, the neighbor is untouched.
	result, err := worker.Contribute(ctx, scope, 100)
	if err != nil || result.State != ReasonAnonymizationPending || result.Held {
		t.Fatalf("contribution with a live grant = %#v, %v", result, err)
	}
	if payload(expired) != 0 || payload(revokedByAnon) != 0 || payload(live) == 0 || payload(neighbor) == 0 {
		t.Fatal("terminal grants naming the subject were not erased, or a live or foreign grant was")
	}
	var revocationBytes int
	if err := pool.Raw().QueryRow(ctx, `SELECT octet_length(encrypted_payload) FROM identity_impersonation.revocations WHERE tenant_id=$1 AND grant_id=$2`,
		string(revokedByAnon.tenant), string(revokedByAnon.id)).Scan(&revocationBytes); err != nil || revocationBytes != 0 {
		t.Fatal("the subject's revocation reason was not erased", revocationBytes, err)
	}
	if _, err := worker.Status(ctx, scope); !errors.Is(err, ErrReasonAnonymizationCheckpointAbsent) {
		t.Fatal("pending work exposed a checkpoint", err)
	}

	// A terminal grant whose other participant is under a lawful hold keeps
	// the consumer pending and held, and its reason survives.
	m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version,legal_hold) VALUES('m24-tenant','held-admin','active',1,true)`)
	held := grant(5, "held-admin", "anon-user", past)
	m24Exec(t, ctx, pool, revocationTestInsertSQL, append(revocationTestArgs(live, 1)[:3], append([]any{"revoker"}, revocationTestArgs(live, 1)[4:]...)...)...)
	result, err = worker.Contribute(ctx, scope, 100)
	if err != nil || result.State != ReasonAnonymizationPending || !result.Held || payload(held) == 0 || payload(live) != 0 {
		t.Fatalf("contribution with a held participant = %#v, %v", result, err)
	}

	// A scheduled Resume pass still sees the held scope as pending.
	page, err := worker.Resume(ctx, "m24-tenant", kernel.UserAnonymizeCascadeScope{}, 10, 100)
	if err != nil || page.Examined != 1 || page.Pending != 1 || page.Completed != 0 {
		t.Fatalf("resume while held = %#v, %v", page, err)
	}
	// Once nothing blocks it, the next scheduled pass erases the rest and
	// acknowledges once, without any caller knowing the scope.
	m24Exec(t, ctx, pool, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='m24-tenant' AND user_id='held-admin'`)
	page, err = worker.Resume(ctx, "m24-tenant", kernel.UserAnonymizeCascadeScope{}, 10, 100)
	if err != nil || page.Examined != 1 || page.Completed != 1 || page.Next != scope || payload(held) != 0 || payload(neighbor) == 0 {
		t.Fatalf("scheduled resume = %#v, %v", page, err)
	}
	if page, err := worker.Resume(ctx, "m24-tenant", kernel.UserAnonymizeCascadeScope{}, 10, 100); err != nil || page.Examined != 0 {
		t.Fatalf("resume after completion = %#v, %v", page, err)
	}
	result, err = worker.Contribute(ctx, scope, 100)
	if err != nil || result.State != ReasonAnonymizationApplied {
		t.Fatalf("final contribution = %#v, %v", result, err)
	}
	ack := result.Acknowledgement.Record()
	if ack.ConsumerID != "identity/impersonation" || ack.Status != identity.LifecycleAcknowledgementApplied || ack.CascadeID != scope.CascadeID {
		t.Fatalf("acknowledgement = %#v", ack)
	}
	again, err := worker.Contribute(ctx, scope, 100)
	status, statusErr := worker.Status(ctx, scope)
	if err != nil || statusErr != nil || again.State != ReasonAnonymizationApplied || again.Acknowledgement.Record() != ack || status.Record() != ack {
		t.Fatal("retry or Status did not return the original acknowledgement", err, statusErr)
	}
	// Erased grants refuse new reason-bearing decisions.
	if _, err := pool.Raw().Exec(ctx, revocationTestInsertSQL, revocationTestArgs(expired, 1)...); err == nil {
		t.Fatal("an anonymized grant accepted a new reason-bearing revocation")
	}
}

// TestUserAnonymizeReasonMissingParticipantFailsClosed proves a grant whose
// other participant has no identity row is never erased and names that
// participant, and the scope completes once the row is back.
func TestUserAnonymizeReasonMissingParticipantFailsClosed(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	original := reasonAnonymizationFixture(t, ctx, pool)
	m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('m24-tenant','anon-user','active',1)`)
	g := storageTestGrant(9)
	g.tenant, g.requester, g.target = "m24-tenant", "vanished-admin", "anon-user"
	m24Exec(t, ctx, pool, grantInsertSQL, grantInsertArgs(g)...)
	config := reasonAnonymizationConfig(t)
	scope := reasonAnonymizationAdmission(t, ctx, pool, "anon-user", original, config)
	installReasonAnonymization(t, ctx, pool)
	worker := m24Must(NewUserAnonymizeReasonContributor(pool, config))
	var missing ReasonAnonymizationParticipantMissingError
	if _, err := worker.Contribute(ctx, scope, 100); !errors.As(err, &missing) || missing.Participant != "vanished-admin" || missing.Grant != g.id ||
		!errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("a missing participant did not fail closed by name", err)
	}
	var bytes int
	if err := pool.Raw().QueryRow(ctx, `SELECT octet_length(encrypted_payload) FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id=$2`, string(g.tenant), string(g.id)).Scan(&bytes); err != nil || bytes == 0 {
		t.Fatal("a grant with an unchecked participant was erased", err)
	}
	m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('m24-tenant','vanished-admin','active',1)`)
	if result, err := worker.Contribute(ctx, scope, 100); err != nil || result.State != ReasonAnonymizationApplied {
		t.Fatal("the scope did not complete once the participant row was back", err)
	}
}

// TestUserAnonymizeReasonNotApplicableWithoutGrants proves a subject that
// names no grant completes NotApplicable in one call.
func TestUserAnonymizeReasonNotApplicableWithoutGrants(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	original := reasonAnonymizationFixture(t, ctx, pool)
	m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('m24-tenant','anon-user','active',1)`)
	config := reasonAnonymizationConfig(t)
	scope := reasonAnonymizationAdmission(t, ctx, pool, "anon-user", original, config)
	installReasonAnonymization(t, ctx, pool)
	worker := m24Must(NewUserAnonymizeReasonContributor(pool, config))
	result, err := worker.Contribute(ctx, scope, 1)
	if err != nil || result.State != ReasonAnonymizationNotApplicable || result.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable {
		t.Fatalf("contribution without grants = %#v, %v", result, err)
	}
}

// TestUserAnonymizeReasonMigrationRefusesNarrowChains proves the migration
// cannot install on an impersonation prefix without reason retention.
func TestUserAnonymizeReasonMigrationRefusesNarrowChains(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	newM24ServiceFixture(t, ctx, pool)
	for _, migration := range m24Must((ConfigurableQuorumLifecycleMigrationSource{}).Load(ctx))[1:] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	history := m24Must((UserAnonymizeReasonMigrationSource{Version: 700}).Load(ctx))
	if _, err := pool.Raw().Exec(ctx, history[0].UpSQL()); err == nil {
		t.Fatal("reason anonymization installed on the v1-v11 chain")
	}
}

// reasonAnonymizationFixture installs the reason-retention chain and commits
// one genuine keyed impersonation request, whose command row the lifecycle
// admission copies, as the identity/i18n fixture does.
func reasonAnonymizationFixture(t *testing.T, ctx context.Context, pool *database.Pool) identity.CommandID {
	t.Helper()
	_, cfg, requester, _ := newM24ServiceFixture(t, ctx, pool)
	chain := m24Must((ReasonRetentionMigrationSource{}).Load(ctx))
	for _, migration := range chain[1:6] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	for _, migration := range m24Must((kernel.RequestKeyPreparationMigrationSource{
		Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 40}, Version: 41,
	}).Load(ctx)) {
		if migration.Version() >= 40 {
			m24Exec(t, ctx, pool, migration.UpSQL())
		}
	}
	policy := &m24KeyedRequestAuthorization{legacy: cfg.Authorization.(*m24Authorization)}
	cfg.Authorization = policy
	native := m24Must(NewService(pool, cfg))
	keys := m24Must(kernel.NewRequestKeyConfig("m24-keyed-request", [32]byte{93}, kernel.CommandQueryPolicy{
		Authorization: policy, Clock: cfg.Session.Validation.Clock, PolicyVersion: cfg.Policy.Version(),
	}))
	service := m24Must(NewKeyedRequestService(native, keys, KeyedRequestCustody{
		ConfigurationID: "m24-keyed-request-v1", ActiveKey: "m24-request-v1",
		Keys: map[string][]byte{"m24-request-v1": bytes.Repeat([]byte{94}, 32)},
	}))
	committed := m24Must(service.Request(ctx, KeyedRequestInput{
		Authentication: requester, Target: "target-user",
		Scope:    m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
		Reason:   m24Must(impersonation.NewReason("private support case request")),
		Duration: 10 * time.Minute, RequiredApprovals: 1, Network: "192.0.2.11",
		Key: m24Must(identity.NewIdempotencyKey([]byte("reason-anonymization-original"))),
	}))
	if committed.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine keyed request did not commit")
	}
	// The deployment then upgrades in place to the reason-retention chain.
	for _, migration := range chain[6:] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	return committed.Binding.CommandID
}

func installReasonAnonymization(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	for _, migration := range m24Must((UserAnonymizeReasonMigrationSource{Version: 700}).Load(ctx)) {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
}

func reasonAnonymizationConfig(t *testing.T) UserAnonymizeReasonConfig {
	t.Helper()
	key := m24Must(identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5}))
	return UserAnonymizeReasonConfig{MaximumDuration: 3 * time.Second,
		ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{37}}, RetentionPolicyVersion: 1,
		CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
}

// Only lifecycle admission is fixture-owned, copied from a genuine committed
// command; the grants and reasons come from native storage.
func reasonAnonymizationAdmission(t *testing.T, ctx context.Context, pool *database.Pool, user identity.UserID, original identity.CommandID, config UserAnonymizeReasonConfig) kernel.UserAnonymizeCascadeScope {
	return reasonAnonymizationTenantAdmission(t, ctx, pool, "m24-tenant", user, original, config)
}

func reasonAnonymizationTenantAdmission(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, user identity.UserID, original identity.CommandID, config UserAnonymizeReasonConfig) kernel.UserAnonymizeCascadeScope {
	t.Helper()
	privacy := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 500}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 501, ValidationVersion: 502}
	var installed bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity.user_anonymize_cascades') IS NOT NULL`).Scan(&installed); err != nil {
		t.Fatal(err)
	}
	for _, migration := range m24Must((kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 503}).Load(ctx)) {
		if migration.Version() >= 500 && !installed {
			m24Exec(t, ctx, pool, migration.UpSQL())
		}
	}
	id := m24Must(identity.NewCommandID())
	command, _ := base64.RawURLEncoding.DecodeString(string(id))
	prior, _ := base64.RawURLEncoding.DecodeString(string(original))
	cascade := m24Must(identity.NewCascadeID())
	event := sha256.Sum256([]byte("\xa4eclassilifecycleeindex\x00gprofileuidentity-effect-id-v1jcommand_idv" + string(id)))
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT $1,$3,'identity.user.anonymize',fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$2`, []any{command, prior, string(tenant)}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
 SELECT $1,$3,'identity.user.anonymize',state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at FROM identity.commands WHERE command_id=$2`, []any{command, prior, string(tenant)}},
		{`UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending',version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$2 AND user_id=$1`, []any{string(user), string(tenant)}},
		{`INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$2,1,user_id,$3,'identity.user.anonymize','identity-lifecycle-consumers-v1',$4,version-1,version,authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,legal_hold,legal_hold_version,1,$5,'identity.anonymization_requested.v1',1,transaction_timestamp(),transaction_timestamp()+interval '1 hour','pending'
 FROM identity.users WHERE tenant_id=$6 AND user_id=$1`, []any{string(user), string(cascade), command, config.ConsumerContract.Fingerprint[:], hex.EncodeToString(event[:]), string(tenant)}},
		{`INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES($3,$1,1,0,'identity/impersonation',1,$2)`, []any{string(cascade), config.ConsumerContract.Fingerprint[:], string(tenant)}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("seed exact primary lifecycle admission", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: user, CascadeID: cascade, Generation: 1}
}

// TestUserAnonymizeReasonResumeStaysInItsTenant proves a scheduled pass for
// one tenant neither reads nor completes another tenant's pending scope.
func TestUserAnonymizeReasonResumeStaysInItsTenant(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	original := reasonAnonymizationFixture(t, ctx, pool)
	m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('m24-tenant','anon-user','active',1),
 ('m24-tenant','foreign-contract-user','active',1),('other-tenant','anon-user','active',1)`)
	config := reasonAnonymizationConfig(t)
	mine := reasonAnonymizationTenantAdmission(t, ctx, pool, "m24-tenant", "anon-user", original, config)
	theirs := reasonAnonymizationTenantAdmission(t, ctx, pool, "other-tenant", "anon-user", original, config)
	// A scope frozen with another contract fails its own contribution; the
	// pass continues past it and reports the failure.
	foreign := config
	foreign.ConsumerContract.Fingerprint = [32]byte{38}
	reasonAnonymizationTenantAdmission(t, ctx, pool, "m24-tenant", "foreign-contract-user", original, foreign)
	installReasonAnonymization(t, ctx, pool)
	worker := m24Must(NewUserAnonymizeReasonContributor(pool, config))
	if _, err := worker.Resume(ctx, "m24-tenant", theirs, 10, 100); !errors.Is(err, impersonation.ErrInvalidInput) {
		t.Fatal("a foreign-tenant cursor was accepted", err)
	}
	page, err := worker.Resume(ctx, "m24-tenant", kernel.UserAnonymizeCascadeScope{}, 10, 100)
	if !errors.As(err, new(identity.ConflictError)) || page.Examined != 2 || page.Completed != 1 || page.Failed != 1 {
		t.Fatalf("tenant resume = %#v, %v", page, err)
	}
	if _, err := worker.Status(ctx, mine); err != nil {
		t.Fatal("the valid scope did not complete past the failed one", err)
	}
	if _, err := worker.Status(ctx, theirs); !errors.Is(err, ErrReasonAnonymizationCheckpointAbsent) {
		t.Fatal("another tenant's scope was completed", err)
	}
	page, err = worker.Resume(ctx, "other-tenant", kernel.UserAnonymizeCascadeScope{}, 10, 100)
	if err != nil || page.Examined != 1 || page.Next != theirs {
		t.Fatalf("other tenant resume = %#v, %v", page, err)
	}
}
