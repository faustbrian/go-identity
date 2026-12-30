//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/jackc/pgx/v5"
)

// proveReferencePhoneLifecycleCheckpoint runs the native identity/phone
// anonymization owner on the same admitted cascade after the email owner.
// The phone schema comes from the real migration sources; the target's phone
// identifier and verification history are fixture rows, because the selected
// graph has no phone writer.
func proveReferencePhoneLifecycleCheckpoint(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, admitted identity.CommandResult) {
	t.Helper()
	// installReferenceLaneOwnerStorage installed the phone storage before
	// startup, the documented operator way.
	tenant, target := string(admitted.Binding.TenantID), string(admitted.Binding.UserID)
	var neighbor string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity.users WHERE tenant_id=$1 AND user_id<>$2 ORDER BY user_id LIMIT 1`, tenant, target).Scan(&neighbor); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []string{
		`INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,display_value,verified,is_primary,version,verification_state,verification_version)
 SELECT $1,$3,'phone-lifecycle-neighbor','phone','+358401234568','+358401234568',false,false,1,1,1 WHERE $2::text IS NOT NULL`,
		`INSERT INTO identity.phone_verification_tracking(tenant_id,user_id,command_id) VALUES($1,$2,'phone-lifecycle-target'),($1,$3,'phone-lifecycle-neighbor')`,
		`INSERT INTO identity.phone_verification_history(tenant_id,user_id,identifier_id,command_id,identifier_version,verification_version,state,removed,recorded_at,verified_at) VALUES
 ($1,$2,'email-lifecycle-phone-control','phone-lifecycle-target-1',1,1,1,false,clock_timestamp()-interval '2 hours',NULL),
 ($1,$2,'email-lifecycle-phone-control','phone-lifecycle-target-2',2,2,2,false,now()-interval '1 hour',now()-interval '1 hour'),
 ($1,$3,'phone-lifecycle-neighbor','phone-lifecycle-neighbor-1',1,1,1,false,clock_timestamp(),NULL)`,
	} {
		if _, err := f.pool.Raw().Exec(ctx, fixture, tenant, target, neighbor); err != nil {
			t.Fatal(err)
		}
	}
	neighbors := func() string {
		t.Helper()
		var digest string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT md5(concat(
 (SELECT jsonb_agg(to_jsonb(i) ORDER BY i.user_id,i.identifier_id)::text FROM identity.identifiers i WHERE tenant_id=$1 AND user_id<>$2),
 (SELECT jsonb_agg(to_jsonb(h) ORDER BY h.user_id,h.identifier_id,h.identifier_version)::text FROM identity.phone_verification_history h WHERE tenant_id=$1 AND user_id<>$2),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.user_id)::text FROM identity.phone_verification_tracking r WHERE tenant_id=$1 AND user_id<>$2)))`, tenant, target).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	originalNeighbors := neighbors()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(6, [32]byte{0x70})
	if err != nil {
		t.Fatal(err)
	}
	directory := c.PasswordSignup.Native.RegistrationDomain
	config := kernel.PhoneLifecycleConfig{MaximumDuration: 2 * time.Second, ConsumerContract: c.UserAnonymization.ConsumerContracts["identity/phone"], RetentionPolicyVersion: c.UserAnonymization.RetentionPolicyVersion,
		CurrentKeyVersion: directory.CurrentIdentifierKeyVersion, RetainedKeys: directory.RetainedIdentifierKeys, ReuseCooldown: 24 * time.Hour,
		CurrentEvidenceKeyVersion: 6, RetainedEvidenceKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{6: key}}
	owner, err := features.PhoneLifecycleCheckpoints(config)
	if err != nil {
		t.Fatal(err)
	}
	receipt := admitted.UserAnonymize
	command := kernel.PhoneLifecycleCommand{TenantID: admitted.Binding.TenantID, SubjectID: admitted.Binding.UserID, SnapshotID: receipt.CascadeID, Generation: receipt.Generation,
		CommandID: admitted.Binding.CommandID, ExpectedVersion: receipt.UserVersion, PrivacyEpoch: receipt.PrivacyEpoch}
	var phones, retirements, tracking, current, retired, checkpoints int
	readCounts := func() {
		t.Helper()
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind='phone'),
 (SELECT count(*) FROM identity.identifier_retirements WHERE tenant_id=$1 AND user_id=$2 AND kind='phone' AND command_id=$3),
 (SELECT count(*) FROM identity.phone_verification_tracking WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity.phone_verification_history WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity.phone_verification_history_retired WHERE tenant_id=$1),
 (SELECT count(*) FROM identity.phone_lifecycle_checkpoints WHERE tenant_id=$1 AND snapshot_id=$4)`, tenant, target, string(command.CommandID), string(command.SnapshotID)).Scan(
			&phones, &retirements, &tracking, &current, &retired, &checkpoints); err != nil {
			t.Fatal(err)
		}
	}
	// Before any phone checkpoint, the owner application reports the kernel's
	// retryable pending class and records nothing.
	pendingScope := kernel.UserAnonymizeCascadeScope{TenantID: command.TenantID, UserID: command.SubjectID, CascadeID: command.SnapshotID, Generation: command.Generation}
	if early, err := owner.ApplyToOwner(ctx, pendingScope); !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) || early != (kernel.AppliedUserAnonymizePhone{}) {
		t.Fatal("owner application before the phone checkpoint was not pending", err)
	}
	applications := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.user_anonymize_consumer_applications WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id='identity/phone'`, tenant, string(command.SnapshotID)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if applications() != 0 {
		t.Fatal("pending phone owner application recorded a row")
	}
	deny := func() {
		t.Helper()
		for name, edit := range map[string]func(*kernel.PhoneLifecycleCommand){
			"command":    func(c *kernel.PhoneLifecycleCommand) { c.CommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
			"version":    func(c *kernel.PhoneLifecycleCommand) { c.ExpectedVersion++ },
			"epoch":      func(c *kernel.PhoneLifecycleCommand) { c.PrivacyEpoch++ },
			"generation": func(c *kernel.PhoneLifecycleCommand) { c.Generation++ },
			"subject":    func(c *kernel.PhoneLifecycleCommand) { c.SubjectID = identity.UserID(neighbor) },
		} {
			changed := command
			edit(&changed)
			if result, err := owner.ContributeLifecycle(ctx, changed); err == nil || result.Acknowledgement.Valid() || result.ContentDigest != ([32]byte{}) {
				t.Fatal("altered original phone scope granted completion", name)
			}
		}
	}
	deny()
	if _, err := f.pool.Raw().Exec(ctx, `CREATE TABLE public.phone_lifecycle_commit_probe(id text PRIMARY KEY);
 ALTER TABLE identity.phone_lifecycle_checkpoints ADD CONSTRAINT phone_lifecycle_commit_probe FOREIGN KEY(snapshot_id) REFERENCES public.phone_lifecycle_commit_probe(id) DEFERRABLE INITIALLY DEFERRED`); err != nil {
		t.Fatal(err)
	}
	unknown, err := owner.ContributeLifecycle(ctx, command)
	if !errors.Is(err, kernel.ErrPhoneLifecycleCheckpointOutcomeUnknown) || unknown.Outcome != kernel.PhoneLifecycleOutcomeUnknown || unknown.Acknowledgement.Valid() || unknown.ContentDigest != ([32]byte{}) {
		t.Fatal("unknown commit disclosed a provisional phone result", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity.phone_lifecycle_checkpoints DROP CONSTRAINT phone_lifecycle_commit_probe;DROP TABLE public.phone_lifecycle_commit_probe`); err != nil {
		t.Fatal(err)
	}
	readCounts()
	if phones != 1 || retirements != 0 || tracking != 1 || current != 2 || retired != 0 || checkpoints != 0 {
		t.Fatal("failed checkpoint commit leaked a phone erasure prefix", phones, retirements, tracking, current, retired, checkpoints)
	}
	// identity/mfa erases first: a pending SMS factor on the target's phone
	// refuses this owner with no writes, and the exact command then succeeds
	// once the factor is in the revoked shape the MFA owner leaves behind.
	factor := installReferencePhoneLifecycleSMSFactor(t, ctx, f, tenant, target)
	if result, err := owner.ContributeLifecycle(ctx, command); !errors.Is(err, kernel.ErrPhoneLifecycleFactorPending) || result.Acknowledgement.Valid() || result.ContentDigest != ([32]byte{}) {
		t.Fatal("phone erasure ran while an SMS factor referenced the number", err)
	}
	readCounts()
	if phones != 1 || retirements != 0 || tracking != 1 || current != 2 || retired != 0 || checkpoints != 0 {
		t.Fatal("refused phone erasure wrote state", phones, retirements, tracking, current, retired, checkpoints)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.otp_factors SET state=3,identifier_id=NULL,identifier_version=NULL,verification_version=NULL,row_version=row_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`, tenant, target, factor); err != nil {
		t.Fatal(err)
	}
	first, err := owner.ContributeLifecycle(ctx, command)
	if err != nil || first.Outcome != kernel.PhoneLifecycleApplied || first.RetiredCount != 1 || first.HistoryCount != 2 || first.ContentDigest == ([32]byte{}) || !first.Acknowledgement.Valid() {
		t.Fatal("actual phone checkpoint failed", err, first.Outcome, first.RetiredCount, first.HistoryCount)
	}
	readCounts()
	if phones != 0 || retirements != 1 || tracking != 0 || current != 0 || retired != 2 || checkpoints != 1 {
		t.Fatal("phone erasure or checkpoint count is wrong", phones, retirements, tracking, current, retired, checkpoints)
	}
	replay, err := owner.ContributeLifecycle(ctx, command)
	if err != nil || replay.ContentDigest != first.ContentDigest || replay.RetiredCount != 1 || replay.HistoryCount != 2 || replay.Acknowledgement.Record() != first.Acknowledgement.Record() {
		t.Fatal("exact retry lost the original phone result", err)
	}
	// The synthetic SMS factor proved the pending refusal; remove it so no
	// genuine MFA owner meets a factor with no enrollment behind it (the MFA
	// output sweep refuses such an original as unproved).
	for _, statement := range []string{
		`DELETE FROM identity_mfa.otp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`,
		`DELETE FROM identity_mfa.factor_references WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND method='otp'`,
	} {
		if tag, err := f.pool.Raw().Exec(ctx, statement, tenant, target, factor); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("remove the synthetic SMS factor", err)
		}
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1 WHERE tenant_id=$1 AND user_id=$2`, tenant, target); err != nil {
		t.Fatal(err)
	}
	// The native hold writer advances privacy on placement; the admission cut
	// accepts exactly that step.
	if heldRepeat, err := owner.ContributeLifecycle(ctx, command); err != nil || heldRepeat.Held || heldRepeat.Outcome != first.Outcome || heldRepeat.ContentDigest != first.ContentDigest || heldRepeat.Acknowledgement.Record() != first.Acknowledgement.Record() {
		t.Fatal("a hold placed after the checkpoint hid the recorded acknowledgement", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, tenant, target); err != nil {
		t.Fatal(err)
	}
	deny()
	if neighbors() != originalNeighbors {
		t.Fatal("phone checkpoint changed another user's phone state")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: command.TenantID, UserID: command.SubjectID, CascadeID: command.SnapshotID, Generation: command.Generation}
	native, err := kernel.NewPhoneLifecycleContributor(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	read, readErr := native.ReadUserAnonymizePhoneCompletion(ctx, tx, scope)
	next := scope
	next.Generation++
	_, nextErr := native.ReadUserAnonymizePhoneCompletion(ctx, tx, next)
	_ = tx.Rollback(ctx)
	if readErr != nil || read.Record() != first.Acknowledgement.Record() || !errors.Is(nextErr, kernel.ErrPhoneLifecycleCheckpointAbsent) {
		t.Fatal("borrowed completion read did not return the exact stored acknowledgement", readErr, nextErr)
	}
	// The identity owner records that exact checkpoint once, through the
	// catalog's own owner-application chain.
	if _, err := owner.ApplicationStatus(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizePhoneApplicationAbsent) {
		t.Fatal("phone owner application existed before it was applied", err)
	}
	applied, err := owner.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != first.Acknowledgement.Record().Digest || applied.EvidenceKeyVersion != 6 || applied.AppliedAt.IsZero() {
		t.Fatal("phone owner application did not record the original checkpoint", err)
	}
	reapplied, reErr := owner.ApplyToOwner(ctx, scope)
	status, statusErr := owner.ApplicationStatus(ctx, scope)
	if reErr != nil || statusErr != nil || reapplied != applied || status != applied || applications() != 1 {
		t.Fatal("phone owner application was not recorded exactly once", reErr, statusErr)
	}
	var bounded bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT bool_and(removed AND key_version=$4 AND reuse_until-retired_at=interval '1 day') FROM identity.identifier_retirements WHERE tenant_id=$1 AND user_id=$2 AND kind='phone' AND command_id=$3)
 AND (SELECT bool_and(key_version=$4 AND retain_until-retired_at=interval '1 day') FROM identity.phone_verification_history_retired WHERE tenant_id=$1)
 AND NOT EXISTS(SELECT 1 FROM identity.phone_verification_history_retired WHERE tenant_id=$1 AND (position(convert_to($2,'UTF8') in identifier_digest)>0 OR position(convert_to('email-lifecycle-phone-control','UTF8') in identifier_digest)>0))`,
		tenant, target, string(command.CommandID), int64(directory.CurrentIdentifierKeyVersion)).Scan(&bounded); err != nil || !bounded {
		t.Fatal("retired phone state lost its key, cooldown or retention bound", err)
	}
	if purged, err := owner.PurgeExpiredPhoneVerificationHistory(ctx, command.TenantID, 10); err != nil || purged != 0 {
		t.Fatal("purge removed retained phone history before its bound", err, purged)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.phone_verification_history_retired SET retired_at=retired_at-interval '2 days',retain_until=retain_until-interval '2 days'
 WHERE tenant_id=$1 AND identifier_version=1`, tenant); err != nil {
		t.Fatal(err)
	}
	if purged, err := owner.PurgeExpiredPhoneVerificationHistory(ctx, command.TenantID, 10); err != nil || purged != 1 {
		t.Fatal("purge did not remove exactly the expired retained row", err, purged)
	}
	readCounts()
	if retired != 1 {
		t.Fatal("purge removed an unexpired row", retired)
	}
	// Storage altered after startup fails closed inside the operation.
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity.phone_verification_history_retired ADD COLUMN storage_probe integer`); err != nil {
		t.Fatal(err)
	}
	var storage reference.UserAnonymizationOwnerStorageError
	if _, err := owner.PurgeExpiredPhoneVerificationHistory(ctx, command.TenantID, 10); !errors.As(err, &storage) || storage.Consumer != "identity/phone" {
		t.Fatal("altered phone storage did not refuse the operation", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity.phone_verification_history_retired DROP COLUMN storage_probe`); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.ApplyToOwner(ctx, scope); err != nil {
		t.Fatal("restored phone storage still refused", err)
	}
	// A disabled immutability trigger fails closed too.
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity.phone_lifecycle_checkpoints DISABLE TRIGGER keep_phone_lifecycle_checkpoint`); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.ApplyToOwner(ctx, scope); !errors.As(err, &storage) || storage.Consumer != "identity/phone" {
		t.Fatal("disabled phone checkpoint trigger did not refuse the operation", err)
	}
	// A replica-only trigger never fires in an origin session: refused too.
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity.phone_lifecycle_checkpoints ENABLE REPLICA TRIGGER keep_phone_lifecycle_checkpoint`); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.ApplyToOwner(ctx, scope); !errors.As(err, &storage) || storage.Consumer != "identity/phone" {
		t.Fatal("replica-only phone checkpoint trigger did not refuse the operation", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity.phone_lifecycle_checkpoints ENABLE TRIGGER keep_phone_lifecycle_checkpoint`); err != nil {
		t.Fatal(err)
	}
}

// installReferencePhoneLifecycleSMSFactor installs the real MFA factor
// reference and OTP factor migrations when the selected graph lacks them, then
// adds one pending SMS factor on the target's phone, created by an existing
// identity.mfa.enable command of the tenant.
func installReferencePhoneLifecycleSMSFactor(t *testing.T, ctx context.Context, f liveStores, tenant, target string) string {
	t.Helper()
	steps, err := (mfapg.OTPFactorMigrationSource{Base: mfapg.FactorReferenceMigrationSource{Base: mfapg.TOTPFactorMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 13}, Version: 14}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i, table := range []string{"identity_mfa.factor_references", "identity_mfa.otp_factors"} {
		i += len(steps) - 2
		var present bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&present); err != nil {
			t.Fatal(err)
		}
		if present {
			continue
		}
		if _, err := f.pool.Raw().Exec(ctx, steps[i].UpSQL()); err != nil {
			t.Fatal(steps[i].Name(), err)
		}
	}
	const factor = "UGhvbmVMaWZlY3ljbGVTTQ"
	// The factor's creating command is a dedicated committed enable command,
	// never a real enrollment's: borrowing one would attach this synthetic
	// factor to that enrollment's original (and, if the enrollment created an
	// OTP factor, collide with it).
	command := bytes.Repeat([]byte{0x5c}, 16)
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.mfa.enable',decode(repeat('5c',32),'hex'),1,decode('a0','hex'));
INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,result_version,terminal_class,result,terminal_at)
 VALUES($1,$2,'identity.mfa.enable','committed',1,1,$1,now(),now(),now(),now(),1,'committed',decode('a0','hex'),now())`,
		pgx.QueryExecModeSimpleProtocol, command, tenant); err != nil {
		t.Fatal("the SMS factor fixture's own enable command", err)
	}
	tag, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,created_command_id,created_purpose,created_at,enrollment_expires_at)
 SELECT i.tenant_id,i.user_id,$3::text,1,1,1,'sms',i.identifier_id,i.version,i.verification_version,$4::bytea,'identity.mfa.enable',clock_timestamp(),clock_timestamp()+interval '10 minutes'
 FROM identity.identifiers i
 WHERE i.tenant_id=$1::text AND i.user_id=$2::text AND i.identifier_id='email-lifecycle-phone-control'`, tenant, target, factor, command)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("pending SMS factor fixture", err)
	}
	return factor
}
