//go:build integration

package reference_test

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	emailpg "github.com/faustbrian/go-identity/email/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestReferencePostgresEmailDeletionLifecycleCheckpoint(t *testing.T) {
	fixture := &referenceEmailLifecycleDeletionFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailManagementResend: true, emailChangeCase: "graph", emailLifecycleDeletion: fixture}, true)
}

type referenceEmailLifecycleDeletionFixture struct{}

func (*referenceEmailLifecycleDeletionFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, user identity.UserID, cookies []*http.Cookie, csrfWire string, readSession func([]*http.Cookie) bool) {
	t.Helper()
	var verified int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind='email' AND verified`, otpTenant, string(user)).Scan(&verified); err != nil || verified != 2 {
		t.Fatal("deletion requires two genuinely verified email addresses", verified, err)
	}
	if len(cookies) != 1 || !readSession(cookies) {
		t.Fatal("fresh original password session required")
	}
	csrf, err := session.ParseCSRFToken(csrfWire)
	if err != nil {
		t.Fatal(err)
	}
	installReferenceEmailDeletion(t, ctx, f)
	// Foreign-owner control only; the two email rows above came from their real
	// registration and verification writers, never from fixture SQL.
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,display_value,verified,is_primary,version,verification_state,verification_version)
 VALUES($1,$2,'email-deletion-phone-control','phone','+358401234567','+358401234567',false,false,1,1,1)`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	scope, contracts := admitReferenceLocaleDeletion(t, ctx, f, features, c, user, bearer.NewBearerCredential(cookies[0].Value), csrf)
	if readSession(cookies) {
		t.Fatal("original session survived pending deletion authority")
	}
	var original, request, versionText, epochText string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT translate(rtrim(encode(command_key,'base64'),'='),'+/','-_'),translate(rtrim(encode(request_key,'base64'),'='),'+/','-_'),user_version::text,privacy_epoch::text FROM identity.deletion_cascades WHERE tenant_id=$1 AND user_id=$2 AND cascade_id=$3 AND generation=1`, otpTenant, string(user), string(scope.CascadeID)).Scan(&original, &request, &versionText, &epochText); err != nil {
		t.Fatal(err)
	}
	version, err := strconv.ParseUint(versionText, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := strconv.ParseUint(epochText, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x85})
	if err != nil {
		t.Fatal(err)
	}
	directory := c.PasswordSignup.Native.RegistrationDomain
	config := emailpg.DeletionCheckpointConfig{MaximumDuration: 2 * time.Second, Retirement: kernel.EmailDeletionRetirementConfig{ConsumerContract: contracts["identity/email"], RetentionPolicyVersion: 1, CurrentKeyVersion: directory.CurrentIdentifierKeyVersion, RetainedKeys: directory.RetainedIdentifierKeys, ReuseCooldown: 24 * time.Hour}, CurrentEvidenceKeyVersion: 5, RetainedEvidenceKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: evidence}}
	owner, err := features.EmailDeletionCheckpoints(config)
	if err != nil {
		t.Fatal(err)
	}
	command := email.LifecycleCheckpointCommand{Operation: email.LifecycleCheckpointDelete, TenantID: scope.TenantID, SubjectID: scope.UserID, SnapshotID: scope.CascadeID, Generation: scope.Generation, CommandID: identity.CommandID(original), ExpectedVersion: version, PrivacyEpoch: epoch, PolicyVersion: 1, ContributorVersion: contracts["identity/email"].Version}
	controls := func() string {
		t.Helper()
		var digest string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT md5(COALESCE(jsonb_agg(to_jsonb(i) ORDER BY i.user_id,i.identifier_id)::text,'')) FROM identity.identifiers i WHERE tenant_id=$1 AND (user_id<>$2 OR kind<>'email')`, otpTenant, string(user)).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	before := controls()
	deny := func() {
		t.Helper()
		for _, edit := range []func(*email.LifecycleCheckpointCommand){
			func(c *email.LifecycleCheckpointCommand) { c.CommandID = identity.CommandID(request) },
			func(c *email.LifecycleCheckpointCommand) { c.CommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
			func(c *email.LifecycleCheckpointCommand) { c.ExpectedVersion++ },
			func(c *email.LifecycleCheckpointCommand) { c.PrivacyEpoch++ },
			func(c *email.LifecycleCheckpointCommand) { c.Generation++ },
			func(c *email.LifecycleCheckpointCommand) { c.PolicyVersion++ },
			func(c *email.LifecycleCheckpointCommand) { c.ContributorVersion++ },
			func(c *email.LifecycleCheckpointCommand) { c.SubjectID = "other-subject" },
			func(c *email.LifecycleCheckpointCommand) { c.TenantID = "other-tenant" },
			func(c *email.LifecycleCheckpointCommand) { c.Operation = email.LifecycleCheckpointAnonymize },
		} {
			changed := command
			edit(&changed)
			r, err := owner.ContributeLifecycle(ctx, changed)
			if err == nil || r.Acknowledgement.Valid() || r.ContentDigest != ([32]byte{}) {
				t.Fatal("wrong original deletion scope accepted")
			}
		}
	}
	deny()
	for _, edit := range []func(*emailpg.DeletionCheckpointConfig){
		func(c *emailpg.DeletionCheckpointConfig) { c.Retirement.ConsumerContract.Fingerprint[0]++ },
		func(c *emailpg.DeletionCheckpointConfig) { c.Retirement.ConsumerContract.Version++ },
		func(c *emailpg.DeletionCheckpointConfig) { c.Retirement.RetentionPolicyVersion++ },
	} {
		changed := config
		edit(&changed)
		other, err := features.EmailDeletionCheckpoints(changed)
		if err != nil {
			t.Fatal(err)
		}
		r, err := other.ContributeLifecycle(ctx, command)
		if err == nil || r.Acknowledgement.Valid() || r.ContentDigest != ([32]byte{}) {
			t.Fatal("unfrozen deletion consumer acknowledged email")
		}
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	held, err := owner.ContributeLifecycle(ctx, command)
	if err != nil || held.Outcome != email.LifecycleCheckpointPending || !held.Held || held.Acknowledgement.Valid() || held.ContentDigest != ([32]byte{}) {
		t.Fatal("held deletion erased or acknowledged email", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `CREATE TABLE public.email_deletion_commit_probe(id text PRIMARY KEY); ALTER TABLE identity_email.deletion_checkpoints ADD CONSTRAINT email_deletion_commit_probe FOREIGN KEY(snapshot_id) REFERENCES public.email_deletion_commit_probe(id) DEFERRABLE INITIALLY DEFERRED`); err != nil {
		t.Fatal(err)
	}
	unknown, err := owner.ContributeLifecycle(ctx, command)
	if !errors.Is(err, emailpg.ErrLifecycleCheckpointOutcomeUnknown) || unknown.Outcome != email.LifecycleCheckpointOutcomeUnknown || unknown.Acknowledgement.Valid() || unknown.ContentDigest != ([32]byte{}) {
		t.Fatal("uncertain deletion commit disclosed provisional result", err)
	}
	var current, retired, checkpoints int
	counts := func() {
		t.Helper()
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind='email'),
 (SELECT count(*) FROM identity.identifier_retirements WHERE tenant_id=$1 AND user_id=$2 AND command_id=$3),
 (SELECT count(*) FROM identity_email.deletion_checkpoints WHERE tenant_id=$1 AND snapshot_id=$4)`, otpTenant, string(user), original, string(scope.CascadeID)).Scan(&current, &retired, &checkpoints); err != nil {
			t.Fatal(err)
		}
	}
	counts()
	if current != 2 || retired != 0 || checkpoints != 0 {
		t.Fatal("failed deletion checkpoint leaked email mutation prefix")
	}
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity_email.deletion_checkpoints DROP CONSTRAINT email_deletion_commit_probe;DROP TABLE public.email_deletion_commit_probe`); err != nil {
		t.Fatal(err)
	}
	first, err := owner.ContributeLifecycle(ctx, command)
	if err != nil || first.Outcome != email.LifecycleCheckpointApplied || first.RetiredCount != 2 || first.ContentDigest == ([32]byte{}) || !first.Acknowledgement.Valid() {
		t.Fatal("actual original deletion email effect failed", err)
	}
	counts()
	if current != 0 || retired != 2 || checkpoints != 1 {
		t.Fatal("deletion original-command exact-set/checkpoint mismatch")
	}
	replay, err := owner.ContributeLifecycle(ctx, command)
	if err != nil || replay.Command != command || replay.ContentDigest != first.ContentDigest || replay.RetiredCount != 2 || replay.Acknowledgement.Record() != first.Acknowledgement.Record() {
		t.Fatal("deletion retry inferred absence or changed original result", err)
	}
	reopened, err := features.EmailDeletionCheckpoints(config)
	if err != nil {
		t.Fatal(err)
	}
	replay, err = reopened.ContributeLifecycle(ctx, command)
	if err != nil || replay.Acknowledgement.Record() != first.Acknowledgement.Record() || replay.ContentDigest != first.ContentDigest {
		t.Fatal("deletion restart lost original checkpoint", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	if heldRepeat, err := reopened.ContributeLifecycle(ctx, command); err != nil || heldRepeat.Held || heldRepeat.Outcome != first.Outcome || heldRepeat.ContentDigest != first.ContentDigest || heldRepeat.Acknowledgement.Record() != first.Acknowledgement.Record() {
		t.Fatal("a hold placed after the checkpoint hid the recorded acknowledgement", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	deny()
	if before != controls() {
		t.Fatal("email deletion changed phone or neighbor identifiers")
	}
	var pending bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT u.status='suspended' AND u.privacy_disposition='deletion-pending' AND g.state='pending' AND NOT EXISTS(SELECT 1 FROM identity.deletion_consumers m WHERE m.tenant_id=g.tenant_id AND m.cascade_id=g.cascade_id AND m.applied_at IS NOT NULL) FROM identity.users u JOIN identity.deletion_cascades g USING(tenant_id,user_id) WHERE u.tenant_id=$1 AND u.user_id=$2 AND g.cascade_id=$3`, otpTenant, string(user), string(scope.CascadeID)).Scan(&pending); err != nil || !pending {
		t.Fatal("email consumer changed coordinator acknowledgement/closure authority", err)
	}
}

func installReferenceEmailDeletion(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	privacy := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 800}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 801, ValidationVersion: 802}
	anonymize := kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 803}
	for _, source := range []migrations.Source{kernel.DeletionMigrationSource{Base: anonymize, Version: 804}, passwordpg.DeletionConsumptionMigrationSource{Base: passwordpg.EmailReauthenticationMigrationSource{}, AddVersion: 805, ValidateVersion: 806, CutoverVersion: 807}, kernel.EmailAnonymizationRetirementMigrationSource{IndexVersion: 9801, CutoverVersion: 9802}, emailpg.DeletionCheckpointMigrationSource{Version: 9804}} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if step.Version() < 800 {
				continue
			}
			if step.TransactionMode() == migrations.TransactionModeNone {
				if _, err := f.pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal(step.Name(), err)
				}
			} else {
				tx, err := f.pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
					_ = tx.Rollback(ctx)
					t.Fatal(step.Name(), err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}
