//go:build integration

package reference_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	emailpg "github.com/faustbrian/go-identity/email/postgres"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	primitive "github.com/faustbrian/go-password/v2"
)

const referenceEmailLifecycleCheckpointTest = "TestReferencePostgresEmailAnonymizationLifecycleCheckpoint"

func selectedReferenceEmailLifecycleCheckpoint(t *testing.T) bool {
	return t.Name() == referenceEmailLifecycleCheckpointTest || t.Name() == referenceUserAnonymizationSettlementTest ||
		t.Name() == referenceUserAnonymizationSettlementNeverComposedTest || t.Name() == referenceUserAnonymizationMFASettlementTest
}

func TestReferencePostgresEmailAnonymizationLifecycleCheckpoint(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true, emailManagementResend: true, emailChangeCase: "graph"}, true)
}

func configureReferenceEmailLifecycleCheckpointCounters(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	// The proof records the email checkpoint through the catalog's own
	// owner-application chain, selected by this one switch.
	c.UserAnonymization.EnableEmailOwnerApplication = true
	counter := *c.PasswordSignup.Counters.CommandCounters
	bind := func(config *riskpg.Config, action risk.Action) {
		admitted, err := counter.Policy.Admit(action)
		if err != nil {
			t.Fatal("selected email lifecycle risk profile", err)
		}
		config.CommandCounters, config.PolicyVersion = &counter, admitted.PolicyVersion
	}
	// Every owner that charges an MFA operation binds this one counter set:
	// two owners of one operation under different key material are refused
	// by the counter key history at their second charge.
	bind(&c.MFAEnrollment.Native.Counters, "identity.mfa.enable")
	if c.MFAOTPEnrollment != nil {
		bind(&c.MFAOTPEnrollment.Native.Counters, "identity.mfa.enable")
	}
	if c.PasswordSignin.OTP != nil {
		bind(&c.PasswordSignin.OTP.Counters, "identity.mfa.otp-send")
	}
	if c.PasswordSignin.TOTP != nil {
		bind(&c.PasswordSignin.TOTP.Counters, "identity.mfa.totp-verify")
	}
	if c.PasswordSignin.Recovery != nil {
		bind(&c.PasswordSignin.Recovery.Counters, "identity.mfa.recovery-use")
	}
	if c.Passkey != nil {
		bind(&c.Passkey.Protected, "identity.passkey.register-options")
		if c.Passkey.TOTP != nil {
			bind(&c.Passkey.TOTP.Completion.Counters, "identity.mfa.totp-verify")
		}
	}
}

type referenceEmailLifecycleSigninObservation struct {
	transport http.RoundTripper
	cookies   []*http.Cookie
	csrf      string
}

func (o *referenceEmailLifecycleSigninObservation) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := o.transport.RoundTrip(r)
	if err == nil && r.URL.Path == "/v1/password/signin" && response.StatusCode == http.StatusOK {
		o.cookies, o.csrf = response.Cookies(), response.Header.Get("X-CSRF-Token")
	}
	return response, err
}

func renewReferenceEmailLifecycleCheckpointSession(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, client *http.Client, base, origin, identifier, password string, human *organizationTestHuman) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	old, err := session.ParseToken(human.cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	oldCredential, err := session.NewCredential(session.CredentialCookie, old)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: oldCredential}); err == nil && result.Authenticated {
		t.Fatal("address attachment left stale identifier authority authenticated")
	}
	observer := &referenceEmailLifecycleSigninObservation{transport: client.Transport}
	if observer.transport == nil {
		observer.transport = http.DefaultTransport
	}
	selected := *client
	selected.Transport = observer
	selected.Jar = nil
	login, _ := referencePasswordLogin(t, ctx, f, &selected, base, origin, nil, c.PasswordSignin.Native, password, identifier)
	if !login.SignedIn || len(observer.cookies) != 1 || observer.csrf == "" || observer.cookies[0].Value == human.cookies[0].Value {
		t.Fatal("native signin did not renew original target custody")
	}
	renewed := organizationHumanFromSession(t, ctx, sessions, observer.cookies, observer.csrf)
	if renewed.user != human.user {
		t.Fatal("native signin changed target identity")
	}
	*human = renewed
}

func prepareReferenceEmailLifecycleCheckpoint(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, user organizationTestHuman, rawPassword, origin string) {
	t.Helper()
	if len(user.cookies) != 1 {
		t.Fatal("missing original target cookie")
	}
	csrf, err := session.ParseCSRFToken(user.csrf)
	if err != nil {
		t.Fatal(err)
	}
	proofOwner, err := features.CookiePasswordVerification()
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user.user)}, Action: "identity.email.verification-send", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user.user)}}}
	proofCaller := caller.Clone()
	proofCaller.Request.Action = "identity.password.verify"
	proofCaller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: "identity.password.verify"}
	secret, err := primitive.NewSecret([]byte(rawPassword))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	credential := auth.NewBearerCredential(user.cookies[0].Value)
	proof, err := proofOwner.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{TenantID: otpTenant, Session: credential, Password: secret, Target: password.VerificationTarget{Purpose: "identity.password.verify", Action: "identity.email.verification-send", Audience: "reference-managed-email"}, Caller: proofCaller, Network: "127.0.0.1", Device: "email-lifecycle"}, CSRFToken: csrf})
	if err != nil {
		t.Fatal("real target password proof", err)
	}
	owner, err := features.EmailVerification()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identity.NewCommandID()
	added, err := owner.VerificationSend(ctx, passwordpg.EmailManagementRequest{Primary: passwordpg.EmailPrimaryRequest{TenantID: otpTenant, CommandID: id, AddressID: "email-lifecycle-second", Session: credential, CSRFToken: csrf, Proof: proof.Proof, Caller: caller}, Address: "email-lifecycle-second@example.invalid", CallbackURL: origin + "/login", Network: "127.0.0.1"})
	if err != nil || added.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("second actual native email attachment", err)
	}
	// This unverified phone is a foreign-owner fixture control, not a claimed
	// phone/signin authority; both actual email addresses used native writers.
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,display_value,verified,is_primary,version,verification_state,verification_version)
 VALUES($1,$2,'email-lifecycle-phone-control','phone','+358401234567','+358401234567',false,false,1,1,1)`, string(otpTenant), string(user.user)); err != nil {
		t.Fatal(err)
	}
	var addresses int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind='email'`, string(otpTenant), string(user.user)).Scan(&addresses); err != nil || addresses != 2 {
		t.Fatal("selected target requires two actual email identifiers", err, addresses)
	}
}

func proveReferenceEmailLifecycleCheckpoint(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, admitted identity.CommandResult) {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x65})
	if err != nil {
		t.Fatal(err)
	}
	directory := c.PasswordSignup.Native.RegistrationDomain
	config := emailpg.LifecycleCheckpointConfig{MaximumDuration: 2 * time.Second, Retirement: kernel.EmailAnonymizationRetirementConfig{ConsumerContract: c.UserAnonymization.ConsumerContracts["identity/email"], RetentionPolicyVersion: c.UserAnonymization.RetentionPolicyVersion, CurrentKeyVersion: directory.CurrentIdentifierKeyVersion, RetainedKeys: directory.RetainedIdentifierKeys, ReuseCooldown: 24 * time.Hour}, CurrentEvidenceKeyVersion: 5, RetainedEvidenceKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
	owner, err := features.EmailLifecycleCheckpoints(config)
	if err != nil {
		t.Fatal(err)
	}
	receipt := admitted.UserAnonymize
	command := email.LifecycleCheckpointCommand{Operation: email.LifecycleCheckpointAnonymize, TenantID: admitted.Binding.TenantID, SubjectID: admitted.Binding.UserID, SnapshotID: receipt.CascadeID, Generation: receipt.Generation, CommandID: admitted.Binding.CommandID, ExpectedVersion: receipt.UserVersion, PrivacyEpoch: receipt.PrivacyEpoch, PolicyVersion: receipt.RetentionPolicyVersion, ContributorVersion: config.Retirement.ConsumerContract.Version}
	controls := func() string {
		t.Helper()
		var digest string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT md5(COALESCE(jsonb_agg(to_jsonb(i) ORDER BY i.user_id,i.identifier_id)::text,'')) FROM identity.identifiers i WHERE tenant_id=$1 AND (user_id<>$2 OR kind<>'email')`, string(command.TenantID), string(command.SubjectID)).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	originalControls := controls()
	held, err := owner.ContributeLifecycle(ctx, command)
	if err != nil || held.Outcome != email.LifecycleCheckpointPending || !held.Held || held.Acknowledgement.Valid() {
		t.Fatal("current native hold failed", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(command.TenantID), string(command.SubjectID)); err != nil {
		t.Fatal(err)
	}
	// Before any email checkpoint exists, the owner application reports the
	// kernel's retryable pending class and records nothing.
	pendingScope := kernel.UserAnonymizeCascadeScope{TenantID: command.TenantID, UserID: identity.UserID(command.SubjectID), CascadeID: identity.CascadeID(command.SnapshotID), Generation: command.Generation}
	if early, err := owner.ApplyToOwner(ctx, pendingScope); !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) || early != (kernel.AppliedUserAnonymizeEmail{}) {
		t.Fatal("owner application before the email checkpoint was not pending", err)
	}
	var earlyApplications int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.user_anonymize_consumer_applications WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id='identity/email'`, string(pendingScope.TenantID), string(pendingScope.CascadeID)).Scan(&earlyApplications); err != nil || earlyApplications != 0 {
		t.Fatal("pending owner application recorded a row", err, earlyApplications)
	}
	deny := func() {
		t.Helper()
		for _, edit := range []func(*email.LifecycleCheckpointCommand){func(c *email.LifecycleCheckpointCommand) { c.CommandID = "AwMDAwMDAwMDAwMDAwMDAw" }, func(c *email.LifecycleCheckpointCommand) { c.ExpectedVersion++ }, func(c *email.LifecycleCheckpointCommand) { c.PrivacyEpoch++ }, func(c *email.LifecycleCheckpointCommand) { c.Generation++ }, func(c *email.LifecycleCheckpointCommand) { c.PolicyVersion++ }, func(c *email.LifecycleCheckpointCommand) { c.ContributorVersion++ }, func(c *email.LifecycleCheckpointCommand) { c.SubjectID = "other-subject" }} {
			changed := command
			edit(&changed)
			result, err := owner.ContributeLifecycle(ctx, changed)
			if err == nil || result.Acknowledgement.Valid() || result.ContentDigest != ([32]byte{}) {
				t.Fatal("altered original email lifecycle scope granted completion")
			}
		}
	}
	deny()
	if _, err := f.pool.Raw().Exec(ctx, `CREATE TABLE public.email_lifecycle_commit_probe(id text PRIMARY KEY);
 ALTER TABLE identity_email.lifecycle_checkpoints ADD CONSTRAINT email_lifecycle_commit_probe FOREIGN KEY(snapshot_id) REFERENCES public.email_lifecycle_commit_probe(id) DEFERRABLE INITIALLY DEFERRED`); err != nil {
		t.Fatal(err)
	}
	unknown, err := owner.ContributeLifecycle(ctx, command)
	if !errors.Is(err, emailpg.ErrLifecycleCheckpointOutcomeUnknown) || unknown.Outcome != email.LifecycleCheckpointOutcomeUnknown || unknown.Acknowledgement.Valid() || unknown.ContentDigest != ([32]byte{}) {
		t.Fatal("unknown commit disclosed provisional email result", err)
	}
	var current, retired, checkpoints int
	readCounts := func() {
		t.Helper()
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND kind='email'),
 (SELECT count(*) FROM identity.identifier_retirements WHERE tenant_id=$1 AND user_id=$2 AND command_id=$3),
 (SELECT count(*) FROM identity_email.lifecycle_checkpoints WHERE tenant_id=$1 AND snapshot_id=$4)`, string(command.TenantID), string(command.SubjectID), string(command.CommandID), string(command.SnapshotID)).Scan(&current, &retired, &checkpoints); err != nil {
			t.Fatal(err)
		}
	}
	readCounts()
	if current != 2 || retired != 0 || checkpoints != 0 {
		t.Fatal("failed checkpoint commit leaked a retirement/removal prefix")
	}
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity_email.lifecycle_checkpoints DROP CONSTRAINT email_lifecycle_commit_probe;DROP TABLE public.email_lifecycle_commit_probe`); err != nil {
		t.Fatal(err)
	}
	first, err := owner.ContributeLifecycle(ctx, command)
	if err != nil || first.Outcome != email.LifecycleCheckpointApplied || first.RetiredCount != 2 || first.ContentDigest == ([32]byte{}) || !first.Acknowledgement.Valid() {
		t.Fatal("actual two-address checkpoint failed", err)
	}
	readCounts()
	if current != 0 || retired != 2 || checkpoints != 1 {
		t.Fatal("original-command set or checkpoint count is wrong")
	}
	replay, err := owner.ContributeLifecycle(ctx, command)
	if err != nil || replay.Command != command || replay.ContentDigest != first.ContentDigest || replay.RetiredCount != 2 || replay.Acknowledgement.Record() != first.Acknowledgement.Record() {
		t.Fatal("exact retry lost original email result", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1 WHERE tenant_id=$1 AND user_id=$2`, string(command.TenantID), string(command.SubjectID)); err != nil {
		t.Fatal(err)
	}
	// The native hold writer advances privacy on placement; the admission cut
	// accepts exactly that step.
	if heldRepeat, err := owner.ContributeLifecycle(ctx, command); err != nil || heldRepeat.Held || heldRepeat.Outcome != first.Outcome || heldRepeat.ContentDigest != first.ContentDigest || heldRepeat.Acknowledgement.Record() != first.Acknowledgement.Record() {
		t.Fatal("a hold placed after the checkpoint hid the recorded acknowledgement", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(command.TenantID), string(command.SubjectID)); err != nil {
		t.Fatal(err)
	}
	reopened, err := features.EmailLifecycleCheckpoints(config)
	if err != nil {
		t.Fatal(err)
	}
	replay, err = reopened.ContributeLifecycle(ctx, command)
	if err != nil || replay.Acknowledgement.Record() != first.Acknowledgement.Record() || replay.ContentDigest != first.ContentDigest {
		t.Fatal("restart lost original checkpoint", err)
	}
	// The trusted completion source reads that same checkpoint back inside a
	// borrowed transaction on the same primary, unchanged; another generation
	// has none.
	native, err := emailpg.NewLifecycleCheckpointContributor(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: command.TenantID, UserID: identity.UserID(command.SubjectID), CascadeID: identity.CascadeID(command.SnapshotID), Generation: command.Generation}
	completion, completionErr := native.ReadUserAnonymizeEmailCompletion(ctx, tx, scope)
	scope.Generation++
	_, absentErr := native.ReadUserAnonymizeEmailCompletion(ctx, tx, scope)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if completionErr != nil || completion.Record() != first.Acknowledgement.Record() || !errors.Is(absentErr, emailpg.ErrLifecycleCheckpointAbsent) {
		t.Fatal("email completion source did not return its original checkpoint", completionErr, absentErr)
	}
	// The identity owner records that exact checkpoint once, through the
	// catalog's own owner-application history.
	scope.Generation--
	if _, err := owner.ApplicationStatus(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeEmailApplicationAbsent) {
		t.Fatal("email owner application existed before it was applied", err)
	}
	applied, err := owner.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != first.Acknowledgement.Record().Digest || applied.EvidenceKeyVersion != 5 || applied.AppliedAt.IsZero() {
		t.Fatal("email owner application did not record the original checkpoint", err)
	}
	reapplied, err := owner.ApplyToOwner(ctx, scope)
	status, statusErr := owner.ApplicationStatus(ctx, scope)
	var applications int
	if countErr := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.user_anonymize_consumer_applications WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id='identity/email'`, string(scope.TenantID), string(scope.CascadeID)).Scan(&applications); countErr != nil {
		t.Fatal(countErr)
	}
	if err != nil || statusErr != nil || reapplied != applied || status != applied || applications != 1 {
		t.Fatal("email owner application was not recorded exactly once", err, statusErr, applications)
	}
	// Storage altered after startup fails closed inside the operation.
	if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER keep_email_lifecycle_checkpoint ON identity_email.lifecycle_checkpoints`); err != nil {
		t.Fatal(err)
	}
	var storage reference.UserAnonymizationOwnerStorageError
	// Re-apply reads the checkpoint through the completion source, which
	// verifies the storage inside the same transaction.
	if _, err := owner.ApplyToOwner(ctx, scope); !errors.As(err, &storage) || storage.Consumer != "identity/email" {
		t.Fatal("altered email storage did not refuse the operation", err)
	}
	// Re-created with other events, it still refuses.
	if _, err := f.pool.Raw().Exec(ctx, `CREATE TRIGGER keep_email_lifecycle_checkpoint BEFORE DELETE ON identity_email.lifecycle_checkpoints FOR EACH ROW EXECUTE FUNCTION identity_email.keep_lifecycle_checkpoint()`); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.ApplyToOwner(ctx, scope); !errors.As(err, &storage) || storage.Consumer != "identity/email" {
		t.Fatal("email checkpoint trigger with other events did not refuse the operation", err)
	}
	// A WHEN condition keeps the same timing and events but can skip rows.
	if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER keep_email_lifecycle_checkpoint ON identity_email.lifecycle_checkpoints;
CREATE TRIGGER keep_email_lifecycle_checkpoint BEFORE UPDATE OR DELETE ON identity_email.lifecycle_checkpoints FOR EACH ROW WHEN (OLD.retired_count > 0) EXECUTE FUNCTION identity_email.keep_lifecycle_checkpoint()`); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.ApplyToOwner(ctx, scope); !errors.As(err, &storage) || storage.Consumer != "identity/email" {
		t.Fatal("conditional email checkpoint trigger did not refuse the operation", err)
	}
	// A column list keeps the same timing and events but skips other updates.
	if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER keep_email_lifecycle_checkpoint ON identity_email.lifecycle_checkpoints;
CREATE TRIGGER keep_email_lifecycle_checkpoint BEFORE UPDATE OF retired_count OR DELETE ON identity_email.lifecycle_checkpoints FOR EACH ROW EXECUTE FUNCTION identity_email.keep_lifecycle_checkpoint()`); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.ApplyToOwner(ctx, scope); !errors.As(err, &storage) || storage.Consumer != "identity/email" {
		t.Fatal("column-list email checkpoint trigger did not refuse the operation", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER keep_email_lifecycle_checkpoint ON identity_email.lifecycle_checkpoints;
CREATE TRIGGER keep_email_lifecycle_checkpoint BEFORE UPDATE OR DELETE ON identity_email.lifecycle_checkpoints FOR EACH ROW EXECUTE FUNCTION identity_email.keep_lifecycle_checkpoint()`); err != nil {
		t.Fatal(err)
	}
	deny()
	if controls() != originalControls {
		t.Fatal("email checkpoint changed phone/neighbor identifiers")
	}
	var original bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*)=2 AND bool_and(removed AND key_version=$4 AND reuse_until-retired_at=interval '1 day') FROM identity.identifier_retirements WHERE tenant_id=$1 AND user_id=$2 AND command_id=$3`, string(command.TenantID), string(command.SubjectID), string(command.CommandID), int64(directory.CurrentIdentifierKeyVersion)).Scan(&original); err != nil || !original {
		t.Fatal("native retirement key/cooldown custody changed", err)
	}
}

// installReferenceLaneOwnerStorage installs the email and phone owners'
// native storage the documented operator way, with each source's native SQL,
// before the graph starts. Startup refuses an anonymization graph whose
// composed email or phone owner application lacks it. A step whose objects a
// fixture already installed is skipped.
func installReferenceLaneOwnerStorage(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	history, err := (kernel.PhoneVerificationHistoryMigrationSource{Base: kernel.LifecyclePositionMigrationSource{Base: kernel.MigrationSource{}, Version: 4702}, Version: 4706}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var steps []migrations.Migration
	for _, source := range []migrations.Source{kernel.EmailAnonymizationRetirementMigrationSource{IndexVersion: 9801, CutoverVersion: 9802}, emailpg.LifecycleCheckpointMigrationSource{Version: 9803}, kernel.PhoneAnonymizationMigrationSource{Version: 9804}} {
		loaded, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		steps = append(steps, loaded...)
	}
	steps = append(steps, history[len(history)-1])
	marker := map[string]string{
		"identity_email_anonymization_retirement_index":   "identity.identity_identifier_retirement_command_target",
		"identity_email_anonymization_retirement_cutover": "",
		"identity_email_lifecycle_checkpoints":            "identity_email.lifecycle_checkpoints",
		"identity_phone_anonymization":                    "identity.phone_lifecycle_checkpoints",
		"identity_phone_verification_history":             "identity.phone_verification_tracking",
	}
	for _, step := range steps {
		object, known := marker[step.Name()]
		if !known {
			t.Fatal("unexpected owner storage step", step.Name())
		}
		if step.Name() == "identity_email_anonymization_retirement_cutover" {
			var cut bool
			if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint WHERE conname='identifier_retirements_command_target_key')`).Scan(&cut); err != nil {
				t.Fatal(err)
			}
			if cut {
				continue
			}
		} else {
			var exists bool
			if err := f.pool.Raw().QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, object).Scan(&exists); err != nil {
				t.Fatal(err)
			}
			if exists {
				continue
			}
		}
		if step.TransactionMode() == migrations.TransactionModeNone {
			if _, err := f.pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal(step.Name(), err)
			}
			continue
		}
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
