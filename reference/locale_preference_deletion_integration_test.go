//go:build integration

package reference_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	primitive "github.com/faustbrian/go-password/v2"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func TestReferencePostgresLocalePreferenceDeletion(t *testing.T) {
	for _, absent := range []bool{false, true} {
		name := "retained-history"
		if absent {
			name = "proved-absence"
		}
		t.Run(name, func(t *testing.T) {
			fixture := &referenceLocalePreferenceDeletionFixture{absent: absent}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, localePreferences: true, localePreferenceDeletion: fixture}, true)
		})
	}
}

type referenceLocalePreferenceDeletionFixture struct{ absent bool }

func (*referenceLocalePreferenceDeletionFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.LocalePreferences == nil || c.PasswordSignup == nil || c.PasswordSignin == nil || c.PasswordVerification == nil || c.Session == nil {
		t.Fatal("locale deletion requires the genuine password/preference graph")
	}
}

// Only the subject's exact native ceremonies are authorized by this bounded
// consumer policy; ordinary signup/signin/preference policy is unchanged.
type referenceLocaleDeletionPolicy struct{ subject identity.UserID }

func (p referenceLocaleDeletionPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	allowed := r.Action == "identity.password.verify" || r.Action == identity.DeletionRequestOperation || r.Action == identity.DeletionConfirmOperation
	self := r.Subject.Kind == authorization.SubjectUser && r.Subject.ID == authorization.SubjectID(p.subject) && r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(p.subject)
	if c.PolicyRevision == 9 && r.Tenant == otpTenant && allowed && self {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

func (w *referenceLocalePreferenceDeletionFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration,
	user identity.UserID, cookies []*http.Cookie, csrfWire string, readSession func([]*http.Cookie) bool) {
	t.Helper()
	if len(cookies) != 1 || !readSession(cookies) {
		t.Fatal("missing genuine original password session")
	}
	csrf, err := session.ParseCSRFToken(csrfWire)
	if err != nil {
		t.Fatal(err)
	}
	credential := bearer.NewBearerCredential(cookies[0].Value)
	prefs, err := features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: credential, CSRF: csrf})
	if err != nil {
		t.Fatal(err)
	}
	key := i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user}
	var originals []i18n.PreferenceCommand
	if !w.absent {
		for i, locale := range []string{"fi", "en", "fi"} {
			id, _ := identity.NewCommandID()
			command := i18n.PreferenceCommand{Key: key, ExpectedVersion: uint64(i), Locale: locale, ConsentNoticeVersion: localePreferenceNotice, CommandID: id}
			if result, err := prefs.SetPreference(ctx, command); err != nil || result.Version != uint64(i+1) {
				t.Fatal("genuine Reference preference update", err)
			}
			originals = append(originals, command)
		}
	} else if value, err := prefs.GetPreference(ctx, key); err == nil || value != (i18n.Preference{}) {
		t.Fatal("absence profile unexpectedly retained a preference")
	}
	installReferenceLocaleDeletion(t, ctx, f)
	scope, contracts := admitReferenceLocaleDeletion(t, ctx, f, features, c, user, credential, csrf)
	if readSession(cookies) {
		t.Fatal("M37 pending admission left the original session authorized")
	}
	evidence, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x75})
	if err != nil {
		t.Fatal(err)
	}
	config := i18npg.DeletionPreferenceConfig{MaximumDuration: 2 * time.Second, ConsumerContract: contracts["identity/i18n"], RetentionPolicyVersion: 1,
		CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: evidence}}
	nativeConsumer, err := i18npg.NewDeletionPreferenceContributor(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	command := referencePreferenceLifecycleDeletionCommand(t, ctx, f, scope, uint64(len(originals)))
	consumer := referencePreferenceLifecycleDeletion{DeletionPreferenceContributor: nativeConsumer, command: command, t: t}
	application, err := kernel.NewDeletionConsumerApplication(f.pool, kernel.DeletionConsumerApplicationConfig{Selection: kernel.DeletionConsumerSelection{ID: "identity/i18n", Contract: config.ConsumerContract, RetentionPolicyVersion: 1}, Completion: consumer, MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if ack, err := application.Apply(ctx, scope); err == nil || ack != (identity.LifecycleAcknowledgementRecordV1{}) {
		t.Fatal("M37 applied an uncommitted locale checkpoint")
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	if held, err := consumer.Contribute(ctx, scope, 1); err != nil || held.State != i18npg.PreferenceDeletionPending || !held.Held || held.Acknowledgement.Valid() {
		t.Fatal("current legal hold did not preserve preference data", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"foreign-tenant", "foreign-user", "foreign-cascade", "stale-generation"} {
		wrong := scope
		switch kind {
		case "foreign-tenant":
			wrong.TenantID = "foreign-tenant"
		case "foreign-user":
			wrong.UserID = "foreign-user"
		case "foreign-cascade":
			wrong.CascadeID = "AwMDAwMDAwMDAwMDAwMDAw"
		case "stale-generation":
			wrong.Generation++
		}
		if result, err := consumer.Contribute(ctx, wrong, 1); err == nil || result.Acknowledgement.Valid() {
			t.Fatal("unadmitted deletion scope erased or acknowledged preference", kind)
		}
	}
	provePreferenceLifecycleBindingDenials(t, ctx, nativeConsumer, command)
	for _, edit := range []func(*i18npg.DeletionPreferenceConfig){
		func(c *i18npg.DeletionPreferenceConfig) { c.ConsumerContract.Version++ },
		func(c *i18npg.DeletionPreferenceConfig) { c.ConsumerContract.Fingerprint[0]++ },
		func(c *i18npg.DeletionPreferenceConfig) { c.RetentionPolicyVersion++ },
	} {
		wrong := config
		edit(&wrong)
		other, err := i18npg.NewDeletionPreferenceContributor(f.pool, wrong)
		if err != nil {
			t.Fatal(err)
		}
		if result, err := other.Contribute(ctx, scope, 1); err == nil || result.Acknowledgement.Valid() {
			t.Fatal("unfrozen consumer acknowledged deletion")
		}
	}
	// An actual deferred SQL failure makes COMMIT uncertain to the consumer.
	// No provisional acknowledgement may escape, and Status must reconcile.
	if _, err := f.pool.Raw().Exec(ctx, `CREATE TABLE public.locale_deletion_commit_probe(id text PRIMARY KEY);
 ALTER TABLE identity_i18n.deletion_preferences ADD CONSTRAINT locale_deletion_commit_probe FOREIGN KEY(cascade_id) REFERENCES public.locale_deletion_commit_probe(id) DEFERRABLE INITIALLY DEFERRED`); err != nil {
		t.Fatal(err)
	}
	unknown, err := consumer.Contribute(ctx, scope, 1024)
	if !errors.Is(err, i18npg.ErrPreferenceDeletionOutcomeUnknown) || unknown.State != i18npg.PreferenceDeletionOutcomeUnknown || unknown.Acknowledgement.Valid() {
		t.Fatal("failed commit exposed provisional locale completion", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity_i18n.deletion_preferences DROP CONSTRAINT locale_deletion_commit_probe; DROP TABLE public.locale_deletion_commit_probe`); err != nil {
		t.Fatal(err)
	}
	if ack, err := consumer.Status(ctx, scope); !errors.Is(err, i18npg.ErrPreferenceDeletionCheckpointAbsent) || ack.Valid() {
		t.Fatal("rolled-back commit became completion", err)
	}
	if !w.absent {
		if partial, err := consumer.Contribute(ctx, scope, 1); err != nil || partial.State != i18npg.PreferenceDeletionPending || partial.Held || partial.Acknowledgement.Valid() {
			t.Fatal("partial locale payload batch acknowledged completion", err)
		}
		if ack, err := application.Apply(ctx, scope); err == nil || ack != (identity.LifecycleAcknowledgementRecordV1{}) {
			t.Fatal("M37 applied an unfinished locale cursor")
		}
	}
	first, err := consumer.Contribute(ctx, scope, 1024)
	want := i18npg.PreferenceDeletionApplied
	if w.absent {
		want = i18npg.PreferenceDeletionNotApplicable
	}
	if err != nil || first.State != want || !first.Acknowledgement.Valid() {
		t.Fatal("real locale deletion completion", err)
	}
	if replay, err := consumer.Contribute(ctx, scope, 1); err != nil || replay.State != want || replay.Acknowledgement.Record() != first.Acknowledgement.Record() {
		t.Fatal("locale retry changed original completion", err)
	}
	// A hold placed after the acknowledgement never hides it.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	if heldReplay, err := consumer.Contribute(ctx, scope, 1); err != nil || heldReplay.State != want || heldReplay.Held || heldReplay.Acknowledgement.Record() != first.Acknowledgement.Record() {
		t.Fatal("a hold after the acknowledgement hid the committed locale completion", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	provePreferenceLifecycleBindingDenials(t, ctx, nativeConsumer, command)
	rotated, _ := identity.NewLifecycleAcknowledgementEvidenceKey(6, [32]byte{0x76})
	config.CurrentKeyVersion = 6
	config.RetainedKeys[6] = rotated
	restarted, err := i18npg.NewDeletionPreferenceContributor(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if ack, err := restarted.Status(ctx, scope); err != nil || ack.Record() != first.Acknowledgement.Record() {
		t.Fatal("restart re-signed or lost original retained-key completion", err)
	}
	applied, err := application.Apply(ctx, scope)
	if err != nil || applied != first.Acknowledgement.Record() {
		t.Fatal("M37 rejected genuine locale completion or proved absence", err)
	}
	if replay, err := application.Apply(ctx, scope); err != nil || replay != applied {
		t.Fatal("M37 application changed exact replay", err)
	}
	for _, original := range originals {
		if _, err := prefs.SetPreference(ctx, original); err == nil {
			t.Fatal("ordinary replay disclosed erased locale")
		}
	}
	var payloads, checkpoints, owners, rows int
	var status string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity_i18n.preference_updates WHERE tenant_id=$1 AND subject_id=$2 AND (locale IS NOT NULL OR NOT erased)),
 (SELECT count(*) FROM identity_i18n.deletion_preferences WHERE tenant_id=$1 AND cascade_id=$3 AND acknowledgement IS NOT NULL),
 (SELECT count(*) FROM identity.deletion_consumers WHERE tenant_id=$1 AND cascade_id=$3 AND acknowledgement_digest IS NOT NULL),
 (SELECT count(*) FROM identity_i18n.preferences WHERE tenant_id=$1 AND subject_id=$2),
 (SELECT state FROM identity.deletion_cascades WHERE tenant_id=$1 AND cascade_id=$3)`, otpTenant, string(user), string(scope.CascadeID)).Scan(&payloads, &checkpoints, &owners, &rows, &status); err != nil || payloads != 0 || checkpoints != 1 || owners != 1 || status != "pending" || w.absent && rows != 0 {
		t.Fatal("locale consumer touched other owners, retained payloads, invented absence or terminalized identity", err)
	}
}

func installReferenceLocaleDeletion(t *testing.T, ctx context.Context, f liveStores) {
	t.Helper()
	privacy := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 800}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 801, ValidationVersion: 802}
	anonymize := kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 803}
	for _, source := range []migrations.Source{
		kernel.DeletionMigrationSource{Base: anonymize, Version: 804},
		passwordpg.DeletionConsumptionMigrationSource{Base: passwordpg.MigrationSource{}, AddVersion: 805, ValidateVersion: 806, CutoverVersion: 807},
		i18npg.UserAnonymizePreferenceMigrationSource{AddVersion: 810, ValidateVersion: 811, CutoverVersion: 812, IndexVersion: 813},
		i18npg.DeletionPreferenceMigrationSource{Version: 814},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load exact native deletion/erasure history", err)
		}
		for _, step := range history {
			if step.Version() >= 800 {
				if _, err := f.pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("install exact native deletion/erasure history", step.Name(), err)
				}
			}
		}
	}
}

func admitReferenceLocaleDeletion(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration,
	user identity.UserID, credential bearer.BearerCredential, csrf session.CSRFToken) (kernel.DeletionCascadeScope, map[string]kernel.StatusConsumerContract) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(credential.Token())
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: cookie})
	if err != nil || !observed.Authenticated {
		t.Fatal("original native password session", err)
	}
	original, err := observed.Session.Bindings()
	if err != nil || original.UserID != user {
		t.Fatal("original native session subject", err)
	}
	policy := referenceLocaleDeletionPolicy{subject: user}
	query := kernel.CommandQueryPolicy{Clock: c.Session.Native.Execution.Clock, Authorization: policy, PolicyVersion: 9}
	coordinatorConfig := c.PasswordVerification.Native.Coordinator
	coordinatorConfig.QueryPolicy, coordinatorConfig.AdmissionPolicy = &query, &query
	reauthConfig := c.PasswordVerification.Native
	reauthConfig.Coordinator = coordinatorConfig
	reauthConfig.Verifier.Now = c.Session.Native.Execution.Clock.Now
	reauthConfig.Risk.Evaluation = referenceLocalErasureRisk(t, f, c)
	reauthConfig.Targets = []passwordpg.ReauthenticationTarget{{Purpose: "identity.password.verify", Action: identity.DeletionRequestOperation, Audience: "reference-locale-deletion"}}
	reauth, err := passwordpg.NewReauthenticationService(f.pool, reauthConfig)
	if err != nil {
		t.Fatal("native original deletion password owner", err)
	}
	workflow, err := passwordpg.NewCookieVerificationWorkflow(reauth, []session.CSRFKey{c.PasswordSignin.Native.CSRFKey})
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: "identity.password.verify", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}}
	secret, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	verified, err := workflow.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{TenantID: otpTenant, Session: credential, Password: secret,
		Target: password.VerificationTarget{Purpose: "identity.password.verify", Action: identity.DeletionRequestOperation, Audience: "reference-locale-deletion"}, Caller: caller, Network: "127.0.0.1", Device: "locale-deletion"}, CSRFToken: csrf})
	if err != nil || verified.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine native original deletion proof", err)
	}
	primary, err := passwordpg.NewDeletionPrimarySource(reauth, passwordpg.DeletionPrimaryConfig{Audience: "reference-locale-deletion", MaximumAge: 5 * time.Minute, CSRFKeys: []session.CSRFKey{c.PasswordSignin.Native.CSRFKey}})
	if err != nil {
		t.Fatal(err)
	}
	domain, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	issuerConfig := c.PasswordSignup.Issuer
	issuerConfig.Audience = "reference-locale-deletion"
	issuer, err := capabilitypg.NewIssuer(issuerConfig)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, outbox, issuer, capabilitypg.NewParticipant()})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(f.pool, registry, coordinatorConfig)
	if err != nil {
		t.Fatal(err)
	}
	contracts := make(map[string]kernel.StatusConsumerContract)
	for _, owner := range identity.DeletionConsumers() {
		contracts[owner] = kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{0x77}}
	}
	manifest, err := kernel.DeletionConsumerManifestDigest(contracts)
	if err != nil {
		t.Fatal(err)
	}
	ownership := &stubOwnership{}
	owner, err := kernel.NewDeletionService(coordinator, domain, kernel.DeletionServiceConfig[passwordpg.DeletionPrimaryRequest]{RetentionPolicyVersion: 1, ConsumerContracts: contracts, Issuer: issuer, Ownership: ownership,
		PreparePassword: primary.PreparePassword, PrepareSession: primary.PrepareSession,
		PrepareConfirmation: func(ctx context.Context, s identity.DeletionRequestCommandSpec, deadline time.Time) (kernel.DeletionPreparedConfirmation, error) {
			issued, expires := time.Now().UTC().Truncate(time.Second), deadline.UTC().Truncate(time.Second)
			if maximum := issued.Add(5 * time.Minute); expires.After(maximum) {
				expires = maximum
			}
			payload, err := identity.BuildDeletionConfirmationPayload(s, issuerConfig.Crypto.Issuer, issuerConfig.Audience, issued, expires)
			if err != nil {
				return nil, err
			}
			return issuer.Prepare(ctx, s.Binding, []capability.Payload{payload})
		}})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identity.NewCommandID()
	intent := identity.DeletionRequestCommandSpec{Binding: identity.CommandBinding{CommandID: id, TenantID: otpTenant, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser,
		OperationID: identity.DeletionRequestOperation, SchemaID: identity.DeletionRequestSchema, SchemaVersion: 1, PolicyID: "locale-deletion", PolicyVersion: 9, CorrelationID: string(id)}, SessionID: original.SessionID, SessionVersion: original.Version, RetentionPolicyVersion: 1, ConsumerManifestSHA256: manifest}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT version,authority_version,privacy_epoch,legal_hold_version FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&intent.ExpectedUserVersion, &intent.ExpectedAuthorityVersion, &intent.ExpectedPrivacyEpoch, &intent.ExpectedLegalHoldVersion); err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewDeletionRequestCommand(intent)
	if err != nil {
		t.Fatal(err)
	}
	caller.Request.Action = identity.DeletionRequestOperation
	input := passwordpg.DeletionPrimaryRequest{Session: credential, Proof: verified.Proof, Caller: caller, CSRFToken: csrf}
	proveDeletionOwnershipMapping(t, ctx, f, owner, ownership, intent, input)
	requested, proof, err := owner.Request(ctx, command, input)
	if err != nil || requested.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("real M37 request", err)
	}
	grant, originalCommand, _, err := issuer.ReadIssuanceOrigin(ctx, f.pool, proof, identity.DeletionConfirmOperation)
	if err != nil || originalCommand != id {
		t.Fatal("original native confirmation custody", err)
	}
	confirmBinding := intent.Binding
	confirmBinding.CommandID, _ = identity.NewCommandID()
	confirmBinding.OperationID, confirmBinding.SchemaID = identity.DeletionConfirmOperation, identity.DeletionConfirmSchema
	confirm, err := identity.NewDeletionConfirmCommand(identity.DeletionConfirmCommandSpec{Binding: confirmBinding, Request: intent, Grant: grant}, proof)
	if err != nil {
		t.Fatal(err)
	}
	input.Proof = auth.ReauthenticationProof{}
	input.Caller.Request.Action = identity.DeletionConfirmOperation
	confirmed, err := owner.Confirm(ctx, confirm, input)
	if err != nil || confirmed.Outcome != identity.CommitOutcomeCommitted || confirmed.Deletion == nil {
		t.Fatal("real M37 pending confirmation", err)
	}
	return kernel.DeletionCascadeScope{TenantID: otpTenant, UserID: user, CascadeID: confirmed.Deletion.CascadeID, Generation: confirmed.Deletion.Generation}, contracts
}

// stubOwnership is a deletion ownership port whose next answer the test
// sets; its zero value answers that nobody is a sole owner.
type stubOwnership struct {
	sole bool
	err  error
}

func (s *stubOwnership) SoleOrganizationOwner(context.Context, kernel.Work, identity.TenantID, identity.UserID) (bool, error) {
	return s.sole, s.err
}

// proveDeletionOwnershipMapping drives the deletion owner through each
// ownership answer before the real request. A sole owner and an unbounded
// read are journaled typed refusals that replay as themselves; a port
// failure is an outage; a cancelled port keeps its class. None writes
// deletion state or spends the password proof, which the real request then
// uses.
func proveDeletionOwnershipMapping(t *testing.T, ctx context.Context, f liveStores, owner *kernel.DeletionService[passwordpg.DeletionPrimaryRequest], ownership *stubOwnership, intent identity.DeletionRequestCommandSpec, input passwordpg.DeletionPrimaryRequest) {
	t.Helper()
	for name, c := range map[string]struct {
		sole   bool
		err    error
		want   error
		replay bool
	}{
		"sole owner":          {sole: true, want: identity.SoleOrganizationOwnerError{}, replay: true},
		"unbounded ownership": {err: kernel.ErrAdminDeleteOwnershipUnbounded, want: identity.OrganizationOwnershipUnboundedError{}, replay: true},
		"port failure":        {err: errors.New("organization tables unavailable"), want: identity.UnavailableError{}},
		"cancelled port":      {err: context.Canceled, want: identity.CancelledError{}},
	} {
		ownership.sole, ownership.err = c.sole, c.err
		attempt := intent
		attempt.Binding.CommandID, _ = identity.NewCommandID()
		attempt.Binding.CorrelationID = string(attempt.Binding.CommandID)
		command, err := identity.NewDeletionRequestCommand(attempt)
		if err != nil {
			t.Fatal(err)
		}
		tries := 1
		if c.replay {
			tries = 2
		}
		for try := 0; try < tries; try++ {
			result, proof, err := owner.Request(ctx, command, input)
			if err != c.want || result.Outcome == identity.CommitOutcomeCommitted || proof != (capability.Proof{}) {
				t.Fatal(name, "try", try, "mapped to", err, result.Outcome)
			}
		}
		var requests int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.deletion_requests WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(intent.Binding.UserID)).Scan(&requests); err != nil || requests != 0 {
			t.Fatal(name, "wrote deletion state", requests, err)
		}
	}
	ownership.sole, ownership.err = false, nil
}
