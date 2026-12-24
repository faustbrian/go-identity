//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
)

// This same-primary fixture isolates owner application from future native
// locale/proxy cleanup. It authenticates an immutable already-committed receipt;
// it is not evidence that either real consumer has performed deletion cleanup.
type deletionCompletionFixture struct {
	key identity.LifecycleAcknowledgementEvidenceKey
}

func (s deletionCompletionFixture) ReadDeletionConsumerCompletion(ctx context.Context, tx pgx.Tx, scope kernel.DeletionCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	var wire []byte
	err := tx.QueryRow(ctx, `SELECT wire FROM public.identity_test_deletion_completion WHERE cascade_id=$1 AND generation=$2 FOR SHARE`, string(scope.CascadeID), int64(scope.Generation)).Scan(&wire)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	return identity.ParseLifecycleAcknowledgementV1(wire, s.key)
}

// Every authentication, signed original proof, capability row, audit, outbox,
// user fence and command journal below uses the actual native owners. The only
// policy is the fixture's explicit Allow; no proof/session/cascade is fabricated.
func TestDeletionNativePasswordRequestConfirm(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "identity deletion native profile", testDeletionNativePassword)
}

func testDeletionNativePassword(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, c SignupConfig, _ *keyring.Provider, _ func(string, byte) password.SignupRequest) {
	base := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 150}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: base, Version: 151, ValidationVersion: 152}
	for _, source := range []migrations.Source{kernel.DeletionMigrationSource{Base: fence, Version: 153}, DeletionConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 154, ValidateVersion: 155, CutoverVersion: 156}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load native deletion history", err)
		}
		for _, step := range history {
			if step.Version() >= 150 {
				if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("install native deletion history", step.Name(), err)
				}
			}
		}
	}
	profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: "signin-deployment", PolicyNamespace: "users", Audience: "backend", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	signin, config := publicSigninFixture(t, pool, c.Repository.HashPolicy, c.Screening.Primitive, c.Screening.DummyHash, c.Session, profile)
	request, _, _, _ := nativeSigninFlow(t)
	request.TenantID = signinTestTenant
	request.Caller.Request.Tenant = signinTestTenant
	request.Caller.Request.Subject.ID = signinTestActor
	request.Device = "deletion-browser"
	request.PreAuthID, _ = identity.NewPreAuthTransactionID()
	now := time.Now().UTC().Truncate(time.Microsecond)
	flowBinding := session.PreAuthBinding{ID: request.PreAuthID, Intent: session.PreAuthIntent{TenantID: request.TenantID, Action: "identity.password.signin", Origin: request.Origin, CallbackURL: request.CallbackURL,
		Nonce: [32]byte{219}, Remember: request.Remember, PolicyID: config.PolicyID, PolicyVersion: 3}, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	token, _ := session.ParseToken(request.Cookie.Token())
	lookup, err := token.PreAuthDigest(config.FlowKeys[0], flowBinding)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: flowBinding, Cookie: lookup, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, c.Session, flow); err != nil {
		t.Fatal(err)
	}
	authenticated, err := signin.Signin(ctx, request)
	if err != nil || authenticated.State != auth.SignInStateAuthenticated {
		t.Fatal("native password signin", err)
	}
	original, err := authenticated.Issuance.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := authenticated.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	// The shared proof authorization alone (it adds the authentication-method
	// attribute) can be switched into an outage; kernel admission is unaffected.
	outage := &atomic.Bool{}
	admission := *config.Coordinator.AdmissionPolicy
	admission.Authorization = proofAuthorizationOutage{next: admission.Authorization, on: outage}
	config.Coordinator.AdmissionPolicy = &admission
	target := ReauthenticationTarget{Purpose: "identity.password.verify", Action: identity.DeletionRequestOperation, Audience: "self-deletion"}
	signing, err := NewReauthenticationSigningKey("deletion-password", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{215}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	keyID, public := signing.public()
	reauthentication, err := NewReauthenticationService(pool, ReauthenticationConfig{Repository: config.Repository, Verifier: config.Verifier, Session: c.Session, Profile: profile,
		LookupKeys: []session.DigestKey{config.Issuance.LookupKey}, Risk: config.Risk, Coordinator: config.Coordinator, SigningKey: signing, VerificationKeys: map[string]ed25519.PublicKey{keyID: public},
		Issuer: config.Issuer, Environment: config.Environment, Targets: []ReauthenticationTarget{target}, TTL: time.Minute, IdentifierKey: bytes.Repeat([]byte{216}, 32)})
	if err != nil {
		t.Fatal("native password proof owner", err)
	}
	workflow, err := NewCookieVerificationWorkflow(reauthentication, []session.CSRFKey{config.CSRFKey})
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Tenant: authorization.TenantID(original.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(original.UserID)}, Action: identity.DeletionRequestOperation, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(original.UserID)}}}
	verified, err := workflow.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{TenantID: original.TenantID, Session: bearer.NewBearerCredential(wire), Password: request.Password,
		Target: password.VerificationTarget{Purpose: target.Purpose, Action: target.Action, Audience: target.Audience}, Caller: caller, Network: request.Network, Device: request.Device}, CSRFToken: authenticated.CSRFToken})
	if err != nil || verified.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine action-bound password proof", err)
	}
	primary, err := NewDeletionPrimarySource(reauthentication, DeletionPrimaryConfig{Audience: target.Audience, MaximumAge: 5 * time.Minute, CSRFKeys: []session.CSRFKey{config.CSRFKey}})
	if err != nil {
		t.Fatal(err)
	}
	domain, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: 2 * time.Second})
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
	issuer := c.Verification.Issuer
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, outbox, issuer, capabilitypg.NewParticipant()})
	if err != nil {
		t.Fatal(err)
	}
	// A short lease lets a repeated confirmation take over the pending
	// reservation an in-Work outage left.
	deletionCoordinator := config.Coordinator
	deletionCoordinator.LeaseDuration = time.Second
	coordinator, err := kernel.NewCoordinator(pool, registry, deletionCoordinator)
	if err != nil {
		t.Fatal(err)
	}
	contracts := make(map[string]kernel.StatusConsumerContract)
	for _, id := range identity.DeletionConsumers() {
		contracts[id] = kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}
	}
	manifest, err := kernel.DeletionConsumerManifestDigest(contracts)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := kernel.NewDeletionService(coordinator, domain, kernel.DeletionServiceConfig[DeletionPrimaryRequest]{RetentionPolicyVersion: 1, ConsumerContracts: contracts, Issuer: issuer, Ownership: deletionNoOrganizations{},
		PreparePassword: primary.PreparePassword, PrepareSession: primary.PrepareSession,
		PrepareConfirmation: func(ctx context.Context, s identity.DeletionRequestCommandSpec, deadline time.Time) (kernel.DeletionPreparedConfirmation, error) {
			issued := time.Now().UTC().Truncate(time.Second)
			expires := deadline.UTC().Truncate(time.Second)
			if bound := issued.Add(5 * time.Minute); expires.After(bound) {
				expires = bound
			}
			payload, err := identity.BuildDeletionConfirmationPayload(s, "https://issuer.example.test", "email", issued, expires)
			if err != nil {
				return nil, err
			}
			return issuer.Prepare(ctx, s.Binding, []capability.Payload{payload})
		}})
	if err != nil {
		t.Fatal("native deletion composition", err)
	}
	id, _ := identity.NewCommandID()
	spec := identity.DeletionRequestCommandSpec{Binding: identity.CommandBinding{CommandID: id, TenantID: original.TenantID, UserID: original.UserID, ActorID: identity.ActorID(original.UserID), ActorKind: authorization.SubjectUser,
		OperationID: identity.DeletionRequestOperation, SchemaID: identity.DeletionRequestSchema, SchemaVersion: 1, PolicyID: "self-delete", PolicyVersion: 3, CorrelationID: string(id)},
		ExpectedUserVersion: 1, ExpectedAuthorityVersion: 1, ExpectedPrivacyEpoch: 1, ExpectedLegalHoldVersion: 1, SessionID: original.SessionID, SessionVersion: original.Version, RetentionPolicyVersion: 1, ConsumerManifestSHA256: manifest}
	command, err := identity.NewDeletionRequestCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	input := DeletionPrimaryRequest{Session: bearer.NewBearerCredential(wire), Proof: verified.Proof, Caller: caller, CSRFToken: authenticated.CSRFToken}
	bad := input
	bad.CSRFToken = session.CSRFToken{}
	if denied, _, err := owner.Request(ctx, command, bad); err == nil || denied.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("missing CSRF admitted deletion request")
	}
	requested, confirmation, err := owner.Request(ctx, command, input)
	if err != nil || requested.Outcome != identity.CommitOutcomeCommitted || requested.DeletionRequest == nil {
		t.Fatal("native request issuance", requested.Outcome, err)
	}
	var status, disposition string
	if err := pool.Raw().QueryRow(ctx, `SELECT status,privacy_disposition FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(original.TenantID), string(original.UserID)).Scan(&status, &disposition); err != nil || status != "active" || disposition != "idle" {
		t.Fatal("request deleted or denied identity before confirmation", err)
	}
	if replay, again, err := owner.Request(ctx, command, input); err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.DeletionRequest == nil || *replay.DeletionRequest != *requested.DeletionRequest || again.ValidateBounds(32, 4096) == nil {
		t.Fatal("keyed original request did not retain receipt-only replay", err)
	}
	reused := spec
	reused.Binding.CommandID, _ = identity.NewCommandID()
	reusedCommand, _ := identity.NewDeletionRequestCommand(reused)
	// A spent proof is a definite refusal, journaled as such: a new command
	// and its replay are both refused, not reported as an outage.
	for range 2 {
		if replay, _, err := owner.Request(ctx, reusedCommand, input); !errors.As(err, new(identity.ForbiddenError)) || replay.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("native password proof reused for another issuance, or refused as an outage", err)
		}
	}
	if raw, _ := base64.RawURLEncoding.DecodeString(string(reused.Binding.CommandID)); true {
		var state, class string
		if err := pool.Raw().QueryRow(ctx, `SELECT state,coalesce(terminal_class,'') FROM identity.commands WHERE tenant_id=$1 AND command_id=$2`, string(original.TenantID), raw).Scan(&state, &class); err != nil || state != "aborted" || class != "denied" {
			t.Fatal("spent proof refusal not journaled as denied", state, class, err)
		}
	}
	grant, origin, _, err := issuer.ReadIssuanceOrigin(ctx, pool, confirmation, identity.DeletionConfirmOperation)
	if err != nil || origin != id {
		t.Fatal("confirmation lacks native original request issuance", err)
	}
	confirmBinding := spec.Binding
	confirmBinding.CommandID, _ = identity.NewCommandID()
	confirmBinding.OperationID = identity.DeletionConfirmOperation
	confirmBinding.SchemaID = identity.DeletionConfirmSchema
	confirm, err := identity.NewDeletionConfirmCommand(identity.DeletionConfirmCommandSpec{Binding: confirmBinding, Request: spec, Grant: grant}, confirmation)
	if err != nil {
		t.Fatal(err)
	}
	input.Proof = auth.ReauthenticationProof{}
	input.Caller.Request.Action = identity.DeletionConfirmOperation
	stale := spec
	stale.ExpectedUserVersion++
	if _, err := identity.NewDeletionConfirmCommand(identity.DeletionConfirmCommandSpec{Binding: confirmBinding, Request: stale, Grant: grant}, confirmation); err == nil {
		t.Fatal("confirmation accepted stale/mutated request")
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, string(original.TenantID), string(original.UserID)); err != nil {
		t.Fatal(err)
	}
	if denied, err := owner.Confirm(ctx, confirm, input); !errors.As(err, new(identity.ForbiddenError)) || denied.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("stale primary identity version admitted confirmation, or refused it as an outage", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET version=version-1 WHERE tenant_id=$1 AND user_id=$2`, string(original.TenantID), string(original.UserID)); err != nil {
		t.Fatal(err)
	}
	// An authorization outage while confirming is retryable and changes nothing.
	outage.Store(true)
	unavailable, err := owner.Confirm(ctx, confirm, input)
	outage.Store(false)
	if !errors.As(err, new(identity.UnavailableError)) || errors.As(err, new(identity.ForbiddenError)) || unavailable.Outcome == identity.CommitOutcomeCommitted || unavailable.Deletion != nil {
		t.Fatal("authorization outage was not a retryable unavailable confirmation", err)
	}
	var outageStatus, outageDisposition string
	if err := pool.Raw().QueryRow(ctx, `SELECT status,privacy_disposition FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(original.TenantID), string(original.UserID)).Scan(&outageStatus, &outageDisposition); err != nil || outageStatus != "active" || outageDisposition == "deletion-pending" {
		t.Fatal("authorization outage changed the identity", err, outageStatus, outageDisposition)
	}
	// A legal-hold version that moves after the pre-Work admission read is
	// refused only inside Work. Holding the confirmation's one-use row stops
	// the confirmation at its reservation, after that read; the version moves
	// before the hold is released. The refusal is journaled as denied and
	// changes nothing.
	journal := func(id identity.CommandID) (string, string) {
		t.Helper()
		raw, err := base64.RawURLEncoding.DecodeString(string(id))
		if err != nil {
			t.Fatal(err)
		}
		var state, class string
		if err := pool.Raw().QueryRow(ctx, `SELECT state,coalesce(terminal_class,'') FROM identity.commands WHERE tenant_id=$1 AND command_id=$2`, string(original.TenantID), raw).Scan(&state, &class); err != nil {
			t.Fatal(err)
		}
		return state, class
	}
	hold := func(delta string) {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold_version=legal_hold_version`+delta+` WHERE tenant_id=$1 AND user_id=$2`, string(original.TenantID), string(original.UserID)); err != nil {
			t.Fatal(err)
		}
	}
	racedBinding := confirmBinding
	racedBinding.CommandID, _ = identity.NewCommandID()
	raced, err := identity.NewDeletionConfirmCommand(identity.DeletionConfirmCommandSpec{Binding: racedBinding, Request: spec, Grant: grant}, confirmation)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Exec(ctx, `SELECT 1 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose='identity.deletion.confirm' FOR UPDATE`, string(original.TenantID)); err != nil {
		t.Fatal(err)
	}
	type confirmOutcome struct {
		result identity.CommandResult
		err    error
	}
	done := make(chan confirmOutcome, 1)
	go func() {
		result, err := owner.Confirm(ctx, raced, input)
		done <- confirmOutcome{result, err}
	}()
	for waiting := false; !waiting; {
		if err := pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%capability_identity_one_use%')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if !waiting {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if _, err := holder.Exec(ctx, `UPDATE identity.users SET legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(original.TenantID), string(original.UserID)); err != nil {
		t.Fatal(err)
	}
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-done; !errors.As(got.err, new(identity.ForbiddenError)) || got.result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("legal-hold version moved under the lock was admitted or refused as an outage", got.err)
	}
	if state, class := journal(racedBinding.CommandID); state != "aborted" || class != "denied" {
		t.Fatal("Work-only confirmation refusal not journaled as denied", state, class)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT status,privacy_disposition FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(original.TenantID), string(original.UserID)).Scan(&status, &disposition); err != nil || status != "active" || disposition != "idle" {
		t.Fatal("refused confirmation changed the identity", err)
	}
	hold("-1")
	if denied, err := owner.Confirm(ctx, raced, input); !errors.As(err, new(identity.ForbiddenError)) || denied.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("journaled confirmation denial did not replay as a denial", err)
	}
	// The refusal spent that confirmation; the user requests again with a
	// fresh password proof and confirms the new one.
	reverified, err := workflow.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{TenantID: original.TenantID, Session: bearer.NewBearerCredential(wire), Password: request.Password,
		Target: password.VerificationTarget{Purpose: target.Purpose, Action: target.Action, Audience: target.Audience}, Caller: caller, Network: request.Network, Device: request.Device}, CSRFToken: authenticated.CSRFToken})
	if err != nil || reverified.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("second password proof", err)
	}
	again := spec
	again.Binding.CommandID, _ = identity.NewCommandID()
	again.Binding.CorrelationID = string(again.Binding.CommandID)
	againCommand, err := identity.NewDeletionRequestCommand(again)
	if err != nil {
		t.Fatal(err)
	}
	againInput := input
	againInput.Proof, againInput.Caller.Request.Action = reverified.Proof, identity.DeletionRequestOperation
	if requested, issued, err := owner.Request(ctx, againCommand, againInput); err != nil || requested.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("second deletion request", err)
	} else {
		confirmation = issued
	}
	if grant, _, _, err = issuer.ReadIssuanceOrigin(ctx, pool, confirmation, identity.DeletionConfirmOperation); err != nil {
		t.Fatal(err)
	}
	confirmBinding.CommandID, _ = identity.NewCommandID()
	if confirm, err = identity.NewDeletionConfirmCommand(identity.DeletionConfirmCommandSpec{Binding: confirmBinding, Request: again, Grant: grant}, confirmation); err != nil {
		t.Fatal(err)
	}
	// An outage inside Work does not spend the confirmation: the outcome is
	// unknown, the journal stays pending with the capability reserved, and
	// repeating the same confirmation completes it once the lease has passed.
	if _, err := pool.Raw().Exec(ctx, `CREATE FUNCTION public.deletion_outage() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic deletion outage'; END $$;
CREATE TRIGGER deletion_outage BEFORE INSERT ON identity.deletion_cascades FOR EACH ROW EXECUTE FUNCTION public.deletion_outage()`); err != nil {
		t.Fatal(err)
	}
	if out, err := owner.Confirm(ctx, confirm, input); !errors.As(err, new(identity.UnknownCommitError)) || out.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("in-Work outage was not an unknown outcome", err, out.Outcome)
	}
	if state, _ := journal(confirmBinding.CommandID); state != "pending" {
		t.Fatal("in-Work outage closed the confirmation journal", state)
	}
	var reserved int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose='identity.deletion.confirm' AND state='reserved'`, string(original.TenantID)).Scan(&reserved); err != nil || reserved != 1 {
		t.Fatal("in-Work outage did not keep the capability reserved", reserved, err)
	}
	if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER deletion_outage ON identity.deletion_cascades; DROP FUNCTION public.deletion_outage()`); err != nil {
		t.Fatal(err)
	}
	var confirmed identity.CommandResult
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		confirmed, err = owner.Confirm(ctx, confirm, input)
		// The pending lease answers in progress until it passes.
		if err == nil && confirmed.Outcome != identity.CommitOutcomeInProgress || err != nil && !errors.As(err, new(identity.UnknownCommitError)) || time.Now().After(deadline) {
			break
		}
	}
	if err != nil || confirmed.Outcome != identity.CommitOutcomeCommitted || confirmed.Deletion == nil || confirmed.Deletion.Status != identity.RevocationPending {
		t.Fatal("native pending admission", confirmed.Outcome, err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT status,privacy_disposition FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(original.TenantID), string(original.UserID)).Scan(&status, &disposition); err != nil || status != "suspended" || disposition != "deletion-pending" {
		t.Fatal("confirmed identity remains eligible or was removed", err)
	}
	var consumers, events, used int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.deletion_consumers WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1`, string(original.TenantID), string(confirmed.Deletion.CascadeID)).Scan(&consumers); err != nil || consumers != 29 {
		t.Fatal("required pending owners missing", consumers, err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose='identity.deletion.confirm' AND state='finalized'`, string(original.TenantID)).Scan(&used); err != nil || used != 1 {
		t.Fatal("native one-use confirmation not finalized", used, err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.deletion_cascades WHERE tenant_id=$1 AND user_id=$2 AND state='pending'`, string(original.TenantID), string(original.UserID)).Scan(&events); err != nil || events != 1 {
		t.Fatal("pending cascade not durable", err)
	}
	if replay, err := owner.Confirm(ctx, confirm, input); err == nil || replay.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("revoked native source reused after pending admission")
	}
	scope := kernel.DeletionCascadeScope{TenantID: original.TenantID, UserID: original.UserID, CascadeID: confirmed.Deletion.CascadeID, Generation: 1}
	var eventID string
	var acknowledged time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT trigger_event_id,clock_timestamp() FROM identity.deletion_cascades WHERE tenant_id=$1 AND cascade_id=$2`, string(scope.TenantID), string(scope.CascadeID)).Scan(&eventID, &acknowledged); err != nil {
		t.Fatal(err)
	}
	evidence, _ := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{217})
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: scope.CascadeID, Generation: 1, ConsumerID: "identity/i18n", ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: eventID, EventSchemaMajor: 1, CheckpointVersion: 1, MutationVersion: 1,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: acknowledged.UnixMicro()}, evidence)
	if err != nil {
		t.Fatal(err)
	}
	ackWire, err := ack.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_deletion_completion(cascade_id text PRIMARY KEY,generation bigint NOT NULL,wire bytea NOT NULL CHECK(octet_length(wire)<=1024))`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO public.identity_test_deletion_completion VALUES($1,1,$2)`, string(scope.CascadeID), ackWire); err != nil {
		t.Fatal(err)
	}
	application, err := kernel.NewDeletionConsumerApplication(pool, kernel.DeletionConsumerApplicationConfig{Selection: kernel.DeletionConsumerSelection{ID: "identity/i18n", Contract: contracts["identity/i18n"], RetentionPolicyVersion: 1}, Completion: deletionCompletionFixture{key: evidence}, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	wrong := scope
	wrong.Generation = 2
	if _, err := application.Apply(ctx, wrong); err == nil {
		t.Fatal("another deletion generation acknowledged cleanup")
	}
	applied, err := application.Apply(ctx, scope)
	if err != nil || applied.Digest != ack.Record().Digest {
		t.Fatal("exact native completion application", err)
	}
	if again, err := application.Apply(ctx, scope); err != nil || again.Digest != applied.Digest {
		t.Fatal("exact acknowledgement replay changed the original", err)
	}
	var appliedOwners int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.deletion_consumers WHERE tenant_id=$1 AND cascade_id=$2 AND acknowledgement_digest IS NOT NULL`, string(scope.TenantID), string(scope.CascadeID)).Scan(&appliedOwners); err != nil || appliedOwners != 1 {
		t.Fatal("one acknowledgement fabricated other consumer completion", appliedOwners, err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.deletion_cascades WHERE tenant_id=$1 AND cascade_id=$2 AND state='pending'`, string(scope.TenantID), string(scope.CascadeID)).Scan(&events); err != nil || events != 1 {
		t.Fatal("consumer application falsely completed deletion", err)
	}
}

// proofAuthorizationOutage fails only the shared password-proof authorization,
// recognized by its authentication-method attribute, while switched on.
type proofAuthorizationOutage struct {
	next authorization.Service
	on   *atomic.Bool
}

func (p proofAuthorizationOutage) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if _, proof := c.Request.Attributes["identity.authentication.method"]; proof && p.on.Load() {
		return authorization.Decision{}, authorization.ErrDecisionUnavailable
	}
	return p.next.Decide(ctx, c)
}

// deletionNoOrganizations is the ownership port of a deployment without
// organizations: nobody is a sole owner.
type deletionNoOrganizations struct{}

func (deletionNoOrganizations) SoleOrganizationOwner(context.Context, kernel.Work, identity.TenantID, identity.UserID) (bool, error) {
	return false, nil
}
