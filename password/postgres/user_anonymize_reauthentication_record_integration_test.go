//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func TestUserAnonymizeReauthenticationRecordErasureNative(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "user anonymize reauthentication record")
}

func testNativeUserAnonymizeReauthenticationRecord(t *testing.T, ctx context.Context, pool *database.Pool, policy primitive.Policy, crypto *primitive.Service, hash primitive.EncodedHash, storage sessionpg.Config, profile sessionpg.IdentifierAdmissionConfig) {
	t.Helper()
	signin, config := publicSigninFixture(t, pool, policy, crypto, hash, storage, profile)
	request := passwordLastLoginMethodRequest(t, ctx, pool, config)
	authenticated, err := signin.Signin(ctx, request)
	if err != nil || authenticated.Issuance.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine password signin did not commit", err)
	}
	wire, err := authenticated.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal("handoff original session bearer", err)
	}
	signing, err := NewReauthenticationSigningKey("retention-password", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{232}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	keyID, public := signing.public()
	caller := request.Caller.Clone()
	caller.Request.Subject = authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(signinTestUser)}
	target := ReauthenticationTarget{Purpose: "identity.password.verify", Action: "identity.organization.archive", Audience: "retention-password"}
	base := nativeSelfActionProofHistory()
	baseHistory, err := base.Load(ctx)
	if err != nil {
		t.Fatal("load selected native consumption history", err)
	}
	for _, migration := range baseHistory {
		if migration.Version() > 8 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install supported native consuming purpose", err)
			}
		}
	}
	owner, err := NewReauthenticationService(pool, ReauthenticationConfig{
		Repository: config.Repository, Verifier: config.Verifier, Session: storage, Profile: profile,
		LookupKeys: []session.DigestKey{config.Issuance.LookupKey}, Risk: config.Risk, Coordinator: config.Coordinator,
		SigningKey: signing, VerificationKeys: map[string]ed25519.PublicKey{keyID: public},
		Issuer: config.Issuer, Environment: config.Environment, Targets: []ReauthenticationTarget{target},
		TTL: time.Minute, IdentifierKey: bytes.Repeat([]byte{233}, 32),
	})
	if err != nil {
		t.Fatal("compose original password verifier", err)
	}
	input := ReauthenticationRequest{
		TenantID: request.TenantID, Session: bearerauth.NewBearerCredential(wire), Password: request.Password,
		Target: target, Caller: caller, Network: request.Network, Device: request.Device,
	}
	proof, err := owner.Verify(ctx, input)
	if err != nil || proof.Outcome != identity.CommitOutcomeCommitted || proof.Proof.Proof.ID == "" {
		t.Fatal("genuine signed password reauthentication did not commit", err)
	}
	originalRecord, err := owner.repository.Reauthentication(ctx, proof.Proof.Proof.ID)
	if err != nil {
		t.Fatal("original signed password record is unavailable", err)
	}
	originalPayload, err := encodeReauthenticationRecord(originalRecord)
	if err != nil {
		t.Fatal("encode original without changing its signing frame", err)
	}
	defer clear(originalPayload)
	defer clear(originalRecord.Signature)
	sibling, err := owner.Verify(ctx, input)
	if err != nil || sibling.Outcome != identity.CommitOutcomeCommitted || sibling.CommandID == proof.CommandID {
		t.Fatal("independent native sibling verification did not commit", err)
	}
	// This is an upgrade over genuinely populated signed originals, not a
	// freshly empty table or a second issuance/storage implementation.
	source := UserAnonymizeReauthenticationRecordMigrationSource{Base: base, AddVersion: 400, ValidateVersion: 401, CutoverVersion: 402}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal("load forward-only native payload disposition", err)
	}
	for _, migration := range history {
		if migration.Version() >= 400 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install native payload disposition", err)
			}
		}
	}
	// Canonical inserts and actual protected consumption remain supported by
	// the optional guard. The original signed payload is unchanged by both.
	fresh, err := owner.Verify(ctx, input)
	if err != nil || fresh.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("optional schema broke ordinary native issuance", err)
	}
	testConsumeReauthenticationRecord(t, ctx, pool, owner, config, input, proof)
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(proof.CommandID))
	if err != nil || len(command) != 16 {
		t.Fatal("native verification lost its original command identity")
	}
	scope, selection := userAnonymizeMaterialPendingFixture(t, ctx, pool,
		password.CredentialKey{TenantID: request.TenantID, SubjectID: signinTestUser}, command)
	stage := func(selected kernel.UserAnonymizeCascadeScope, pin UserAnonymizeMaterialSelection, original identity.CommandID, commit bool) (UserAnonymizeReauthenticationRecordDisposition, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin native exact payload disposal", err)
		}
		defer tx.Rollback(ctx)
		result, err := owner.repository.StageUserAnonymizeReauthenticationRecordErasure(ctx, tx, selected, pin, original)
		if err == nil && commit {
			err = tx.Commit(ctx)
		}
		return result, err
	}
	assertProof := func(id auth.ProofID, retained bool) {
		t.Helper()
		got, err := owner.repository.Reauthentication(ctx, id)
		if retained {
			if err != nil || got.Proof.Proof.ID != id || len(got.Signature) != ed25519.SignatureSize {
				t.Fatal("unselected original signed proof changed", err)
			}
			if id == proof.Proof.Proof.ID {
				payload, err := encodeReauthenticationRecord(got)
				defer clear(payload)
				if err != nil || !bytes.Equal(payload, originalPayload) {
					t.Fatal("native schema, consumption or rollback changed the exact original signed payload", err)
				}
			}
		} else if !errors.Is(err, auth.ErrInvalidProof) || got.Proof != (auth.ReauthenticationProof{}) || len(got.Signature) != 0 {
			t.Fatal("disposed password record remained usable as signed authentication evidence", err)
		}
	}
	assertRecovery := func() {
		t.Helper()
		got, err := owner.Recover(ctx, request.TenantID, proof.CommandID, caller)
		if err != nil || got.Outcome != identity.CommitOutcomeCommitted || got.CommandID != proof.CommandID || got.Proof != (auth.ReauthenticationProof{}) {
			t.Fatal("original committed verification did not recover without proof redelivery", err)
		}
	}
	evidence := func() string {
		t.Helper()
		var digest string
		if err := pool.Raw().QueryRow(ctx, `SELECT md5(jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(p)-ARRAY['record','erased_cascade_id','erased_generation','erased_contract_version','erased_contract_fingerprint','erased_retention_policy_version'] ORDER BY proof_id) FROM identity_password.reauthentication_records p),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,purpose,command_id) FROM identity.commands c),
 (SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,cascade_id,generation) FROM identity.user_anonymize_cascades g),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,cascade_id,generation,ordinal) FROM identity.user_anonymize_consumers c)
 )::text)`).Scan(&digest); err != nil {
			t.Fatal("read retained original consumption, command and pending-cascade evidence", err)
		}
		return digest
	}
	before := evidence()
	if got, err := stage(scope, selection, proof.CommandID, true); err != nil || got != UserAnonymizeReauthenticationRecordHeld {
		t.Fatal("live lawful hold did not preserve the exact signed payload", err)
	}
	assertProof(proof.Proof.Proof.ID, true)
	if evidence() != before {
		t.Fatal("held payload disposition changed native evidence")
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("lawfully release fixture hold", err)
	}
	before = evidence()
	for _, variant := range []struct {
		name string
		edit func(*kernel.UserAnonymizeCascadeScope, *UserAnonymizeMaterialSelection)
	}{
		{"generation", func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) { s.Generation++ }},
		{"foreign tenant", func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) {
			s.TenantID = "other-retention-tenant"
		}},
		{"foreign subject", func(s *kernel.UserAnonymizeCascadeScope, _ *UserAnonymizeMaterialSelection) {
			s.UserID = "other-retention-subject"
		}},
		{"contract", func(_ *kernel.UserAnonymizeCascadeScope, p *UserAnonymizeMaterialSelection) { p.Contract.Version++ }},
		{"retention", func(_ *kernel.UserAnonymizeCascadeScope, p *UserAnonymizeMaterialSelection) {
			p.RetentionPolicyVersion++
		}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			selected, pin := scope, selection
			variant.edit(&selected, &pin)
			if got, err := stage(selected, pin, proof.CommandID, true); err == nil || got != 0 {
				t.Fatal("unadmitted payload disposition reported success", err)
			}
		})
	}
	missing, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := stage(scope, selection, missing, true); !errors.Is(err, identity.ConflictError{}) || got != 0 {
		t.Fatal("absent original was accepted as disposed", err)
	}
	if got, err := stage(scope, selection, proof.CommandID, false); err != nil || got != UserAnonymizeReauthenticationRecordStaged {
		t.Fatal("exact admitted original did not stage native disposal", err)
	}
	assertProof(proof.Proof.Proof.ID, true)
	assertRecovery()
	if evidence() != before {
		t.Fatal("rollback or rejected disposition changed original native evidence")
	}
	for range 2 {
		if got, err := stage(scope, selection, proof.CommandID, true); err != nil || got != UserAnonymizeReauthenticationRecordStaged {
			t.Fatal("exact durable disposal or retry failed", err)
		}
		assertProof(proof.Proof.Proof.ID, false)
		assertProof(sibling.Proof.Proof.ID, true)
		assertProof(fresh.Proof.Proof.ID, true)
		assertRecovery()
		if evidence() != before {
			t.Fatal("payload disposal changed consumption, siblings, journal or pending cascade")
		}
	}
	foreign := caller.Clone()
	foreign.Request.Subject.ID = "other-retention-actor"
	if got, err := owner.Recover(ctx, request.TenantID, proof.CommandID, foreign); err == nil || got.Proof != (auth.ReauthenticationProof{}) || got.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("historical disposal admitted foreign original recovery", err)
	}
	var historical bool
	if err := pool.Raw().QueryRow(ctx, readDisposedReauthenticationRecordSQL, string(proof.CommandID), string(scope.TenantID), string(scope.UserID), command, "identity.password.verify").Scan(&historical); err != nil || !historical {
		t.Fatal("disposed record lost its exact original historical association", err)
	}
	for _, mutation := range []struct {
		name, sql string
		args      []any
	}{
		{"restore payload", `UPDATE identity_password.reauthentication_records SET record=$2,erased_cascade_id=NULL,erased_generation=NULL,erased_contract_version=NULL,erased_contract_fingerprint=NULL,erased_retention_policy_version=NULL WHERE proof_id=$1`, []any{string(proof.CommandID), originalPayload}},
		{"clear consumption", `UPDATE identity_password.reauthentication_records SET consumed_command_id=NULL,consumed_purpose=NULL,consumed_at=NULL WHERE proof_id=$1`, []any{string(proof.CommandID)}},
		{"change disposal generation", `UPDATE identity_password.reauthentication_records SET erased_generation=erased_generation+1 WHERE proof_id=$1`, []any{string(proof.CommandID)}},
		{"delete custody", `DELETE FROM identity_password.reauthentication_records WHERE proof_id=$1`, []any{string(proof.CommandID)}},
		{"truncate custody", `TRUNCATE identity_password.reauthentication_records`, nil},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err := tx.Exec(ctx, mutation.sql, mutation.args...); err == nil {
				t.Fatal("irreversible original custody guard admitted a rewrite")
			}
		})
	}
	if got, err := stage(scope, selection, fresh.CommandID, true); err != nil || got != UserAnonymizeReauthenticationRecordStaged {
		t.Fatal("an unused exact original could not be disposed", err)
	}
	assertProof(fresh.Proof.Proof.ID, false)
	assertProof(sibling.Proof.Proof.ID, true)
	if evidence() != before {
		t.Fatal("unused payload disposal altered native consumption or sibling evidence")
	}
}

func testConsumeReauthenticationRecord(t *testing.T, ctx context.Context, pool *database.Pool, source *ReauthenticationService, config SigninConfig, input ReauthenticationRequest, proof ReauthenticationResult) {
	t.Helper()
	primary, err := NewActionPrimarySource(source, ActionPrimaryConfig{Action: input.Target.Action, Audience: input.Target.Audience, MaximumAge: time.Minute, Transport: session.CredentialBearer})
	if err != nil {
		t.Fatal("compose supported protected consumption", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	admission, err := primary.Prepare(ctx, ActionPrimaryRequest{TenantID: input.TenantID, CommandID: id, RecordID: "retention-organization", Session: input.Session, Proof: proof.Proof, Caller: input.Caller})
	if err != nil {
		t.Fatal("prepare genuine original one-use password evidence", err)
	}
	op := actionPrimaryOperation(input.Target.Action)
	binding := identity.CommandBinding{CommandID: id, TenantID: input.TenantID, UserID: signinTestUser, ActorID: identity.ActorID(signinTestUser), ActorKind: authorization.SubjectUser, RecordID: "retention-organization", OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "retention-test", PolicyVersion: 3, CorrelationID: string(id)}
	command, err := admission.Command(binding, nil)
	if err != nil {
		t.Fatal(err)
	}
	participant := &organizationPrimaryWorkFixture{primary: admission, op: op, command: command}
	domain, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	audit, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audit, outbox, participant})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(pool, registry, config.Coordinator)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := resetServiceAuditDeclaration(binding, op, registry.Descriptors(), "organization", 0, 1, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	plan.Feature.Contributor = participant.Descriptor()
	plan.Lifecycle.EventType = "organization.archived.v1"
	plan, err = coordinator.PrepareCommandPlan(binding, command, plan)
	if err != nil {
		t.Fatal("declare actual protected consumption", err)
	}
	reservation, _, err := coordinator.ReserveCommand(ctx, binding, command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		t.Fatal("reserve actual consuming command", err)
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		t.Fatal(err)
	}
	defer coordinator.Abort(work, identity.UnavailableError{})
	result, err := coordinator.ApplyFeature(ctx, work, command)
	if err == nil {
		result, err = coordinator.Commit(work, result)
	} else {
		_, _ = coordinator.Abort(work, err)
	}
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || !participant.consumed {
		t.Fatal("genuine signed password proof was not consumed atomically", err)
	}
}
