//go:build integration

package reference_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identitycapability "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// issueNativePrivacyExportComponentProof supplies ordinary native issuance for
// a component fixture, not a public human reauthentication ceremony. The user
// must not exist yet. The caller owns the disposable pool, complete migrations,
// and a coordinator/registry containing this repository, issuer and the actual
// audit/outbox contributors. Lifecycle tracking follows that coordinator's
// policy. No capability row or proof is synthesized outside the native issuer.
func issueNativePrivacyExportComponentProof(t *testing.T, ctx context.Context, pool *database.Pool, repo *kernel.Repository, registry *kernel.ContributorRegistry, coordinator *kernel.Coordinator, issuer *identitycapability.Issuer, config identitycapability.IssuerConfig, intent identity.PrivacyExportRequestCommand) (capability.Proof, capability.Grant, identity.CommandBinding) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if pool == nil || repo == nil || registry == nil || coordinator == nil || issuer == nil {
		t.Fatal("native privacy component requires configured owners")
	}
	if intent.Proof.Payload().ID != "" {
		t.Fatal("native privacy component requires the original unsigned intent")
	}
	if _, err := identity.PrivacyExportIntentDigest(intent); err != nil {
		t.Fatal("invalid native privacy component intent")
	}
	var now time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal("native privacy component primary time unavailable")
	}
	now = now.UTC().Truncate(time.Second)
	payload, err := identity.BuildPrivacyExportProofPayload(identity.PrivacyExportProofSpec{
		Command: intent, Issuer: config.Crypto.Issuer, Audience: config.Audience,
		ID: string(intent.Binding.CommandID), IssuedAt: now, ExpiresAt: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatal("native privacy component proof payload rejected")
	}
	// The public intent builder requires an ID; Issuer.Prepare, not this
	// fixture, selects the final random identity of the original capability.
	payload.ID = ""
	origin := intent.Binding
	origin.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal("native privacy component creation identity unavailable")
	}
	origin.OperationID, origin.SchemaID, origin.SchemaVersion = "identity.user.create", "identity-user", 1
	command, err := identity.NewUserCreationCommand(identity.CreateUserCommand{Binding: origin, Status: identity.StatusActive})
	if err != nil {
		t.Fatal("native privacy component creation command rejected")
	}
	prepared, err := issuer.Prepare(ctx, origin, []capability.Payload{payload})
	if err != nil {
		t.Fatal("native privacy component original issuance preparation failed")
	}
	defer func() {
		_ = prepared.TransferForDelivery(context.Background(), 0, func(context.Context, []byte) error { return nil })
	}()
	issuance, err := prepared.Plan()
	if err != nil || len(issuance.Grants) != 1 {
		t.Fatal("native privacy component original issuance plan unavailable")
	}
	grants, err := prepared.Grants()
	if err != nil || len(grants) != 1 {
		t.Fatal("native privacy component authenticated grant unavailable")
	}
	grant := grants[0]
	signedIntent := intent
	signedIntent.Proof = grant
	if _, err := identity.NewPrivacyExportRequestCommand(signedIntent); err != nil {
		t.Fatal("native privacy component grant does not bind the exact intent")
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{IDGenerator: func() (string, error) {
		id, err := identity.NewSubjectID()
		return string(id), err
	}})
	if err != nil {
		t.Fatal("native privacy component audit builder unavailable")
	}
	attributes := []string{"identity.profile", "command.id", "retention.class", "aggregate.type", "aggregate.id", "aggregate.before_version", "aggregate.after_version"}
	redactor, err := audit.NewRedactor(audit.RedactionRules{AllowedAttributes: attributes})
	if err != nil {
		t.Fatal("native privacy component audit redactor unavailable")
	}
	buildAudit := func(at time.Time) audit.Record {
		t.Helper()
		record, err := builder.Build(audit.RecordInput{
			Action: origin.OperationID, OccurredAt: at, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed",
			Actor:      audit.ActorInput{Kind: audit.ActorHuman, ID: string(origin.ActorID)},
			Subject:    audit.SubjectInput{Type: "user", ID: string(origin.UserID)},
			Context:    audit.ContextInput{TenantID: string(origin.TenantID), CorrelationID: origin.CorrelationID},
			Policy:     audit.PolicyMetadata{PolicyID: origin.PolicyID, Version: strconv.FormatUint(origin.PolicyVersion, 10)},
			Changes:    audit.ChangeSetInput{Redacted: true},
			Attributes: map[string]string{"identity.profile": "identity.security.v1", "command.id": string(origin.CommandID), "retention.class": "standard", "aggregate.type": "user", "aggregate.id": string(origin.UserID), "aggregate.before_version": "0", "aggregate.after_version": "1"},
		})
		if err != nil {
			t.Fatal("native privacy component audit record rejected")
		}
		record, err = redactor.Redact(ctx, record)
		if err != nil {
			t.Fatal("native privacy component audit redaction failed")
		}
		return record
	}
	record := buildAudit(now)
	auditDigest, err := kernel.AuditBindingDigest(origin, record)
	if err != nil {
		t.Fatal("native privacy component audit binding rejected")
	}
	plan, err := coordinator.PrepareCommandPlan(origin, command, kernel.CommandPlan{
		Contributors: registry.Descriptors(), CapabilityIssuance: &issuance,
		Audits:    []kernel.AuditPlan{{EventType: origin.OperationID, SchemaVersion: 1, BindingDigest: auditDigest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}},
		Lifecycle: &kernel.LifecyclePlan{EventType: "identity.created.v1", AfterVersion: 1},
	})
	if err != nil {
		t.Fatal("native privacy component issuance command plan rejected")
	}
	reservation, _, err := coordinator.ReserveCommand(ctx, origin, command, plan)
	if err != nil {
		t.Fatal("native privacy component creation reservation failed")
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		t.Fatal("native privacy component creation transaction failed")
	}
	defer coordinator.Abort(work, identity.UnavailableError{})
	user, err := repo.ApplyUserCreation(ctx, work, command)
	if err != nil {
		t.Fatal("native privacy component user creation failed")
	}
	if err := issuer.Stage(ctx, work, prepared); err != nil {
		t.Fatal("native privacy component original issuance staging failed")
	}
	primary, err := work.DatabaseTime(ctx)
	if err != nil {
		t.Fatal("native privacy component transaction time unavailable")
	}
	record = buildAudit(primary)
	if err := work.StageAudit(0, record); err != nil {
		t.Fatal("native privacy component audit staging failed")
	}
	if err := work.StageLifecycle(0, primary); err != nil {
		t.Fatal("native privacy component lifecycle staging failed")
	}
	result, err := coordinator.Commit(work, identity.CommandResult{Binding: origin, Outcome: identity.CommitOutcomeCommitted, User: user, AuditEventID: record.ID()})
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native privacy component original issuance did not commit")
	}
	commandBytes, err := base64.RawURLEncoding.DecodeString(string(origin.CommandID))
	if err != nil {
		t.Fatal("native privacy component origin identity rejected")
	}
	metadata := issuance.Grants[0]
	canonical, err := capability.CanonicalPayload(grant.Payload(), config.Crypto.Limits)
	if err != nil {
		t.Fatal("native privacy component original payload metadata unavailable")
	}
	payloadDigest := sha256.Sum256(canonical)
	clear(canonical)
	var users, issued, audits, events int
	err = pool.Raw().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM identity.users WHERE tenant_id=$1 AND user_id=$2 AND version=1 AND status='active'),
		(SELECT count(*) FROM public.capability_identity_one_use p
		 JOIN identity.identity_command_id_claims c ON c.command_id=$3 AND c.tenant_id=p.tenant_id AND c.purpose='identity.user.create'
		 JOIN identity.commands j ON j.command_id=c.command_id AND j.tenant_id=c.tenant_id AND j.purpose=c.purpose
		 WHERE p.tenant_id=$1 AND p.subject_id=$2 AND p.origin_command_id=$4 AND p.capability_id=$5
		 AND p.origin_fingerprint=c.fingerprint AND p.origin_generation=j.generation AND j.state='committed'
		 AND p.purpose=$6 AND p.replay_key_version=$7 AND p.replay_digest=$8 AND p.proof_fingerprint=$9
		 AND p.payload_digest=$10 AND p.signing_key_id=$11 AND p.signed_issued_at=$12 AND p.signed_not_before=$12
		 AND p.expires_at=$13 AND p.max_uses=1 AND p.uses=0 AND p.state='issued' AND p.command_id IS NULL),
		(SELECT count(*) FROM audit.identity_command_bindings WHERE tenant_id=$1 AND command_id=$3 AND event_id=$14),
		(SELECT count(*) FROM public.identity_outbox_bindings WHERE tenant_id=$1 AND command_id=$3)`,
		string(origin.TenantID), string(origin.UserID), commandBytes, string(origin.CommandID), metadata.CapabilityID,
		string(metadata.Purpose), int64(metadata.ReplayKeyVersion), metadata.ReplayDigest[:], metadata.ProofFingerprint[:],
		payloadDigest[:], grant.Header().KeyID, now, metadata.ExpiresAt, record.ID()).Scan(&users, &issued, &audits, &events)
	if err != nil || users != 1 || issued != 1 || audits != 1 || events != 1 {
		t.Fatal("native privacy component durable issuance provenance diverged")
	}
	var proof capability.Proof
	if err := prepared.TransferForDelivery(ctx, 0, func(_ context.Context, raw []byte) error {
		if sha256.Sum256(raw) != metadata.ProofFingerprint {
			return identity.InvalidInputError{Field: "privacy_component_original_proof"}
		}
		var err error
		proof, err = capability.ParseProof(string(raw), config.Crypto.Limits)
		return err
	}); err != nil {
		t.Fatal("native privacy component original proof custody transfer failed")
	}
	t.Cleanup(func() {
		_ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	})
	return proof, grant, origin
}
