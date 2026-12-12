//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

func installNativePhoneResetRequestPreparationProvenance(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	// The ordinary phone fixture already owns status and request-key history,
	// but not privacy admission. The new trigger checks the native privacy
	// disposition before accepting any new subject-bearing mapping.
	privacy, err := (kernel.PrivacyExportMigrationSource{
		Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 539,
	}).Load(ctx)
	if err != nil || len(privacy) == 0 || privacy[len(privacy)-1].Version() != 539 {
		t.Fatal("load the owning native privacy admission phase", err)
	}
	history, err := (kernel.PhonePasswordResetRequestPreparationProvenanceMigrationSource{Version: 540, ValidationVersion: 541}).Load(ctx)
	if err != nil || len(history) != 2 {
		t.Fatal("load the owning native phone preparation provenance phases", err)
	}
	for _, step := range append(privacy[len(privacy)-1:], history...) {
		func() {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install the owning additive phone preparation provenance phase", step.Name(), err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal("commit the owning phone preparation provenance phase", err)
			}
		}()
	}
}

type nativePhoneResetRequestProvenance struct {
	tenant     identity.TenantID
	command    identity.CommandID
	subject    identity.UserID
	ciphertext [32]byte
	mapping    [32]byte
}

// Borrow the genuine verified-phone, confirmed TOTP, original browser and
// already-issued risk setup. Use the same coordinator, intent and admission
// scope as the public request, but stop after its committed prepared mapping.
func prepareNativePhoneResetRequestSubjectProvenance(t *testing.T, ctx context.Context, pool *database.Pool, service *PhonePasswordResetRequestService, request phone.PasswordResetRequestRequest) nativePhoneResetRequestProvenance {
	t.Helper()
	r, err := request.Bindings()
	if err != nil || service == nil || service.read == nil {
		t.Fatal("phone provenance requires the genuine original public request", err)
	}
	native := service.read()
	if !native.c.RequestKeys.PhonePasswordResetRequestPreparationProvenance {
		t.Fatal("the genuine native request owner did not select preparation provenance")
	}
	var expectedSubject string
	var registered int
	if err := pool.Raw().QueryRow(ctx, `SELECT min(b.user_id::text),count(*)
 FROM identity.registration_bindings b
 JOIN identity.commands c USING(tenant_id,purpose,command_id)
 JOIN identity.identifiers i ON (i.tenant_id,i.user_id)=(b.tenant_id,b.user_id)
 WHERE b.tenant_id=$1 AND b.purpose='identity.password.signup' AND NOT b.accepted_only
 AND c.state='committed' AND c.terminal_class='committed'
 AND i.kind='email' AND i.canonical_value='phone-owner@example.test' AND i.verified`, string(r.TenantID)).Scan(&expectedSubject, &registered); err != nil || registered != 1 || expectedSubject == "" ||
		r.Caller.Request.Subject.Kind != authorization.SubjectServiceAccount || expectedSubject == string(r.Caller.Request.Subject.ID) {
		t.Fatal("provenance requires the independently registered phone fixture user, distinct from its service actor", err)
	}
	intent, err := native.requestIntent(r)
	if err != nil {
		t.Fatal(err)
	}
	phase := &phoneResetKeyPhase{service: native, request: r}
	coordinator, err := native.coordinator(phase, nil)
	if err != nil {
		t.Fatal("compose the actual native request-key coordinator", err)
	}
	op := phoneResetRequestOperation()
	scope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(r.Caller.Request.Subject.ID), ActorKind: r.Caller.Request.Subject.Kind, Method: "POST", RouteID: op.OperationID}
	caller := r.Caller.Clone()
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(op.OperationID)}
	feature := kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: op}
	binding, wire, err := coordinator.ResolvePreparedRequestKey(ctx, scope, r.IdempotencyKey, intent, caller, feature, phase)
	defer clear(wire)
	if err != nil || binding.Scope != scope || binding.Admission.CommandID == "" || len(wire) == 0 {
		t.Fatal("real native preparation did not commit its exact original mapping", err)
	}
	original, err := native.openOriginalInput(ctx, binding, wire)
	defer clear(original.FactorEnvelope)
	if err != nil || original.Spec.Binding.CommandID != binding.Admission.CommandID || original.Spec.Binding.UserID != identity.UserID(expectedSubject) ||
		original.Spec.Binding.ActorID != scope.ActorID || original.Spec.Binding.ActorKind != authorization.SubjectServiceAccount ||
		original.Recipient.User.ID != identity.UserID(expectedSubject) || original.Credential.Credential.UserID != identity.UserID(expectedSubject) || original.Factor.UserID != identity.UserID(expectedSubject) {
		t.Fatal("authenticated original preparation did not bind the independent registered subject and initiating service actor", err)
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(binding.Admission.CommandID))
	if err != nil || len(key) != 16 {
		t.Fatal("native mapping lost its original command identity")
	}
	var storedSubject string
	var storedCiphertext, mapping []byte
	var scopeMatches, noClaimOrEffects bool
	if err := pool.Raw().QueryRow(ctx, `SELECT m.phone_reset_request_preparation_subject_id,m.request_preparation_ciphertext,
 m.actor_id=$3 AND m.actor_kind=$5 AND m.method='POST' AND m.route_id='identity.phone.password-reset-request',
 NOT EXISTS(SELECT 1 FROM identity.commands c WHERE c.tenant_id=$1 AND c.command_id=$2)
 AND NOT EXISTS(SELECT 1 FROM identity.identity_command_id_claims c WHERE c.tenant_id=$1 AND c.command_id=$2)
 AND NOT EXISTS(SELECT 1 FROM identity.delivery_intents d WHERE d.tenant_id=$1 AND d.command_id=$2)
 AND NOT EXISTS(SELECT 1 FROM phone_codes.challenges o WHERE o.tenant_id=$1 AND o.issue_command_id=$2)
 AND NOT EXISTS(SELECT 1 FROM public.capability_identity_one_use g WHERE g.tenant_id=$1 AND g.origin_command_id=$4)
 AND NOT EXISTS(SELECT 1 FROM audit.identity_command_bindings a WHERE a.tenant_id=$1 AND a.command_id=$2)
 AND NOT EXISTS(SELECT 1 FROM public.identity_outbox_bindings e WHERE e.tenant_id=$1 AND e.command_id=$2),
 sha256(convert_to(to_jsonb(m)::text,'UTF8'))
 FROM identity.request_key_mappings m WHERE m.tenant_id=$1 AND m.command_id=$2`,
		string(r.TenantID), key, string(scope.ActorID), string(binding.Admission.CommandID), string(scope.ActorKind)).Scan(
		&storedSubject, &storedCiphertext, &scopeMatches, &noClaimOrEffects, &mapping); err != nil || !scopeMatches || !noClaimOrEffects ||
		storedSubject != expectedSubject || !bytes.Equal(storedCiphertext, wire) || len(mapping) != 32 {
		clear(storedCiphertext)
		t.Fatal("committed preparation did not atomically retain authenticated subject/ciphertext before command claim and effects", err)
	}
	clear(storedCiphertext)
	return nativePhoneResetRequestProvenance{tenant: r.TenantID, command: binding.Admission.CommandID, subject: identity.UserID(expectedSubject), ciphertext: sha256.Sum256(wire), mapping: [32]byte(mapping)}
}

func (p nativePhoneResetRequestProvenance) assertCommitted(t *testing.T, ctx context.Context, pool *database.Pool, original phone.PasswordResetRequestResult) {
	t.Helper()
	if original.CommandID != p.command || original.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the public first request did not consume its already committed original mapping")
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(p.command))
	if err != nil {
		t.Fatal(err)
	}
	var subject string
	var ciphertext, mapping []byte
	var commands, claims, deliveries, challenges, grants int
	if err := pool.Raw().QueryRow(ctx, `SELECT m.phone_reset_request_preparation_subject_id,sha256(m.request_preparation_ciphertext),
 sha256(convert_to(to_jsonb(m)::text,'UTF8')),
 (SELECT count(*) FROM identity.commands c WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.state='committed' AND c.terminal_class='committed'),
 (SELECT count(*) FROM identity.identity_command_id_claims c WHERE c.tenant_id=$1 AND c.command_id=$2 AND NOT c.retired),
 (SELECT count(*) FROM identity.delivery_intents d WHERE d.tenant_id=$1 AND d.command_id=$2),
 (SELECT count(*) FROM phone_codes.challenges o WHERE o.tenant_id=$1 AND o.issue_command_id=$2),
 (SELECT count(*) FROM public.capability_identity_one_use g WHERE g.tenant_id=$1 AND g.origin_command_id=$3)
 FROM identity.request_key_mappings m WHERE m.tenant_id=$1 AND m.command_id=$2`, string(p.tenant), key, string(p.command)).Scan(
		&subject, &ciphertext, &mapping, &commands, &claims, &deliveries, &challenges, &grants); err != nil || subject != string(p.subject) ||
		!bytes.Equal(ciphertext, p.ciphertext[:]) || !bytes.Equal(mapping, p.mapping[:]) || commands != 1 || claims != 1 || deliveries != 2 || challenges != 1 || grants != 1 {
		t.Fatal("genuine public request or fresh-service replay changed original provenance, receipt custody or native effects", err)
	}
}
