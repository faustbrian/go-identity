//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizePhoneResetRequestInputRequiresBoundedCommand(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, variant := range []struct {
		name string
		ctx  context.Context
		tx   pgx.Tx
		id   identity.CommandID
	}{
		{"nil context", nil, unusedPasswordResetOutputTx{}, "AAAAAAAAAAAAAAAAAAAAAQ"},
		{"no deadline", context.WithoutCancel(t.Context()), unusedPasswordResetOutputTx{}, "AAAAAAAAAAAAAAAAAAAAAQ"},
		{"nil transaction", ctx, nil, "AAAAAAAAAAAAAAAAAAAAAQ"},
		{"missing command", ctx, unusedPasswordResetOutputTx{}, ""},
		{"malformed command", ctx, unusedPasswordResetOutputTx{}, "not-a-command"},
	} {
		t.Run(variant.name, func(t *testing.T) {
			got, err := StageUserAnonymizePhoneResetRequestInputErasure(variant.ctx, variant.tx,
				UserAnonymizeCascadeScope{}, UserAnonymizePhoneResetRequestInputSelection{}, variant.id)
			invalid, ok := errors.AsType[identity.InvalidInputError](err)
			if !ok || invalid.Field != "user_anonymize_phone_reset_request_input" || got != (UserAnonymizePhoneResetRequestInputResult{}) {
				t.Fatal("incomplete or unbounded input disposition reached borrowed custody", err)
			}
		})
	}
}

func TestUserAnonymizePhoneResetRequestInputPreservesContextFailure(t *testing.T) {
	cancelled, cancel := context.WithTimeout(t.Context(), time.Second)
	cancel()
	expired, expire := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer expire()
	for _, variant := range []struct {
		name string
		ctx  context.Context
		want error
	}{
		{"cancelled", cancelled, context.Canceled},
		{"expired", expired, context.DeadlineExceeded},
	} {
		t.Run(variant.name, func(t *testing.T) {
			got, err := StageUserAnonymizePhoneResetRequestInputErasure(variant.ctx, unusedPasswordResetOutputTx{},
				UserAnonymizeCascadeScope{}, UserAnonymizePhoneResetRequestInputSelection{}, "AAAAAAAAAAAAAAAAAAAAAQ")
			if !errors.Is(err, variant.want) || got != (UserAnonymizePhoneResetRequestInputResult{}) {
				t.Fatal("context failure was replaced or exposed actionable input disposition", err)
			}
		})
	}
}

// The service fixture supplies genuine committed account admission. It does not
// issue a phone reset request; the Password adapter owns proof against a real
// committed original and its protected request-key input.
func proveUserAnonymizePhoneResetRequestInputAdmission(t *testing.T, ctx context.Context, pool *database.Pool, admitted identity.CommandResult, contract StatusConsumerContract) {
	t.Helper()
	if admitted.UserAnonymize == nil || !admitted.UserAnonymize.LegalHold {
		t.Fatal("input admission fixture requires the genuine held account receipt")
	}
	receipt := admitted.UserAnonymize
	scope := UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	selection := UserAnonymizePhoneResetRequestInputSelection{Contract: contract, RetentionPolicyVersion: receipt.RetentionPolicyVersion}
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin native input admission transaction", err)
		}
		t.Cleanup(func() { _ = rollbackPreparation(tx) })
		return tx
	}
	snapshot := func(t *testing.T, tx pgx.Tx) string {
		t.Helper()
		var value string
		err := tx.QueryRow(ctx, `SELECT jsonb_build_object(
 'claims',(SELECT jsonb_agg(to_jsonb(k) ORDER BY tenant_id,purpose,command_id) FROM identity.identity_command_id_claims k),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,purpose,command_id) FROM identity.commands c),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'credentials',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,user_id,credential_id) FROM identity.credential_references c),
 'cascades',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,cascade_id,generation) FROM identity.user_anonymize_cascades a),
 'consumers',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,cascade_id,generation,ordinal) FROM identity.user_anonymize_consumers m),
 'authorities',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,policy_namespace,subject_id) FROM authorization_subject_authorities a),
 'password',(SELECT jsonb_agg(to_jsonb(p)) FROM public.identity_test_anonymize_password p),
 'leaves',(SELECT jsonb_agg(to_jsonb(l) ORDER BY owner) FROM public.identity_test_anonymize_leaves l),
 'audits',(SELECT jsonb_agg(to_jsonb(a) ORDER BY event_id) FROM public.identity_test_anonymize_audits a),
 'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY event_id) FROM public.identity_test_anonymize_events e))::text`).Scan(&value)
		if err != nil {
			t.Fatal("read retained genuine account admission and owner state", err)
		}
		return value
	}
	t.Run("current hold preserves every admitted owner", func(t *testing.T) {
		tx := begin(t)
		before := snapshot(t, tx)
		for _, original := range []identity.CommandID{"AAAAAAAAAAAAAAAAAAAAAQ", admitted.Binding.CommandID} {
			got, err := StageUserAnonymizePhoneResetRequestInputErasure(ctx, tx, scope, selection, original)
			if err != nil || got.Status != UserAnonymizePhoneResetRequestInputHeld {
				t.Fatal("current hold did not prevent original input lookup", err)
			}
			if snapshot(t, tx) != before {
				t.Fatal("held input disposition changed the original receipt, claim, command, admission or another owner")
			}
		}
	})
	for _, variant := range []struct {
		name   string
		change func(*UserAnonymizeCascadeScope, *UserAnonymizePhoneResetRequestInputSelection)
	}{
		{"tenant", func(s *UserAnonymizeCascadeScope, _ *UserAnonymizePhoneResetRequestInputSelection) {
			s.TenantID = "other-tenant"
		}},
		{"subject", func(s *UserAnonymizeCascadeScope, _ *UserAnonymizePhoneResetRequestInputSelection) {
			s.UserID = "test-admin"
		}},
		{"cascade", func(s *UserAnonymizeCascadeScope, _ *UserAnonymizePhoneResetRequestInputSelection) {
			s.CascadeID = "000000000000000000001B"
		}},
		{"generation", func(s *UserAnonymizeCascadeScope, _ *UserAnonymizePhoneResetRequestInputSelection) { s.Generation++ }},
		{"contract version", func(_ *UserAnonymizeCascadeScope, s *UserAnonymizePhoneResetRequestInputSelection) {
			s.Contract.Version++
		}},
		{"contract fingerprint", func(_ *UserAnonymizeCascadeScope, s *UserAnonymizePhoneResetRequestInputSelection) {
			s.Contract.Fingerprint[0] ^= 0x80
		}},
		{"retention revision", func(_ *UserAnonymizeCascadeScope, s *UserAnonymizePhoneResetRequestInputSelection) {
			s.RetentionPolicyVersion++
		}},
	} {
		t.Run("deny different "+variant.name, func(t *testing.T) {
			tx := begin(t)
			before := snapshot(t, tx)
			selected, pin := scope, selection
			variant.change(&selected, &pin)
			got, err := StageUserAnonymizePhoneResetRequestInputErasure(ctx, tx, selected, pin, "AAAAAAAAAAAAAAAAAAAAAQ")
			if err == nil || got != (UserAnonymizePhoneResetRequestInputResult{}) {
				t.Fatal("different admission scope exposed actionable input disposition", err)
			}
			if snapshot(t, tx) != before {
				t.Fatal("denied input disposition changed genuine admission or another owner's custody")
			}
		})
	}
}
