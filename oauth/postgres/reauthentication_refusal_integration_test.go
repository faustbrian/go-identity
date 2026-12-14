//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type reauthenticationRefusalDecoder interface {
	RestoreOAuthReauthenticationPreparationRefusal(context.Context, identity.Command, uint64, []byte) (bool, error)
	CleanupOAuthReauthenticationPreparationRefusal(context.Context, kernel.Work) error
}

func TestReauthenticationNativeDefinitiveRefusalSettlesOnceWithoutProof(t *testing.T) {
	f := reauthenticationNativeFixture(t)
	start, err := f.service.Start(f.ctx, f.startRequest(t, "native-reauthentication-refused"))
	if err != nil {
		t.Fatal(err)
	}
	callback := f.callback(t, start, "refused")
	defer callback.Input.Destroy()
	var sessions, accounts, credentials int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM onetap_sessions.sessions),(SELECT count(*) FROM identity.accounts),(SELECT count(*) FROM identity.credential_references)`).Scan(&sessions, &accounts, &credentials); err != nil {
		t.Fatal(err)
	}
	signatures := 0
	sign := f.service.config.SigningKey.apply
	f.service.config.SigningKey.apply = func(record auth.SignedReauthenticationRecord) (auth.SignedReauthenticationRecord, error) {
		signatures++
		return sign(record)
	}
	calls := f.provider.calls.Load()
	result, err := f.service.Callback(f.ctx, callback)
	if !errors.As(err, new(identity.ForbiddenError)) || result.Outcome != identity.CommitOutcomeNotCommitted || result.CommandID == "" || result.Proof != (auth.ReauthenticationProof{}) || signatures != 0 || f.provider.calls.Load() != calls+1 {
		t.Fatal("coherent provider refusal did not settle without signing or issuing proof", result.Outcome, err)
	}
	commandID, _ := base64.RawURLEncoding.Strict().DecodeString(string(result.CommandID))
	var state, terminal string
	var preparationErased, finalAbsent, originalErased, released bool
	var audits, events, records, currentSessions, currentAccounts, currentCredentials int
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT state,terminal_class,preparation_ciphertext IS NULL,command_plan IS NULL,
 (SELECT version=2 AND secrets_erased_at IS NOT NULL AND pkce_ciphertext IS NULL AND state_proof_ciphertext IS NULL FROM onetap_oauth.transactions WHERE transaction_id=$2),
 (SELECT state='released' AND uses=0 AND command_id=$3 AND generation=1 FROM public.capability_identity_one_use WHERE origin_command_id=$4 AND purpose='identity.oauth.reauthentication-callback'),
 (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1),
 (SELECT count(*) FROM onetap_oauth.reauthentication_records),
 (SELECT count(*) FROM onetap_sessions.sessions),
 (SELECT count(*) FROM identity.accounts),
 (SELECT count(*) FROM identity.credential_references)
 FROM identity.commands WHERE command_id=$1`, commandID, start.TransactionID, string(result.CommandID), string(start.CommandID)).Scan(&state, &terminal, &preparationErased, &finalAbsent, &originalErased, &released, &audits, &events, &records, &currentSessions, &currentAccounts, &currentCredentials)
	if err != nil || state != "aborted" || terminal != "denied" || !preparationErased || !finalAbsent || !originalErased || !released || audits != 1 || events != 0 || records != 0 || currentSessions != sessions || currentAccounts != accounts || currentCredentials != credentials {
		t.Fatal("definitive refusal escaped atomic denial, original-state release or secret erasure", state, terminal, preparationErased, finalAbsent, originalErased, released, audits, events, records, err)
	}
	restarted, err := NewReauthenticationService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	if replay, err := restarted.Callback(f.ctx, callback); !errors.As(err, new(identity.ForbiddenError)) || replay.Outcome != identity.CommitOutcomeNotCommitted || replay.Proof != (auth.ReauthenticationProof{}) || replay.CommandID != result.CommandID || f.provider.calls.Load() != calls+1 {
		t.Fatal("restarted original refusal retry exchanged again or lost known denial", replay.Outcome, err)
	}
	callback.Input.Destroy()
	q := identity.RecoveryQuery{CommandID: result.CommandID, TenantID: f.source.TenantID, UserID: f.source.UserID, ActorID: identity.ActorID(f.source.UserID), ActorKind: authorization.SubjectUser, OperationID: "identity.oauth.reauthenticate", RecordID: string(result.CommandID)}
	if recovered, err := restarted.Recover(f.ctx, q, callback.Caller); !errors.As(err, new(identity.ForbiddenError)) || recovered.Outcome != identity.CommitOutcomeNotCommitted || recovered.CommandID != result.CommandID || recovered.Proof != (auth.ReauthenticationProof{}) || f.provider.calls.Load() != calls+1 {
		t.Fatal("secret-free historical recovery lost definitive refusal", recovered.Outcome, err)
	}
	f.assertUnchangedSource(t)
}

func TestReauthenticationRefusalOutputBindsOriginalScopeAndGeneration(t *testing.T) {
	f := reauthenticationNativeFixture(t)
	start, err := f.service.Start(f.ctx, f.startRequest(t, "native-reauthentication-refusal-output"))
	if err != nil {
		t.Fatal(err)
	}
	callback := f.callback(t, start, "refused")
	defer callback.Input.Destroy()
	flow, err := f.service.loadCallback(f.ctx, callback)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.destroy()
	phase := &reauthenticationPhase{service: f.service, request: callback, flow: flow}
	original, _, err := phase.callbackCommand(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	phase.original, phase.command = original, original
	calls := f.provider.calls.Load()
	wire, err := phase.GenerateFeaturePreparation(f.ctx, original, 7)
	if err != nil || len(wire) == 0 || f.provider.calls.Load() != calls+1 {
		t.Fatal("coherent provider refusal did not produce retainable output", err)
	}
	decoder, ok := any(phase).(reauthenticationRefusalDecoder)
	if !ok {
		t.Fatal("native owner has no definitive-refusal decoder")
	}
	if refused, err := decoder.RestoreOAuthReauthenticationPreparationRefusal(f.ctx, original, 7, wire); err != nil || !refused {
		t.Fatal("original refusal output did not authenticate", err)
	}
	if _, _, err := phase.RestoreFeaturePreparation(f.ctx, original, 7, wire); err == nil {
		t.Fatal("refusal restored executable signed proof output")
	}
	if refused, err := decoder.RestoreOAuthReauthenticationPreparationRefusal(f.ctx, original, 7, []byte("not-refusal-output")); err != nil || refused {
		t.Fatal("non-refusal output was misclassified")
	}
	for _, substitution := range []string{"generation", "provider", "source-session", "state", "ciphertext", "original-command"} {
		t.Run(substitution, func(t *testing.T) {
			changed := *phase
			command, generation, output := original, uint64(7), bytes.Clone(wire)
			switch substitution {
			case "generation":
				generation++
			case "provider":
				changed.flow.binding.Input.Provider.ClientID += "-substituted"
			case "source-session":
				changed.flow.binding.Input.Session = nil
			case "state":
				changed.flow.state.ProofFingerprint[0]++
			case "ciphertext":
				output[len(output)-1] ^= 1
			case "original-command":
				command = identity.Command{}
			}
			changedDecoder := any(&changed).(reauthenticationRefusalDecoder)
			if refused, err := changedDecoder.RestoreOAuthReauthenticationPreparationRefusal(f.ctx, command, generation, output); err == nil || refused {
				t.Fatal("substituted refusal acquired definitive terminal evidence")
			}
		})
	}
	if err := decoder.CleanupOAuthReauthenticationPreparationRefusal(f.ctx, kernel.Work{}); err == nil || f.provider.calls.Load() != calls+1 {
		t.Fatal("refusal cleanup accepted non-coordinator Work or restoration repeated exchange")
	}
}
