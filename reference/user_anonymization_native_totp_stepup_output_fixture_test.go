//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

type referenceNativeTOTPStepUpOutputSnapshot struct {
	ciphertextPresent, generationPresent, startedGenerationPresent, generationMatches bool
	custodyDigest, emptyCustodyDigest                                                 string
	commandHistory, claimHistory, verificationHistory                                 string
}

// Observe only an already authenticated original from prepareReferenceNativeTOTPProofOriginForPurpose.
// Hash custody in PostgreSQL so the copied factor envelope never leaves storage.
func observeReferenceNativeTOTPStepUpOutput(t *testing.T, ctx context.Context, q referenceNativeTOTPQuery, origin referenceNativeTOTPProofOrigin) referenceNativeTOTPStepUpOutputSnapshot {
	t.Helper()
	original := origin.query
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original.CommandID))
	request := origin.caller.Request
	if err != nil || len(command) != 16 || original.TenantID == "" || original.UserID == "" || original.RecordID == "" ||
		original.OperationID != "identity.mfa.totp-verify" || original.ActorID != identity.ActorID(original.UserID) ||
		original.ActorKind != authorization.SubjectUser || request.Tenant != authorization.TenantID(original.TenantID) ||
		request.Subject.Kind != authorization.SubjectUser || request.Subject.ID != authorization.SubjectID(original.UserID) ||
		request.Action != authorization.Action(original.OperationID) || request.Resource.Type != "identity.user" || request.Resource.ID != authorization.ResourceID(original.UserID) {
		t.Fatal("step-up output observation requires the genuine original's exact authenticated scope")
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var result referenceNativeTOTPStepUpOutputSnapshot
	var committed, supported, claimRetained bool
	// The explicit command projection remains stable when disposal markers are
	// introduced. The proof's separately disposable signed record is not lineage.
	err = q.QueryRow(bounded, `SELECT
 c.preparation_ciphertext IS NOT NULL,
 c.preparation_ciphertext_generation IS NOT NULL,
 c.preparation_started_generation IS NOT NULL,
 COALESCE(c.preparation_ciphertext_generation=c.preparation_started_generation,false),
 COALESCE(c.state='committed' AND c.terminal_class='committed'
  AND c.result_version=1 AND c.result IS NOT NULL AND c.terminal_at IS NOT NULL,false),
 COALESCE(c.preparation_profile=4 AND c.command_plan IS NOT NULL
  AND c.preparation_declaration=c.command_plan AND c.preparation_started_generation IS NOT NULL
  AND (c.preparation_ciphertext IS NULL OR octet_length(c.preparation_ciphertext)>0),false),
 NOT k.retired,
 encode(sha256(convert_to(jsonb_build_array(c.preparation_ciphertext,c.preparation_ciphertext_generation)::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(NULL::bytea,NULL::numeric)::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(
  c.tenant_id,c.purpose,c.command_id,c.state,c.generation,c.attempt,c.lease_owner,c.lease_until,
  c.heartbeat_at,c.created_at,c.updated_at,c.result_version,c.terminal_class,c.result,c.terminal_at,
  c.command_plan,c.preparation_profile,c.preparation_started_generation,c.preparation_declaration
 )::text,'UTF8')),'hex'),
 encode(sha256(convert_to(to_jsonb(k)::text,'UTF8')),'hex'),
 encode(sha256(convert_to((to_jsonb(v)-'record')::text,'UTF8')),'hex')
 FROM identity.commands c
 JOIN identity.identity_command_id_claims k
  ON (k.tenant_id,k.purpose,k.command_id)=(c.tenant_id,c.purpose,c.command_id)
 JOIN identity_mfa.factor_verifications v
  ON (v.tenant_id,v.purpose,v.command_id)=(c.tenant_id,c.purpose,c.command_id)
 WHERE c.tenant_id=$1 AND c.purpose='identity.mfa.totp-verify' AND c.command_id=$2
  AND v.user_id=$3 AND v.factor_id=$4 AND v.proof_id=$5`,
		string(original.TenantID), command, string(original.UserID), original.RecordID, string(original.CommandID)).Scan(
		&result.ciphertextPresent, &result.generationPresent, &result.startedGenerationPresent, &result.generationMatches,
		&committed, &supported, &claimRetained, &result.custodyDigest, &result.emptyCustodyDigest,
		&result.commandHistory, &result.claimHistory, &result.verificationHistory)
	retained := result.ciphertextPresent && result.generationPresent && result.generationMatches
	cleared := !result.ciphertextPresent && !result.generationPresent && !result.generationMatches
	if err != nil || !committed || !supported || !claimRetained || !result.startedGenerationPresent || (!retained && !cleared) ||
		len(result.custodyDigest) != 64 || len(result.emptyCustodyDigest) != 64 || len(result.commandHistory) != 64 ||
		len(result.claimHistory) != 64 || len(result.verificationHistory) != 64 ||
		(cleared && result.custodyDigest != result.emptyCustodyDigest) {
		t.Fatal("genuine step-up lost supported preparation custody or immutable native command/proof lineage", err)
	}
	return result
}

func (s referenceNativeTOTPStepUpOutputSnapshot) requireRetained(t *testing.T) {
	t.Helper()
	if !s.ciphertextPresent || !s.generationPresent || !s.startedGenerationPresent || !s.generationMatches || s.custodyDigest == s.emptyCustodyDigest {
		t.Fatal("genuine step-up must retain its original generation-bound preparation before disposal")
	}
}

func (s referenceNativeTOTPStepUpOutputSnapshot) requireUnchanged(t *testing.T, before referenceNativeTOTPStepUpOutputSnapshot) {
	t.Helper()
	if s != before {
		t.Fatal("held or rolled-back step-up output changed original custody or retained lineage")
	}
}

func (s referenceNativeTOTPStepUpOutputSnapshot) requireCleared(t *testing.T, before referenceNativeTOTPStepUpOutputSnapshot) {
	t.Helper()
	before.requireRetained(t)
	want := before
	want.ciphertextPresent, want.generationPresent, want.generationMatches = false, false, false
	want.custodyDigest = before.emptyCustodyDigest
	if s != want {
		t.Fatal("terminal step-up disposal did not clear only the original ciphertext/generation pair")
	}
}
