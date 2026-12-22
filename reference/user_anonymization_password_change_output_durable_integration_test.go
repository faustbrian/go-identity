//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

const referenceAnonymizationDurableChangedPassword = "synthetic-anonymization-durable-changed-password"

func TestReferencePostgresUserAnonymizationPasswordChangeOutputDurable(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePasswordChangeOutputs: true, anonymizePasswordChangeOutputDurable: true,
	}, true)
}

type referenceAnonymizationPasswordChangeOutputDurable struct {
	originals [2]referenceAnonymizationPasswordChangeOutput
}

// Both replacements use the real authenticated cookie/proof path while its
// original single-factor session profile is applicable, before MFA enrollment.
func prepareReferenceAnonymizationPasswordChangeOutputDurable(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, target organizationTestHuman) referenceAnonymizationPasswordChangeOutputDurable {
	t.Helper()
	first := prepareReferenceAnonymizationPasswordChangeOutput(t, ctx, f, features, target)
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	preserved := organizationHumanFromSession(t, ctx, sessions, target.cookies, target.csrf)
	if preserved.user != target.user || preserved.sessionID != target.sessionID {
		t.Fatal("first replacement did not preserve the authentic second-change session")
	}
	csrf, err := session.ParseCSRFToken(target.csrf)
	if err != nil {
		t.Fatal(err)
	}
	previous, err := primitive.NewSecret([]byte(referenceAnonymizationChangedPassword))
	if err != nil {
		t.Fatal(err)
	}
	defer previous.Destroy()
	verifier, err := features.CookiePasswordVerification()
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
		Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(target.user)},
		Action: "identity.password.verify", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(target.user)},
		Environment: authorization.Environment{Time: time.Now().UTC()},
	}}
	verified, err := verifier.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{
		TenantID: otpTenant, Session: auth.NewBearerCredential(target.cookies[0].Value), Password: previous,
		Target: password.VerificationTarget{Purpose: "identity.password.verify", Action: "identity.password.change", Audience: "reference-password-change"},
		Caller: caller, Network: "127.0.0.1", Device: "reference-anonymization-durable-password-change",
	}, CSRFToken: csrf})
	if err != nil || verified.Outcome != identity.CommitOutcomeCommitted || verified.Proof.Proof.ID == "" {
		t.Fatal("second genuine change did not acquire a fresh authenticated password proof", err)
	}
	changed, err := primitive.NewSecret([]byte(referenceAnonymizationDurableChangedPassword))
	if err != nil {
		t.Fatal(err)
	}
	defer changed.Destroy()
	key, err := identity.NewIdempotencyKey([]byte("reference-anonymization-durable-password-change-second"))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := features.CookiePasswordChange()
	if err != nil {
		t.Fatal(err)
	}
	caller.Request.Action = "identity.password.change"
	request := password.CookieChangeRequest{Request: password.ChangeRequest{
		TenantID: otpTenant, Session: auth.NewBearerCredential(target.cookies[0].Value), Proof: verified.Proof,
		Password: changed, Caller: caller, Network: "127.0.0.1", IdempotencyKey: key, RevokePolicy: session.NewPreserveSessionsPolicy(),
	}, CSRFToken: csrf}
	original, err := owner.Change(ctx, request)
	if err != nil || original.CommandID == "" || original.CommandID == first.original.CommandID || original.Outcome != identity.CommitOutcomeCommitted ||
		original.CredentialVersion != first.original.CredentialVersion+1 || !original.AuthorityInvalidated {
		t.Fatal("second independent authenticated keyed password replacement did not commit", err)
	}
	if replay, err := owner.Change(ctx, request); err != nil || !samePasswordChangeResult(replay, original) {
		t.Fatal("second authenticated change did not retain its original receipt", err)
	}
	second := referenceAnonymizationPasswordChangeOutput{original: original, caller: caller, query: first.query}
	second.query.CommandID = original.CommandID
	second.assertRecovery(t, ctx, features)
	second.observeCustody(t, ctx, f)
	first.assertRecovery(t, ctx, features)
	return referenceAnonymizationPasswordChangeOutputDurable{originals: [2]referenceAnonymizationPasswordChangeOutput{first, second}}
}

func (s referenceAnonymizationPasswordChangeOutputDurable) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	r := admitted.UserAnonymize
	if r == nil || !r.LegalHold || r.Status != identity.RevocationPending || s.originals[0].query.UserID != admitted.Binding.UserID {
		t.Fatal("durable output witness requires the original real held anonymization admission")
	}
	worker, err := features.UserAnonymizationPasswordChangeOutputs()
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	ordered := s.originals
	left, _ := base64.RawURLEncoding.Strict().DecodeString(string(ordered[0].original.CommandID))
	right, _ := base64.RawURLEncoding.Strict().DecodeString(string(ordered[1].original.CommandID))
	if bytes.Compare(left, right) > 0 {
		ordered[0], ordered[1] = ordered[1], ordered[0]
	}
	var retainedBefore, outputBefore [2][]byte
	for i, original := range ordered {
		retainedBefore[i], outputBefore[i] = original.observeCustody(t, ctx, f)
	}
	keeperBefore := observeReferenceDurablePasswordChangeKeepers(t, ctx, f, scope, ordered)
	if progress, err := worker.DurableProgress(ctx, scope); err != nil || progress != (kernel.UserAnonymizePasswordChangeOutputProgress{Held: true}) {
		t.Fatal("held durable observation exposed scheduling state", err)
	}
	if page, err := worker.SweepDurable(ctx, scope, "", 1); err != nil || page != (passwordpg.UserAnonymizePasswordChangeOutputProgressResult{Held: true}) {
		t.Fatal("held durable worker inspected or disposed original output", err)
	}
	for i, original := range ordered {
		retained, output := original.observeCustody(t, ctx, f)
		if !bytes.Equal(retained, retainedBefore[i]) || !bytes.Equal(output, outputBefore[i]) {
			t.Fatal("held durable worker changed a genuine original")
		}
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the real disposable target's held admission", err)
	}
	initial, err := worker.DurableProgress(ctx, scope)
	if err != nil || initial != (kernel.UserAnonymizePasswordChangeOutputProgress{}) {
		t.Fatal("newly selected durable family did not start at its stored initial predecessor", err)
	}
	wantFirst := passwordpg.UserAnonymizePasswordChangeOutputProgressResult{After: ordered[0].original.CommandID, Disposed: 1}
	if page, err := worker.SweepDurable(ctx, scope, "", 1); err != nil || page != wantFirst {
		t.Fatal("first real output page lost its canonical binary boundary", err)
	}
	firstProgress, err := worker.DurableProgress(ctx, scope)
	if err != nil || firstProgress.After != wantFirst.After || firstProgress.Exhausted || firstProgress.Held || firstProgress.UpdatedAt.IsZero() {
		t.Fatal("first output page did not persist its scheduling boundary", err)
	}
	retained, output := ordered[1].observeCustody(t, ctx, f)
	if !bytes.Equal(retained, retainedBefore[1]) || !bytes.Equal(output, outputBefore[1]) {
		t.Fatal("first durable page consumed its independent next-page output")
	}
	fresh, err := features.UserAnonymizationPasswordChangeOutputs()
	if err != nil {
		t.Fatal(err)
	}
	if recovered, err := fresh.DurableProgress(ctx, scope); err != nil || recovered != firstProgress {
		t.Fatal("fresh worker did not recover the committed original cursor", err)
	}
	if page, err := fresh.SweepDurable(ctx, scope, "", 1); err == nil || page != (passwordpg.UserAnonymizePasswordChangeOutputProgressResult{}) {
		t.Fatal("stale original predecessor silently consumed the next independent output")
	}
	retained, output = ordered[1].observeCustody(t, ctx, f)
	if !bytes.Equal(retained, retainedBefore[1]) || !bytes.Equal(output, outputBefore[1]) {
		t.Fatal("uncertain-commit retry changed next-page custody")
	}
	if recovered, err := fresh.DurableProgress(ctx, scope); err != nil || recovered != firstProgress {
		t.Fatal("stale retry advanced persisted progress", err)
	}
	wantLast := passwordpg.UserAnonymizePasswordChangeOutputProgressResult{After: ordered[1].original.CommandID, Exhausted: true, Disposed: 1}
	if page, err := fresh.SweepDurable(ctx, scope, firstProgress.After, 1); err != nil || page != wantLast {
		t.Fatal("second real output page did not commit this family's exhaustion", err)
	}
	last, err := fresh.DurableProgress(ctx, scope)
	if err != nil || last.After != wantLast.After || !last.Exhausted || last.Held || last.UpdatedAt.Before(firstProgress.UpdatedAt) {
		t.Fatal("final family scheduling state did not survive fresh observation", err)
	}
	for i, original := range ordered {
		retained, output := original.observeCustody(t, ctx, f)
		if !bytes.Equal(retained, retainedBefore[i]) || bytes.Equal(output, outputBefore[i]) {
			t.Fatal("durable disposition changed retained input, receipt or native replacement custody")
		}
		original.assertRecovery(t, ctx, features)
		command, _ := base64.RawURLEncoding.Strict().DecodeString(string(original.original.CommandID))
		var disposed bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 AND password_change_output_erased_cascade_id=$3 AND password_change_output_erased_generation=$4::numeric
 FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.password.change' AND command_id=$2`,
			string(scope.TenantID), command, string(scope.CascadeID), scope.Generation).Scan(&disposed); err != nil || !disposed {
			t.Fatal("durable worker did not erase the exact generated output under admitted ownership", err)
		}
	}
	if got := observeReferenceDurablePasswordChangeKeepers(t, ctx, f, scope, ordered); !bytes.Equal(got, keeperBefore) {
		t.Fatal("output-only progress changed keeper outputs, original inputs or native replacement history")
	}
	var pending bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT state='pending' FROM identity.user_anonymize_cascades
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::numeric`, string(scope.TenantID), string(scope.CascadeID), scope.Generation).Scan(&pending); err != nil || !pending {
		t.Fatal("generated-output family exhaustion was promoted to account closure", err)
	}
}

func observeReferenceDurablePasswordChangeKeepers(t *testing.T, ctx context.Context, f liveStores, scope kernel.UserAnonymizeCascadeScope, originals [2]referenceAnonymizationPasswordChangeOutput) []byte {
	t.Helper()
	first, _ := base64.RawURLEncoding.Strict().DecodeString(string(originals[0].original.CommandID))
	second, _ := base64.RawURLEncoding.Strict().DecodeString(string(originals[1].original.CommandID))
	var digest []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT sha256(convert_to(jsonb_build_object(
 'other_outputs',(SELECT jsonb_agg(to_jsonb(c) ORDER BY purpose,command_id) FROM identity.commands c
 WHERE tenant_id=$1 AND command_id NOT IN ($2,$3)),
 'inputs',(SELECT jsonb_agg(to_jsonb(m) ORDER BY command_id) FROM identity.request_key_mappings m WHERE tenant_id=$1),
 'replacements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id) FROM identity_password.replacements r WHERE tenant_id=$1)
 )::text,'UTF8'))`, string(scope.TenantID), first, second).Scan(&digest); err != nil || len(digest) != 32 {
		t.Fatal("observe the genuine fixture's untouched keeper custody", err)
	}
	return digest
}
