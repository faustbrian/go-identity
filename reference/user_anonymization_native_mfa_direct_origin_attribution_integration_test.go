//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresNativeMFAOTPDirectOriginSubjectAttribution(t *testing.T) {
	witness := &referenceMFADirectOriginAttributionFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeNativeMFAOTPInput: true,
		mfaDirectOriginAttribution: witness,
	}, true)
	if witness.observations != 1 {
		t.Fatal("selected direct MFA subject witness did not observe exactly one genuine committed OTP original")
	}
}

type referenceMFADirectOriginAttributionContextKey struct{}

type referenceMFADirectOriginAttributionFixture struct {
	observations int
}

// The existing browser producer supplies its genuinely authenticated session,
// original MFA binding and native continuation. This observer never writes a
// subject label, reconstructs an authentication proof or decodes guessed legacy
// input. It runs before the existing OTP input-disposition operation.
func (w *referenceMFADirectOriginAttributionFixture) proveCommitted(t *testing.T, ctx context.Context, f liveStores,
	features reference.FeatureSet, original referenceNativeMFAOTPInputOrigin,
) {
	t.Helper()
	if w == nil || w.observations != 0 || original.user == "" || original.factor == "" || original.continuation == "" || original.sessionID == "" || original.sessionSchema == "" ||
		original.query.TenantID != otpTenant || original.query.OperationID != "identity.mfa.otp-verify" || original.query.UserID != "" || original.query.AnonymousFlowID == "" || original.query.ActorID == identity.ActorID(original.user) {
		t.Fatal("direct MFA subject witness requires the original pre-auth OTP completion and its genuine bound session")
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original.query.CommandID))
	if err != nil || len(command) != 16 {
		t.Fatal("direct MFA subject witness requires the exact native original command")
	}
	sessionSchema := pgx.Identifier{original.sessionSchema}.Sanitize()
	type snapshot struct {
		subject        string
		committed      bool
		prepared       bool
		wrappedInput   bool
		undisposed     bool
		unkeyed        bool
		originalDigest string
	}
	read := func() snapshot {
		t.Helper()
		var got snapshot
		var subject *string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 c.mfa_direct_origin_subject_id,
 c.state='committed' AND c.terminal_class='committed',
 c.preparation_profile=4 AND c.preparation_started_generation IS NOT NULL AND c.command_plan IS NOT NULL,
 c.preparation_declaration IS NOT NULL AND c.preparation_declaration<>c.command_plan,
 to_jsonb(c)->>'mfa_otp_input_erased_cascade_id' IS NULL AND to_jsonb(c)->>'mfa_otp_input_erased_generation' IS NULL,
 NOT EXISTS (SELECT 1 FROM identity.request_key_mappings r WHERE r.tenant_id=c.tenant_id AND r.command_id=c.command_id),
 encode(sha256(convert_to(jsonb_build_object('command',to_jsonb(c),'claim',to_jsonb(k),
  'continuation',to_jsonb(m),'session',to_jsonb(s))::text,'UTF8')),'hex')
 FROM identity.commands c
 JOIN identity.identity_command_id_claims k USING(tenant_id,purpose,command_id)
 JOIN identity_mfa.continuations m ON m.tenant_id=c.tenant_id AND m.continuation_id=$4
  AND m.user_id=$5 AND m.otp_send_factor_id=$6 AND m.state=3
 JOIN `+sessionSchema+`.sessions s ON s.tenant_id=c.tenant_id AND s.session_id=$7 AND s.user_id=m.user_id
 WHERE c.tenant_id=$1 AND c.purpose=$2 AND c.command_id=$3`,
			string(original.query.TenantID), original.query.OperationID, command, string(original.continuation),
			string(original.user), string(original.factor), original.sessionID,
		).Scan(&subject, &got.committed, &got.prepared, &got.wrappedInput, &got.undisposed, &got.unkeyed, &got.originalDigest); err != nil {
			t.Fatal("read exact genuine direct OTP original subject and native bound lineage", err)
		}
		if subject == nil {
			t.Fatal("genuine committed prepared OTP original has no initial authenticated subject attribution")
		}
		got.subject = *subject
		if got.subject != string(original.user) || !got.committed || !got.prepared || !got.wrappedInput || !got.undisposed || !got.unkeyed || len(got.originalDigest) != 64 {
			t.Fatal("direct OTP original did not retain its exact authenticated subject before input disposition")
		}
		return got
	}
	before := read()
	assertReferenceNativeMFAOTPInputRecovery(t, ctx, features, original)
	if read() != before {
		t.Fatal("ordinary direct OTP receipt recovery changed the original subject or retained native custody")
	}
	w.observations++
}
