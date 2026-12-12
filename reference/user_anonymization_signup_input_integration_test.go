//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"

	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresUserAnonymizationSignupInput(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeSignupInput: true,
	}, true)
}

// referenceSignupInputReplay captures only the target's actual HTTPS signup
// request and reuses its exact original browser custody in the same fixture.
type referenceSignupInputReplay struct {
	transport http.RoundTripper
	key       string
	request   *http.Request
	body      []byte
}

func newReferenceSignupInputReplay(t *testing.T, transport http.RoundTripper, key string) *referenceSignupInputReplay {
	t.Helper()
	if transport == nil {
		t.Fatal("the signup fixture requires its verified HTTPS transport")
	}
	r := &referenceSignupInputReplay{transport: transport, key: key}
	t.Cleanup(func() {
		clear(r.body)
		if r.request != nil {
			clear(r.request.Header)
		}
	})
	return r
}

func (r *referenceSignupInputReplay) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == "/v1/password/signup" && req.Header.Get("Idempotency-Key") == r.key {
		if r.request != nil || req.GetBody == nil {
			return nil, errors.New("signup fixture expected one original replayable request body")
		}
		copyBody, err := req.GetBody()
		if err != nil {
			return nil, errors.New("signup fixture could not copy the original request")
		}
		data, readErr := io.ReadAll(io.LimitReader(copyBody, 4097))
		if closeErr := copyBody.Close(); readErr != nil || closeErr != nil || len(data) == 0 || len(data) > 4096 {
			clear(data)
			return nil, errors.New("signup fixture could not retain the bounded original request")
		}
		r.request = req.Clone(context.Background())
		r.request.Body, r.request.GetBody = nil, nil
		r.body = data
	}
	return r.transport.RoundTrip(req)
}

func proveReferenceSignupInputErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, sessionSchema string, replay *referenceSignupInputReplay, admitted identity.CommandResult) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold || receipt.Status != identity.RevocationPending ||
		admitted.Binding.UserID == "" || admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) {
		t.Fatal("signup input erasure requires the committed held admission for a distinct account")
	}
	var original struct {
		FlowID string `json:"flowID"`
	}
	if replay.request == nil || json.Unmarshal(replay.body, &original) != nil || original.FlowID == "" {
		t.Fatal("the original HTTPS signup did not retain its test replay binding")
	}
	scope := kernel.UserAnonymizeCascadeScope{
		TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: receipt.CascadeID, Generation: receipt.Generation,
	}
	worker, err := features.UserAnonymizationSignupInput()
	if err != nil {
		t.Fatal("selected Reference signup input worker unavailable", err)
	}
	type snapshot struct {
		original, proof, marked               bool
		command, recoveryDigest, intactDigest string
	}
	read := func(user identity.UserID) snapshot {
		t.Helper()
		var result snapshot
		err := f.pool.Raw().QueryRow(ctx, `SELECT m.request_preparation_ciphertext IS NOT NULL,
 m.signup_input_recovery_ciphertext IS NOT NULL, m.request_preparation_erased_by IS NOT NULL,
 translate(rtrim(encode(m.command_id,'base64'),'='),'+/','-_'),
 encode(sha256(convert_to(jsonb_build_array(m.request_preparation_ciphertext,m.signup_input_recovery_ciphertext,m.request_preparation_erased_by)::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(m)-ARRAY['request_preparation_ciphertext','signup_input_recovery_ciphertext','request_preparation_erased_by'],to_jsonb(b),to_jsonb(c))::text,'UTF8')),'hex')
 FROM identity.registration_bindings b JOIN identity.commands c USING(tenant_id,purpose,command_id)
 JOIN identity.request_key_mappings m ON (m.tenant_id,m.route_id,m.command_id)=(b.tenant_id,b.purpose,b.command_id)
 WHERE b.tenant_id=$1 AND b.user_id=$2 AND b.purpose='identity.password.signup' AND c.state='committed'`,
			string(scope.TenantID), string(user)).Scan(&result.original, &result.proof, &result.marked, &result.command, &result.recoveryDigest, &result.intactDigest)
		if err != nil || result.command == "" || len(result.recoveryDigest) != 64 || len(result.intactDigest) != 64 {
			t.Fatal("exact committed signup custody is missing", err)
		}
		return result
	}
	other := identity.UserID(admitted.Binding.ActorID)
	before, unrelated := read(scope.UserID), read(other)
	if !before.original || before.proof || before.marked || !unrelated.original || unrelated.proof || unrelated.marked {
		t.Fatal("the original signup inputs must be retained for both accounts")
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	if got, err := worker.Erase(ctx, scope); err != nil || got.Status != kernel.UserAnonymizeSignupInputHeld || read(scope.UserID) != before {
		t.Fatal("a live hold did not preserve the exact original custody", err)
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the disposable target's hold", err)
	}
	pending.holdVersion++
	staged, err := worker.Erase(ctx, scope)
	if err != nil || staged.Status != kernel.UserAnonymizeSignupInputStaged {
		t.Fatal("Reference did not commit the exact signup input disposal", err)
	}
	after := read(scope.UserID)
	if after.original || !after.proof || !after.marked || after.recoveryDigest == before.recoveryDigest || after.intactDigest != before.intactDigest {
		t.Fatal("disposal did not replace only the original input with sealed recovery evidence")
	}
	if got, err := worker.Erase(ctx, scope); err != nil || got != staged || read(scope.UserID) != after {
		t.Fatal("an exact disposal retry rewrote the committed evidence", err)
	}
	preauth := pgx.Identifier{sessionSchema, "preauth_transactions"}.Sanitize()
	tag, err = f.pool.Raw().Exec(ctx, `DELETE FROM `+preauth+` WHERE tenant_id=$1 AND flow_id=$2`, string(scope.TenantID), original.FlowID)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("purge only the original disposable signup flow", err)
	}
	request := replay.request.Clone(ctx)
	request.Body = io.NopCloser(bytes.NewReader(replay.body))
	client := &http.Client{Transport: replay.transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("original browser retry did not complete over verified HTTPS")
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
	closeErr := response.Body.Close()
	defer clear(data)
	var out passwordhttp.SignupResponse
	if readErr != nil || closeErr != nil || len(data) > 8192 || response.TLS == nil || response.StatusCode != http.StatusOK ||
		json.Unmarshal(data, &out) != nil || !out.Replayed || !out.VerificationRequired || out.CommitOutcome != "committed" || string(out.CommandID) != before.command || out.Recovery == nil {
		t.Fatal("the original browser did not recover its unchanged committed signup receipt", response.StatusCode)
	}
	if read(scope.UserID) != after || read(other) != unrelated || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("retry changed signup custody or advanced the pending account cascade")
	}
}
