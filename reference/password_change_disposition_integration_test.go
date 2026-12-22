//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

// The request selects revoke-other over the public Reference HTTPS routes and
// native PostgreSQL owners. The deployment minimum is revoke-other, so a
// preserve request is denied before screening; the committed change keeps the
// authenticated source session and revokes an independent second login.
func TestReferencePostgresPasswordChangeRevokeOther(t *testing.T) {
	witness := &referencePasswordChangeRevokeOtherFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, passwordChangeRevokeOther: witness}, true)
	if !witness.completed {
		t.Fatal("selected revoke-other password-change journey did not run")
	}
}

// referencePasswordChangeJourney replaces the default protected change journey
// after a genuine registration and login; nil keeps the default.
type referencePasswordChangeJourney interface {
	prove(*testing.T, context.Context, liveStores, reference.FeatureSet, *http.Client, string, string, []*http.Cookie, string, identity.UserID, *atomic.Int32)
}

type referencePasswordChangeRevokeOtherFixture struct{ completed bool }

func (s *referencePasswordChangeRevokeOtherFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, _ identity.UserID, screens *atomic.Int32,
) {
	t.Helper()
	send := func(path string, body any, key, token string, jar []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(data)
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		if token != "" {
			r.Header.Set("X-CSRF-Token", token)
		}
		for _, c := range jar {
			r.AddCookie(c)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closed := response.Body.Close()
		if err != nil || closed != nil || len(payload) > 16384 {
			t.Fatal("unbounded protected response")
		}
		return response, payload
	}
	authenticated := func(jar []*http.Cookie) bool {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/session/get", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range jar {
			r.AddCookie(c)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		var read sessionhttp.GetResponse
		decoded := json.NewDecoder(io.LimitReader(response.Body, 16384)).Decode(&read)
		closed := response.Body.Close()
		if decoded != nil || closed != nil || response.StatusCode != http.StatusOK {
			t.Fatal("session read failed", response.StatusCode)
		}
		return read.Authenticated
	}
	// An independent second login through the same public signin route. Only
	// the signed browser-device cookie is carried over from the original jar.
	r, p := send("/v1/session/preauth-issue", map[string]string{"method": "password"}, "", "", cookies)
	var flow sessionhttp.PreAuthResponse
	if r.StatusCode != http.StatusOK || json.Unmarshal(p, &flow) != nil || !flow.Issued {
		t.Fatal("second login initiation", r.StatusCode)
	}
	preauth := r.Cookies()
	for _, c := range cookies {
		if c.Name == "__Host-identity_device" {
			preauth = append(preauth, c)
		}
	}
	r, p = send("/v1/password/signin", map[string]string{"flowID": string(flow.FlowID), "identifier": "registered@example.invalid", "password": "synthetic-registration-password", "callbackURL": origin + "/reset"}, "", "", preauth)
	var signin passwordhttp.SigninResponse
	if r.StatusCode != http.StatusOK || json.Unmarshal(p, &signin) != nil || signin.SessionID == "" || len(r.Cookies()) != 1 {
		t.Fatal("second independent login failed", r.StatusCode, signin.Error)
	}
	other := r.Cookies()
	if !authenticated(cookies) || !authenticated(other) {
		t.Fatal("both sessions must be active before the change")
	}
	verification := map[string]string{"password": "synthetic-registration-password", "purpose": "identity.password.verify", "action": "identity.password.change", "audience": "reference-password-change"}
	r, p = send("/v1/password/verify", verification, "", csrf, cookies)
	var verified passwordhttp.VerificationResponse
	if r.StatusCode != http.StatusOK || json.Unmarshal(p, &verified) != nil || !verified.Verified || verified.Proof == nil {
		t.Fatal("fresh password reauthentication failed", r.StatusCode, verified.Error)
	}
	change := func(disposition, key string) (*http.Response, passwordhttp.ChangeResponse) {
		t.Helper()
		r, p := send("/v1/password/change", map[string]string{"proofID": verified.Proof.ProofID, "newPassword": "synthetic-changed-password", "sessionDisposition": disposition}, key, csrf, cookies)
		var out passwordhttp.ChangeResponse
		if json.Unmarshal(p, &out) != nil || len(r.Cookies()) != 0 || r.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("change response leaked credentials or was cacheable")
		}
		return r, out
	}
	effects := func() (replacements, sessionEffects, consumed int) {
		t.Helper()
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.credential_replacements),(SELECT count(*) FROM session_store.password_changes),(SELECT count(*) FROM identity_password.reauthentication_records WHERE consumed_command_id IS NOT NULL)`).Scan(&replacements, &sessionEffects, &consumed); err != nil {
			t.Fatal(err)
		}
		return replacements, sessionEffects, consumed
	}
	// A selection weaker than the deployment minimum is a policy denial before
	// HIBP screening, hashing or any protected effect; it is never upgraded.
	r, weak := change("preserve", "revoke-other-weak")
	if replacements, sessionEffects, consumed := effects(); r.StatusCode != http.StatusForbidden || weak.Error != "denied" || weak.Changed || weak.CommitOutcome != "none" || screens.Load() != 0 || replacements != 0 || sessionEffects != 0 || consumed != 0 {
		t.Fatal("weaker disposition admitted, upgraded or screened", r.StatusCode, weak.Error, weak.CommitOutcome)
	}
	r, changed := change("revoke-other", "revoke-other-committed")
	if r.StatusCode != http.StatusOK || !changed.Changed || changed.CommitOutcome != "committed" || changed.CredentialVersion != 2 || !changed.AuthorityInvalidated || screens.Load() == 0 {
		t.Fatal("revoke-other password change failed", r.StatusCode, changed.Error)
	}
	if v := changed.SessionRevocation; v == nil || v.Status != "completed" || v.AuthorityVersion == 0 || v.Disposition != "revoke-other" {
		t.Fatal("committed change did not report its original session revocation", v)
	}
	if replacements, sessionEffects, consumed := effects(); replacements != 1 || sessionEffects != 1 || consumed != 1 {
		t.Fatal("committed change duplicated or omitted atomic effects")
	}
	if !authenticated(cookies) {
		t.Fatal("revoke-other revoked the authenticated source session")
	}
	if authenticated(other) {
		t.Fatal("revoke-other preserved a competing session")
	}
	// The source session survives, so the original key replays the original
	// command; a different selection under that key conflicts without new work.
	screened := screens.Load()
	r, replay := change("revoke-other", "revoke-other-committed")
	if r.StatusCode != http.StatusOK || replay.CommandID != changed.CommandID || replay.CredentialVersion != changed.CredentialVersion || replay.SessionRevocation == nil || *replay.SessionRevocation != *changed.SessionRevocation || screens.Load() != screened {
		t.Fatal("same-key replay lost the original outcome or repeated screening", r.StatusCode, replay.Error)
	}
	r, reselected := change("revoke-all", "revoke-other-committed")
	if r.StatusCode != http.StatusConflict || reselected.CommitOutcome != "conflict" || reselected.Changed || screens.Load() != screened {
		t.Fatal("changed disposition under the original key did not conflict", r.StatusCode, reselected.Error)
	}
	// The consumed proof is stale for any new command. The surviving session
	// reaches native admission, which denies it as a proof failure before any
	// command, screening or effect.
	r, stale := change("revoke-other", "revoke-other-stale-proof")
	if r.StatusCode != http.StatusForbidden || stale.Error != "denied" || stale.CommitOutcome != "none" || stale.CommandID != "" || stale.Changed || screens.Load() != screened {
		t.Fatal("consumed proof authorized another change", r.StatusCode, stale.Error)
	}
	if replacements, sessionEffects, consumed := effects(); replacements != 1 || sessionEffects != 1 || consumed != 1 || !authenticated(cookies) {
		t.Fatal("denied retries changed protected state or the surviving session")
	}
	proveReferencePasswordChangeProofReadFailure(t, ctx, f, features, cookies, other[0].Name, csrf)
	s.completed = true
}

// A proof-store failure during native keyed preparation is a dependency
// failure, never a proof denial: the owner reports unavailable, not forbidden,
// and nothing commits. The proof table is hidden only for this one call.
func proveReferencePasswordChangeProofReadFailure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, cookies []*http.Cookie, sessionCookie, synchronizer string) {
	t.Helper()
	var bearer string
	for _, c := range cookies {
		if c.Name == sessionCookie {
			bearer = c.Value
		}
	}
	csrf, err := session.ParseCSRFToken(synchronizer)
	if err != nil || bearer == "" {
		t.Fatal("surviving source session custody unavailable", err)
	}
	user := ""
	if err := f.pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity_password.credentials LIMIT 1`).Scan(&user); err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
		Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)},
		Action: "identity.password.verify", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)},
		Environment: authorization.Environment{Time: time.Now().UTC()},
	}}
	verifier, err := features.CookiePasswordVerification()
	if err != nil {
		t.Fatal(err)
	}
	current, _ := primitive.NewSecret([]byte("synthetic-changed-password"))
	defer current.Destroy()
	verified, err := verifier.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{
		TenantID: otpTenant, Session: bearerauth.NewBearerCredential(bearer), Password: current,
		Target: password.VerificationTarget{Purpose: "identity.password.verify", Action: "identity.password.change", Audience: "reference-password-change"},
		Caller: caller, Network: "127.0.0.1", Device: "reference-password-change-proof-read-failure",
	}, CSRFToken: csrf})
	if err != nil || verified.Outcome != identity.CommitOutcomeCommitted || verified.Proof.Proof.ID == "" {
		t.Fatal("fresh native proof did not commit", err)
	}
	owner, err := features.CookiePasswordChange()
	if err != nil {
		t.Fatal(err)
	}
	next, _ := primitive.NewSecret([]byte("synthetic-unreachable-password"))
	defer next.Destroy()
	key, _ := identity.NewIdempotencyKey([]byte("revoke-other-proof-read-failure"))
	caller.Request.Action = "identity.password.change"
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity_password.reauthentication_records RENAME TO reauthentication_records_hidden`); err != nil {
		t.Fatal(err)
	}
	restored := false
	restore := func() {
		if !restored {
			restored = true
			if _, err := f.pool.Raw().Exec(context.WithoutCancel(ctx), `ALTER TABLE identity_password.reauthentication_records_hidden RENAME TO reauthentication_records`); err != nil {
				t.Error("proof table restore failed", err)
			}
		}
	}
	defer restore()
	out, err := owner.Change(ctx, password.CookieChangeRequest{Request: password.ChangeRequest{
		TenantID: otpTenant, Session: bearerauth.NewBearerCredential(bearer), Proof: verified.Proof, Password: next,
		Caller: caller, Network: "127.0.0.1", IdempotencyKey: key, RevokePolicy: session.NewRevokeOtherPolicy(),
	}, CSRFToken: csrf})
	restore()
	if err == nil || errors.As(err, new(identity.ForbiddenError)) || !errors.As(err, new(identity.UnavailableError)) || out.Outcome == identity.CommitOutcomeCommitted || out.CredentialVersion != 0 {
		t.Fatal("proof-store failure was reported as a proof denial or committed", err)
	}
	var consumed bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT consumed_command_id IS NOT NULL FROM identity_password.reauthentication_records WHERE proof_id=$1`, string(verified.Proof.Proof.ID)).Scan(&consumed); err != nil || consumed {
		t.Fatal("failed preparation consumed the proof", err)
	}
}

// samePasswordChangeResult compares original command observations, including
// the revocation result's bindings rather than its opaque custody pointer.
func samePasswordChangeResult(a, b password.ChangeResult) bool {
	ar, ae := a.SessionRevocation.Bindings()
	br, be := b.SessionRevocation.Bindings()
	return a.CommandID == b.CommandID && a.Outcome == b.Outcome && a.CredentialVersion == b.CredentialVersion && a.AuthorityInvalidated == b.AuthorityInvalidated && a.SessionDisposition == b.SessionDisposition && ar == br && (ae == nil) == (be == nil)
}

// inProgressPasswordChange is the exact portable observation of a live
// original preparation: its command, outcome and status-free revocation.
func inProgressPasswordChange(t *testing.T, id identity.CommandID) password.ChangeResult {
	t.Helper()
	revocation, err := session.NewRevocationResult(session.RevocationResultSpec{CommandID: id, Outcome: identity.CommitOutcomeInProgress})
	if err != nil {
		t.Fatal(err)
	}
	return password.ChangeResult{CommandID: id, Outcome: identity.CommitOutcomeInProgress, SessionRevocation: revocation}
}
