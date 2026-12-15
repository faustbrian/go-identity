//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresPasswordOTPRotationFromOriginalHTTPS(t *testing.T) {
	witness := &referencePasswordOTPRotationWitness{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaOTPEnrollment: true, passwordOTPRotation: witness,
	}, true)
	if !witness.completed {
		t.Fatal("native rotation never consumed the genuine completed password/OTP browser session")
	}
}

type referencePasswordOTPRotationWitness struct{ completed bool }

type referencePasswordOTPRotationContextKey struct{}

func (w *referencePasswordOTPRotationWitness) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	client *http.Client, base string, completion identity.CommandID, preauth identity.PreAuthTransactionID,
	continuation identity.CommandID, original session.GetResult, credential session.Credential, cookies []*http.Cookie, csrfWire string,
) {
	t.Helper()
	c := f.config
	if !original.Authenticated || credential.Kind() != session.CredentialCookie || len(cookies) != 1 || csrfWire == "" ||
		c.Session == nil || !c.Session.RotationHistory || c.HTTPSession == nil || c.HTTPSession.Refresh != nil {
		t.Fatal("password/OTP rotation requires original browser custody and native history without a refresh route")
	}
	before, err := original.Session.Bindings()
	mfaBefore, mfaErr := original.Session.MFAAuthentication().Bindings()
	authorityBefore, authorityErr := before.Authority.Bindings()
	csrfBefore, csrfErr := original.Session.CSRFState().Bindings()
	remember, rememberErr := before.Remember.Bindings()
	if err != nil || mfaErr != nil || authorityErr != nil || csrfErr != nil || rememberErr != nil ||
		before.Authentication.Kind != session.AuthenticationVerified || before.Authentication.Proof.Method != "password" ||
		before.Authentication.Proof.Purpose != session.PasswordMFAPrimaryPurpose || before.Authentication.Proof.Assurance != auth.AssuranceSingleFactor ||
		mfaBefore.Method != "otp" || mfaBefore.CommandID != completion || mfaBefore.ContinuationID != continuation ||
		mfaBefore.PrimaryCommandID != identity.CommandID(before.Authentication.Proof.ID) || mfaBefore.Remember != remember ||
		!authorityBefore.Factor.Present || authorityBefore.Factor.Binding.Version != mfaBefore.FactorAuthorityVersion ||
		authorityBefore.Organization.Present || authorityBefore.Passkey.Present ||
		csrfBefore.Binding != (session.CSRFBinding{TenantID: before.TenantID, SessionID: before.SessionID, SessionVersion: before.Version}) {
		t.Fatal("original HTTPS completion lost exact password, OTP factor, continuation or synchronizer provenance")
	}
	originalCSRF, err := session.ParseCSRFToken(csrfWire)
	if err != nil || original.Session.CSRFState().Check(csrfBefore.Binding, originalCSRF, c.PasswordSignin.Native.CSRFKey) != nil {
		t.Fatal("original OTP browser synchronizer does not bind its actual session version")
	}

	execution := c.Session.Native.Execution
	execution.Coordinator.FinalAuthentication = nil
	validation := c.Session.Native.Validation
	validation.Clock = execution.Clock
	profile := c.PasswordSignin.Native.Profile
	reader, err := sessionpg.NewSelectedSessionService(f.pool, sessionpg.SelectedSessionServiceConfig{
		Repository: execution.Repository, Validation: validation,
		Admission: sessionpg.SelectedSessionAdmissionConfig{
			SingleFactor: sessionpg.SingleFactorSessionAdmissionConfig{Verified: &profile}, MFAPassword: &profile,
		},
	})
	if err != nil {
		t.Fatal("compose the matching native completed-password/OTP reader", err)
	}
	input := session.GetRequest{TenantID: before.TenantID, Credential: credential}
	readNative := func() session.GetResult {
		t.Helper()
		got, err := reader.Get(ctx, input)
		if err != nil || !got.Authenticated {
			t.Fatal("the exact original HTTPS cookie no longer authenticates before rotation", err)
		}
		if !reflect.DeepEqual(got.Session, original.Session) {
			t.Fatal("matching native reader substituted the original HTTPS session")
		}
		return got
	}
	current := readNative()
	config := sessionpg.RotationExecutorConfig{Execution: execution, Sessions: reader}
	executor, err := sessionpg.NewPasswordOTPRotationExecutor(f.pool, config)
	if err != nil {
		t.Fatal("select the native completed password/OTP rotation owner", err)
	}
	rotator, err := session.NewSessionRotatorWithCSRF(reader, executor, session.RotationConfig{
		PolicyID: execution.PolicyID, PolicyVersion: execution.PolicyVersion, MaximumDuration: 2 * time.Second,
		LookupKey: c.PasswordSignin.Native.Issuance.LookupKey, TokenSize: 32, Cookie: c.Session.Native.Cookie,
	}, c.PasswordSignin.Native.CSRFKey)
	if err != nil {
		t.Fatal("compose original native rotation custody", err)
	}
	if _, err := rotator.Prepare(current, commandIDForReference(t), "password-otp-too-early"); !errors.Is(err, session.ErrRotationDeferred) {
		t.Fatal("fresh OTP session bypassed its native refresh deadline", err)
	}

	id := commandIDForReference(t)
	commandBytes, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
	if err != nil {
		t.Fatal(err)
	}
	schema := pgx.Identifier{execution.Repository.Schema}.Sanitize()
	unchanged := func() string {
		t.Helper()
		var snapshot string
		err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY session_id),'[]') FROM `+schema+`.sessions s WHERE tenant_id=$1 AND session_id<>$2),
 (SELECT COALESCE(jsonb_agg(to_jsonb(f) ORDER BY family_id),'[]') FROM `+schema+`.families f WHERE tenant_id=$1),
 (SELECT COALESCE(jsonb_agg(to_jsonb(f) ORDER BY factor_id),'[]') FROM identity_mfa.otp_factors f WHERE tenant_id=$1),
 (SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY user_id),'[]') FROM identity_mfa.factor_authorities a WHERE tenant_id=$1),
 (SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY continuation_id),'[]') FROM identity_mfa.continuations c WHERE tenant_id=$1),
 (SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY command_id),'[]') FROM audit.identity_command_bindings a WHERE tenant_id=$1 AND command_id<>$3),
 (SELECT COALESCE(jsonb_agg(to_jsonb(o) ORDER BY command_id),'[]') FROM public.identity_outbox_bindings o WHERE tenant_id=$1 AND command_id<>$3)
)::text`, string(before.TenantID), before.SessionID, commandBytes).Scan(&snapshot)
		if err != nil {
			t.Fatal("observe original sibling, family, factor and continuation effects", err)
		}
		return snapshot
	}
	keepers := unchanged()
	var boundPreauth string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT source_preauth_id FROM identity_mfa.continuations WHERE tenant_id=$1 AND continuation_id=$2`,
		string(before.TenantID), string(continuation)).Scan(&boundPreauth); err != nil || boundPreauth != string(preauth) {
		t.Fatal("original OTP completion lost its actual preauthentication owner", err)
	}
	// The native remember policy has a one-minute refresh floor. Wait for the
	// original deadline rather than rewriting the session or authentication time.
	timer := time.NewTimer(max(0, time.Until(before.LastActivityAt.Add(remember.RefreshAfter))) + 50*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("original password/OTP refresh eligibility exceeded the journey budget")
	}
	current = readNative()
	if !current.NeedsRefresh || unchanged() != keepers {
		t.Fatal("ordinary reads changed original password/OTP state or failed to expose native refresh eligibility")
	}
	prepared, err := rotator.Prepare(current, id, "reference-password-otp-rotation")
	if err != nil {
		t.Fatal("prepare rotation from the exact genuine password/OTP session", err)
	}
	request, ok := prepared.Request()
	if !ok || request.Transport() != session.CredentialCookie {
		t.Fatal("prepared rotation lost original same-reader cookie custody")
	}
	effects := func() [5]int {
		t.Helper()
		var got [5]int
		err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM `+schema+`.session_rotations WHERE tenant_id=$1),
 (SELECT count(*) FROM `+schema+`.retired_tokens WHERE tenant_id=$1),
 (SELECT count(*) FROM audit.identity_command_bindings WHERE tenant_id=$1 AND command_id=$2),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE tenant_id=$1 AND command_id=$2),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.session.refresh')`,
			string(before.TenantID), commandBytes).Scan(&got[0], &got[1], &got[2], &got[3], &got[4])
		if err != nil {
			t.Fatal("observe sole original rotation, retirement, audit, lifecycle and command effects", err)
		}
		return got
	}
	if effects() != ([5]int{}) {
		t.Fatal("preparation created durable rotation effects")
	}
	for _, constructor := range []struct {
		name string
		new  func() (*sessionpg.RotationExecutor, error)
	}{
		{"default", func() (*sessionpg.RotationExecutor, error) { return sessionpg.NewRotationExecutor(f.pool, config) }},
		{"password-TOTP", func() (*sessionpg.RotationExecutor, error) {
			return sessionpg.NewPasswordTOTPRotationExecutor(f.pool, config)
		}},
	} {
		other, err := constructor.new()
		if err != nil {
			t.Fatal("compose independently selected rotation profile", constructor.name, err)
		}
		denied, err := other.ExecuteRotation(ctx, request)
		if err == nil || denied.Receipt.Outcome == identity.CommitOutcomeCommitted || denied.Session != (session.Session{}) ||
			effects() != ([5]int{}) || unchanged() != keepers || !reflect.DeepEqual(readNative().Session, original.Session) {
			t.Fatal("wrong rotation profile changed or replaced the genuine completed OTP session", constructor.name)
		}
	}

	committed, err := rotator.Rotate(ctx, prepared)
	if err != nil || committed.CommandID != id || committed.CommitOutcome != identity.CommitOutcomeCommitted || committed.Replayed ||
		committed.Transport != session.CredentialCookie || committed.Token == (session.Token{}) || committed.Cookie.Value != "" {
		t.Fatal("native password/OTP rotation did not commit exactly one original successor", err)
	}
	after, err := committed.Session.Bindings()
	mfaAfter, mfaErr := committed.Session.MFAAuthentication().Bindings()
	csrfAfter, csrfErr := committed.Session.CSRFState().Bindings()
	authorityAfter, authorityErr := after.Authority.Bindings()
	lifeBefore, lifeErr := original.Session.Lifetime(after.LastActivityAt)
	lifeAfter, nextLifeErr := committed.Session.Lifetime(after.LastActivityAt)
	wantAuthority := authorityBefore
	wantAuthority.Session.Version++
	if err != nil || mfaErr != nil || csrfErr != nil || authorityErr != nil || lifeErr != nil || nextLifeErr != nil ||
		mfaAfter != mfaBefore || after.Authentication != before.Authentication || after.Remember != before.Remember || authorityAfter != wantAuthority ||
		after.SessionID != before.SessionID || after.FamilyID != before.FamilyID || after.FamilyVersion != before.FamilyVersion ||
		after.TenantID != before.TenantID || after.UserID != before.UserID || after.Audience != before.Audience || after.Version != before.Version+1 ||
		!after.IssuedAt.Equal(before.IssuedAt) || !after.LastActivityAt.After(before.LastActivityAt) ||
		!lifeAfter.AbsoluteExpiresAt.Equal(lifeBefore.AbsoluteExpiresAt) || after.Lookup == before.Lookup ||
		csrfAfter.Binding != (session.CSRFBinding{TenantID: after.TenantID, SessionID: after.SessionID, SessionVersion: after.Version}) ||
		csrfAfter.KeyVersion != csrfBefore.KeyVersion || csrfAfter.Digest == csrfBefore.Digest || unchanged() != keepers || effects() != ([5]int{1, 1, 1, 1, 1}) {
		t.Fatal("rotation changed original password/OTP provenance, family, authentication freshness or absolute lifetime")
	}
	nextCSRF, err := prepared.CSRFToken()
	if err != nil || committed.Session.CSRFState().Check(csrfAfter.Binding, nextCSRF, c.PasswordSignin.Native.CSRFKey) != nil ||
		committed.Session.CSRFState().Check(csrfAfter.Binding, originalCSRF, c.PasswordSignin.Native.CSRFKey) == nil {
		t.Fatal("native OTP rotation did not replace its exact-version synchronizer")
	}
	if denied, err := reader.Get(ctx, input); err == nil && denied.Authenticated {
		t.Fatal("retired original password/OTP cookie still authenticates")
	}
	nextWire, err := committed.Token.Reveal()
	if err != nil || nextWire == cookies[0].Value {
		t.Fatal("committed OTP successor did not deliver distinct cookie custody")
	}
	nextCookie := committed.Cookie
	nextCookie.Value = nextWire
	if !nextCookie.Secure || !nextCookie.HttpOnly || nextCookie.Domain != cookies[0].Domain || nextCookie.Path != cookies[0].Path ||
		nextCookie.Name != cookies[0].Name || nextCookie.SameSite != cookies[0].SameSite || nextCookie.Partitioned != cookies[0].Partitioned ||
		nextCookie.MaxAge != 0 || !nextCookie.Expires.IsZero() {
		t.Fatal("native OTP rotation changed its original secure browser-cookie scope or persistence")
	}
	nextToken, err := session.ParseToken(nextWire)
	if err != nil {
		t.Fatal("native OTP successor cookie is not a valid token")
	}
	nextCredential, err := session.NewCredential(session.CredentialCookie, nextToken)
	if err != nil {
		t.Fatal("native OTP successor lost original cookie transport")
	}
	if stored, err := reader.Get(ctx, session.GetRequest{TenantID: before.TenantID, Credential: nextCredential}); err != nil ||
		!stored.Authenticated || !reflect.DeepEqual(stored.Session, committed.Session) {
		t.Fatal("actual persisted OTP successor differs from the original committed result", err)
	}
	readHTTP := func(cookie *http.Cookie) sessionhttp.GetResponse {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/session/get", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.AddCookie(cookie)
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("read original native rotation through the existing HTTPS session route", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		var got sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
			readErr != nil || closeErr != nil || len(wire) > 16384 || json.Unmarshal(wire, &got) != nil ||
			response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 {
			t.Fatal("rotated session read lost verified HTTPS, response bounds or non-mutating behavior")
		}
		return got
	}
	if retired := readHTTP(cookies[0]); retired.Authenticated || retired.Session != nil || retired.Principal != nil {
		t.Fatal("existing HTTPS session reader still accepts the original retired OTP cookie")
	}
	if next := readHTTP(&nextCookie); !next.Authenticated || next.Session == nil || next.Principal == nil ||
		next.Session.ID != before.SessionID || next.Principal.UserID != before.UserID || next.NeedsRefresh {
		t.Fatal("native OTP successor is not usable through the genuine Reference HTTPS reader")
	}
	for range 2 {
		recovered, err := rotator.Recover(ctx, request)
		if err != nil || recovered.CommandID != id || recovered.CommitOutcome != identity.CommitOutcomeCommitted || !recovered.Replayed ||
			!reflect.DeepEqual(recovered.Session, committed.Session) || recovered.Token != (session.Token{}) || !reflect.DeepEqual(recovered.Cookie, http.Cookie{}) ||
			unchanged() != keepers || effects() != ([5]int{1, 1, 1, 1, 1}) {
			t.Fatal("same-original OTP recovery changed the successor or redelivered credentials", err)
		}
	}
	if repeated, err := rotator.Rotate(ctx, prepared); err == nil || repeated.Token != (session.Token{}) || !reflect.DeepEqual(repeated.Cookie, http.Cookie{}) ||
		unchanged() != keepers || effects() != ([5]int{1, 1, 1, 1, 1}) {
		t.Fatal("repeating the original preparation created a second OTP successor or credential")
	}
	w.completed = true
}
