//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/jackc/pgx/v5"
)

type referencePasswordRecoveryRotationWitness struct{ completed bool }

func TestReferencePostgresPasswordRecoveryRotationFromOriginalHTTPS(t *testing.T) {
	witness := &referencePasswordRecoveryRotationWitness{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaEnrollment: true, passwordRecovery: true, passwordRecoveryRotation: witness}, true)
	if !witness.completed {
		t.Fatal("genuine recovery completion did not reach native rotation")
	}
}

func (w *referencePasswordRecoveryRotationWitness) prove(t *testing.T, ctx context.Context, f liveStores, original session.GetResult, credential session.Credential, cookies []*http.Cookie, csrfWire string) ([]*http.Cookie, string) {
	t.Helper()
	c := f.config
	before, err := original.Session.Bindings()
	factor, factorErr := original.Session.MFAAuthentication().Bindings()
	remember, rememberErr := before.Remember.Bindings()
	beforeAuthority, authorityErr := before.Authority.Bindings()
	if err != nil || factorErr != nil || rememberErr != nil || authorityErr != nil || !original.Authenticated || factor.Method != "recovery-code" || factor.RecoverySetID == "" || len(cookies) != 1 || csrfWire == "" || !c.Session.RotationHistory {
		t.Fatal("rotation requires actual completed recovery browser custody")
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
		t.Fatal("compose exact original native recovery reader", err)
	}
	admitted, err := reader.Get(ctx, session.GetRequest{TenantID: before.TenantID, Credential: credential})
	if err != nil || !admitted.Authenticated || !reflect.DeepEqual(admitted.Session, original.Session) {
		t.Fatal("native reader did not retain the actual HTTPS recovery session", err)
	}
	original = admitted
	config := sessionpg.RotationExecutorConfig{Execution: execution, Sessions: reader}
	native, err := sessionpg.NewPasswordRecoveryRotationExecutor(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	rotationConfig := session.RotationConfig{PolicyID: execution.PolicyID, PolicyVersion: execution.PolicyVersion, MaximumDuration: 2 * time.Second, LookupKey: c.PasswordSignin.Native.Issuance.LookupKey, TokenSize: 32, Cookie: c.Session.Native.Cookie}
	rotator, err := session.NewSessionRotatorWithCSRF(reader, native, rotationConfig, c.PasswordSignin.Native.CSRFKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rotator.Prepare(original, commandIDForReference(t), "recovery-too-early"); !errors.Is(err, session.ErrRotationDeferred) {
		t.Fatal("recovery refreshed before original interval", err)
	}
	schema := pgx.Identifier{execution.Repository.Schema}.Sanitize()
	protected := func() string {
		t.Helper()
		var snapshot string
		err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY session_id),'[]') FROM `+schema+`.sessions s WHERE session_id<>$1),
 (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY family_id),'[]') FROM `+schema+`.families s),
 (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY factor_id),'[]') FROM identity_mfa.totp_factors s),
 (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY user_id),'[]') FROM identity_mfa.factor_authorities s),
 (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY set_id),'[]') FROM identity_mfa.recovery_sets s),
 (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY set_id,code_index),'[]') FROM identity_mfa.recovery_codes s)
)::text`, before.SessionID).Scan(&snapshot)
		if err != nil {
			t.Fatal("read protected recovery/factor/sibling state", err)
		}
		return snapshot
	}
	kept := protected()
	// Honor the original one-minute native refresh interval; do not rewrite
	// authentication/session clocks or reconsume the already-used recovery code.
	timer := time.NewTimer(max(0, time.Until(before.LastActivityAt.Add(remember.RefreshAfter))))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("original recovery refresh interval exceeded journey budget")
	}
	current, err := reader.Get(ctx, session.GetRequest{TenantID: before.TenantID, Credential: credential})
	if err != nil || !current.Authenticated || !reflect.DeepEqual(current.Session, original.Session) {
		t.Fatal("genuine recovery source changed before rotation", err)
	}
	defaultOwner, err := sessionpg.NewRotationExecutor(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	defaultRotator, err := session.NewSessionRotatorWithCSRF(reader, defaultOwner, rotationConfig, c.PasswordSignin.Native.CSRFKey)
	if err != nil {
		t.Fatal(err)
	}
	deniedIntent, err := defaultRotator.Prepare(current, commandIDForReference(t), "recovery-default-denied")
	if err != nil {
		t.Fatal(err)
	}
	denied, denyErr := defaultRotator.Rotate(ctx, deniedIntent)
	// An unselected native profile fails before a command receipt exists. The
	// core rotator retains its conservative Unknown outcome, never rollback.
	var unknown identity.UnknownCommitError
	afterDenied, readErr := reader.Get(ctx, session.GetRequest{TenantID: before.TenantID, Credential: credential})
	if !errors.As(denyErr, &unknown) || unknown.CommandID != denied.CommandID || denied.CommitOutcome != identity.CommitOutcomeUnknown || denied.Session != (session.Session{}) || denied.Token != (session.Token{}) || denied.Cookie.Name != "" || readErr != nil || !afterDenied.Authenticated || !reflect.DeepEqual(afterDenied.Session, original.Session) || protected() != kept {
		t.Fatal("default rotation admitted an unselected recovery method or changed protected state", denyErr)
	}
	command := commandIDForReference(t)
	prepared, err := rotator.Prepare(current, command, "recovery-selected")
	if err != nil {
		t.Fatal(err)
	}
	request, ok := prepared.Request()
	if !ok {
		t.Fatal("original recovery rotation custody unavailable")
	}
	result, err := rotator.Rotate(ctx, prepared)
	if err != nil || result.CommitOutcome != identity.CommitOutcomeCommitted || result.Replayed || result.Token == (session.Token{}) || result.Cookie.Value != "" {
		t.Fatal("selected genuine recovery rotation failed", err)
	}
	after, err := result.Session.Bindings()
	afterFactor, factorErr := result.Session.MFAAuthentication().Bindings()
	afterAuthority, authorityErr := after.Authority.Bindings()
	wantAuthority := beforeAuthority
	wantAuthority.Session.Version++
	beforeLife, _ := original.Session.Lifetime(after.LastActivityAt)
	afterLife, lifeErr := result.Session.Lifetime(after.LastActivityAt)
	if err != nil || factorErr != nil || authorityErr != nil || lifeErr != nil || afterFactor != factor || after.Authentication != before.Authentication || after.Remember != before.Remember || afterAuthority != wantAuthority || after.SessionID != before.SessionID || after.FamilyID != before.FamilyID || after.FamilyVersion != before.FamilyVersion || after.Version != before.Version+1 || !after.IssuedAt.Equal(before.IssuedAt) || !afterLife.AbsoluteExpiresAt.Equal(beforeLife.AbsoluteExpiresAt) || after.Lookup == before.Lookup || protected() != kept {
		t.Fatal("recovery rotation changed historical proof, consumed-code state, original lifetime or unrelated authority")
	}
	commandBytes, _ := base64.RawURLEncoding.Strict().DecodeString(string(command))
	effects := func() [4]int {
		t.Helper()
		var counts [4]int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM `+schema+`.session_rotations WHERE command_id=$1),
 (SELECT count(*) FROM `+schema+`.retired_tokens WHERE command_id=$1),
 (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, commandBytes).Scan(&counts[0], &counts[1], &counts[2], &counts[3]); err != nil {
			t.Fatal("read recovery rotation same-command effects", err)
		}
		return counts
	}
	if effects() != ([4]int{1, 1, 1, 1}) {
		t.Fatal("recovery rotation lost same-command native/audit/lifecycle effects")
	}
	if old, err := reader.Get(ctx, session.GetRequest{TenantID: before.TenantID, Credential: credential}); err == nil && old.Authenticated {
		t.Fatal("retired original recovery credential remained usable")
	}
	wire, err := result.Token.Reveal()
	if err != nil || wire == cookies[0].Value {
		t.Fatal("recovery successor token was not newly delivered")
	}
	nextCookie := result.Cookie
	nextCookie.Value = wire
	newToken, err := session.ParseToken(wire)
	if err != nil {
		t.Fatal(err)
	}
	newCredential, err := session.NewCredential(session.CredentialCookie, newToken)
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := reader.Get(ctx, session.GetRequest{TenantID: before.TenantID, Credential: newCredential})
	if err != nil || !persisted.Authenticated || !reflect.DeepEqual(persisted.Session, result.Session) {
		t.Fatal("native recovery successor was not persisted/readable", err)
	}
	recovered, err := rotator.Recover(ctx, request)
	if err != nil || recovered.CommitOutcome != identity.CommitOutcomeCommitted || !recovered.Replayed || recovered.Token != (session.Token{}) || recovered.Cookie.Name != "" || !reflect.DeepEqual(recovered.Session, result.Session) || protected() != kept || effects() != ([4]int{1, 1, 1, 1}) {
		t.Fatal("recovery rotation replay reissued credentials or changed historical state", err)
	}
	csrf, err := prepared.CSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	csrfValue, err := csrf.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	w.completed = true
	return []*http.Cookie{&nextCookie}, csrfValue
}
