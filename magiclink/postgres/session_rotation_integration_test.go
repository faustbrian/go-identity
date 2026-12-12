//go:build integration

package magiclinkpostgres

import (
	"context"
	"os"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/magiclink"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// Real issuance cannot be refresh-due before the production one-minute floor.
// Keep the ordinary native fixture fast; this selected journey waits for the
// actual threshold without rewriting issuance, authentication or stored policy.
func exerciseMagicLinkSessionRotationPostgres(t *testing.T, ctx context.Context, pool *database.Pool, owner *RequestService, consumer *ConsumeService, c RequestConfig, crypto *envelope.Service, original magiclink.RequestRequest, binding session.PreAuthBinding, flowKey, lookup session.DigestKey, csrf session.CSRFKey, cookie session.CookiePolicy) {
	t.Helper()
	if os.Getenv("IDENTITY_TEST_MAGICLINK_ROTATION") != "1" {
		t.Skip("set IDENTITY_TEST_MAGICLINK_ROTATION=1 for the real one-minute rotation journey")
	}
	history, err := (sessionpg.RotationMigrationSource{Schema: c.Session.Schema, Version: 30}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err = pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("rotation history", err)
		}
	}
	profile := sessionpg.MagicLinkAdmissionConfig{GlobalAuthorityID: c.GlobalAuthorityID, PolicyNamespace: "users", Audience: c.Issuer.Audience}
	validation := session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: profile.Audience, Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}}
	reader, err := sessionpg.NewMagicLinkSessionService(pool, sessionpg.MagicLinkSessionServiceConfig{Repository: c.Session, Profile: profile, Validation: validation})
	if err != nil {
		t.Fatal(err)
	}
	execution := sessionpg.IssueExecutorConfig{Repository: c.Session, Profile: sessionpg.IssueAdmissionConfig{GlobalAuthorityID: profile.GlobalAuthorityID, PolicyNamespace: profile.PolicyNamespace, Audience: profile.Audience, AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}, Coordinator: c.Coordinator, Authorization: requestTestPolicy{}, Clock: clock.System{}, PolicyID: c.PolicyID, PolicyVersion: 3, AuditRetentionVersion: 1}
	executor, err := sessionpg.NewMagicLinkRotationExecutor(pool, sessionpg.RotationExecutorConfig{Execution: execution, Sessions: reader}, profile)
	if err != nil {
		t.Fatal("native rotation composition", err)
	}
	rotator, err := session.NewSessionRotatorWithCSRF(reader, executor, session.RotationConfig{PolicyID: execution.PolicyID, PolicyVersion: execution.PolicyVersion, MaximumDuration: 2 * time.Second, LookupKey: lookup, TokenSize: 32, Cookie: cookie}, csrf)
	if err != nil {
		t.Fatal(err)
	}
	type issuedSource struct {
		request session.GetRequest
		record  session.Session
		csrf    session.CSRFToken
	}
	sources := make([]issuedSource, 0, 2)
	for _, choice := range []session.RememberChoice{session.BrowserSession, session.PersistentSession} {
		remember, err := session.ResolveRememberPolicy(choice, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		r := original
		r.CommandID, _ = identity.NewCommandID()
		r.PreAuthID, _ = identity.NewPreAuthTransactionID()
		r.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("rotation-" + string(r.CommandID)))
		r.Caller = original.Caller.Clone()
		r.Caller.CorrelationID = string(r.CommandID)
		token, err := session.NewToken(32)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := token.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		r.Cookie = bearerauth.NewBearerCredential(wire)
		flowBinding := binding
		flowBinding.ID, flowBinding.Intent.Remember = r.PreAuthID, remember
		flowBinding.IssuedAt = time.Now().UTC().Truncate(time.Microsecond)
		flowBinding.ExpiresAt = flowBinding.IssuedAt.Add(5 * time.Minute)
		digest, err := token.PreAuthDigest(flowKey, flowBinding)
		if err != nil {
			t.Fatal(err)
		}
		flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: flowBinding, Cookie: digest, Version: 1})
		if err != nil {
			t.Fatal(err)
		}
		if err = sessionpg.InsertPreAuth(ctx, requestTestTx{pool}, c.Session, flow); err != nil {
			t.Fatal(err)
		}
		if result, err := owner.Request(ctx, r); err != nil || !result.Accepted {
			t.Fatal("rotation source link request", err)
		}
		proof := captureMagicLinkDelivery(t, ctx, pool, c, crypto, true)
		id, _ := identity.NewCommandID()
		caller := r.Caller.Clone()
		caller.Request.Action, caller.CorrelationID = "identity.magic-link.consume", string(id)
		consumed, err := consumer.Consume(ctx, magiclink.ConsumeRequest{TenantID: r.TenantID, CommandID: id, Token: proof, Callback: r.Callback, PreAuthID: r.PreAuthID, Cookie: r.Cookie, Caller: caller, Origin: r.Origin, Network: r.Network, Device: r.Device})
		if err != nil || consumed.Outcome != identity.CommitOutcomeCommitted || consumed.Session.Replayed {
			t.Fatal("rotation source is not a genuinely consumed original link", err)
		}
		credential, err := session.NewCredential(session.CredentialCookie, consumed.Session.Token)
		if err != nil {
			t.Fatal(err)
		}
		input := session.GetRequest{TenantID: r.TenantID, Credential: credential}
		live, err := reader.Get(ctx, input)
		if err != nil || !live.Authenticated || live.NeedsRefresh {
			t.Fatal("new native magic-link session has incorrect refresh admission", err)
		}
		sources = append(sources, issuedSource{input, consumed.Session.Session, consumed.CSRFToken})
	}
	last, _ := sources[len(sources)-1].record.Bindings()
	wait := time.NewTimer(time.Until(last.LastActivityAt.Add(time.Minute + 10*time.Millisecond)))
	defer wait.Stop()
	select {
	case <-ctx.Done():
		t.Fatal("real refresh threshold", ctx.Err())
	case <-wait.C:
	}
	prepare := func(t *testing.T, input session.GetRequest) session.PreparedRotation {
		t.Helper()
		live, err := reader.Get(ctx, input)
		if err != nil || !live.Authenticated || !live.NeedsRefresh {
			t.Fatal("genuine source did not become refresh-due", err)
		}
		id, _ := identity.NewCommandID()
		prepared, err := rotator.Prepare(live, id, "magic-rotation")
		if err != nil {
			t.Fatal("magic-link successor preparation", err)
		}
		return prepared
	}
	assertNoEffects := func(t *testing.T, prepared session.PreparedRotation) {
		t.Helper()
		request, _ := prepared.Request()
		command, _ := request.Command()
		rotation, _ := command.Rotation()
		var effects int
		if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM magic_sessions.session_rotations WHERE command_id=$1)+(SELECT count(*) FROM magic_sessions.retired_tokens WHERE command_id=$1)+(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, mustCommandBytes(t, rotation.Binding.CommandID)).Scan(&effects); err != nil || effects != 0 {
			t.Fatal("denied rotation retained effects", err)
		}
		if _, err := prepared.CSRFToken(); err == nil {
			t.Fatal("denied rotation exposed successor CSRF")
		}
	}
	for _, mutation := range []struct{ name, change, restore string }{
		{"stale-identifier", `UPDATE identity.identifiers SET verification_version=verification_version+1 WHERE tenant_id=$1 AND identifier_id='magic-email'`, `UPDATE identity.identifiers SET verification_version=verification_version-1 WHERE tenant_id=$1 AND identifier_id='magic-email'`},
		{"withdrawn-identifier", `UPDATE identity.identifiers SET verified=false,is_primary=false,verification_state=1,verified_at=NULL WHERE tenant_id=$1 AND identifier_id='magic-email'`, `UPDATE identity.identifiers SET verified=true,is_primary=true,verification_state=2,verified_at=clock_timestamp() WHERE tenant_id=$1 AND identifier_id='magic-email'`},
		{"stale-authorization", `UPDATE authorization_subject_authorities SET version=version+1 WHERE tenant_id=$1`, `UPDATE authorization_subject_authorities SET version=version-1 WHERE tenant_id=$1`},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			prepared := prepare(t, sources[0].request)
			if _, err := pool.Raw().Exec(ctx, mutation.change, requestTestTenant); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := pool.Raw().Exec(ctx, mutation.restore, requestTestTenant); err != nil {
					t.Error("authority fixture cleanup", err)
				}
			}()
			if result, err := rotator.Rotate(ctx, prepared); err == nil || result.CommitOutcome == identity.CommitOutcomeCommitted || result.Token != (session.Token{}) {
				t.Fatal("changed current authority admitted rotation", err)
			}
			if live, err := reader.Get(ctx, sources[0].request); err == nil && live.Authenticated {
				t.Fatal("reader admitted changed current authority")
			}
			assertNoEffects(t, prepared)
		})
	}
	t.Run("late-audit-rollback", func(t *testing.T) {
		prepared := prepare(t, sources[0].request)
		if _, err := pool.Raw().Exec(ctx, `ALTER TABLE audit.records ADD CONSTRAINT magic_rotation_reject CHECK(action<>'identity.session.refresh' OR outcome<>1) NOT VALID`); err != nil {
			t.Fatal(err)
		}
		result, failure := rotator.Rotate(ctx, prepared)
		if _, err := pool.Raw().Exec(ctx, `ALTER TABLE audit.records DROP CONSTRAINT magic_rotation_reject`); err != nil {
			t.Fatal("audit fixture cleanup", err)
		}
		if failure == nil || result.CommitOutcome == identity.CommitOutcomeCommitted || result.Token != (session.Token{}) {
			t.Fatal("failed mandatory audit admitted rotation", failure)
		}
		assertNoEffects(t, prepared)
		if live, err := reader.Get(ctx, sources[0].request); err != nil || !live.Authenticated {
			t.Fatal("audit rollback retired original credential", err)
		}
	})
	for _, source := range sources {
		prepared := prepare(t, source.request)
		competing := prepare(t, source.request)
		request, _ := prepared.Request()
		result, err := rotator.Rotate(ctx, prepared)
		if err != nil || result.CommitOutcome != identity.CommitOutcomeCommitted || result.Replayed || result.Token == (session.Token{}) || result.Cookie.Name != "__Host-magic" || result.Cookie.Value != "" {
			t.Fatal("native magic-link rotation did not deliver original successor", err)
		}
		before, _ := source.record.Bindings()
		after, _ := result.Session.Bindings()
		beforeProof, _ := source.record.MagicLinkAuthentication().Bindings()
		afterProof, _ := result.Session.MagicLinkAuthentication().Bindings()
		beforeLife, _ := source.record.Lifetime(time.Now())
		afterLife, _ := result.Session.Lifetime(time.Now())
		if beforeProof != afterProof || before.Authentication != after.Authentication || before.Remember != after.Remember || !before.IssuedAt.Equal(after.IssuedAt) || !beforeLife.AbsoluteExpiresAt.Equal(afterLife.AbsoluteExpiresAt) || after.Version != before.Version+1 || after.FamilyID != before.FamilyID || after.FamilyVersion != before.FamilyVersion || after.TenantID != before.TenantID || after.UserID != before.UserID {
			t.Fatal("rotation changed original authentication, absolute window, remember or scope")
		}
		if (before.Remember.Choice() == session.BrowserSession) != (result.Cookie.MaxAge == 0 && result.Cookie.Expires.IsZero()) {
			t.Fatal("rotation changed browser persistence")
		}
		csrfToken, err := prepared.CSRFToken()
		if err != nil || result.Session.CSRFState().Check(session.CSRFBinding{TenantID: after.TenantID, SessionID: after.SessionID, SessionVersion: after.Version}, csrfToken, csrf) != nil || result.Session.CSRFState().Check(session.CSRFBinding{TenantID: after.TenantID, SessionID: after.SessionID, SessionVersion: after.Version}, source.csrf, csrf) == nil {
			t.Fatal("successor lost fresh exact-version CSRF", err)
		}
		if _, err := csrfToken.Reveal(); err != nil {
			t.Fatal("original successor CSRF custody unavailable", err)
		}
		if _, err := csrfToken.Reveal(); err == nil {
			t.Fatal("successor CSRF custody was delivered twice")
		}
		if old, err := reader.Get(ctx, source.request); err != nil || old.Authenticated {
			t.Fatal("retired original credential still authenticates", err)
		}
		wire, err := result.Token.Reveal()
		if err != nil {
			t.Fatal("original successor bearer custody unavailable", err)
		}
		if _, err := result.Token.Reveal(); err == nil {
			t.Fatal("successor bearer custody was delivered twice")
		}
		parsed, err := session.ParseToken(wire)
		if err != nil {
			t.Fatal("delivered successor is not a valid credential", err)
		}
		credential, _ := session.NewCredential(session.CredentialCookie, parsed)
		if current, err := reader.Get(ctx, session.GetRequest{TenantID: after.TenantID, Credential: credential}); err != nil || !current.Authenticated {
			t.Fatal("original successor does not authenticate", err)
		}
		if denied, err := rotator.Rotate(ctx, competing); err == nil || denied.CommitOutcome == identity.CommitOutcomeCommitted || denied.Token != (session.Token{}) {
			t.Fatal("same-source CAS created a second successor", err)
		}
		assertNoEffects(t, competing)
		if repeated, err := executor.ExecuteRotation(ctx, request); err != nil || repeated.Receipt.Outcome != identity.CommitOutcomeCommitted || !repeated.Replayed {
			t.Fatal("exact native replay lost original receipt", err)
		}
		if repeated, err := rotator.Rotate(ctx, prepared); err == nil || repeated.Token != (session.Token{}) || repeated.Cookie.Name != "" {
			t.Fatal("same preparation redelivered transport custody", err)
		}
		if recovered, err := rotator.Recover(ctx, request); err != nil || recovered.CommitOutcome != identity.CommitOutcomeCommitted || !recovered.Replayed || recovered.Token != (session.Token{}) || recovered.Cookie.Name != "" || recovered.Cookie.Value != "" {
			t.Fatal("historical recovery regenerated transport custody", err)
		}
		var rotations, retired, audits, events int
		if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM magic_sessions.session_rotations WHERE command_id=$1),(SELECT count(*) FROM magic_sessions.retired_tokens WHERE command_id=$1),(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, mustCommandBytes(t, result.CommandID)).Scan(&rotations, &retired, &audits, &events); err != nil || rotations != 1 || retired != 1 || audits != 1 || events != 1 {
			t.Fatal("rotation effects were not exact and atomic", err)
		}
	}
}
