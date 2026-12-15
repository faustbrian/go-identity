//go:build integration

package postgres

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

func testNativeBearerIssuance(t *testing.T, ctx context.Context, pool *database.Pool, execution IssueExecutorConfig, service SessionServiceConfig, csrfKey session.CSRFKey, browser func(*testing.T) (session.GetRequest, session.GetResult, session.CSRFToken)) {
	t.Helper()
	owners := newM38TransferGenerationCustody(t, execution, service.Validation.Audience)
	target, err := session.NewBearerIssuanceTarget("https://identity.example.test", service.Validation.Audience, session.BearerTransportBody)
	if err != nil {
		t.Fatal(err)
	}
	authorizer, err := NewBearerAuthorizer(pool, BearerAuthorizerConfig{Execution: execution, Source: service, SourceOrigin: target.Origin(), Target: target, SourceCSRF: csrfKey,
		RequestKeys: owners.RequestKeys, Counters: owners.Counters, Capabilities: owners.Issuer, Preparation: owners.Checkpoint,
		Envelopes: owners.Output, EnvelopeKey: owners.OutputKeyID, Deployment: "m38-test", Issuer: "https://identity.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewBearerIssuer(authorizer)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewBearerSessionService(pool, service, target.Audience())
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := NewSessionService(pool, service)
	if err != nil {
		t.Fatal(err)
	}
	requestedLifetime := 5 * time.Minute
	makeRequest := func(t *testing.T, key string) (BearerIssueRequest, session.GetRequest, session.Session) {
		t.Helper()
		input, admitted, csrf := browser(t)
		spec, _ := admitted.Session.Bindings()
		requestKey, e := session.NewBearerAuthorizeKey([]byte(key))
		if e != nil {
			t.Fatal(e)
		}
		out, e := authorizer.Authorize(ctx, BearerAuthorizeRequest{Source: input, CSRF: csrf, Origin: target.Origin(), Network: netip.MustParseAddr("192.0.2.38"),
			Intent: session.BearerAuthorizeRequest{SessionID: spec.SessionID, SessionVersion: session.SessionVersion(spec.Version), Audience: target.Audience(), Origin: target.Origin(), Lifetime: requestedLifetime, Transport: target.Transport(), IdempotencyKey: requestKey}})
		if e != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("genuine browser authorization", e)
		}
		return BearerIssueRequest{Intent: session.BearerIssueRequest{Continuation: out.Authorization.Continuation, Origin: target.Origin()}, Network: netip.MustParseAddr("192.0.2.38")}, input, admitted.Session
	}
	assertEffects := func(t *testing.T, id identity.CommandID, want int) {
		t.Helper()
		var aliases, audits int
		err := pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM session_store.bearer_aliases WHERE command_id=$1),
(SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$1 AND r.action='identity.session.issue_bearer' AND r.outcome=1)`, mustCommandBytes(t, id)).Scan(&aliases, &audits)
		if err != nil || aliases != want || audits != want {
			t.Fatal("issue alias and protected audit are not atomic", aliases, audits, err)
		}
	}
	t.Run("committed alias authenticates same source only in selected bearer reader", func(t *testing.T) {
		req, cookie, source := makeRequest(t, "m38-bearer-issue-original")
		proof, e := req.Intent.Continuation.Reveal()
		if e != nil {
			t.Fatal(e)
		}
		req.Intent.Continuation, _ = session.ParseBearerContinuation(proof)
		out, e := issuer.Issue(ctx, req)
		if e != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted || out.Replayed || out.Issuance.Bearer == (session.BearerIssueToken{}) || !out.Issuance.NoStore || out.Issuance.Transport != target.Transport() {
			t.Fatal("known issue commit did not reveal one bearer", e)
		}
		wire, e := out.Issuance.Bearer.Reveal()
		if e != nil {
			t.Fatal(e)
		}
		if _, e = out.Issuance.Bearer.Reveal(); e == nil {
			t.Fatal("bearer revealed twice")
		}
		token, e := session.ParseToken(wire)
		if e != nil {
			t.Fatal(e)
		}
		credential, e := session.NewCredential(session.CredentialBearer, token)
		if e != nil {
			t.Fatal(e)
		}
		input := session.GetRequest{TenantID: cookie.TenantID, Credential: credential}
		get, e := reader.Get(ctx, input)
		before, _ := source.Bindings()
		after, _ := get.Session.Bindings()
		originalAuthority, _ := before.Authority.Bindings()
		aliasAuthority, _ := after.Authority.Bindings()
		if e != nil || !get.Authenticated || after.SessionID != before.SessionID || after.FamilyID != before.FamilyID || after.Version != before.Version || aliasAuthority != originalAuthority || after.Authentication != before.Authentication || get.ValidateAt(out.Issuance.ExpiresAt) == nil {
			t.Fatal("alias changed original session authority or expiry", e)
		}
		if got, e := ordinary.Get(ctx, input); e != nil || got.Authenticated {
			t.Fatal("unselected reader accepted alias", e)
		}
		cookieAlias, _ := session.NewCredential(session.CredentialCookie, token)
		if got, e := reader.Get(ctx, session.GetRequest{TenantID: cookie.TenantID, Credential: cookieAlias}); e == nil && got.Authenticated {
			t.Fatal("selected reader accepted cookie transport")
		}
		gotCookie, e := ordinary.Get(ctx, cookie)
		beforeWire, _, beforeErr := encodeRecord(source)
		afterWire, _, afterErr := encodeRecord(gotCookie.Session)
		if e != nil || !gotCookie.Authenticated || beforeErr != nil || afterErr != nil || string(beforeWire) != string(afterWire) {
			t.Fatal("bearer issuance changed original cookie", e)
		}
		req.Intent.Continuation, _ = session.ParseBearerContinuation(proof)
		retry, e := issuer.Issue(ctx, req)
		if e != nil || !retry.Replayed || retry.Receipt.Binding != out.Receipt.Binding || retry.Issuance != (session.BearerIssueResult{}) {
			t.Fatal("replay minted or redelivered bearer", e)
		}
		assertEffects(t, out.Receipt.Binding.CommandID, 1)
		foreign := input
		foreign.TenantID = "other-tenant"
		if got, e := reader.Get(ctx, foreign); e != nil || got.Authenticated {
			t.Fatal("foreign tenant accepted bearer", e)
		}
		otherConfig := service
		otherConfig.Profile.Audience = "other-audience"
		otherConfig.Validation.Audience = "other-audience"
		otherReader, e := NewBearerSessionService(pool, otherConfig, "other-audience")
		if e != nil {
			t.Fatal(e)
		}
		if got, e := otherReader.Get(ctx, input); e != nil || got.Authenticated {
			t.Fatal("foreign audience accepted bearer", e)
		}
		if _, e := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`, string(before.TenantID), before.SessionID); e != nil {
			t.Fatal(e)
		}
		if got, e := reader.Get(ctx, input); e != nil || got.Authenticated {
			t.Fatal("withdrawn original source still admitted alias", e)
		}
	})
	t.Run("wrong origin does not consume authorized continuation", func(t *testing.T) {
		req, _, _ := makeRequest(t, "m38-bearer-issue-wrong-origin")
		wrong := req
		wrong.Intent.Origin = "https://other.example.test"
		if got, e := issuer.Issue(ctx, wrong); e == nil || got.Issuance != (session.BearerIssueResult{}) {
			t.Fatal("foreign origin received bearer", e)
		}
		if got, e := issuer.Issue(ctx, req); e != nil || got.Issuance.Bearer == (session.BearerIssueToken{}) {
			t.Fatal("wrong origin spent continuation", e)
		}
	})
	t.Run("source withdrawal after generation rolls back alias and protected audit", func(t *testing.T) {
		req, _, source := makeRequest(t, "m38-bearer-issue-withdrawn")
		barrier := &transferOutputBarrier{KeyProvider: owners.OutputOwner, entered: make(chan struct{}), resume: make(chan struct{})}
		var release sync.Once
		defer release.Do(func() { close(barrier.resume) })
		output, e := envelope.NewService(barrier)
		if e != nil {
			t.Fatal(e)
		}
		blockedAuthorizer := *authorizer
		blockedAuthorizer.config.Envelopes = output
		blocked, e := NewBearerIssuer(&blockedAuthorizer)
		if e != nil {
			t.Fatal(e)
		}
		type attempt struct {
			out BearerIssueResult
			err error
		}
		finished := make(chan attempt, 1)
		go func() { out, e := blocked.Issue(ctx, req); finished <- attempt{out, e} }()
		select {
		case <-barrier.entered:
		case early := <-finished:
			t.Fatal("issue did not reach acknowledged generation", early.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		spec, _ := source.Bindings()
		if _, e := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`, string(spec.TenantID), spec.SessionID); e != nil {
			t.Fatal(e)
		}
		release.Do(func() { close(barrier.resume) })
		result := <-finished
		if result.err == nil || result.out.Issuance != (session.BearerIssueResult{}) || result.out.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("withdrawn source issued alias", result.err)
		}
		assertEffects(t, result.out.Receipt.Binding.CommandID, 0)
	})
	t.Run("current bearer permission and signed target agreement remain required", func(t *testing.T) {
		req, _, _ := makeRequest(t, "m38-bearer-issue-current-permission")
		wire, e := req.Intent.Continuation.Reveal()
		if e != nil {
			t.Fatal(e)
		}
		deniedAuthorizer := *authorizer
		policy := execution.Authorization
		deniedAuthorizer.config.Execution.Authorization = issueDecision(func(ctx context.Context, request authorization.DecisionContext) (authorization.Decision, error) {
			if request.Request.Action == "session:bearer-issue" {
				return authorization.Decision{Outcome: authorization.Deny, Revision: request.PolicyRevision}, nil
			}
			return policy.Decide(ctx, request)
		})
		denied, e := NewBearerIssuer(&deniedAuthorizer)
		if e != nil {
			t.Fatal(e)
		}
		req.Intent.Continuation, _ = session.ParseBearerContinuation(wire)
		if got, e := denied.Issue(ctx, req); e == nil || got.Issuance != (session.BearerIssueResult{}) {
			t.Fatal("issue ignored withdrawn bearer permission", e)
		}
		foreignTarget, e := session.NewBearerIssuanceTarget("https://other.example.test", target.Audience(), target.Transport())
		if e != nil {
			t.Fatal(e)
		}
		foreignAuthorizer := *authorizer
		foreignAuthorizer.config.Target = foreignTarget
		foreign, e := NewBearerIssuer(&foreignAuthorizer)
		if e != nil {
			t.Fatal(e)
		}
		req.Intent.Origin = foreignTarget.Origin()
		req.Intent.Continuation, _ = session.ParseBearerContinuation(wire)
		if got, e := foreign.Issue(ctx, req); e == nil || got.Issuance != (session.BearerIssueResult{}) {
			t.Fatal("issue retargeted original signed capsule", e)
		}
		req.Intent.Origin = target.Origin()
		req.Intent.Continuation, _ = session.ParseBearerContinuation(wire)
		if got, e := issuer.Issue(ctx, req); e != nil || got.Issuance.Bearer == (session.BearerIssueToken{}) {
			t.Fatal("denied attempts spent original capability", e)
		}
	})
	t.Run("concurrent same continuation commits one alias and one delivery", func(t *testing.T) {
		req, _, _ := makeRequest(t, "m38-bearer-issue-concurrent")
		wire, e := req.Intent.Continuation.Reveal()
		if e != nil {
			t.Fatal(e)
		}
		type attempt struct {
			out BearerIssueResult
			err error
		}
		finished := make(chan attempt, 2)
		start := make(chan struct{})
		for range 2 {
			input := req
			input.Intent.Continuation, _ = session.ParseBearerContinuation(wire)
			go func() { <-start; out, e := issuer.Issue(ctx, input); finished <- attempt{out, e} }()
		}
		close(start)
		var deliveries int
		var command identity.CommandID
		for range 2 {
			result := <-finished
			if result.out.Issuance.Bearer != (session.BearerIssueToken{}) {
				deliveries++
				command = result.out.Receipt.Binding.CommandID
			}
			if result.err != nil && result.out.Issuance != (session.BearerIssueResult{}) {
				t.Fatal("failed concurrent call disclosed credential", result.err)
			}
		}
		if deliveries != 1 {
			t.Fatal("concurrent proof delivered other than once", deliveries)
		}
		assertEffects(t, command, 1)
	})
	t.Run("lost acknowledgement recovers metadata without bearer", func(t *testing.T) {
		req, _, _ := makeRequest(t, "m38-bearer-issue-lost-ack")
		faultPool, fault := newSessionMutationAckFaultPool(t, ctx, pool, `INSERT INTO "session_store".bearer_aliases(`)
		faultAuthorizer := *authorizer
		faultAuthorizer.pool = faultPool
		uncertain, e := NewBearerIssuer(&faultAuthorizer)
		if e != nil {
			t.Fatal(e)
		}
		out, e := uncertain.Issue(ctx, req)
		var unknown identity.UnknownCommitError
		if !fault.hit.Load() || !errors.As(e, &unknown) || out.Receipt.Outcome != identity.CommitOutcomeUnknown || out.Issuance != (session.BearerIssueResult{}) {
			t.Fatal("unknown commit disclosed bearer or claimed rollback", e)
		}
		assertEffects(t, unknown.CommandID, 1)
		p := &bearerIssuePhase{binding: out.Receipt.Binding}
		receipt, e := issuer.Recover(ctx, out.Recovery, p.caller())
		if e != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Binding != out.Receipt.Binding {
			t.Fatal("metadata-only recovery failed", e)
		}
	})
	t.Run("expiry disposes lookup only under existing shared cleanup work cap", func(t *testing.T) {
		requestedLifetime = 2 * time.Second
		req, sourceCookie, originalSource := makeRequest(t, "m38-bearer-expiry-disposition")
		requestedLifetime = 5 * time.Minute
		out, e := issuer.Issue(ctx, req)
		if e != nil || out.Issuance.Bearer == (session.BearerIssueToken{}) {
			t.Fatal("genuine expiring bearer issuance", e)
		}
		requestedLifetime = 3 * time.Second
		busyReq, _, _ := makeRequest(t, "m38-bearer-busy-expiry")
		requestedLifetime = 5 * time.Minute
		busy, e := issuer.Issue(ctx, busyReq)
		if e != nil || busy.Issuance.Bearer == (session.BearerIssueToken{}) {
			t.Fatal("genuine busy expiring bearer issuance", e)
		}
		activeReq, _, _ := makeRequest(t, "m38-bearer-active-disposition")
		active, e := issuer.Issue(ctx, activeReq)
		if e != nil || active.Issuance.Bearer == (session.BearerIssueToken{}) {
			t.Fatal("genuine active bearer issuance", e)
		}
		timer := time.NewTimer(time.Until(busy.Issuance.ExpiresAt.Add(time.Millisecond)))
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		cleaner, e := NewCleanupService(pool, CleanupServiceConfig{Execution: execution, ActorID: "expiry-worker", MaximumBatch: 1})
		if e != nil {
			t.Fatal(e)
		}
		command := func(user identity.UserID) CleanupCommand {
			id, e := identity.NewCommandID()
			if e != nil {
				t.Fatal(e)
			}
			return CleanupCommand{TenantID: out.Receipt.Binding.TenantID, UserID: user, CommandID: id, CorrelationID: "bearer-alias-expiry", Limit: 1}
		}
		if got, e := cleaner.CleanupExpired(ctx, command("foreign-user")); got.Deleted != 0 || e != nil && got.Command.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("foreign cleanup crossed user scope or fabricated success", e)
		}
		got, e := cleaner.CleanupExpired(ctx, command(out.Receipt.Binding.UserID))
		if e != nil || got.Command.Outcome != identity.CommitOutcomeCommitted || got.Deleted != 0 {
			t.Fatal("alias disposition changed session-only deletion receipt", e)
		}
		var expiredPayloads, activePayloads, effects int
		if e := pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM session_store.bearer_alias_payloads WHERE command_id=$1),
(SELECT count(*) FROM session_store.bearer_alias_payloads WHERE command_id=$2),
(SELECT count(*) FROM session_store.bearer_aliases WHERE command_id=$1)`, mustCommandBytes(t, out.Receipt.Binding.CommandID), mustCommandBytes(t, active.Receipt.Binding.CommandID)).Scan(&expiredPayloads, &activePayloads, &effects); e != nil || expiredPayloads != 0 || activePayloads != 1 || effects != 1 {
			t.Fatal("expiry did not remove only expired own lookup payload and retain effect", expiredPayloads, activePayloads, effects, e)
		}
		p := &bearerIssuePhase{binding: out.Receipt.Binding}
		recovered, e := issuer.Recover(ctx, out.Recovery, p.caller())
		if e != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Binding != out.Receipt.Binding {
			t.Fatal("disposed alias lost credential-free same-command recovery", e)
		}
		current, e := ordinary.Get(ctx, sourceCookie)
		before, _, beforeErr := encodeRecord(originalSource)
		after, _, afterErr := encodeRecord(current.Session)
		if e != nil || !current.Authenticated || beforeErr != nil || afterErr != nil || string(before) != string(after) {
			t.Fatal("alias expiry fence mutated original native cookie record", e)
		}
		wire, e := out.Issuance.Bearer.Reveal()
		if e != nil {
			t.Fatal(e)
		}
		token, e := session.ParseToken(wire)
		if e != nil {
			t.Fatal(e)
		}
		credential, e := session.NewCredential(session.CredentialBearer, token)
		if e != nil {
			t.Fatal(e)
		}
		if got, e := reader.Get(ctx, session.GetRequest{TenantID: out.Receipt.Binding.TenantID, Credential: credential}); e != nil || got.Authenticated {
			t.Fatal("disposed original bearer was resurrected", e)
		}
		_, expired, _ := browser(t)
		spec, _ := expired.Session.Bindings()
		for _, stamp := range []*time.Time{&spec.IssuedAt, &spec.LastActivityAt, &spec.Authentication.Proof.IssuedAt, &spec.Authentication.Proof.ExpiresAt} {
			*stamp = stamp.Add(-2 * time.Hour)
		}
		aged, e := session.NewSessionWithCSRF(spec, expired.Session.CSRFState())
		if e != nil {
			t.Fatal(e)
		}
		payload, expiry, e := encodeRecord(aged)
		if e != nil {
			t.Fatal(e)
		}
		if _, e := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET record=$1::jsonb,expires_at=$2 WHERE tenant_id=$3 AND session_id=$4`, string(payload), expiry, string(spec.TenantID), spec.SessionID); e != nil {
			t.Fatal(e)
		}
		locked, e := pool.Raw().Begin(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer locked.Rollback(ctx)
		var held []byte
		if e := locked.QueryRow(ctx, `SELECT command_id FROM session_store.bearer_alias_payloads WHERE tenant_id=$1 AND command_id=$2 FOR UPDATE`, string(busy.Receipt.Binding.TenantID), mustCommandBytes(t, busy.Receipt.Binding.CommandID)).Scan(&held); e != nil {
			t.Fatal(e)
		}
		blocked, e := cleaner.CleanupExpired(ctx, command(out.Receipt.Binding.UserID))
		if e != nil || blocked.Deleted != 0 || blocked.RemainingLag <= 0 {
			t.Fatal("busy alias candidate did not consume shared work cap before source selection", blocked.Deleted, e)
		}
		var remainingSource int
		if e := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1 AND session_id=$2`, string(spec.TenantID), spec.SessionID).Scan(&remainingSource); e != nil || remainingSource != 1 {
			t.Fatal("busy alias permitted extra source candidate work", remainingSource, e)
		}
		if e := locked.Rollback(ctx); e != nil {
			t.Fatal(e)
		}
		if got, e := cleaner.CleanupExpired(ctx, command(out.Receipt.Binding.UserID)); e != nil || got.Deleted != 0 {
			t.Fatal("unlocked alias did not retain session-only count", e)
		}
		if got, e := cleaner.CleanupExpired(ctx, command(out.Receipt.Binding.UserID)); e != nil || got.Deleted != 1 {
			t.Fatal("following bounded command did not remove the expired source", e)
		}
	})
	t.Run("metadata recovery rejects a corrupted native effect commitment", func(t *testing.T) {
		req, _, _ := makeRequest(t, "m38-bearer-corrupt-effect")
		out, e := issuer.Issue(ctx, req)
		if e != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("genuine original issue", e)
		}
		if _, e := pool.Raw().Exec(ctx, `UPDATE session_store.bearer_aliases SET effect_digest=decode(repeat('07',32),'hex') WHERE tenant_id=$1 AND command_id=$2`, string(out.Receipt.Binding.TenantID), mustCommandBytes(t, out.Receipt.Binding.CommandID)); e != nil {
			t.Fatal(e)
		}
		p := &bearerIssuePhase{binding: out.Receipt.Binding}
		if got, e := issuer.Recover(ctx, out.Recovery, p.caller()); e == nil || got.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("recovery trusted present corrupted effect instead of authenticated original commitment", e)
		}
	})
	t.Run("preparation-only unknown and terminal noncommit recover without output", func(t *testing.T) {
		req, _, _ := makeRequest(t, "m38-bearer-missing-output")
		failedAuthorizer := *authorizer
		output, e := envelope.NewService(failedTransferOutput{owners.OutputOwner})
		if e != nil {
			t.Fatal(e)
		}
		failedAuthorizer.config.Envelopes = output
		failed, e := NewBearerIssuer(&failedAuthorizer)
		if e != nil {
			t.Fatal(e)
		}
		out, e := failed.Issue(ctx, req)
		var unknown identity.UnknownCommitError
		if !errors.As(e, &unknown) || out.Receipt.Outcome != identity.CommitOutcomeUnknown || out.Receipt.Binding.CommandID != unknown.CommandID || out.Issuance != (session.BearerIssueResult{}) {
			t.Fatal("generation failure did not retain original uncertain metadata", e)
		}
		p := &bearerIssuePhase{binding: out.Receipt.Binding}
		if got, e := issuer.Recover(ctx, out.Recovery, p.caller()); e != nil || got.Outcome != identity.CommitOutcomeInProgress || got.Binding != out.Receipt.Binding {
			t.Error("live preparation-only lease could not be observed without final output", got.Outcome, e)
		}
		if _, e := pool.Raw().Exec(ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1 AND tenant_id=$2 AND purpose='identity.session.bearer-issue'`, mustCommandBytes(t, unknown.CommandID), string(out.Receipt.Binding.TenantID)); e != nil {
			t.Fatal("advance only exact disposable abandoned issue lease", e)
		}
		for range 2 {
			got, e := issuer.Recover(ctx, out.Recovery, p.caller())
			if e == nil || got.Outcome != identity.CommitOutcomeNotCommitted || got.Binding != out.Receipt.Binding {
				t.Error("preparation-only absence did not preserve authoritative terminal noncommit", got.Outcome, e)
			}
		}
		assertEffects(t, out.Receipt.Binding.CommandID, 0)
	})
	t.Run("optional-less native cleanup preserves original receipt and replay", func(t *testing.T) {
		const schema = "bearer_optional_base"
		base := MigrationSource{Schema: schema, Version: 5000}
		for _, source := range []migrations.Source{base, RotationMigrationSource{Schema: schema, Version: 5001}, CleanupMigrationSource{Schema: schema, Version: 5002}} {
			history, e := source.Load(ctx)
			if e != nil {
				t.Fatal(e)
			}
			for _, step := range history {
				if _, e := pool.Raw().Exec(ctx, step.UpSQL()); e != nil {
					t.Fatal("install native base without optional aliases", e)
				}
			}
		}
		config := CleanupServiceConfig{Execution: execution, ActorID: "expiry-worker", MaximumBatch: 1}
		config.Execution.Repository.Schema = schema
		cleaner, e := NewCleanupService(pool, config)
		if e != nil {
			t.Fatal(e)
		}
		id, e := identity.NewCommandID()
		if e != nil {
			t.Fatal(e)
		}
		input := CleanupCommand{TenantID: "issue", UserID: "issue-user", CommandID: id, CorrelationID: "optional-less-cleanup", Limit: 1}
		first, e := cleaner.CleanupExpired(ctx, input)
		if e != nil || first.Command.Outcome != identity.CommitOutcomeCommitted || first.Deleted != 0 || first.RemainingLag != 0 {
			t.Fatal("optional-less cleanup changed original outcome", e)
		}
		second, e := cleaner.CleanupExpired(ctx, input)
		if e != nil || !reflect.DeepEqual(first, second) {
			t.Fatal("optional-less cleanup changed original replay receipt", e)
		}
	})
}
