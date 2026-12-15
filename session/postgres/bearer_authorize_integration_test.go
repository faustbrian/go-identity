//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// The parent fixture supplies a genuinely committed password browser, its
// original native synchronizer, and the complete installed owner history.
func testNativeBearerAuthorization(t *testing.T, ctx context.Context, pool *database.Pool, execution IssueExecutorConfig, service SessionServiceConfig, csrfKey session.CSRFKey, issue func(*testing.T) (session.GetRequest, session.GetResult, session.CSRFToken)) {
	t.Helper()
	owners := newM38TransferGenerationCustody(t, execution, service.Validation.Audience)
	target, err := session.NewBearerIssuanceTarget("https://identity.example.test", service.Validation.Audience, session.BearerTransportBody)
	if err != nil {
		t.Fatal(err)
	}
	var permissionCalls atomic.Uint32
	policy := execution.Authorization
	execution.Authorization = issueDecision(func(ctx context.Context, request authorization.DecisionContext) (authorization.Decision, error) {
		if request.Request.Action == "session:bearer-issue" {
			permissionCalls.Add(1)
			if request.Request.Resource.Type != "session" || request.Request.Resource.ID == "" {
				t.Error("bearer permission did not name the original source session")
				return authorization.Decision{Outcome: authorization.Deny, Revision: request.PolicyRevision}, nil
			}
		}
		return policy.Decide(ctx, request)
	})
	config := BearerAuthorizerConfig{Execution: execution, Source: service, SourceOrigin: target.Origin(), Target: target, SourceCSRF: csrfKey,
		RequestKeys: owners.RequestKeys, Counters: owners.Counters, Capabilities: owners.Issuer, Preparation: owners.Checkpoint,
		Envelopes: owners.Output, EnvelopeKey: owners.OutputKeyID, Deployment: "m38-test", Issuer: "https://identity.example.test"}
	authorizer, err := NewBearerAuthorizer(pool, config)
	if err != nil {
		t.Fatal("compose original password-cookie bearer authorizer", err)
	}
	request := func(t *testing.T, key string) (BearerAuthorizeRequest, session.Session) {
		t.Helper()
		input, admitted, csrf := issue(t)
		source, err := admitted.Session.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		retryKey, err := session.NewBearerAuthorizeKey([]byte(key))
		if err != nil {
			t.Fatal(err)
		}
		return BearerAuthorizeRequest{Source: input, CSRF: csrf, Origin: target.Origin(), Network: netip.MustParseAddr("192.0.2.38"),
			Intent: session.BearerAuthorizeRequest{SessionID: source.SessionID, SessionVersion: session.SessionVersion(source.Version), Audience: target.Audience(), Origin: target.Origin(),
				Lifetime: 5 * time.Minute, Transport: target.Transport(), IdempotencyKey: retryKey}}, admitted.Session
	}
	readCounts := func(t *testing.T, command identity.CommandID) (int, int, int) {
		t.Helper()
		var grants, audits, sessions int
		err := pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM public.capability_identity_one_use WHERE origin_command_id=$2 AND purpose='identity.session.bearer-issue'),
(SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$1 AND r.action='identity.session.authorize_bearer'),
(SELECT count(*) FROM session_store.session_issuances WHERE command_id=$1)`, mustCommandBytes(t, command), string(command)).Scan(&grants, &audits, &sessions)
		if err != nil {
			t.Fatal("observe original authorization effects", err)
		}
		return grants, audits, sessions
	}

	t.Run("committed authorization reveals only its exact continuation once", func(t *testing.T) {
		req, source := request(t, "m38-bearer-original-authorization")
		started := execution.Clock.Now()
		out, err := authorizer.Authorize(ctx, req)
		if err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted || out.Replayed || out.Authorization.Continuation == (session.BearerContinuation{}) ||
			!out.Authorization.ExpiresAt.After(started) || out.Authorization.ExpiresAt.After(started.Add(time.Minute)) {
			t.Fatal("known authorization commit did not reveal one bounded continuation", out.Receipt.Outcome, err)
		}
		wire, err := out.Authorization.Continuation.Reveal()
		if err != nil {
			t.Fatal("committed continuation lost its original reveal permission", err)
		}
		if _, err := out.Authorization.Continuation.Reveal(); err == nil {
			t.Fatal("continuation was revealed a second time")
		}
		proof, err := capability.ParseProof(wire, capability.DefaultLimits())
		if err != nil {
			t.Fatal("continuation is not the native signed capability", err)
		}
		grant, command, _, err := owners.Issuer.ReadIssuanceOrigin(ctx, pool, proof, session.BearerIssuanceCapabilityPurpose)
		spec, _ := source.Bindings()
		payload := grant.Payload()
		if err != nil || command != out.Receipt.Binding.CommandID || payload.Operation != session.BearerIssuanceCapabilityPurpose || payload.Resource != spec.SessionID ||
			payload.Subject != string(spec.UserID) || payload.Tenant != string(spec.TenantID) || payload.MaxUses != 1 || payload.Bearer || !payload.ExpiresAt.Equal(out.Authorization.ExpiresAt) {
			t.Fatal("signed continuation lost its original source, purpose or one-use binding", err)
		}
		if permissionCalls.Load() == 0 {
			t.Fatal("authorization skipped session:bearer-issue permission")
		}
		assertBearerAuthorizationCapsule(t, ctx, authorizer, out.Receipt.Binding, source, req.Intent, payload)
		grants, audits, sessions := readCounts(t, command)
		if grants != 1 || audits != 1 || sessions != 0 {
			t.Fatal("authorization effects are not exactly one proof and protected audit without a bearer", grants, audits, sessions)
		}
		restarted, err := NewBearerAuthorizer(pool, config)
		if err != nil {
			t.Fatal(err)
		}
		replayed, err := restarted.Authorize(ctx, req)
		if err != nil || !replayed.Replayed || replayed.Receipt.Binding != out.Receipt.Binding || replayed.Receipt.Outcome != identity.CommitOutcomeCommitted || replayed.Authorization != (session.BearerAuthorizeResult{}) {
			t.Fatal("same-key restart reauthorized or redelivered a continuation", err)
		}
		changed := req
		changed.Intent.Lifetime += time.Second
		var conflict identity.ConflictError
		if got, err := restarted.Authorize(ctx, changed); !errors.As(err, &conflict) || got.Authorization != (session.BearerAuthorizeResult{}) {
			t.Fatal("same retry key accepted changed bearer intent", err)
		}
		grants, audits, sessions = readCounts(t, command)
		if grants != 1 || audits != 1 || sessions != 0 {
			t.Fatal("retry changed original authorization effects", grants, audits, sessions)
		}
	})

	t.Run("cookie and synchronizer remain original proof requirements", func(t *testing.T) {
		for _, kind := range []string{"csrf", "bearer", "origin", "target", "version", "duration"} {
			t.Run(kind, func(t *testing.T) {
				req, _ := request(t, "m38-bearer-denied-"+kind)
				switch kind {
				case "csrf":
					req.CSRF = session.CSRFToken{}
				case "bearer":
					token, err := session.NewToken(32)
					if err != nil {
						t.Fatal(err)
					}
					req.Source.Credential, err = session.NewCredential(session.CredentialBearer, token)
					if err != nil {
						t.Fatal(err)
					}
				case "origin":
					req.Origin = "https://other.example.test"
				case "target":
					req.Intent.Transport = session.BearerTransportResponseHeader
				case "version":
					req.Intent.SessionVersion++
				case "duration":
					req.Intent.Lifetime += time.Nanosecond
				}
				if got, err := authorizer.Authorize(ctx, req); err == nil || got.Authorization != (session.BearerAuthorizeResult{}) || got.Receipt.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("unapproved browser proof or target disclosed a continuation", err)
				}
			})
		}
	})

	t.Run("session possession does not replace bearer permission", func(t *testing.T) {
		req, _ := request(t, "m38-bearer-permission-denied")
		deniedConfig := config
		deniedConfig.Execution.Authorization = issueDecision(func(ctx context.Context, request authorization.DecisionContext) (authorization.Decision, error) {
			if request.Request.Action == "session:bearer-issue" {
				return authorization.Decision{Outcome: authorization.Deny, Revision: request.PolicyRevision}, nil
			}
			return policy.Decide(ctx, request)
		})
		denied, err := NewBearerAuthorizer(pool, deniedConfig)
		if err != nil {
			t.Fatal(err)
		}
		if out, err := denied.Authorize(ctx, req); err == nil || out.Authorization != (session.BearerAuthorizeResult{}) || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("original browser possession bypassed session:bearer-issue denial", err)
		}
	})

	t.Run("withdrawn source after generation rolls back authorization", func(t *testing.T) {
		req, source := request(t, "m38-bearer-source-withdrawn")
		barrier := &transferOutputBarrier{KeyProvider: owners.OutputOwner, entered: make(chan struct{}), resume: make(chan struct{})}
		var release sync.Once
		defer release.Do(func() { close(barrier.resume) })
		output, err := envelope.NewService(barrier)
		if err != nil {
			t.Fatal(err)
		}
		blockedConfig := config
		blockedConfig.Envelopes = output
		blocked, err := NewBearerAuthorizer(pool, blockedConfig)
		if err != nil {
			t.Fatal(err)
		}
		type attempt struct {
			out BearerAuthorizeResult
			err error
		}
		finished := make(chan attempt, 1)
		go func() { out, err := blocked.Authorize(ctx, req); finished <- attempt{out, err} }()
		select {
		case <-barrier.entered:
		case early := <-finished:
			t.Fatal("authorization did not reach acknowledged generation", early.out.Receipt.Outcome, early.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		spec, _ := source.Bindings()
		if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`, string(spec.TenantID), spec.SessionID); err != nil {
			t.Fatal(err)
		}
		release.Do(func() { close(barrier.resume) })
		result := <-finished
		if result.err == nil || result.out.Authorization != (session.BearerAuthorizeResult{}) || result.out.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("source withdrawal did not stop the original authorization", result.err)
		}
		var grants int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.capability_identity_one_use WHERE origin_command_id=$1`, string(result.out.Receipt.Binding.CommandID)).Scan(&grants); err != nil || grants != 0 {
			t.Fatal("withdrawn source retained a committed issuance grant", grants, err)
		}
	})

	t.Run("lost commit acknowledgement reveals no continuation", func(t *testing.T) {
		req, _ := request(t, "m38-bearer-lost-acknowledgement")
		faultPool, fault := newSessionMutationAckFaultPool(t, ctx, pool, `INSERT INTO public.capability_identity_one_use(`)
		uncertain, err := NewBearerAuthorizer(faultPool, config)
		if err != nil {
			t.Fatal(err)
		}
		out, err := uncertain.Authorize(ctx, req)
		var unknown identity.UnknownCommitError
		if !fault.hit.Load() || !errors.As(err, &unknown) || out.Receipt.Outcome != identity.CommitOutcomeUnknown || out.Receipt.Binding.CommandID != unknown.CommandID || out.Authorization != (session.BearerAuthorizeResult{}) {
			t.Fatal("lost acknowledgement disclosed a continuation or fabricated rollback", out.Receipt.Outcome, err)
		}
		grants, audits, sessions := readCounts(t, unknown.CommandID)
		if grants != 1 || audits != 1 || sessions != 0 {
			t.Fatal("lost acknowledgement did not follow one exact authorization commit", grants, audits, sessions)
		}
		replayed, err := authorizer.Authorize(ctx, req)
		if err != nil || replayed.Receipt.Outcome != identity.CommitOutcomeCommitted || replayed.Receipt.Binding != out.Receipt.Binding || !replayed.Replayed || replayed.Authorization != (session.BearerAuthorizeResult{}) {
			t.Fatal("unknown-outcome recovery signed or redelivered a continuation", err)
		}
	})
}

func assertBearerAuthorizationCapsule(t *testing.T, ctx context.Context, authorizer *BearerAuthorizer, binding identity.CommandBinding, source session.Session, intent session.BearerAuthorizeRequest, payload capability.Payload) {
	t.Helper()
	phase := &bearerAuthorizePhase{owner: authorizer, binding: binding}
	coordinator, _, err := authorizer.coordinator(phase)
	if err != nil {
		t.Fatal(err)
	}
	wire, generation, err := coordinator.QueryFeaturePreparation(ctx, phase.query(), phase.caller(), kernel.SessionBearerAuthorizeRegistration(), phase)
	if err != nil {
		t.Fatal("read original retained native capsule", err)
	}
	defer clear(wire)
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		t.Fatal(err)
	}
	aad, err := phase.outputContext(generation)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := authorizer.config.Envelopes.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	var output bearerAuthorizeOutput
	defer func() { clear(output.Checkpoint) }()
	if err := json.Unmarshal(plain, &output); err != nil {
		t.Fatal(err)
	}
	capsule := output.Capsule
	nativeSource, _, err := encodeRecord(source)
	if err != nil || capsule.Binding != binding || capsule.Source != string(nativeSource) || capsule.SourceOrigin != authorizer.config.SourceOrigin ||
		capsule.Audience != intent.Audience || capsule.Origin != intent.Origin || capsule.Transport != intent.Transport || capsule.LifetimeMicroseconds != int64(intent.Lifetime/time.Microsecond) ||
		capsule.Decision == "" || !capsule.ExpiresAt.Equal(payload.ExpiresAt) || !capsule.IssuedAt.Equal(payload.IssuedAt) || !capsule.BearerExpiresAt.After(capsule.ExpiresAt) {
		t.Fatal("retained authorization changed original source, decision, target or lifetime", err)
	}
	expected, err := capsule.payload(authorizer.config.Issuer)
	if err != nil || len(payload.Caveats) != 1 || payload.Caveats[bearerAuthorizeScopeCaveat] != expected.Caveats[bearerAuthorizeScopeCaveat] {
		t.Fatal("signed continuation did not authenticate the complete retained typed capsule", err)
	}
}
