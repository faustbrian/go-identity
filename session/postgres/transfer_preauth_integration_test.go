//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

func testOwnedTransferPreAuthIssue(t *testing.T, ctx context.Context, pool *database.Pool, base IssueExecutorConfig) {
	t.Helper()
	base.Coordinator.FinalAuthentication = nil
	config := PreAuthIssueExecutorConfig{Repository: base.Repository, Coordinator: base.Coordinator, Authorization: base.Authorization, Clock: base.Clock, ActorID: "transfer-target-service", Action: session.SessionTransferConsumeAction, Origin: "https://transfer-target.test", PolicyID: "login", PolicyVersion: 1, AuditRetentionVersion: 1, Purpose: session.PreAuthSessionTransfer}
	key, err := session.NewDigestKey(23, bytes.Repeat([]byte{23}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	newIssuer := func(t *testing.T, c PreAuthIssueExecutorConfig) (*PreAuthIssueExecutor, *session.PreAuthIssuer) {
		t.Helper()
		executor, err := NewPreAuthIssueExecutor(pool, c)
		if err != nil {
			t.Fatal("select native transfer-target profile", err)
		}
		issuer, err := session.NewPreAuthIssuer(executor, session.PreAuthIssuerConfig{ActorID: c.ActorID, Action: c.Action, Origin: c.Origin, CallbackURL: c.CallbackURL, PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion, Purpose: c.Purpose, Clock: c.Clock, MaximumDuration: 2 * time.Second, FlowTTL: 5 * time.Minute, LookupKey: key, TokenSize: 32, Cookie: cookie})
		if err != nil {
			t.Fatal("compose native transfer-target issuer", err)
		}
		return executor, issuer
	}
	prepare := func(t *testing.T, issuer *session.PreAuthIssuer) session.PreparedPreAuthIssuance {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		prepared, err := issuer.Prepare(session.PreAuthPrepareInput{CommandID: id, TenantID: "issue", CorrelationID: "native-transfer-target"})
		if err != nil {
			t.Fatal("prepare target with no new Remember policy", err)
		}
		return prepared
	}
	noDelivery := func(t *testing.T, out session.PreAuthIssueResult) {
		t.Helper()
		if !reflect.DeepEqual(out.Cookie, http.Cookie{}) || out.Flow != (session.PreAuthTransaction{}) {
			t.Fatal("historical or denied target returned delivery metadata")
		}
		if _, err := out.Token.Reveal(); !errors.Is(err, session.ErrInvalidToken) {
			t.Fatal("historical or denied target returned a cookie credential")
		}
	}
	counts := func(t *testing.T, command PreAuthIssueCommand, want int) {
		t.Helper()
		spec, err := command.Record.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		var flows, evidence, audits, events, commands int
		err = pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2),(SELECT count(*) FROM session_store.preauth_issuances WHERE command_id=$3),(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$3),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$3),(SELECT count(*) FROM identity.commands WHERE command_id=$3)`, string(spec.Binding.Intent.TenantID), string(spec.Binding.ID), mustCommandBytes(t, command.CommandID)).Scan(&flows, &evidence, &audits, &events, &commands)
		if err != nil || flows != want || evidence != want || audits != want || events != want || commands != want {
			t.Fatal("target flow/original journal/audit/outbox conservation", flows, evidence, audits, events, commands, err)
		}
	}

	t.Run("fixed configuration selection", func(t *testing.T) {
		for name, alter := range map[string]func(*PreAuthIssueExecutorConfig){
			"missing purpose": func(c *PreAuthIssueExecutorConfig) { c.Purpose = session.PreAuthSessionIssuance },
			"unknown purpose": func(c *PreAuthIssueExecutorConfig) { c.Purpose = session.PreAuthPurpose(255) },
			"other action":    func(c *PreAuthIssueExecutorConfig) { c.Action = "identity.otp.signin" },
			"HTTP target":     func(c *PreAuthIssueExecutorConfig) { c.Origin = "http://127.0.0.1" },
			"redirect":        func(c *PreAuthIssueExecutorConfig) { c.CallbackURL = "https://transfer-target.test/return" },
		} {
			t.Run(name, func(t *testing.T) {
				changed := config
				alter(&changed)
				if _, err := NewPreAuthIssueExecutor(pool, changed); !errors.Is(err, session.ErrInvalidInput) {
					t.Fatal("malformed configured transfer target admitted", err)
				}
			})
		}
	})

	t.Run("new commit and historical recovery", func(t *testing.T) {
		var expectedFlow identity.PreAuthTransactionID
		observedCalls := 0
		authorized := config
		authorized.Authorization = issueDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
			observedCalls++
			if dc.Request.Tenant != "issue" || dc.Request.Subject.Kind != authorization.SubjectServiceAccount || dc.Request.Subject.ID != authorization.SubjectID(config.ActorID) || dc.Request.Action != authorization.Action(session.PreAuthIssueOperation().OperationID) || dc.Request.Resource.Type != "identity.anonymous-flow" || dc.Request.Resource.ID != authorization.ResourceID(expectedFlow) {
				t.Fatal("transfer target confused original flow and trusted actor")
			}
			return authorization.Decision{Outcome: authorization.Allow, Revision: 1}, nil
		})
		executor, issuer := newIssuer(t, authorized)
		prepared := prepare(t, issuer)
		command, _ := prepared.Command()
		original, err := command.Record.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		expectedFlow = original.Binding.ID
		intent := original.Binding.Intent
		if intent.Purpose != session.PreAuthSessionTransfer || intent.Action != config.Action || intent.Origin != config.Origin || intent.CallbackURL != "" || intent.Remember != (session.RememberPolicy{}) || intent.IdentifierBinding != ([32]byte{}) || intent.PolicyID != config.PolicyID || intent.PolicyVersion != config.PolicyVersion || intent.Nonce == ([32]byte{}) || original.Binding.ExpiresAt.Sub(original.Binding.IssuedAt) != 5*time.Minute {
			t.Fatal("prepared target lost exact original intent or timeline")
		}
		out, err := issuer.Issue(ctx, prepared)
		if err != nil || out.CommitOutcome != identity.CommitOutcomeCommitted || out.Replayed || out.CommandID != command.CommandID || out.Flow != command.Record || observedCalls == 0 {
			t.Fatal("new native commitment withheld target cookie", err)
		}
		if out.Cookie.Name != "__Host-identity_flow" || out.Cookie.Path != "/" || out.Cookie.Domain != "" || out.Cookie.Value != "" || !out.Cookie.Secure || !out.Cookie.HttpOnly || out.Cookie.SameSite != http.SameSiteLaxMode || out.Cookie.MaxAge < 1 || out.Cookie.MaxAge > 300 || out.Cookie.Expires.After(original.Binding.ExpiresAt) {
			t.Fatal("transfer target cookie weakened host scope or original expiry")
		}
		wire, err := out.Token.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		token, err := session.ParseToken(wire)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := token.PreAuthDigest(key, original.Binding)
		if err != nil || digest != original.Cookie {
			t.Fatal("new cookie lost original target commitment", err)
		}
		loaded, err := ReadPreAuth(ctx, pool.Raw(), config.Repository, "issue", expectedFlow)
		restored, bindingErr := loaded.Bindings()
		if err != nil || bindingErr != nil || restored != original || loaded.Check(config.Clock.Now(), original.Binding, digest) != nil {
			t.Fatal("native target read lost exact original purpose, target or possession", err, bindingErr)
		}
		for _, alter := range []func(*session.PreAuthBinding){
			func(b *session.PreAuthBinding) {
				other := prepare(t, issuer)
				otherCommand, _ := other.Command()
				otherSpec, _ := otherCommand.Record.Bindings()
				b.ID = otherSpec.Binding.ID
			},
			func(b *session.PreAuthBinding) { b.Intent.Origin = "https://another-target.test" },
		} {
			changed := original.Binding
			alter(&changed)
			otherDigest, err := token.PreAuthDigest(key, changed)
			if err != nil || otherDigest == digest {
				t.Fatal("flow or target substitution reused original cookie commitment", err)
			}
			if !errors.Is(loaded.Check(config.Clock.Now(), changed, otherDigest), session.ErrPreAuthDenied) || !errors.Is(loaded.Check(config.Clock.Now(), original.Binding, otherDigest), session.ErrPreAuthDenied) {
				t.Fatal("wrong flow or target digest admitted original transfer target")
			}
		}
		counts(t, command, 1)
		restarted, recoveryIssuer := newIssuer(t, authorized)
		recovered, err := recoveryIssuer.Recover(ctx, command)
		if err != nil || recovered.CommitOutcome != identity.CommitOutcomeCommitted || !recovered.Replayed || recovered.CommandID != command.CommandID {
			t.Fatal("restart lost original historical outcome", err)
		}
		noDelivery(t, recovered)
		replay, err := restarted.ExecutePreAuthIssuance(ctx, command)
		binding := replay.Receipt.Binding
		if err != nil || !replay.Replayed || replay.Receipt.Outcome != identity.CommitOutcomeCommitted || replay.Receipt.Validate() != nil || binding.CommandID != command.CommandID || binding.AnonymousFlowID != string(expectedFlow) || binding.RecordID != string(expectedFlow) || binding.TenantID != "issue" || binding.ActorID != config.ActorID || binding.ActorKind != authorization.SubjectServiceAccount || binding.PolicyID != config.PolicyID || binding.PolicyVersion != config.PolicyVersion || binding.UserID != "" {
			t.Fatal("original journal replay changed transfer target or actor", err)
		}
		if repeated, err := issuer.Issue(ctx, prepared); !errors.Is(err, session.ErrIssuanceAlreadyAttempted) {
			t.Fatal("same preparation redelivered transfer cookie", err)
		} else {
			noDelivery(t, repeated)
		}
		otherTarget := config
		otherTarget.Origin = "https://another-target.test"
		otherExecutor, _ := newIssuer(t, otherTarget)
		if got, err := otherExecutor.ExecutePreAuthIssuance(ctx, command); err == nil || got.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("different configured target borrowed original initiation", err)
		}
		changedSpec := original
		changedSpec.Binding.Intent.Nonce[0] ^= 1
		changed := command
		changed.Record, err = session.NewPreAuthTransaction(changedSpec)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := executor.ExecutePreAuthIssuance(ctx, changed); err == nil || !got.Replayed || got.Receipt.Outcome != identity.CommitOutcomeConflict {
			t.Fatal("same-command changed transfer intent did not conflict", err)
		}
		counts(t, command, 1)
		loaded, err = ReadPreAuth(ctx, pool.Raw(), config.Repository, "issue", expectedFlow)
		after, bindingErr := loaded.Bindings()
		if err != nil || bindingErr != nil || after != original {
			t.Fatal("historical recovery or denied substitution renewed original target", err, bindingErr)
		}
	})

	t.Run("current denial returns no cookie or native effects", func(t *testing.T) {
		denied := config
		denied.Authorization = issueDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
			return authorization.Decision{Outcome: authorization.Deny, Revision: 1}, nil
		})
		_, issuer := newIssuer(t, denied)
		prepared := prepare(t, issuer)
		command, _ := prepared.Command()
		out, err := issuer.Issue(ctx, prepared)
		if err == nil || out.CommitOutcome == identity.CommitOutcomeCommitted {
			t.Fatal("denied transfer target committed")
		}
		noDelivery(t, out)
		counts(t, command, 0)
	})
}
