//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
)

// Fault only the final protected transaction: request issuance, retained hash
// preparation and reservation still use the real unmodified PostgreSQL owners.
func testResetCompletionDisconnect(t *testing.T, ctx context.Context, service *ResetService, keys *keyring.Provider, mail resetRequestDeliveryPreparation, mailCrypto *envelope.Service, request password.ResetRequestRequest, signin *SigninService, signinConfig SigninConfig) {
	// before-retention loses the preparation output's retention write after
	// the start marker committed, so no output or plan is ever attached.
	// The commit rows run first, without the counter preparation column, as a
	// plain reset composition does; only before-retention installs it.
	// after-retention loses only the retention write's acknowledgement: a
	// retry with the same command ID resumes from the retained output.
	// A committed row replaces the password; later rows sign in with it.
	current := "synthetic-full-public-reset"
	for _, name := range []string{"before-commit", "after-commit", "after-retention", "before-retention"} {
		before, retention, retained := name != "after-commit" && name != "after-retention", name == "before-retention", name == "after-retention"
		t.Run(name, func(t *testing.T) {
			issued := request
			issued.CommandID, _ = identity.NewCommandID()
			issued.Caller = request.Caller.Clone()
			issued.Caller.CorrelationID = string(issued.CommandID)
			issued.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("synthetic-reset-completion-" + name))
			ack, err := service.ResetRequest(ctx, issued)
			if err != nil || !ack.Accepted {
				t.Fatal("completion disconnect original issuance", err)
			}
			proof := captureResetDelivery(t, ctx, service.pool, mail, service.config().Coordinator, string(request.Identifier), mailCrypto)
			defer proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
			id, _ := identity.NewCommandID()
			caller := request.Caller.Clone()
			caller.CorrelationID = string(id)
			caller.Request.Action = authorization.Action(resetOperation().OperationID)
			caller.Request.Resource = authorization.Resource{Type: "identity.user"}
			user, credential, grant, _, err := service.ResetCompletionRateSource(ctx, proof, caller)
			if err != nil {
				t.Fatal("completion disconnect original scope", err)
			}
			caller.Request.Resource.ID = authorization.ResourceID(user)
			config := service.config()
			config.Coordinator.LeaseDuration = 500 * time.Millisecond
			// Only a completion that retained its declaration can be rolled
			// back once lost before its final plan attached.
			config.Coordinator.RetainResetCompletionDeclarations = retention
			var declared bool
			if err := service.pool.Raw().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid='identity.commands'::pg_catalog.regclass AND attname='preparation_declaration' AND NOT attisdropped)`).Scan(&declared); err != nil || declared {
				t.Fatal("the commit rows must run without the declaration column", declared, err)
			}
			if retention {
				counter, err := (kernel.CounterPreparationMigrationSource{Base: kernel.MigrationSource{}, Version: 20}).Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := service.pool.Raw().Exec(ctx, counter[len(counter)-1].UpSQL()); err != nil {
					t.Fatal("install the retained declaration column", err)
				}
			}
			collected := 0
			if config.CollectReset != nil {
				collect := config.CollectReset
				config.CollectReset = func(ctx context.Context, binding identity.CommandBinding, challenge string, c risk.Context, secret primitive.Secret) ([]risk.Signal, error) {
					collected++
					return collect(ctx, binding, challenge, c, secret)
				}
			} else {
				collect := config.Screening.Collect
				config.Screening.Collect = func(ctx context.Context, c risk.Context, secret primitive.Secret) ([]risk.Signal, error) {
					collected++
					return collect(ctx, c, secret)
				}
			}
			fault := &signinCommitFault{before: before, marker: "INSERT INTO identity_password.replacements"}
			if retention || retained {
				fault.marker = "SET preparation_ciphertext=$4"
			}
			pool, err := database.Connect(ctx, database.Config{DSN: service.pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 3, Configure: func(c *database.PoolConfig) error { c.ConnConfig.DialFunc = fault.dial; return nil }})
			if err != nil {
				t.Fatal("completion disconnect pool unavailable")
			}
			if err := kernel.ResolveIssuancePrivacy(ctx, pool); err != nil {
				t.Fatal("resolve issuance privacy", err)
			}
			defer func() {
				cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
				defer stop()
				if pool.Close(cleanup) != nil {
					t.Error("completion disconnect pool cleanup")
				}
			}()
			interrupted, err := NewResetService(pool, config, keys)
			if err != nil {
				t.Fatal("completion disconnect service", err)
			}
			restartedConfig := config
			if before {
				// The worker coordinator ends the abandoned preparation in the
				// same aborted write.
				history, err := (kernel.UserAnonymizeAbortedPasswordPreparationMigrationSource{Version: 9000, ExemptionVersion: 9001}).Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, step := range history {
					if kernel.RequireAbortedPasswordPreparationErasure(ctx, service.pool) == nil {
						break
					}
					if _, err := service.pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
						t.Fatal("install the aborted preparation exemption", step.Name(), err)
					}
				}
				if err := kernel.RequireAbortedPasswordPreparationErasure(ctx, service.pool); err != nil {
					t.Fatal(err)
				}
				restartedConfig.Coordinator.EraseAbortedPasswordPreparations = true
			}
			restarted, err := NewResetService(service.pool, restartedConfig, keys)
			if err != nil {
				t.Fatal("completion restarted service", err)
			}
			repository, err := NewRepository(service.pool, config.Repository)
			if err != nil {
				t.Fatal(err)
			}
			key := password.CredentialKey{TenantID: request.TenantID, SubjectID: identity.UserID(user)}
			predecessor, err := repository.ReadPasswordCredential(ctx, key)
			if err != nil {
				t.Fatal(err)
			}
			replacement := "synthetic-disconnected-reset-" + name
			if login, err := resetTestSignin(t, ctx, service.pool, signin, signinConfig, string(request.Identifier), []byte(current)); err != nil || login.State != auth.SignInStateAuthenticated {
				t.Fatal("completion disconnect predecessor signin", err)
			}
			sessions := pgx.Identifier{config.Session.Schema, "sessions"}.Sanitize()
			resetEffects := pgx.Identifier{config.Session.Schema, "password_resets"}.Sanitize()
			var activeBefore int
			if err := service.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM `+sessions+` WHERE tenant_id=$1 AND user_id=$2 AND state='active'`, request.TenantID, user).Scan(&activeBefore); err != nil || activeBefore == 0 {
				t.Fatal("completion disconnect lacks active predecessor sessions", err)
			}
			secret, _ := primitive.NewSecret([]byte(replacement))
			defer secret.Destroy()
			original, err := interrupted.ResetComplete(ctx, password.ResetCompleteRequest{TenantID: request.TenantID, CommandID: id, Token: proof, NewPassword: secret, Caller: caller, Origin: request.Origin, Network: request.Network, Device: request.Device})
			if err == nil {
				t.Fatal("completion disconnect reported no error")
			}
			if !fault.hit.Load() {
				t.Fatal("completion disconnect never reached its fault marker", err)
			}
			if original.CommandID != id {
				t.Fatal("completion disconnect lost the original command", err)
			}
			if original.Outcome != identity.CommitOutcomeUnknown {
				t.Fatal("completion disconnect fabricated an outcome", original.Outcome, err)
			}
			if original.Validate() != nil {
				t.Fatal("completion disconnect returned an invalid result", err)
			}
			if collected != 1 {
				t.Fatal("completion disconnect collected other than once", collected, err)
			}
			command, _ := base64.RawURLEncoding.DecodeString(string(id))
			if retained {
				// The original's lease answers InProgress until it lapses; the
				// retry then resumes from the retained output and completes.
				retryBound, stopRetry := context.WithTimeout(ctx, 5*time.Second)
				defer stopRetry()
				for {
					retrySecret, _ := primitive.NewSecret([]byte(replacement))
					retry, err := restarted.ResetComplete(retryBound, password.ResetCompleteRequest{TenantID: request.TenantID, CommandID: id, Token: proof, NewPassword: retrySecret, Caller: caller, Origin: request.Origin, Network: request.Network, Device: request.Device})
					retrySecret.Destroy()
					if err == nil && retry.CommandID == id && retry.Outcome == identity.CommitOutcomeCommitted {
						break
					}
					if retry.Outcome != identity.CommitOutcomeInProgress {
						t.Fatal("a completion retried after its retained output did not complete", retry.Outcome, err)
					}
					select {
					case <-retryBound.Done():
						t.Fatal("the retried completion stayed in progress")
					case <-time.After(25 * time.Millisecond):
					}
				}
			}
			want, outcome := 1, identity.CommitOutcomeCommitted
			if before {
				want, outcome = 0, identity.CommitOutcomeNotCommitted
			}
			assertEffects := func(wantAudit, wantAuditOutcome int) {
				t.Helper()
				var replacements, resets, uses, active, audits, auditOutcome, events, revoked int
				err := service.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_password.replacements WHERE command_id=$1),(SELECT count(*) FROM `+resetEffects+` WHERE command_id=$1),(SELECT uses FROM capability_identity_one_use WHERE capability_id=$2),(SELECT count(*) FROM `+sessions+` WHERE tenant_id=$3 AND user_id=$4 AND state='active'),(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),(SELECT COALESCE(max(r.outcome),0) FROM audit.records r JOIN audit.identity_command_bindings b ON b.event_id=r.record_id WHERE b.command_id=$1),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1),(SELECT COALESCE(sum(revoked_count),0) FROM `+resetEffects+` WHERE command_id=$1)`, command, grant, request.TenantID, user).Scan(&replacements, &resets, &uses, &active, &audits, &auditOutcome, &events, &revoked)
				wantActive, wantRevoked := activeBefore, 0
				if !before {
					wantActive, wantRevoked = 0, activeBefore
				}
				if err != nil || replacements != want || resets != want || uses != want || active != wantActive || revoked != wantRevoked || audits != wantAudit || auditOutcome != wantAuditOutcome || events != want {
					t.Fatal("completion disconnect split credential/proof/session/audit/lifecycle effects", err)
				}
				material, err := repository.ReadPasswordCredential(ctx, key)
				if err != nil || material.Authority().Credential.Version != predecessor.Authority().Credential.Version+uint64(want) || material.Authority().AuthorityVersion != predecessor.Authority().AuthorityVersion+uint64(want) {
					t.Fatal("completion disconnect changed credential successors", err)
				}
				if before && material.EncodedHash().String() != predecessor.EncodedHash().String() {
					t.Fatal("completion rollback replaced verifier")
				}
			}
			assertEffects(want, want)
			if retention {
				// Only the start marker committed: the allowlisted reset
				// declaration lets the worker abort it with no effect.
				var started, held, planned bool
				if err := service.pool.Raw().QueryRow(ctx, `SELECT preparation_started_generation IS NOT NULL,preparation_ciphertext IS NOT NULL,command_plan IS NOT NULL FROM identity.commands WHERE command_id=$1 AND state='pending'`, command).Scan(&started, &held, &planned); err != nil || !started || held || planned {
					t.Fatal("the lost retention did not leave a started, unattached preparation", started, held, planned, err)
				}
				bounded, stop := context.WithTimeout(ctx, 5*time.Second)
				defer stop()
				for {
					reconciled, _, err := restarted.ReconcileAbandonedResetCompletions(bounded, kernel.AbandonedFeatureCursor{}, 64)
					if err == nil && reconciled.Settled == 1 {
						break
					}
					if err != nil || reconciled.Unsettleable != 0 || reconciled.Contended != 0 {
						t.Fatal("the unattached reset preparation was refused", reconciled, err)
					}
					select {
					case <-bounded.Done():
						t.Fatal("the unattached reset preparation was not reconciled")
					case <-time.After(10 * time.Millisecond):
					}
				}
				var state string
				if err := service.pool.Raw().QueryRow(ctx, `SELECT state FROM identity.commands WHERE command_id=$1`, command).Scan(&state); err != nil || state != "aborted" {
					t.Fatal("the unattached reset preparation did not end aborted", state, err)
				}
				assertEffects(1, 2)
				return
			}
			query := identity.RecoveryQuery{CommandID: id, TenantID: request.TenantID, UserID: identity.UserID(user), ActorID: identity.ActorID(signinTestActor), ActorKind: authorization.SubjectServiceAccount, OperationID: resetOperation().OperationID, RecordID: string(credential)}
			bounded, stop := context.WithTimeout(ctx, 3*time.Second)
			defer stop()
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			if before {
				var held bool
				if err := service.pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1`, command).Scan(&held); err != nil || !held {
					t.Fatal("the abandoned completion held no preparation to erase", held, err)
				}
				// Each original is resolved and recovered in its own savepoint:
				// a failing resolver read leaves the page committable, and every
				// resolver outcome lands in its own counter with the command
				// unchanged.
				phase := &resetCompletionPhase{}
				shared, _, err := restarted.completionCoordinator(phase)
				if err != nil {
					t.Fatal(err)
				}
				feature := kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: resetOperation()}
				// Wait until the original's lease has lapsed and the page holds it.
				for {
					got, _, err := reconcileAbandonedCompletions(bounded, service.pool, 3*time.Second, func(context.Context, pgx.Tx, identity.CommandID) (*kernel.Coordinator, error) {
						return nil, errors.New("resolver unavailable")
					}, feature, kernel.AbandonedFeatureCursor{}, 64)
					if err == nil && got.Contended == 1 {
						break
					}
					select {
					case <-bounded.Done():
						t.Fatal("the abandoned completion never reached a reconcile page", err)
					case <-ticker.C:
					}
				}
				for name, row := range map[string]struct {
					resolve abandonedCoordinatorFor
					want    AbandonedCompletionReconcileResult
				}{
					"failed read": {func(ctx context.Context, tx pgx.Tx, _ identity.CommandID) (*kernel.Coordinator, error) {
						var zero int
						return nil, tx.QueryRow(ctx, `SELECT 1/0`).Scan(&zero)
					}, AbandonedCompletionReconcileResult{Contended: 1}},
					"forbidden": {func(context.Context, pgx.Tx, identity.CommandID) (*kernel.Coordinator, error) {
						return nil, identity.ForbiddenError{}
					}, AbandonedCompletionReconcileResult{Unsettleable: 1}},
					"in progress": {func(_ context.Context, _ pgx.Tx, original identity.CommandID) (*kernel.Coordinator, error) {
						return nil, identity.InProgressError{CommandID: original, RetryAfter: time.Second}
					}, AbandonedCompletionReconcileResult{InProgress: 1}},
					"plain error": {func(context.Context, pgx.Tx, identity.CommandID) (*kernel.Coordinator, error) {
						return nil, errors.New("resolver unavailable")
					}, AbandonedCompletionReconcileResult{Contended: 1}},
					"no coordinator": {func(context.Context, pgx.Tx, identity.CommandID) (*kernel.Coordinator, error) {
						return nil, nil
					}, AbandonedCompletionReconcileResult{Contended: 1}},
				} {
					got, page, err := reconcileAbandonedCompletions(bounded, service.pool, 3*time.Second, row.resolve, feature, kernel.AbandonedFeatureCursor{}, 64)
					var still string
					if stateErr := service.pool.Raw().QueryRow(ctx, `SELECT state FROM identity.commands WHERE command_id=$1`, command).Scan(&still); stateErr != nil {
						t.Fatal(stateErr)
					}
					if err != nil || got != row.want || len(page.Originals) != 1 || still != "pending" {
						t.Fatal("a resolver outcome escaped its savepoint or counter", name, got, err, still)
					}
				}
				// On one page transaction, a resolver whose read fails rolls back
				// only its own savepoint, and the next original still settles.
				page, err := service.pool.Raw().Begin(bounded)
				if err != nil {
					t.Fatal(err)
				}
				failing := func(ctx context.Context, tx pgx.Tx, _ identity.CommandID) (*kernel.Coordinator, error) {
					var zero int
					return nil, tx.QueryRow(ctx, `SELECT 1/0`).Scan(&zero)
				}
				if _, err := reconcileAbandonedCompletion(bounded, bounded, page, id, failing, feature); err == nil {
					t.Fatal("a failing resolver read was not reported")
				}
				settled, err := reconcileAbandonedCompletion(bounded, bounded, page, id, sharedAbandonedCoordinator(shared), feature)
				_ = page.Rollback(ctx)
				if err != nil || !settled.Settled {
					t.Fatal("a failed resolver poisoned the page for the next original", settled, err)
				}
				// The abandoned original (no retry) is settled by the worker
				// reconciler, not by a caller's recovery.
				for {
					reconciled, _, err := restarted.ReconcileAbandonedResetCompletions(bounded, kernel.AbandonedFeatureCursor{}, 64)
					if err == nil && reconciled.Settled > 0 {
						break
					}
					select {
					case <-bounded.Done():
						t.Fatal("the abandoned completion was not reconciled", err)
					case <-ticker.C:
					}
				}
				var state string
				var retained bool
				if err := service.pool.Raw().QueryRow(ctx, `SELECT state,preparation_ciphertext IS NOT NULL FROM identity.commands WHERE command_id=$1`, command).Scan(&state, &retained); err != nil || state != "aborted" || retained {
					t.Fatal("the reconciled completion did not end aborted with its preparation erased", state, retained, err)
				}
			}
			var terminal password.ResetCompleteResult
			for {
				result, err := restarted.RecoverResetComplete(bounded, query, caller)
				if result.Outcome == outcome {
					if result.CommandID != id || result.Validate() != nil || (!before && err != nil) || collected != 1 {
						t.Fatal("completion recovery changed original result or regenerated", err)
					}
					terminal = result
					break
				}
				select {
				case <-bounded.Done():
					t.Fatal("completion disconnect outcome unresolved", err)
				case <-ticker.C:
				}
			}
			for i := 0; i < 2; i++ {
				result, err := restarted.RecoverResetComplete(ctx, query, caller)
				if result != terminal || (!before && err != nil) || collected != 1 {
					t.Fatal("repeated completion recovery changed original effects", err)
				}
				auditOutcome := 1
				if before {
					auditOutcome = 2
				}
				assertEffects(1, auditOutcome)
			}
			if !before {
				if terminal.CredentialVersion != predecessor.Authority().Credential.Version+1 || !terminal.SessionsRevoked {
					t.Fatal("recovered completion lost successors")
				}
				if login, err := resetTestSignin(t, ctx, service.pool, signin, signinConfig, string(request.Identifier), []byte(current)); err != nil || login.State != auth.SignInStateRejected {
					t.Fatal("recovered completion retained old-password signin", err)
				}
				if login, err := resetTestSignin(t, ctx, service.pool, signin, signinConfig, string(request.Identifier), []byte(replacement)); err != nil || login.State != auth.SignInStateAuthenticated {
					t.Fatal("recovered completion cannot use replacement password", err)
				}
				current = replacement
			}
		})
	}
}
