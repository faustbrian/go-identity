//go:build integration

package passwordpostgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// compromiseMigrationBase is a one-step stand-in history below the kernel's
// credential-compromise step, so the test installs exactly that step's SQL on
// the established fixture.
type compromiseMigrationBase struct{}

func (compromiseMigrationBase) Load(context.Context) ([]migrations.Migration, error) {
	m, err := migrations.NewMigration(1, "fixture_base", migrations.TransactionModeDefault, `SELECT 1`, "")
	return []migrations.Migration{m}, err
}

func installCredentialCompromise(t *testing.T, f *nativeEmailOTPResetFixture) {
	t.Helper()
	installPasswordCompromiseStorage(t, f.ctx, f.pool)
}

// installPasswordCompromiseStorage installs the kernel's compromise evidence
// and the password compromise cascade scope over the fixture's status cascade
// storage, matching the scope arms the fixture already installed.
func installPasswordCompromiseStorage(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	var evidence bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity.credential_compromises') IS NOT NULL`).Scan(&evidence); err != nil {
		t.Fatal(err)
	}
	if !evidence {
		history, err := (kernel.CredentialCompromiseMigrationSource{Base: compromiseMigrationBase{}, Version: 2}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
			t.Fatal("install the credential-compromise evidence", err)
		}
	}
	var scope string
	if err := pool.Raw().QueryRow(ctx, `SELECT COALESCE((SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='identity_cascade_scope' AND conrelid='identity.status_cascades'::regclass),'')`).Scan(&scope); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(scope, "password_compromise") {
		return
	}
	var base migrations.Source = kernel.IdentifierRemovalCascadeMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}
	if strings.Contains(scope, "identity.phone.remove") {
		base = kernel.PhoneRemovalCascadeMigrationSource{Base: base, Version: 12}
	}
	if strings.Contains(scope, "identity.phone.update") {
		base = kernel.PhoneChangeCascadeMigrationSource{Base: base, Version: 13}
	}
	if strings.Contains(scope, "factor_reset") {
		base = kernel.FactorResetCascadeMigrationSource{Base: base, Version: 14, ValidationVersion: 15}
	}
	history, err := (kernel.PasswordCompromiseCascadeMigrationSource{Base: base, Version: 20, ValidationVersion: 21}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if step.Name() == "identity_identifier_removal_cascade" && scope != "" {
			continue
		}
		if step.Name() == "identity_identifier_removal_cascade" || step.Version() >= 20 {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install the password compromise cascade storage", step.Name(), err)
			}
		}
	}
	// The coordinator records each compromise consumer's acknowledgement in
	// the same commit, after the cascade storage.
	acknowledgements, err := (kernel.StatusConsumerAcknowledgementMigrationSource{Version: 22}).Load(ctx)
	if err != nil || len(acknowledgements) != 1 {
		t.Fatal("status consumer acknowledgement history", err)
	}
	if _, err := pool.Raw().Exec(ctx, acknowledgements[0].UpSQL()); err != nil {
		t.Fatal("install the status consumer acknowledgements", err)
	}
}

// testPasswordCompromiseCascade is the cascade policy the tests' compromise
// owners bind.
func testPasswordCompromiseCascade(t *testing.T) kernel.PasswordCompromiseCascadePolicy {
	t.Helper()
	contracts := map[string]kernel.StatusConsumerContract{}
	for i, id := range identity.PasswordCompromiseConsumers() {
		contracts[id] = kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{byte(i + 1)}}
	}
	policy, err := kernel.NewPasswordCompromiseCascadePolicy(kernel.PasswordCompromiseCascadeConfig{PolicyVersion: 71, MaximumDuration: time.Hour, ConsumerContracts: contracts})
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func compromiseCaller() authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: 3, CorrelationID: "incident-response", Request: authorization.Request{Tenant: signinTestTenant,
		Subject: authorization.Subject{ID: signinTestActor, Kind: authorization.SubjectServiceAccount}, Action: "identity.password.mark-compromised", Resource: authorization.Resource{Type: "identity.user"}}}
}

// An operator marks a user's password compromised: the password reference is
// disabled and versioned, the user's credential authority advances, the
// password.compromised.v1 event and the protected audit record commit with it,
// and password sign-in is refused. Stale versions, a repeated command and a
// second compromise are refused without effects.
func TestNativePasswordCompromiseJourney(t *testing.T) {
	withNativeEmailOTPReset(t, func(f *nativeEmailOTPResetFixture) {
		installCredentialCompromise(t, f)
		signedIn, err := resetTestSignin(t, f.ctx, f.pool, f.signin, f.signinConfig, f.canonical, []byte(" synthetic-password "))
		if err != nil || signedIn.State != auth.SignInStateAuthenticated {
			t.Fatal("genuine predecessor sign-in", err)
		}
		key := password.CredentialKey{TenantID: signinTestTenant, SubjectID: f.user}
		before, err := f.service.base.repository.ReadPasswordCredential(f.ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		a := before.Authority()
		service, err := NewPasswordCompromiseService(f.pool, PasswordCompromiseConfig{Repository: f.config.Repository, Coordinator: f.config.Coordinator, PolicyID: "incident-response", Cascade: testPasswordCompromiseCascade(t)})
		if err != nil {
			t.Fatal("compose the compromise owner", err)
		}
		request := func(t *testing.T) PasswordCompromiseRequest {
			t.Helper()
			command, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			return PasswordCompromiseRequest{TenantID: signinTestTenant, UserID: f.user, CommandID: command, ExpectedUserVersion: a.User.Version,
				ExpectedCredentialVersion: a.Credential.Version, ExpectedAuthorityVersion: a.AuthorityVersion, Reason: "credential found in a breach corpus", Caller: compromiseCaller()}
		}
		effects := func() (compromises, cascades, events, audits int) {
			t.Helper()
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.credential_compromises),
 (SELECT count(*) FROM identity.status_cascades s WHERE s.cascade_kind='lifecycle.cascade.password_compromise' AND (SELECT count(*) FROM identity.status_consumers c WHERE c.tenant_id=s.tenant_id AND c.cascade_id=s.cascade_id AND c.state='pending')=9),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='password.compromised.v1'),
 (SELECT count(*) FROM audit.records WHERE action='identity.password.mark_compromised')`).Scan(&compromises, &cascades, &events, &audits); err != nil {
				t.Fatal(err)
			}
			return
		}

		var forbidden identity.ForbiddenError
		stale := request(t)
		stale.ExpectedCredentialVersion++
		if _, err := service.MarkCompromised(f.ctx, stale); !errors.As(err, &forbidden) {
			t.Fatal("a stale credential version was not refused", err)
		}
		if c, k, e, au := effects(); c != 0 || k != 0 || e != 0 || au != 0 {
			t.Fatal("a refused compromise left effects", c, k, e, au)
		}

		absent := request(t)
		absent.UserID = "AAAAAAAAAAAAAAAAAAAAzz"
		if _, err := service.MarkCompromised(f.ctx, absent); !errors.As(err, &forbidden) {
			t.Fatal("a user without a password was not refused", err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='suspended' WHERE tenant_id=$1 AND user_id=$2`, signinTestTenant, f.user); err != nil {
			t.Fatal(err)
		}
		_, err = service.MarkCompromised(f.ctx, request(t))
		if _, e := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='active' WHERE tenant_id=$1 AND user_id=$2`, signinTestTenant, f.user); e != nil {
			t.Fatal(e)
		}
		if !errors.As(err, &forbidden) {
			t.Fatal("an inactive user's password was compromised", err)
		}
		denyPolicy := kernel.CommandQueryPolicy{Authorization: signinPublicDenyPolicy{}, Clock: f.config.Coordinator.AdmissionPolicy.Clock, PolicyVersion: f.config.Coordinator.AdmissionPolicy.PolicyVersion}
		denyCoordinator := f.config.Coordinator
		denyCoordinator.AdmissionPolicy = &denyPolicy
		denied, err := NewPasswordCompromiseService(f.pool, PasswordCompromiseConfig{Repository: f.config.Repository, Coordinator: denyCoordinator, PolicyID: "incident-response", Cascade: testPasswordCompromiseCascade(t)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := denied.MarkCompromised(f.ctx, request(t)); !errors.As(err, &forbidden) {
			t.Fatal("a denied operator compromised a password", err)
		}
		if c, k, e, au := effects(); c != 0 || k != 0 || e != 0 || au != 0 {
			t.Fatal("a refused compromise left effects", c, k, e, au)
		}

		r := request(t)
		result, err := service.MarkCompromised(f.ctx, r)
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.CommandID != r.CommandID ||
			result.CredentialVersion != a.Credential.Version+1 || result.AuthorityVersion != a.AuthorityVersion+1 || result.CascadeID == "" {
			t.Fatal("the compromise did not commit", result.Outcome, err)
		}
		after, err := f.service.base.repository.ReadPasswordCredential(f.ctx, key)
		if err != nil {
			t.Fatal("the compromised password material is unreadable", err)
		}
		b := after.Authority()
		if b.Enabled || b.Credential.Version != a.Credential.Version+1 || b.AuthorityVersion != a.AuthorityVersion+1 || b.User.Version != a.User.Version+1 {
			t.Fatal("the compromise did not disable and version the password and advance the user", b.Enabled, b.Credential.Version, b.AuthorityVersion)
		}
		if c, k, e, au := effects(); c != 1 || k != 1 || e != 1 || au != 1 {
			t.Fatal("the compromise did not commit one evidence row, cascade with nine pending consumers, event and audit record", c, k, e, au)
		}
		// The operator's reason is erasable free text: the digest-bound record
		// carries only the reference, and the text sits beside it for the user.
		var reference, text, subject string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT convert_from(r.canonical_record,'UTF8')::jsonb->'attributes'->>'admin.reason',t.free_text,t.subject_id
 FROM audit.records r JOIN audit.record_free_text t ON t.record_id=r.record_id AND t.attribute_key='admin.reason'
 WHERE r.tenant_id=$1 AND r.action='identity.password.mark_compromised'
 AND convert_from(r.canonical_record,'UTF8')::jsonb->'attributes'->>'command.id'=$2`, signinTestTenant, string(r.CommandID)).Scan(&reference, &text, &subject); err != nil ||
			reference != kernel.AuditFreeTextReference || text != r.Reason || subject != string(f.user) {
			t.Fatal("the compromise reason was not kept as erasable free text beside its record", reference, subject, err)
		}
		if denied, err := resetTestSignin(t, f.ctx, f.pool, f.signin, f.signinConfig, f.canonical, []byte(" synthetic-password ")); err == nil && denied.State == auth.SignInStateAuthenticated {
			t.Fatal("a compromised password still signed in")
		}

		// The command is explicit: resubmitting it conflicts, and Recover
		// reports the original outcome.
		var conflict identity.ConflictError
		if _, err := service.MarkCompromised(f.ctx, r); !errors.As(err, &conflict) {
			t.Fatal("a resubmitted compromise command did not conflict", err)
		}
		query := identity.RecoveryQuery{CommandID: r.CommandID, TenantID: signinTestTenant, UserID: f.user, ActorID: signinTestActor, ActorKind: authorization.SubjectServiceAccount,
			OperationID: PasswordCompromiseOperation().OperationID, RecordID: string(a.Credential.ID)}
		recovered, err := service.Recover(f.ctx, query, compromiseCaller())
		if err != nil || recovered != result {
			t.Fatal("the committed compromise was not recovered", recovered.Outcome, err)
		}
		if c, k, e, au := effects(); c != 1 || k != 1 || e != 1 || au != 1 {
			t.Fatal("a repeated compromise changed its effects", c, k, e, au)
		}
		again := request(t)
		again.ExpectedUserVersion, again.ExpectedCredentialVersion, again.ExpectedAuthorityVersion = b.User.Version, b.Credential.Version, b.AuthorityVersion
		if _, err := service.MarkCompromised(f.ctx, again); !errors.As(err, &forbidden) {
			t.Fatal("an already compromised password was compromised again", err)
		}

		// The link reset restoring a compromised password is proved with the
		// canonical reset completion in testPublicResetCompletion.
	})
}
