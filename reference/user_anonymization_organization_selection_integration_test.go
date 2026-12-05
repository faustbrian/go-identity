//go:build integration

package reference_test

import (
	"context"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationOrganizationSelection(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeOrganizationSelectionSnapshots: true,
	}, true)
}

func referenceOrganizationSelectionBearerConfiguration(t *testing.T, c reference.StoreConfiguration) reference.StoreConfiguration {
	t.Helper()
	// This separate graph issues an exact bearer before the cookie-only graph
	// enrolls its first factor. The original cookie and CSRF policy never change.
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	nativeSessions, httpSessions := *c.Session, *c.HTTPSession
	httpSessions.Transport, httpSessions.TrustedOrigins = session.CredentialBearer, nil
	c.PasswordSignin, c.Session, c.HTTPSession, c.HTTPPasswordSignin = &signin, &nativeSessions, &httpSessions, nil
	c.Organization = referenceOrganizationCore(t, c)
	c.Organization.ActiveSelection = true
	selectDurableReferenceAdmission(&c)
	return c
}

type referenceAnonymizationOrganizationSelections struct {
	config                       reference.StoreConfiguration
	features                     reference.FeatureSet
	owner                        *reference.OrganizationService
	schema                       string
	actors                       map[identity.UserID]organization.ActiveOrganizationReadRequest
	requests                     map[identity.UserID][]organization.ActiveOrganizationOperationRequest
	receipts                     map[identity.UserID][]identity.CommandResult
	target, survivor             identity.UserID
	targetBefore, survivorBefore string
}

func prepareReferenceAnonymizationOrganizationSelections(t *testing.T, ctx context.Context, bearer reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig) *referenceAnonymizationOrganizationSelections {
	t.Helper()
	stores, features := composeReferenceAPIKeyGraph(t, bearer, deps, workers)
	// Start the bearer graph on its own supported shared baseline, before the
	// cookie graph appends account-anonymization and factor migration suffixes.
	apply := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres", "identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity", "organization/postgres"})
	apply.CommandID = "migration_org_anonymize_selection_01"
	apply.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("apply-org-anonymize-selection-history"))
	out, err := stores.ReferenceMigrationApply(ctx, apply)
	for i := 0; i < 10 && err != nil && out.Result.State() == reference.MigrationApplyUnknown && ctx.Err() == nil; i++ {
		out, err = stores.ReferenceMigrationApply(ctx, apply)
	}
	if err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("install the original organization and session selection history", err, out.Result.State(), len(out.Result.Receipts()))
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize the separate genuine bearer graph against the same primary", err)
	}
	owner, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	return &referenceAnonymizationOrganizationSelections{config: bearer, features: features, owner: owner,
		schema: pgx.Identifier{bearer.Session.Native.Execution.Repository.Schema}.Sanitize(), actors: make(map[identity.UserID]organization.ActiveOrganizationReadRequest),
		requests: make(map[identity.UserID][]organization.ActiveOrganizationOperationRequest), receipts: make(map[identity.UserID][]identity.CommandResult)}
}

func installReferenceOrganizationSelectionSnapshotIndex(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet, schema string) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("worker initialized ahead of its concurrent index")
	}
	source, err := stores.UserAnonymizationOrganizationSelectionMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.UserAnonymizationOrganizationSelectionMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install the concurrent selection subject index", err)
	}
	qualified := pgx.Identifier{schema, "organization_selections_subject_order"}.Sanitize()
	displaced := pgx.Identifier{schema, "displaced_organization_selection_index"}.Sanitize()
	if _, err := f.pool.Raw().Exec(ctx, "ALTER INDEX "+qualified+" RENAME TO displaced_organization_selection_index"); err != nil {
		t.Fatal("displace the selected disposable index", err)
	}
	defer func() {
		if _, err := f.pool.Raw().Exec(ctx, "ALTER INDEX "+displaced+" RENAME TO organization_selections_subject_order"); err != nil {
			t.Error("restore the selected disposable index", err)
		}
	}()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("applied migration ledger masked missing physical index")
	}
}

func (s *referenceAnonymizationOrganizationSelections) commit(t *testing.T, ctx context.Context, origin, profile string, user identity.UserID) {
	t.Helper()
	bearer := referenceAPIKeyBearer(t, ctx, s.features, s.config, origin, user, profile+"@example.invalid")
	authentication := organization.Authentication{TenantID: otpTenant, Bearer: bearer.Bearer}
	read := organization.ActiveOrganizationReadRequest{Authentication: authentication, CorrelationID: profile}
	view, err := s.owner.GetActiveOrganization(ctx, read)
	if err != nil || view.SessionID == "" || view.Selected {
		t.Fatal("observe the genuine unselected bearer session", err)
	}
	key, _ := identity.NewIdempotencyKey([]byte(profile + "-organization"))
	created, err := s.owner.Create(ctx, organization.CreateOperationRequest{Authentication: authentication, IdempotencyKey: key, Name: profile, Slug: profile, CorrelationID: profile}, "127.0.0.1")
	if err != nil || created.OrganizationID == "" || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create the real organization for the genuine bearer", err)
	}
	s.actors[user] = read
	for i, selection := range []organization.ID{created.OrganizationID, ""} {
		mode := "select"
		if selection == "" {
			mode = "clear"
		}
		key, err := identity.NewIdempotencyKey([]byte(profile + "-" + mode))
		if err != nil {
			t.Fatal(err)
		}
		request := organization.ActiveOrganizationOperationRequest{Authentication: authentication, IdempotencyKey: key, SessionID: view.SessionID, OrganizationID: selection, CorrelationID: profile + "-" + mode}
		got, err := s.owner.SetActiveOrganization(ctx, request, "127.0.0.1")
		if err != nil || got.Receipt.Outcome != identity.CommitOutcomeCommitted || got.Receipt.Binding.UserID != user || got.Receipt.Binding.RecordID != view.SessionID || got.Receipt.Feature == nil || got.Receipt.Feature.BeforeVersion != view.SessionVersion+uint64(i) || got.Receipt.Feature.AfterVersion != view.SessionVersion+uint64(i)+1 {
			t.Fatal("commit and bind an original organization-owned selection", err)
		}
		s.requests[user] = append(s.requests[user], request)
		s.receipts[user] = append(s.receipts[user], got.Receipt)
	}
}

func (s *referenceAnonymizationOrganizationSelections) state(t *testing.T, ctx context.Context, f liveStores, user identity.UserID, includeSnapshots bool) string {
	t.Helper()
	projection := "to_jsonb(o)-'source_record'-'successor_record'-'disposal_cascade_id'-'disposal_generation'"
	if includeSnapshots {
		projection = "to_jsonb(o)"
	}
	var output string
	err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_agg(jsonb_build_array(`+projection+`, j.result) ORDER BY o.command_id)::text
 FROM `+s.schema+`.organization_selections o JOIN identity.commands j USING (tenant_id, command_id, purpose)
 WHERE o.tenant_id=$1 AND o.user_id=$2 AND j.state='committed'`, otpTenant, string(user)).Scan(&output)
	if err != nil {
		t.Fatal("observe only the original selection history and journal receipts", err)
	}
	return output
}

func (s *referenceAnonymizationOrganizationSelections) freeze(t *testing.T, ctx context.Context, f liveStores, target, survivor identity.UserID) {
	t.Helper()
	s.target, s.survivor = target, survivor
	for _, user := range []identity.UserID{target, survivor} {
		var intact int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM `+s.schema+`.organization_selections WHERE tenant_id=$1 AND user_id=$2 AND source_record IS NOT NULL AND successor_record IS NOT NULL`, otpTenant, string(user)).Scan(&intact); err != nil || intact != 2 || len(s.receipts[user]) != 2 {
			t.Fatal("the fixture requires two genuinely committed snapshot pairs per user", err)
		}
	}
	s.targetBefore = s.state(t, ctx, f, target, true)
	s.survivorBefore = s.state(t, ctx, f, survivor, true)
}

func (s *referenceAnonymizationOrganizationSelections) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	cleaner, err := features.UserAnonymizationOrganizationSelections()
	if err != nil || cleaner == nil {
		t.Fatal("initialized graph did not select the organization-selection cleanup worker", err)
	}
	if _, err := features.Organizations(); err == nil {
		t.Fatal("retaining cleanup data enabled normal organization workflows on the cookie graph")
	}
	result := admitted.UserAnonymize
	if result == nil || !result.LegalHold || admitted.Binding.UserID != s.target || s.state(t, ctx, f, s.target, true) != s.targetBefore {
		t.Fatal("admission must preserve the genuinely held target's original selections")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: s.target, CascadeID: result.CascadeID, Generation: result.Generation}
	if got, err := cleaner.Sweep(ctx, scope, 1); err != nil || got != (sessionpg.OrganizationSelectionSnapshotSweepResult{State: sessionpg.OrganizationSelectionSnapshotsRetainedUnderHold}) || s.state(t, ctx, f, s.target, true) != s.targetBefore {
		t.Fatal("held cleanup did not preserve the original selection pairs", got, err)
	}
	before := s.state(t, ctx, f, s.target, false)
	// Change only the disposable fixture's current primary hold. The original
	// admitted result is still held and never becomes a source of fresh policy.
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false, legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, otpTenant, string(s.target))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the original fixture subject's current hold", err)
	}
	for i, want := range []sessionpg.OrganizationSelectionSnapshotSweepResult{
		{Removed: 1, State: sessionpg.OrganizationSelectionSnapshotsRemaining}, {Removed: 1, State: sessionpg.OrganizationSelectionSnapshotsDrained}, {State: sessionpg.OrganizationSelectionSnapshotsDrained},
	} {
		if got, err := cleaner.Sweep(ctx, scope, 1); err != nil || got != want {
			t.Fatal("bounded disposal did not drain genuinely committed snapshot pairs", i, got, err)
		}
	}
	var disposed int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM `+s.schema+`.organization_selections WHERE tenant_id=$1 AND user_id=$2 AND source_record IS NULL AND successor_record IS NULL AND disposal_cascade_id=$3 AND disposal_generation=$4`, otpTenant, string(s.target), string(scope.CascadeID), scope.Generation).Scan(&disposed); err != nil || disposed != 2 {
		t.Fatal("disposed pairs lack the admitted scope and generation", err)
	}
	if s.state(t, ctx, f, s.target, false) != before || s.state(t, ctx, f, s.survivor, true) != s.survivorBefore {
		t.Fatal("disposal changed historical digests, receipts or unrelated snapshots")
	}
	if got, err := s.owner.GetActiveOrganization(ctx, s.actors[s.target]); err == nil || got.SessionID != "" {
		t.Fatal("anonymization left the target's original bearer selection authorized", err)
	}
	for i, r := range s.requests[s.survivor] {
		if got, err := s.owner.SetActiveOrganization(ctx, r, "127.0.0.1"); err != nil || !reflect.DeepEqual(got.Receipt, s.receipts[s.survivor][i]) {
			t.Fatal("sibling's original committed receipt changed during bounded cleanup", err)
		}
	}
}
