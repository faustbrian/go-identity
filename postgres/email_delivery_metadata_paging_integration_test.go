//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// readIntentsSource records what the native read returns and then stops the
// cut, so the paging tests observe ReadIntents alone.
type readIntentsSource struct {
	rows *[]EmailDeliveryMetadataIntentRead
	err  *error
}

func (s readIntentsSource) CaptureEmailDeliveryMetadata(ctx context.Context, w EmailDeliveryMetadataReadWork) (EmailDeliveryMetadata, error) {
	*s.rows, *s.err = w.ReadIntents(ctx, "deployment")
	return EmailDeliveryMetadata{}, identity.UnavailableError{}
}

// aboveMaximumSource answers one intent beyond the real exported bound.
type aboveMaximumSource struct{}

func (aboveMaximumSource) CaptureEmailDeliveryMetadata(_ context.Context, w EmailDeliveryMetadataReadWork) (EmailDeliveryMetadata, error) {
	tenant, user, err := w.Scope()
	if err != nil {
		return EmailDeliveryMetadata{}, err
	}
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	m := EmailDeliveryMetadata{TenantID: tenant, SubjectID: user}
	for i := range MaximumEmailDeliveryMetadataIntents + 1 {
		m.Intents = append(m.Intents, EmailDeliveryIntentMetadata{IntentID: fmt.Sprintf("%064x", i+1), CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", Purpose: "identity.email.verification-request", LocalState: "planned", StatusVersion: 1, CreatedAt: at, ExpiresAt: at.Add(time.Minute)})
	}
	return m, nil
}

const emailDeliveryPagingFixtureID = "AQEBAQEBAQEBAQEBAQEBAQ"

// Read path only, on a stand-in table: the kernel cannot install
// delivery/postgres's real schema (an import cycle), so this minimal
// identity.delivery_intents carries just the columns, key, scope index and
// trigger name ReadIntents checks, and none of the real CHECKs, FKs or
// immutability triggers. Rows are raw fixture data. The real-schema proof,
// with intents persisted by the native delivery owner and read by a real
// export, is the Reference row TestReferencePostgresEmailDeliveryMetadataExportPaged.
func emailDeliveryPagingDatabase(t *testing.T) (context.Context, func(t *testing.T, direct, birth int, source EmailDeliveryMetadataSource) (PrivacyExportCutWork, *PrivacyExportFragmentWork, pgx.Tx)) {
	ctx, _, open := emailDeliveryPagingPool(t)
	return ctx, open
}

func emailDeliveryPagingPool(t *testing.T) (context.Context, *database.Pool, func(t *testing.T, direct, birth int, source EmailDeliveryMetadataSource) (PrivacyExportCutWork, *PrivacyExportFragmentWork, pgx.Tx)) {
	t.Helper()
	ctx, pool := lifecyclePositionDatabase(t)
	history, err := (EmailVerificationHistoryMigrationSource{Base: LifecyclePositionMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	for _, query := range []string{
		`CREATE TABLE IF NOT EXISTS identity.registration_bindings(tenant_id text,purpose text,command_id bytea,user_id text,accepted_only boolean)`,
		`CREATE TABLE identity.delivery_intents(deployment text NOT NULL,tenant_id text NOT NULL,effect_id text COLLATE "C" NOT NULL,subject_id text NOT NULL,no_op boolean NOT NULL DEFAULT false,
 purpose text NOT NULL,command_purpose text NOT NULL,command_id bytea NOT NULL,effect_index integer NOT NULL,state text NOT NULL,binding_aad bytea NOT NULL,
 status_version numeric NOT NULL,created_at timestamptz NOT NULL,expires_at timestamptz NOT NULL,PRIMARY KEY(deployment,tenant_id,effect_id))`,
		`CREATE TABLE identity.delivery_attempt_history(deployment text NOT NULL,tenant_id text NOT NULL,effect_id text COLLATE "C" NOT NULL,generation bigint NOT NULL,
 attempt_number smallint NOT NULL,started_at timestamptz NOT NULL,completed_at timestamptz,outcome smallint,PRIMARY KEY(deployment,tenant_id,effect_id,generation))`,
		`CREATE INDEX identity_delivery_export_subject ON identity.delivery_intents(deployment,tenant_id,subject_id,effect_id) WHERE NOT no_op`,
		`CREATE TABLE IF NOT EXISTS public.capability_identity_one_use(tenant_id text NOT NULL,purpose text NOT NULL,capability_id text NOT NULL,subject_id text,origin_command_id text,state text NOT NULL DEFAULT 'issued',expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '1 hour',PRIMARY KEY(tenant_id,purpose,capability_id))`,
		`CREATE FUNCTION public.delivery_status_version_fixture() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$`,
		`CREATE TRIGGER identity_delivery_status_version BEFORE UPDATE ON identity.delivery_intents FOR EACH ROW EXECUTE FUNCTION public.delivery_status_version_fixture()`,
		`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('` + emailDeliveryPagingFixtureID + `','` + emailDeliveryPagingFixtureID + `','active',1)`,
		`INSERT INTO identity.lifecycle_positions(tenant_id,user_id,position) VALUES('` + emailDeliveryPagingFixtureID + `','` + emailDeliveryPagingFixtureID + `',7)`,
		`INSERT INTO identity.email_verification_tracking(tenant_id,user_id,command_id) VALUES('` + emailDeliveryPagingFixtureID + `','` + emailDeliveryPagingFixtureID + `','` + emailDeliveryPagingFixtureID + `')`,
	} {
		if _, err := pool.Raw().Exec(ctx, query); err != nil {
			t.Fatal("paging fixture", err)
		}
	}
	birthKey, _ := base64.RawURLEncoding.DecodeString(emailDeliveryPagingFixtureID)
	return ctx, pool, func(t *testing.T, direct, birth int, source EmailDeliveryMetadataSource) (PrivacyExportCutWork, *PrivacyExportFragmentWork, pgx.Tx) {
		t.Helper()
		w, _, _ := privacyCutFixture(t)
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		const insert = `INSERT INTO identity.delivery_intents(deployment,tenant_id,effect_id,subject_id,purpose,command_purpose,command_id,effect_index,state,binding_aad,status_version,created_at,expires_at)
 SELECT 'deployment',$1,lpad(to_hex(n),64,'0'),$2,'identity.email.verification-request',$3,$4,0,'planned','\x00'::bytea,1,clock_timestamp(),clock_timestamp()+interval '1 hour'
 FROM generate_series($5::int,$6::int) n`
		if direct > 0 {
			if _, err := tx.Exec(ctx, insert, emailDeliveryPagingFixtureID, emailDeliveryPagingFixtureID, "identity.email.verification-send", []byte{1}, 2, direct+1); err != nil {
				t.Fatal("direct intents", err)
			}
		}
		if birth > 0 {
			// The birth intent sorts first; it is read by its own statement.
			if _, err := tx.Exec(ctx, insert, emailDeliveryPagingFixtureID, "anonymous-flow", "identity.password.signup", birthKey, 1, 1); err != nil {
				t.Fatal("birth intent", err)
			}
		}
		w.state.tx = tx
		w.state.execution = &domainExecution{coordinator: &Coordinator{trackLifecyclePositions: true}}
		p, err := NewEmailWithDeliveryHistoryPrivacyExportContributor(source)
		if err != nil {
			t.Fatal(err)
		}
		capture := &privacyCutCaptureState{generation: w.state.generation, registry: w.state.registry, admission: w.state.privacyAdmission, active: true}
		w.state.privacyAllocation.cutCapture = capture
		access := PrivacyExportCutWork{state: &privacyCutInvocation{work: w, allocation: w.state.privacyAllocation, capture: capture, participant: p, active: true, projection: identity.PrivacyExportProjectionSpecV1{ContributorID: "identity/email", ProjectionID: identity.PrivacyExportStagedSubjectV1}}}
		binding := identity.PrivacyExportContributorBindingV1{ContributorID: "identity/email", ContractMajor: 1, ProjectionID: identity.PrivacyExportStagedSubjectV1, Checkpoint: identity.PrivacyExportCheckpointV1{Major: 1, Position: 7}}
		fragment := &PrivacyExportFragmentWork{state: &privacyFragmentInvocation{access: access, participant: p, binding: binding}}
		return access, fragment, tx
	}
}

func readPagedIntents(t *testing.T, ctx context.Context, open func(*testing.T, int, int, EmailDeliveryMetadataSource) (PrivacyExportCutWork, *PrivacyExportFragmentWork, pgx.Tx), direct, birth int) ([]EmailDeliveryMetadataIntentRead, error) {
	t.Helper()
	var rows []EmailDeliveryMetadataIntentRead
	var readErr error
	access, _, _ := open(t, direct, birth, readIntentsSource{&rows, &readErr})
	p := access.state.participant.(*privacyEmailDeliveryExportContributor)
	if _, err := p.CapturePrivacyExportCut(access.state.work.state.ctx, access); err == nil {
		t.Fatal("recording source did not stop the cut")
	}
	return rows, readErr
}

// assertPagedIntents expects the direct ids 2..direct+1, preceded by the birth
// intent's id 1 when it was seeded.
func assertPagedIntents(t *testing.T, rows []EmailDeliveryMetadataIntentRead, direct, birth int) {
	t.Helper()
	if len(rows) != direct+birth {
		t.Fatal("paged read returned", len(rows), "want", direct+birth)
	}
	for i, row := range rows {
		if want := fmt.Sprintf("%064x", i+2-birth); row.IntentID != want {
			t.Fatal("paged read lost order or a row at", i, row.IntentID, want)
		}
	}
}

// At the production page size, 300 direct intents and the birth intent are
// read in three pages, each once and in order.
func TestEmailDeliveryMetadataStandInReadPathPagesAtProductionLimits(t *testing.T) {
	ctx, open := emailDeliveryPagingDatabase(t)
	rows, err := readPagedIntents(t, ctx, open, 300, 1)
	if err != nil {
		t.Fatal("300 retained intents were refused", err)
	}
	assertPagedIntents(t, rows, 300, 1)
}

// Lowered bounds prove the page and maximum edges without thousands of rows.
func TestEmailDeliveryMetadataStandInReadPathPagingEdges(t *testing.T) {
	ctx, open := emailDeliveryPagingDatabase(t)
	saved := emailDeliveryMetadataLimits
	t.Cleanup(func() { emailDeliveryMetadataLimits = saved })
	emailDeliveryMetadataLimits.page, emailDeliveryMetadataLimits.intents = 4, 10
	for _, c := range []struct {
		name          string
		direct, birth int
		refused       bool
	}{
		{"several pages", 8, 1, false},
		{"exact page multiple", 8, 0, false},
		{"exact maximum", 9, 1, false},
		{"one above maximum", 10, 1, true},
		{"direct alone above maximum", 11, 0, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			rows, err := readPagedIntents(t, ctx, open, c.direct, c.birth)
			if c.refused {
				var unavailable identity.UnavailableError
				if !errors.As(err, &unavailable) || rows != nil {
					t.Fatal("above the maximum was not a definite Unavailable", err, len(rows))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			assertPagedIntents(t, rows, c.direct, c.birth)
		})
	}
}

// One intent above the real exported maximum refuses the fragment before
// anything is staged.
func TestEmailDeliveryMetadataStandInAboveRealMaximumStagesNothing(t *testing.T) {
	_, open := emailDeliveryPagingDatabase(t)
	access, fragment, _ := open(t, 0, 0, aboveMaximumSource{})
	p := access.state.participant.(*privacyEmailDeliveryExportContributor)
	out, err := p.CapturePrivacyExportFragment(access.state.work.state.ctx, *fragment)
	var unavailable identity.UnavailableError
	if !errors.As(err, &unavailable) || out != (PrivacyExportFragmentCapture{}) || fragment.state.chunks != 0 || fragment.state.length != 0 {
		t.Fatal("above the maximum staged or lost its definite refusal", err, fragment.state.chunks)
	}
}

// attemptsSource reads every intent's attempts in batches, as the native
// delivery source does, and records how long the whole read took.
type attemptsSource struct {
	intents, attempts *int
	elapsed           *time.Duration
	err               *error
}

func (s attemptsSource) CaptureEmailDeliveryMetadata(ctx context.Context, w EmailDeliveryMetadataReadWork) (EmailDeliveryMetadata, error) {
	started := time.Now()
	defer func() { *s.elapsed = time.Since(started) }()
	rows, err := w.ReadIntents(ctx, "deployment")
	if err != nil {
		*s.err = err
		return EmailDeliveryMetadata{}, err
	}
	*s.intents = len(rows)
	for start := 0; start < len(rows); start += MaximumEmailDeliveryMetadataAttemptBatch {
		var ids []string
		for _, row := range rows[start:min(start+MaximumEmailDeliveryMetadataAttemptBatch, len(rows))] {
			ids = append(ids, row.IntentID)
		}
		attempts, err := w.ReadAttemptsFor(ctx, ids)
		if err != nil {
			*s.err = err
			return EmailDeliveryMetadata{}, err
		}
		for _, id := range ids {
			*s.attempts += len(attempts[id])
		}
	}
	return EmailDeliveryMetadata{}, identity.UnavailableError{}
}

// commitBelowCursor commits one intent with the given id from another
// connection the first time it runs. Direct ids start at 2, so ids 0 and 1
// sort before every cursor.
func commitBelowCursor(t *testing.T, ctx context.Context, pool *database.Pool, effect int) func() {
	done := false
	return func() {
		if done {
			return
		}
		done = true
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.delivery_intents(deployment,tenant_id,effect_id,subject_id,purpose,command_purpose,command_id,effect_index,state,binding_aad,status_version,created_at,expires_at)
 VALUES('deployment',$1,lpad(to_hex($3::int),64,'0'),$2,'identity.email.verification-request','identity.email.verification-send','\x02'::bytea,$3,'planned','\x00'::bytea,1,clock_timestamp(),clock_timestamp()+interval '1 hour')`, emailDeliveryPagingFixtureID, emailDeliveryPagingFixtureID, effect); err != nil {
			t.Error("mid-read commit", err)
		}
	}
}

func lowerPagingForSnapshotRow(t *testing.T) {
	saved := emailDeliveryMetadataLimits
	t.Cleanup(func() { emailDeliveryMetadataLimits, emailDeliveryMetadataBetweenPages = saved, nil })
	emailDeliveryMetadataLimits.page = 4
}

// An intent committed between pages below the cursor is consistently in: the
// snapshot check restarts the read once. Stand-in table, read path only.
func TestEmailDeliveryMetadataStandInReadPathMidReadCommitIsIn(t *testing.T) {
	ctx, pool, open := emailDeliveryPagingPool(t)
	lowerPagingForSnapshotRow(t)
	emailDeliveryMetadataBetweenPages = commitBelowCursor(t, ctx, pool, 1)
	rows, err := readPagedIntents(t, ctx, open, 8, 0)
	if err != nil {
		t.Fatal("restarted read failed", err)
	}
	if len(rows) != 9 || rows[0].IntentID != fmt.Sprintf("%064x", 1) {
		t.Fatal("the mid-read commit was not consistently in", len(rows))
	}
}

// A commit during both reads is a Conflict, never a partial set. Stand-in
// table, read path only.
func TestEmailDeliveryMetadataStandInReadPathMovingSetConflicts(t *testing.T) {
	ctx, pool, open := emailDeliveryPagingPool(t)
	lowerPagingForSnapshotRow(t)
	first, second := commitBelowCursor(t, ctx, pool, 1), commitBelowCursor(t, ctx, pool, 0)
	// Eight rows at page 4 call the seam twice per read: once in each read
	// commits a new intent below its cursor.
	calls := 0
	emailDeliveryMetadataBetweenPages = func() {
		calls++
		switch calls {
		case 1:
			first()
		case 3:
			second()
		}
	}
	rows, err := readPagedIntents(t, ctx, open, 8, 0)
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) || rows != nil {
		t.Fatal("a moving set was not refused as a conflict", err, len(rows))
	}
}

// The real maximum, 4096 intents with 8192 attempts, read as the native
// source does (one attempts statement per batch of intents) within the Work
// deadline.
// Stand-in tables, read path only.
func TestEmailDeliveryMetadataStandInReadPathRealMaximumWithinDeadline(t *testing.T) {
	ctx, _, open := emailDeliveryPagingPool(t)
	var intents, attempts int
	var elapsed time.Duration
	var readErr error
	access, _, tx := open(t, MaximumEmailDeliveryMetadataIntents, 0, attemptsSource{&intents, &attempts, &elapsed, &readErr})
	if _, err := tx.Exec(ctx, `INSERT INTO identity.delivery_attempt_history(deployment,tenant_id,effect_id,generation,attempt_number,started_at,completed_at,outcome)
 SELECT 'deployment',$1,effect_id,g,1,clock_timestamp(),clock_timestamp(),4 FROM identity.delivery_intents, generate_series(1,2) g WHERE tenant_id=$1`, emailDeliveryPagingFixtureID); err != nil {
		t.Fatal("attempt history", err)
	}
	// Measure against a fresh deadline built after setup: the Reference export
	// request coordinator's MaximumDuration (15s, the staged export fixture's
	// load-proof bound), not the admission fixture's 1s setup context.
	const budget = 15 * time.Second
	measured, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	access.state.work.state.ctx = measured
	p := access.state.participant.(*privacyEmailDeliveryExportContributor)
	if _, err := p.CapturePrivacyExportCut(access.state.work.state.ctx, access); err == nil {
		t.Fatal("recording source did not stop the cut")
	}
	if readErr != nil || intents != MaximumEmailDeliveryMetadataIntents || attempts != MaximumEmailDeliveryMetadataAttempts {
		t.Fatal("the real maximum was not read", intents, attempts, readErr)
	}
	t.Logf("read %d intents and %d attempts in %s of a %s Work budget", intents, attempts, elapsed, budget)
	if elapsed > budget/2 {
		t.Fatal("the real maximum used more than half the Work deadline", elapsed, budget)
	}
}

// batchSource probes ReadAttemptsFor's refusals after a genuine read.
type batchSource struct{ errs *map[string]error }

func (s batchSource) CaptureEmailDeliveryMetadata(ctx context.Context, w EmailDeliveryMetadataReadWork) (EmailDeliveryMetadata, error) {
	rows, err := w.ReadIntents(ctx, "deployment")
	if err != nil || len(rows) < 2 {
		(*s.errs)["read"] = fmt.Errorf("read %d: %w", len(rows), err)
		return EmailDeliveryMetadata{}, identity.UnavailableError{}
	}
	got, err := w.ReadAttemptsFor(ctx, []string{rows[0].IntentID, rows[1].IntentID})
	if err != nil || len(got) != 2 || len(got[rows[0].IntentID]) != 2 {
		(*s.errs)["batch"] = fmt.Errorf("batch %v: %w", len(got), err)
	}
	_, (*s.errs)["foreign"] = w.ReadAttemptsFor(ctx, []string{fmt.Sprintf("%064x", 999999)})
	return EmailDeliveryMetadata{}, identity.UnavailableError{}
}

// A batch reads only intents this read returned: an unread intent is
// forbidden. Stand-in tables, read path only.
func TestEmailDeliveryMetadataStandInReadPathAttemptBatchScope(t *testing.T) {
	ctx, _, open := emailDeliveryPagingPool(t)
	errs := map[string]error{}
	access, _, tx := open(t, 3, 0, batchSource{&errs})
	if _, err := tx.Exec(ctx, `INSERT INTO identity.delivery_attempt_history(deployment,tenant_id,effect_id,generation,attempt_number,started_at,completed_at,outcome)
 SELECT 'deployment',$1,effect_id,g,1,clock_timestamp(),clock_timestamp(),4 FROM identity.delivery_intents, generate_series(1,2) g WHERE tenant_id=$1`, emailDeliveryPagingFixtureID); err != nil {
		t.Fatal(err)
	}
	p := access.state.participant.(*privacyEmailDeliveryExportContributor)
	_, _ = p.CapturePrivacyExportCut(access.state.work.state.ctx, access)
	if errs["read"] != nil || errs["batch"] != nil {
		t.Fatal("a batch of read intents failed", errs["read"], errs["batch"])
	}
	var forbidden identity.ForbiddenError
	if !errors.As(errs["foreign"], &forbidden) {
		t.Fatal("an unread intent's attempts were readable", errs["foreign"])
	}
}

// The export's subject read must not scan the tenant. With only the old
// partial index, which lists the original email purposes, a generic enqueue
// read has no index to use; the purpose-free export subject index serves it.
// Stand-in table with the real index definitions, read path only.
func TestEmailDeliveryMetadataStandInSubjectIndexPlan(t *testing.T) {
	ctx, pool, _ := emailDeliveryPagingPool(t)
	for _, query := range []string{
		`DROP INDEX identity.identity_delivery_export_subject`,
		`CREATE INDEX identity_delivery_email_metadata_scope ON identity.delivery_intents(deployment,tenant_id,subject_id,effect_id) WHERE NOT no_op
 AND purpose IN ('identity.email.verification-request','identity.email.change-notification')
 AND command_purpose IN ('identity.password.signup','identity.username.signup','identity.email.verification-send','identity.email.change-request','identity.email.change-confirm')`,
		`INSERT INTO identity.delivery_intents(deployment,tenant_id,effect_id,subject_id,purpose,command_purpose,command_id,effect_index,state,binding_aad,status_version,created_at,expires_at)
 SELECT 'deployment','` + emailDeliveryPagingFixtureID + `',lpad(to_hex(n),64,'0'),'user-'||(n%2000),'reference.generic-notice','identity.delivery.enqueue','\x03'::bytea,n,'confirmed','\x00'::bytea,1,clock_timestamp(),clock_timestamp()+interval '1 hour'
 FROM generate_series(1,40000) n`,
		`ANALYZE identity.delivery_intents`,
	} {
		if _, err := pool.Raw().Exec(ctx, query); err != nil {
			t.Fatal("plan fixture", err)
		}
	}
	plan := func() string {
		t.Helper()
		rows, err := pool.Raw().Query(ctx, "EXPLAIN "+emailDeliveryMetadataDirectSQL, "deployment", emailDeliveryPagingFixtureID, "user-7", "", 129)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var lines []string
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, line)
		}
		return strings.Join(lines, "\n")
	}
	before := plan()
	t.Logf("old partial index only:\n%s", before)
	// The planner may scan the heap or an ordered key index; either way no
	// subject index can serve a generic enqueue read.
	if strings.Contains(before, "identity_delivery_email_metadata_scope") || strings.Contains(before, "identity_delivery_export_subject") {
		t.Fatal("a subject index served the generic read without the export subject index")
	}
	if _, err := pool.Raw().Exec(ctx, `CREATE INDEX identity_delivery_export_subject ON identity.delivery_intents(deployment,tenant_id,subject_id,effect_id) WHERE NOT no_op`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE identity.delivery_intents`); err != nil {
		t.Fatal(err)
	}
	after := plan()
	t.Logf("with the export subject index:\n%s", after)
	if !strings.Contains(after, "identity_delivery_export_subject") {
		t.Fatal("the export subject index did not serve the subject read")
	}
}

// A reset and a magic link requested pre-auth bind to the user only through
// the one-use capability their own command issued to that user, whatever its
// state; another user's capability or a request with none never binds.
// Stand-in tables, read path only.
func TestEmailDeliveryMetadataStandInReadPathOriginCapabilities(t *testing.T) {
	ctx, pool, open := emailDeliveryPagingPool(t)
	var rows []EmailDeliveryMetadataIntentRead
	var readErr error
	access, _, tx := open(t, 2, 0, readIntentsSource{&rows, &readErr})
	commands := map[string]string{"reset": "BQUFBQUFBQUFBQUFBQUFBQ", "link": "BgYGBgYGBgYGBgYGBgYGBg", "foreign": "BwcHBwcHBwcHBwcHBwcHBw", "orphan": "CAgICAgICAgICAgICAgICA"}
	for i, c := range []struct {
		name, command, capability, subject, state string
		effect                                    int
	}{
		{"reset", "identity.password.reset-request", "identity.password.reset-complete", emailDeliveryPagingFixtureID, "finalized", 0x100},
		{"link", "identity.magic-link.request", "identity.magic-link.consume", emailDeliveryPagingFixtureID, "issued", 0x101},
		{"foreign", "identity.password.reset-request", "identity.password.reset-complete", "another-user", "issued", 0x102},
		{"orphan", "identity.password.reset-request", "", "", "", 0x103},
	} {
		key, _ := base64.RawURLEncoding.DecodeString(commands[c.name])
		if _, err := tx.Exec(ctx, `INSERT INTO identity.delivery_intents(deployment,tenant_id,effect_id,subject_id,purpose,command_purpose,command_id,effect_index,state,binding_aad,status_version,created_at,expires_at)
 VALUES('deployment',$1,lpad(to_hex($2::int),64,'0'),'anonymous-flow',$3,$3,$4,0,'planned','\x00'::bytea,1,clock_timestamp(),clock_timestamp()+interval '1 hour')`, emailDeliveryPagingFixtureID, c.effect, c.command, key); err != nil {
			t.Fatal(c.name, err)
		}
		if c.capability == "" {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public.capability_identity_one_use(tenant_id,purpose,capability_id,subject_id,origin_command_id,state,expires_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp()-interval '1 minute')`, emailDeliveryPagingFixtureID, c.capability, fmt.Sprint("cap-", i), c.subject, commands[c.name], c.state); err != nil {
			t.Fatal(c.name, err)
		}
	}
	p := access.state.participant.(*privacyEmailDeliveryExportContributor)
	if _, err := p.CapturePrivacyExportCut(access.state.work.state.ctx, access); err == nil {
		t.Fatal("recording source did not stop the cut")
	}
	_ = pool
	if readErr != nil {
		t.Fatal(readErr)
	}
	got := map[string]string{}
	for _, row := range rows {
		got[row.IntentID] = row.OriginCapabilityPurpose
	}
	if len(rows) != 4 || got[fmt.Sprintf("%064x", 0x100)] != "identity.password.reset-complete" || got[fmt.Sprintf("%064x", 0x101)] != "identity.magic-link.consume" {
		t.Fatal("the user's reset and magic link did not bind through their capabilities", len(rows), got)
	}
	for _, effect := range []int{0x102, 0x103} {
		if _, ok := got[fmt.Sprintf("%064x", effect)]; ok {
			t.Fatal("a request without the user's capability was bound", effect)
		}
	}
}

// A pre-auth OTP send binds to the user only through their own OTP delivery
// origin; another user's origin never binds, and a signed-in OTP send to the
// user is read once, by subject. The pre-auth MFA login OTP binds through its
// origin as well. Stand-in tables, read path only.
func TestEmailDeliveryMetadataStandInReadPathOTPOrigins(t *testing.T) {
	rows, readErr := readStandInOTPOrigins(t, `CONSTRAINT `+OTPDeliveryOriginPurposeCheck+` CHECK(command_purpose IN('identity.otp.send','identity.mfa.otp-send'))`)
	if readErr != nil {
		t.Fatal(readErr)
	}
	got := map[string]bool{}
	for _, row := range rows {
		if _, seen := got[row.IntentID]; seen {
			t.Fatal("an intent was read twice", row.IntentID)
		}
		got[row.IntentID] = row.OTPOrigin
	}
	signin, foreign, stepUp, login := fmt.Sprintf("%064x", 0x200), fmt.Sprintf("%064x", 0x201), fmt.Sprintf("%064x", 0x202), fmt.Sprintf("%064x", 0x203)
	if len(rows) != 5 || !got[signin] {
		t.Fatal("the user's pre-auth OTP signin was not bound through its origin", len(rows), got)
	}
	if !got[login] {
		t.Fatal("the user's pre-auth MFA login OTP was not bound through its origin", got)
	}
	if origin, ok := got[stepUp]; !ok || origin {
		t.Fatal("the signed-in OTP send was not read once, by subject", ok, origin)
	}
	if _, ok := got[foreign]; ok {
		t.Fatal("another user's OTP origin bound to this user")
	}
}

// Until the OTP store's MFA login swap finishes, the origins table still
// carries the identity.otp.send-only check and readiness refuses it, so an
// export never silently misses MFA login sends.
func TestEmailDeliveryMetadataStandInOTPOriginsRequireMFALoginSwap(t *testing.T) {
	for _, check := range []string{
		`CONSTRAINT ` + OTPDeliveryOriginOriginalPurposeCheck + ` CHECK(command_purpose='identity.otp.send')`,
		`CONSTRAINT ` + OTPDeliveryOriginTemporaryPurposeCheck + ` CHECK(command_purpose IN('identity.otp.send','identity.mfa.otp-send'))`,
	} {
		rows, readErr := readStandInOTPOrigins(t, check)
		var unavailable identity.UnavailableError
		if !errors.As(readErr, &unavailable) || len(rows) != 0 {
			t.Fatal("readiness accepted origins without the finished MFA login swap", check, readErr, len(rows))
		}
	}
}

// readStandInOTPOrigins reads the fixture user's intents through stand-in
// origins whose command purpose carries check.
func readStandInOTPOrigins(t *testing.T, check string) ([]EmailDeliveryMetadataIntentRead, error) {
	t.Helper()
	ctx, _, open := emailDeliveryPagingPool(t)
	var rows []EmailDeliveryMetadataIntentRead
	var readErr error
	access, _, tx := open(t, 2, 0, readIntentsSource{&rows, &readErr})
	if err := WithOTPDeliveryOrigins("otp_store")(access.state.participant.(*privacyEmailDeliveryExportContributor)); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`CREATE SCHEMA otp_store`,
		`CREATE TABLE otp_store.user_anonymize_delivery_origins(tenant_id text NOT NULL,user_id text NOT NULL,command_id bytea NOT NULL,command_purpose text NOT NULL,effect_id text NOT NULL,PRIMARY KEY(tenant_id,command_id),` + check + `)`,
	} {
		if _, err := tx.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		subject, purpose, command, origin string
		id                                byte
		effect                            int
	}{
		{"anonymous-flow", "otp-signin", "identity.otp.send", emailDeliveryPagingFixtureID, 0x21, 0x200},
		{"anonymous-flow", "otp-signin", "identity.otp.send", "another-user", 0x22, 0x201},
		{emailDeliveryPagingFixtureID, "otp-step-up", "identity.otp.send", emailDeliveryPagingFixtureID, 0x23, 0x202},
		{"anonymous-flow", "otp-mfa", "identity.mfa.otp-send", emailDeliveryPagingFixtureID, 0x24, 0x203},
	} {
		command := bytes.Repeat([]byte{c.id}, 16)
		effect := fmt.Sprintf("%064x", c.effect)
		if _, err := tx.Exec(ctx, `INSERT INTO identity.delivery_intents(deployment,tenant_id,effect_id,subject_id,purpose,command_purpose,command_id,effect_index,state,binding_aad,status_version,created_at,expires_at)
 VALUES('deployment',$1,$2,$3,$4,$5,$6,0,'planned','\x00'::bytea,1,clock_timestamp(),clock_timestamp()+interval '1 hour')`, emailDeliveryPagingFixtureID, effect, c.subject, c.purpose, c.command, command); err != nil {
			t.Fatal(err)
		}
		// The original check refuses the MFA login origin, as the real table
		// does before the swap; the read must still refuse readiness.
		if c.command == "identity.mfa.otp-send" && strings.Contains(check, "command_purpose='identity.otp.send'") {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO otp_store.user_anonymize_delivery_origins(tenant_id,user_id,command_id,command_purpose,effect_id) VALUES($1,$2,$3,$4,$5)`, emailDeliveryPagingFixtureID, c.origin, command, c.command, effect); err != nil {
			t.Fatal(err)
		}
	}
	p := access.state.participant.(*privacyEmailDeliveryExportContributor)
	if _, err := p.CapturePrivacyExportCut(access.state.work.state.ctx, access); err == nil {
		t.Fatal("recording source did not stop the cut")
	}
	return rows, readErr
}
