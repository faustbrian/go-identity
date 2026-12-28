//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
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
		`CREATE INDEX identity_delivery_email_metadata_scope ON identity.delivery_intents(deployment,tenant_id,subject_id,effect_id) WHERE NOT no_op`,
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
	return ctx, func(t *testing.T, direct, birth int, source EmailDeliveryMetadataSource) (PrivacyExportCutWork, *PrivacyExportFragmentWork, pgx.Tx) {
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
