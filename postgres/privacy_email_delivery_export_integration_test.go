//go:build integration

package postgres

import (
	"context"
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

type scopedEmailDeliveryTestSource struct{ mode string }

func (s scopedEmailDeliveryTestSource) CaptureEmailDeliveryMetadata(_ context.Context, w EmailDeliveryMetadataReadWork) (EmailDeliveryMetadata, error) {
	tenant, user, err := w.Scope()
	if err != nil {
		return EmailDeliveryMetadata{}, err
	}
	m := emailDeliveryProjectionFixture()
	m.TenantID, m.SubjectID = tenant, user
	switch s.mode {
	case "foreign":
		m.TenantID = "other"
	case "overflow":
		m.Intents[0].StatusVersion = math.MaxUint64
	}
	return m, nil
}

// The existing invocation fixture proves the consumer's original-cut contract,
// not public authentication or native delivery production. The Reference test
// separately exercises those authorities with genuine signup and worker IO.
func TestEmailDeliveryCombinedOriginalCutRejectsStaleForeignAndOverflow(t *testing.T) {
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
	const id = "AQEBAQEBAQEBAQEBAQEBAQ"
	for _, query := range []string{
		`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$1,'active',1)`,
		`INSERT INTO identity.lifecycle_positions(tenant_id,user_id,position) VALUES($1,$1,7)`,
		`INSERT INTO identity.email_verification_tracking(tenant_id,user_id,command_id) VALUES($1,$1,$1)`,
	} {
		if _, err := pool.Raw().Exec(ctx, query, id); err != nil {
			t.Fatal("original-cut boundary fixture", err)
		}
	}
	for _, mode := range []string{"current", "stale", "foreign", "overflow", "retained"} {
		t.Run(mode, func(t *testing.T) {
			w, _, _ := privacyCutFixture(t)
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			w.state.tx = tx
			w.state.execution = &domainExecution{coordinator: &Coordinator{trackLifecyclePositions: true}}
			p, err := NewEmailWithDeliveryHistoryPrivacyExportContributor(scopedEmailDeliveryTestSource{mode})
			if err != nil {
				t.Fatal(err)
			}
			capture := &privacyCutCaptureState{generation: w.state.generation, registry: w.state.registry, admission: w.state.privacyAdmission, active: true}
			w.state.privacyAllocation.cutCapture = capture
			access := PrivacyExportCutWork{state: &privacyCutInvocation{work: w, allocation: w.state.privacyAllocation, capture: capture, participant: p, active: mode != "retained", projection: identity.PrivacyExportProjectionSpecV1{ContributorID: "identity/email", ProjectionID: identity.PrivacyExportStagedSubjectV1}}}
			if mode == "current" {
				position, err := p.CapturePrivacyExportCut(w.state.ctx, access)
				if err != nil || position != 8 {
					t.Fatal("original lifecycle and actual metadata response did not bind", position, err)
				}
				return
			}
			binding := identity.PrivacyExportContributorBindingV1{ContributorID: "identity/email", ContractMajor: 1, ProjectionID: identity.PrivacyExportStagedSubjectV1, Checkpoint: identity.PrivacyExportCheckpointV1{Major: 1, Position: 7}}
			fragment := PrivacyExportFragmentWork{state: &privacyFragmentInvocation{access: access, participant: p, binding: binding}}
			out, err := p.CapturePrivacyExportFragment(w.state.ctx, fragment)
			if err == nil || out != (PrivacyExportFragmentCapture{}) {
				t.Fatal("stale, foreign, overflowing or expired invocation staged metadata")
			}
			if mode == "stale" {
				var conflict identity.ConflictError
				if !errors.As(err, &conflict) {
					t.Fatal("stale combined cut lost exact conflict", err)
				}
			}
		})
	}
}
