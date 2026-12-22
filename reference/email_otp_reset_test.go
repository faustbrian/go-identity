package reference

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/otp"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestEmailOTPResetCompositionRequiresActualGraphOwners(t *testing.T) {
	if owner, err := composeEmailOTPReset(StoreConfiguration{}, ReferenceDependencies{}, nil); owner != nil || err != nil {
		t.Fatal("unselected reset changed graph")
	}
	c := StoreConfiguration{EmailOTPReset: &EmailOTPResetConfiguration{}}
	if owner, err := composeEmailOTPReset(c, ReferenceDependencies{}, nil); owner != nil || err == nil {
		t.Fatal("selected reset invented native authority")
	}
	if owner, err := composeEmailOTPResetHTTP(StoreConfiguration{}, nil, nil, nil); owner != nil || err != nil {
		t.Fatal("unselected reset mounted HTTP")
	}
	c.HTTPEmailOTPReset = &HTTPEmailOTPResetConfiguration{}
	if owner, err := composeEmailOTPResetHTTP(c, nil, nil, nil); owner != nil || err == nil {
		t.Fatal("HTTP reset invented native/browser/rate owners")
	}
}

func TestEmailOTPResetSelectionAndRetainedHandleDenyAbsentOrClosedGraph(t *testing.T) {
	for _, f := range []FeatureSet{{}, {state: &storeState{features: &featureState{composed: true}}}, {state: &storeState{closed: true, features: &featureState{composed: true, emailOTPReset: &emailOTPResetState{}}}}} {
		if owner, err := f.EmailOTPReset(); owner != nil || err == nil {
			t.Fatal("unselected/closed reset exposed workflow")
		}
		if owner, err := f.EmailOTPResetPreAuth(); owner != nil || err == nil {
			t.Fatal("unselected/closed reset exposed recovery browser")
		}
	}
	var owner *EmailOTPResetService
	if _, err := owner.Send(context.Background(), otp.SendRequest{}); err == nil {
		t.Fatal("zero borrowed reset admitted Send")
	}
	if _, err := owner.PasswordReset(context.Background(), otp.PasswordResetRequest{}); err == nil {
		t.Fatal("zero borrowed reset admitted completion")
	}
}

func TestEmailOTPResetMigrationsKeepNativePrefixesAndAllReceiptOwners(t *testing.T) {
	c := featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", resetSchema: "session_store", global: "deployment"}
	s := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{migrations: c}}}
	before, err := s.migrationCatalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s.state.features.emailOTPReset = &emailOTPResetState{config: EmailOTPResetConfiguration{MigrationPhase: EmailOTPResetValidate}}
	after, err := s.migrationCatalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, old := range before {
		found := false
		for _, next := range after {
			if old.namespace != next.namespace {
				continue
			}
			found = true
			if len(next.history) < len(old.history) {
				t.Fatal("selected reset removed prefix", old.namespace)
			}
			for i, step := range old.history {
				if step != next.history[i] {
					t.Fatal("selected reset rewrote native prefix", old.namespace)
				}
			}
		}
		if !found {
			t.Fatal("selected reset lost namespace", old.namespace)
		}
	}
	want := map[string]ModuleID{"identity_email_otp_reset_kernel": "identity/postgres", "identity_email_otp_reset_password": "identity/password/postgres", "identity_email_otp_reset_session": "identity/session/postgres"}
	var pendingFactorStorage bool
	for _, h := range after {
		if _, err := migrations.PlanUp(h.history, nil); err != nil {
			t.Fatal("uninstallable selected native history", h.namespace, err)
		}
		if owner, ok := want[h.namespace]; ok {
			if len(h.history) != 2 || len(h.guards) != 1 {
				t.Fatal("missing separate expansion/validation", h.namespace)
			}
			for _, step := range h.history {
				if h.owners[step.Version()] != owner {
					t.Fatal("native receipt owner changed", h.namespace)
				}
			}
			delete(want, h.namespace)
		}
		if h.namespace == "identity_mfa_otp" {
			pendingFactorStorage = len(h.history) >= 2
		}
	}
	if len(want) != 0 || !pendingFactorStorage {
		t.Fatal("selected reset omitted owning receipt/pending-factor storage")
	}
}

func TestEmailOTPResetExpansionCannotActivateOrCombineValidation(t *testing.T) {
	c := featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", resetSchema: "session_store", global: "deployment"}
	state := &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{migrations: c, composed: true, otpFactorStorage: true, emailOTPReset: &emailOTPResetState{config: EmailOTPResetConfiguration{MigrationPhase: EmailOTPResetExpand}}}}
	s := StoreSet{state: state}
	if owner, err := (FeatureSet{state: state}).EmailOTPReset(); owner != nil || err == nil {
		t.Fatal("expansion exposed reset runtime")
	}
	expanded, err := s.migrationCatalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	state.features.emailOTPReset.config.MigrationPhase = EmailOTPResetValidate
	validated, err := s.migrationCatalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, before := range expanded {
		if before.namespace != "identity_email_otp_reset_kernel" && before.namespace != "identity_email_otp_reset_password" && before.namespace != "identity_email_otp_reset_session" {
			continue
		}
		var after migrationHistory
		for _, h := range validated {
			if h.namespace == before.namespace {
				after = h
				break
			}
		}
		if len(before.history) != 1 || len(after.history) != 2 || before.history[0] != after.history[0] || !reflect.DeepEqual(before.guards, after.guards) || after.activationBoundary != after.history[1].Version() {
			t.Fatal("native expansion identity/validation separation lost", before.namespace)
		}
		owner := before.owners[before.history[0].Version()]
		modules := []ModuleID{owner}
		if owner != "identity/postgres" {
			modules = append(modules, "identity/postgres")
		}
		expansion := migrationSnapshot{history: before, statuses: before.project(nil)}
		if plan, err := buildMigrationPlan([]migrationSnapshot{expansion}, modules); err != nil || len(plan.Steps) != 1 {
			t.Fatal("expansion not independently installable", before.namespace, err)
		}
		validation := migrationSnapshot{history: after, statuses: after.project(nil)}
		if _, err := buildMigrationPlan([]migrationSnapshot{validation}, modules); err == nil {
			t.Fatal("one transaction combined expand and validation", after.namespace)
		}
		step := before.history[0]
		record, err := migrations.NewRecord(migrations.RecordKindMigration, step.Version(), step.Name(), step.Checksum(), time.Unix(1, 0), time.Second, false)
		if err != nil {
			t.Fatal(err)
		}
		validation.records = []migrations.Record{record}
		validation.statuses = after.project(validation.records)
		if plan, err := buildMigrationPlan([]migrationSnapshot{validation}, modules); err != nil || len(plan.Steps) != 1 || plan.Steps[0].ToVersion != uint64(after.history[1].Version()) {
			t.Fatal("installed expansion did not plan only validation", after.namespace, err)
		}
	}
}
