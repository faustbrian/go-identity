package mfapostgres

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func recoveryCaptureReadStore(t *testing.T, original adminMFARecoveryIssueApprovalOriginal) adminMFARecoveryIssueApprovalStore {
	t.Helper()
	return adminMFARecoveryIssueApprovalStore{sql: totpAttemptSQL{
		exec: func(context.Context, string, ...any) (int64, error) {
			t.Fatal("capture recovery attempted mutation")
			return 0, nil
		},
		query: func(_ context.Context, query string, args []any, dest ...any) error {
			want, err := original.args()
			if err != nil {
				t.Fatal(err)
			}
			if query != adminMFARecoveryIssueApprovalObserveSQL || !reflect.DeepEqual(args, want[:14]) || len(dest) != 7 {
				t.Fatal("capture recovery changed exact native original lookup")
			}
			*dest[0].(*string) = original.policyID
			*dest[1].(*string) = strconv.FormatUint(original.policyVersion, 10)
			*dest[2].(*string) = original.authorityNamespace
			*dest[3].(*string) = strconv.FormatUint(original.approverUserVersion, 10)
			*dest[4].(*string) = strconv.FormatUint(original.approverAuthorityVersion, 10)
			*dest[5].(*time.Time) = original.capturedAt
			*dest[6].(*time.Time) = original.validUntil
			return nil
		},
	}}
}

func TestRecoverIssueApprovalCapturePreservesOriginalEpochsAndExpiredCutoff(t *testing.T) {
	binding, expected := recoveryIssueApprovalCaptureFixture(t)
	original := recoveryIssueApprovalOriginalFixture(t)
	got, err := recoverAdminMFARecoveryIssueApprovalCapture(t.Context(), recoveryCaptureReadStore(t, original), binding, expected.Intent)
	if err != nil || got.Approver != expected.Approver || got.Authorization != expected.Authorization || !got.ValidUntil.Equal(expected.ValidUntil) || !got.ValidUntil.Equal(original.validUntil) {
		t.Fatal("historical capture was renewed or replaced", err)
	}
	field, err := AdminMFARecoveryIssueApprovalCaptureField(binding, got)
	if err != nil {
		t.Fatal(err)
	}
	want, err := AdminMFARecoveryIssueApprovalCaptureField(binding, expected)
	if err != nil || !reflect.DeepEqual(field, want) {
		t.Fatal("recovered metadata changed original keyed capture digest", err)
	}
	// This historical lookup does not use a clock or declare issue eligibility;
	// original.ValidUntil remains 2026-12-16 even for a later replay invocation.
	if got.ValidUntil.Year() != 2026 || got.ValidUntil.Day() != 16 {
		t.Fatal("historical cutoff changed")
	}
}

func TestRecoverIssueApprovalCaptureDoesNotAuthenticateTamperedEpochsFromRow(t *testing.T) {
	binding, expected := recoveryIssueApprovalCaptureFixture(t)
	original := recoveryIssueApprovalOriginalFixture(t)
	original.approverAuthorityVersion++
	got, err := recoverAdminMFARecoveryIssueApprovalCapture(t.Context(), recoveryCaptureReadStore(t, original), binding, expected.Intent)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := AdminMFARecoveryIssueApprovalCaptureField(binding, got)
	if err != nil {
		t.Fatal(err)
	}
	frozen, err := AdminMFARecoveryIssueApprovalCaptureField(binding, expected)
	if err != nil || reflect.DeepEqual(actual, frozen) {
		t.Fatal("stored epoch change disappeared from required original journal comparison")
	}
}

func TestRecoverIssueApprovalCaptureRejectsWrongPolicyAndMissingOrCorruptRows(t *testing.T) {
	binding, capture := recoveryIssueApprovalCaptureFixture(t)
	original := recoveryIssueApprovalOriginalFixture(t)
	foreign := original
	foreign.policyVersion++
	if _, err := recoverAdminMFARecoveryIssueApprovalCapture(t.Context(), recoveryCaptureReadStore(t, foreign), binding, capture.Intent); err == nil {
		t.Fatal("foreign policy adopted")
	}
	for _, queryErr := range []error{pgx.ErrNoRows, errors.New("storage unavailable")} {
		store := recoveryCaptureReadStore(t, original)
		store.sql.query = func(context.Context, string, []any, ...any) error { return queryErr }
		if got, err := recoverAdminMFARecoveryIssueApprovalCapture(t.Context(), store, binding, capture.Intent); err == nil || !got.ValidUntil.IsZero() {
			t.Fatal("missing/unreadable row fabricated original capture")
		}
	}
	store := recoveryCaptureReadStore(t, original)
	read := store.sql.query
	store.sql.query = func(ctx context.Context, query string, args []any, dest ...any) error {
		if err := read(ctx, query, args, dest...); err != nil {
			return err
		}
		*dest[3].(*string) = "04"
		return nil
	}
	if _, err := recoverAdminMFARecoveryIssueApprovalCapture(t.Context(), store, binding, capture.Intent); err == nil {
		t.Fatal("noncanonical retained epoch adopted")
	}
}

func TestIssueApprovalCaptureRecoveryScopeRejectsWrongNativeRole(t *testing.T) {
	binding, capture := recoveryIssueApprovalCaptureFixture(t)
	for _, mutate := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.ActorID = "administrator" },
		func(b *identity.CommandBinding) { b.UserID = "other" },
		func(b *identity.CommandBinding) { b.OperationID = "identity.mfa.admin-reset-approval" },
		func(b *identity.CommandBinding) { b.RecordID = "target" },
		func(b *identity.CommandBinding) { b.CorrelationID = "other" },
	} {
		changed := binding
		mutate(&changed)
		if adminMFARecoveryIssueApprovalRecoveryBinding(changed, capture.Intent) {
			t.Fatal("wrong native capture role/scope accepted")
		}
	}
	if _, err := RecoverAdminMFARecoveryIssueApprovalCapture(t.Context(), nil, binding, capture.Intent); err == nil {
		t.Fatal("missing pool accepted")
	}
}

func TestIssueApprovalCaptureParticipantOnlyProvesNativePKAbsence(t *testing.T) {
	binding, capture := recoveryIssueApprovalCaptureFixture(t)
	registration := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: adminMFARecoveryIssueApprovalActorOperation()}
	life := kernel.LifecyclePlan{EventType: "factor.recovery_issue_approval_recorded.v1", AfterVersion: 1}
	for name, queryErr := range map[string]error{"missing": pgx.ErrNoRows, "retained": nil, "source error": errors.New("unavailable")} {
		t.Run(name, func(t *testing.T) {
			query := func(_ context.Context, sql string, args []any, dest ...any) error {
				if sql != adminMFARecoveryIssueApprovalCapturePresenceSQL || len(args) != 2 || args[0] != string(binding.TenantID) || len(args[1].([]byte)) != 16 {
					t.Fatal("participant filtered away contradictory original row")
				}
				*dest[0].(*bool) = true
				return queryErr
			}
			status, err := recoverAdminMFARecoveryIssueApprovalCaptureParticipant(t.Context(), query, binding, registration, life, capture.Intent)
			if name == "missing" {
				if status != kernel.RecoveryNotCommitted || err != nil {
					t.Fatal("native PK absence lost", err)
				}
			} else if status != kernel.RecoveryUnknown {
				t.Fatal("retained candidate/error invented committed or absent capture")
			}
		})
	}
	denyQuery := func(context.Context, string, []any, ...any) error {
		t.Fatal("wrong lifecycle reached storage")
		return nil
	}
	life.EventType = "factor.reset_approval_recorded.v1"
	if status, err := recoverAdminMFARecoveryIssueApprovalCaptureParticipant(t.Context(), denyQuery, binding, registration, life, capture.Intent); status != kernel.RecoveryUnknown || err == nil {
		t.Fatal("reset lifecycle borrowed issue capture recovery")
	}
	if status, err := RecoverAdminMFARecoveryIssueApprovalCaptureParticipant(t.Context(), kernel.RecoveryWork{}, nil, capture.Intent); status != kernel.RecoveryUnknown || err == nil {
		t.Fatal("zero borrowed Work invented recovery result")
	}
}
