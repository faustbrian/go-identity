package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func issueExecutionRecoveryScope(t *testing.T) (adminMFARecoveryIssueApprovalOriginal, identity.CommandBinding, kernel.FeatureRegistration, kernel.LifecyclePlan) {
	t.Helper()
	o := recoveryIssueApprovalOriginalFixture(t)
	b := recoveryIssueApprovalCommandFixture(o)
	b.CorrelationID = string(b.CommandID)
	reg := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: adminMFARecoveryIssueActorOperation()}
	life := kernel.LifecyclePlan{EventType: "factor.recovery_capability_issued.v1", BeforeVersion: o.intent.Spec().ResetFactorAuthorityVersion, AfterVersion: o.intent.Spec().ResetFactorAuthorityVersion}
	return o, b, reg, life
}

// Only the private evidence algorithm is exercised here. This seam establishes
// no real journal fences, PostgreSQL immutability, atomicity or retained keys.
func issueExecutionRecoveryQuery(t *testing.T, original adminMFARecoveryIssueApprovalOriginal, binding identity.CommandBinding, reserved []byte, associated bool) func(context.Context, string, []any, ...any) error {
	t.Helper()
	read := recoveryCaptureReadStore(t, original).sql.query
	return func(ctx context.Context, sql string, args []any, dest ...any) error {
		switch sql {
		case adminMFARecoveryIssueApprovalObserveSQL:
			return read(ctx, sql, args, dest...)
		case adminMFARecoveryIssueExecutionOriginalSQL:
			want, err := original.args()
			if err != nil || !reflect.DeepEqual(args, want) || len(dest) != 1 {
				t.Fatal("original row comparison lost exact original custody")
			}
			if reserved == nil {
				*dest[0].(*[]byte) = nil
			} else {
				*dest[0].(*[]byte) = append([]byte{}, reserved...)
			}
			return nil
		case adminMFARecoveryIssueExecutionAssociationSQL:
			if len(args) != 2 || args[0] != string(binding.TenantID) || len(args[1].([]byte)) != 16 {
				t.Fatal("issue command association lookup changed scope")
			}
			if associated {
				*dest[0].(*bool) = true
				return nil
			}
			return pgx.ErrNoRows
		default:
			t.Fatal("recovery attempted an unexpected statement")
			return errors.New("unexpected statement")
		}
	}
}

func TestIssueExecutionRecoveryRequiresAffirmativeOriginalUnreservedRow(t *testing.T) {
	o, b, reg, life := issueExecutionRecoveryScope(t)
	query := issueExecutionRecoveryQuery(t, o, b, nil, false)
	status, err := recoverAdminMFARecoveryIssueParticipant(t.Context(), query, b, reg, life, o.reference, o.intent)
	if err != nil || status != kernel.RecoveryNotCommitted {
		t.Fatal("positive original unreserved custody lost", err)
	}
	matching, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	competing, err := base64.RawURLEncoding.Strict().DecodeString(string(o.intent.Spec().ResetCommandID))
	if err != nil {
		t.Fatal(err)
	}
	for name, reservation := range map[string][]byte{
		"matching": matching, "competing": competing, "malformed": {1, 2, 3}, "empty nonnull": {},
	} {
		t.Run(name, func(t *testing.T) {
			status, _ := recoverAdminMFARecoveryIssueParticipant(t.Context(), issueExecutionRecoveryQuery(t, o, b, reservation, false), b, reg, life, o.reference, o.intent)
			if status != kernel.RecoveryUnknown {
				t.Fatal("reserved or incompatible row manufactured noncommit")
			}
		})
	}
	status, err = recoverAdminMFARecoveryIssueParticipant(t.Context(), issueExecutionRecoveryQuery(t, o, b, nil, true), b, reg, life, o.reference, o.intent)
	if err != nil || status != kernel.RecoveryUnknown {
		t.Fatal("contradictory association manufactured noncommit", err)
	}
}

func TestIssueExecutionRecoveryRejectsForeignPolicyAndMalformedOriginalMetadata(t *testing.T) {
	o, b, reg, life := issueExecutionRecoveryScope(t)
	foreign := o
	foreign.policyVersion++
	status, err := recoverAdminMFARecoveryIssueParticipant(t.Context(), issueExecutionRecoveryQuery(t, foreign, b, nil, false), b, reg, life, o.reference, o.intent)
	if status != kernel.RecoveryUnknown || err != nil {
		t.Fatal("foreign policy row manufactured noncommit", err)
	}
	read := issueExecutionRecoveryQuery(t, o, b, nil, false)
	query := func(ctx context.Context, sql string, args []any, dest ...any) error {
		if err := read(ctx, sql, args, dest...); err != nil {
			return err
		}
		if sql == adminMFARecoveryIssueApprovalObserveSQL {
			*dest[3].(*string) = "04"
		}
		return nil
	}
	status, err = recoverAdminMFARecoveryIssueParticipant(t.Context(), query, b, reg, life, o.reference, o.intent)
	if status != kernel.RecoveryUnknown || err == nil {
		t.Fatal("noncanonical original capture metadata manufactured noncommit")
	}
}

func TestIssueExecutionRecoveryMissingAndUnreadableEvidenceNeverProvesNoncommit(t *testing.T) {
	o, b, reg, life := issueExecutionRecoveryScope(t)
	for _, missingStatement := range []string{adminMFARecoveryIssueApprovalObserveSQL, adminMFARecoveryIssueExecutionOriginalSQL} {
		for _, failure := range []error{pgx.ErrNoRows, errors.New("storage unavailable")} {
			original := issueExecutionRecoveryQuery(t, o, b, nil, false)
			query := func(ctx context.Context, sql string, args []any, dest ...any) error {
				if sql == missingStatement {
					return failure
				}
				return original(ctx, sql, args, dest...)
			}
			status, _ := recoverAdminMFARecoveryIssueParticipant(t.Context(), query, b, reg, life, o.reference, o.intent)
			if status != kernel.RecoveryUnknown {
				t.Fatal("missing/unreadable evidence manufactured noncommit")
			}
		}
	}
	original := issueExecutionRecoveryQuery(t, o, b, nil, false)
	query := func(ctx context.Context, sql string, args []any, dest ...any) error {
		if sql == adminMFARecoveryIssueExecutionAssociationSQL {
			return errors.New("unreadable association")
		}
		return original(ctx, sql, args, dest...)
	}
	if status, err := recoverAdminMFARecoveryIssueParticipant(t.Context(), query, b, reg, life, o.reference, o.intent); status != kernel.RecoveryUnknown || err == nil {
		t.Fatal("unreadable command association manufactured noncommit")
	}
}

func TestIssueExecutionRecoveryRejectsForeignScopeBeforeEvidenceRead(t *testing.T) {
	o, b, reg, life := issueExecutionRecoveryScope(t)
	deny := func(context.Context, string, []any, ...any) error {
		t.Fatal("foreign scope reached storage")
		return nil
	}
	for name, mutate := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan){
		"actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorID = "other"
		},
		"target": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.UserID = "other"
		},
		"tenant": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.TenantID = "other"
		},
		"capture command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.CommandID = o.reference.ID()
		},
		"reset command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.CommandID = o.intent.Spec().ResetCommandID
		},
		"owner": func(_ *identity.CommandBinding, r *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			r.Contributor.Owner = "other"
		},
		"factor mutation": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.AfterVersion++
		},
		"event": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventType = "factor.reset.v1"
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed, changedReg, changedLife := b, reg, life
			mutate(&changed, &changedReg, &changedLife)
			if status, err := recoverAdminMFARecoveryIssueParticipant(t.Context(), deny, changed, changedReg, changedLife, o.reference, o.intent); status != kernel.RecoveryUnknown || err == nil {
				t.Fatal("foreign native scope accepted")
			}
		})
	}
	if status, err := RecoverAdminMFARecoveryIssueParticipant(t.Context(), kernel.RecoveryWork{}, nil, o.reference, o.intent); status != kernel.RecoveryUnknown || err == nil {
		t.Fatal("zero borrowed Work invented evidence")
	}
	if status, err := recoverAdminMFARecoveryIssueParticipant(t.Context(), deny, b, reg, life, mfa.AdminMFARecoveryIssueApprovalReference{}, o.intent); status != kernel.RecoveryUnknown || err == nil {
		t.Fatal("missing original reference accepted")
	}
}

func TestIssueExecutionRecoveryCancellationCannotBecomeNoncommit(t *testing.T) {
	o, b, reg, life := issueExecutionRecoveryScope(t)
	ctx, cancel := context.WithCancel(t.Context())
	read := issueExecutionRecoveryQuery(t, o, b, nil, false)
	query := func(call context.Context, sql string, args []any, dest ...any) error {
		if sql == adminMFARecoveryIssueExecutionAssociationSQL {
			cancel()
		}
		return read(call, sql, args, dest...)
	}
	status, err := recoverAdminMFARecoveryIssueParticipant(ctx, query, b, reg, life, o.reference, o.intent)
	if status != kernel.RecoveryUnknown || !errors.Is(err, context.Canceled) {
		t.Fatal("late cancellation manufactured noncommit", err)
	}
}
