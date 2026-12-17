package mfapostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"math"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func resetRecoveryScopeFixture() (identity.CommandBinding, kernel.FeatureRegistration, kernel.LifecyclePlan) {
	op := adminMFAResetOperation()
	binding := identity.CommandBinding{TenantID: "tenant", UserID: "target", ActorID: "administrator", ActorKind: authorization.SubjectUser,
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", RecordID: "target", PolicyID: "recovery-policy", PolicyVersion: 3,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: "reset-original"}
	registration := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: op}
	return binding, registration, kernel.LifecyclePlan{EventType: "factor.reset.v1", BeforeVersion: 7, AfterVersion: 8}
}

func TestAdminMFAResetRecoveryClassifiesOnlyExactNativeAbsence(t *testing.T) {
	for _, mode := range []string{"absent", "association", "contradiction", "read-error"} {
		t.Run(mode, func(t *testing.T) {
			binding, registration, life := resetRecoveryScopeFixture()
			commandID, _ := base64.RawURLEncoding.Strict().DecodeString(string(binding.CommandID))
			calls := 0
			query := func(_ context.Context, sql string, args []any, dest ...any) error {
				calls++
				if sql != adminMFAResetRecoveryReservationSQL || len(args) != 2 || args[0] != string(binding.TenantID) || !bytes.Equal(args[1].([]byte), commandID) || len(dest) != 1 {
					t.Fatal("recovery did not use only tenant+original reserved command lookup")
				}
				switch mode {
				case "absent":
					return pgx.ErrNoRows
				case "association":
					*dest[0].(*bool) = true
					return nil
				case "contradiction":
					*dest[0].(*bool) = false
					return nil
				default:
					return errors.New("synthetic database failure")
				}
			}
			status, err := recoverAdminMFAResetParticipant(context.Background(), query, binding, registration, life)
			if calls != 1 || status == kernel.RecoveryCommitted {
				t.Fatal("native recovery invented committed evidence")
			}
			switch mode {
			case "absent":
				if status != kernel.RecoveryNotCommitted || err != nil {
					t.Fatal("exact native absence lost", status, err)
				}
			case "association":
				if status != kernel.RecoveryUnknown || err != nil {
					t.Fatal("association manufactured an outcome", status, err)
				}
			default:
				if status != kernel.RecoveryUnknown || err == nil {
					t.Fatal("contradiction/read failure became absence", status, err)
				}
			}
		})
	}
}

func TestAdminMFAResetRecoveryRejectsForeignHistoricalScopeBeforeRead(t *testing.T) {
	for name, mutate := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan){
		"zero tenant": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.TenantID = ""
		},
		"zero target": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.UserID = ""
		},
		"other record": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.RecordID = "other"
		},
		"non-human": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.ActorKind = authorization.SubjectAPIKey
		},
		"no command": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.CommandID = ""
		},
		"other operation": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.OperationID = "identity.mfa.disable"
		},
		"approval capture": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.OperationID = "identity.mfa.admin-reset-approval"
		},
		"recovery issue": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			b.OperationID = "identity.admin.mfa-recovery-issue"
		},
		"foreign contributor": func(_ *identity.CommandBinding, r *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			r.Contributor.Owner = "identity/impersonation/postgres"
		},
		"foreign schema": func(_ *identity.CommandBinding, r *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
			r.Operation.SchemaVersion++
		},
		"other event": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventType = "factor.disabled.v1"
		},
		"other slot": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.EventIndex++
		},
		"zero predecessor": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.BeforeVersion = 0
			l.AfterVersion = 1
		},
		"version jump": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.AfterVersion++
		},
		"version overflow": func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
			l.BeforeVersion = math.MaxUint64
			l.AfterVersion = 0
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, r, life := resetRecoveryScopeFixture()
			mutate(&b, &r, &life)
			query := func(context.Context, string, []any, ...any) error {
				t.Fatal("foreign recovery reached native read")
				return nil
			}
			status, err := recoverAdminMFAResetParticipant(context.Background(), query, b, r, life)
			if status != kernel.RecoveryUnknown || err == nil {
				t.Fatal("foreign recovery gained outcome evidence")
			}
		})
	}
}

func TestAdminMFAResetRecoveryPreservesCancellationAndRequiresActualWork(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		status, err := RecoverAdminMFAResetParticipant(ctx, kernel.RecoveryWork{}, nil)
		if status != kernel.RecoveryUnknown || err == nil {
			t.Fatal("unowned recovery gained outcome evidence")
		}
	}
	b, r, life := resetRecoveryScopeFixture()
	ctx, cancel := context.WithCancel(context.Background())
	query := func(context.Context, string, []any, ...any) error { cancel(); return pgx.ErrNoRows }
	status, err := recoverAdminMFAResetParticipant(ctx, query, b, r, life)
	if status != kernel.RecoveryUnknown || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation was reported as native absence")
	}
	status, err = RecoverAdminMFAResetParticipant(ctx, kernel.RecoveryWork{}, nil)
	if status != kernel.RecoveryUnknown || !errors.Is(err, context.Canceled) {
		t.Fatal("recovery lost cancellation")
	}
	status, err = recoverAdminMFAResetParticipant(context.Background(), nil, b, r, life)
	if status != kernel.RecoveryUnknown || err == nil {
		t.Fatal("missing reader gained outcome evidence")
	}
}

func TestAdminMFAResetRecoveryAcceptsHistoricalFullWidthSuccessor(t *testing.T) {
	b, r, life := resetRecoveryScopeFixture()
	life.BeforeVersion, life.AfterVersion = math.MaxUint64-1, math.MaxUint64
	query := func(context.Context, string, []any, ...any) error { return pgx.ErrNoRows }
	status, err := recoverAdminMFAResetParticipant(context.Background(), query, b, r, life)
	if status != kernel.RecoveryNotCommitted || err != nil {
		t.Fatal("full-width original history was truncated", status, err)
	}
}
