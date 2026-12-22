package mfapostgres

import (
	"context"
	"errors"
	"math"
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

func resetFactorEffectFixture(t *testing.T, target mfa.FactorTarget) adminMFAResetFactorEffect {
	t.Helper()
	spec := mfa.AdminMFAResetIntentSpec{TenantID: "tenant", UserID: "target", AdministratorID: "administrator", ApproverID: "approver", Target: target, FactorID: "AAAAAAAAAAAAAAAAAAAABA", ExpectedAuthorityVersion: 7, Reason: "verified recovery request"}
	if target == mfa.AllFactors {
		spec.FactorID = ""
	}
	intent, err := mfa.NewAdminMFAResetIntent(spec)
	if err != nil {
		t.Fatal(err)
	}
	e := adminMFAResetFactorEffect{
		command: identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: spec.TenantID, UserID: spec.UserID, ActorID: spec.AdministratorID, ActorKind: authorization.SubjectUser, OperationID: "identity.admin.mfa-reset"},
		intent:  intent, before: 7, activeBefore: 1,
		factors:      []adminMFAResetEffectRow{{id: "AAAAAAAAAAAAAAAAAAAABA", method: "totp", state: 2, version: 5}},
		recoverySets: []adminMFAResetEffectRow{{id: "AAAAAAAAAAAAAAAAAAAABQ", state: 2, version: 3}},
		devices:      []adminMFAResetEffectRow{{id: "AAAAAAAAAAAAAAAAAAAABg", state: 2, version: 9}},
	}
	if target == mfa.AllFactors {
		e.factors = append(e.factors, adminMFAResetEffectRow{id: "AAAAAAAAAAAAAAAAAAAABw", method: "otp", state: 1, version: 2})
	}
	return e
}

func TestAdminMFAResetFactorEffectStagesExactNativeErasureAndOneAuthorityIncrement(t *testing.T) {
	for _, target := range []mfa.FactorTarget{mfa.OneFactor, mfa.AllFactors} {
		e := resetFactorEffectFixture(t, target)
		var statements []string
		var authorityArgs []any
		store := adminMFAResetFactorEffectStore{exec: func(_ context.Context, sql string, args ...any) (int64, error) {
			statements = append(statements, sql)
			if sql == adminMFAResetEffectAdvanceSQL {
				authorityArgs = args
			}
			return 1, nil
		}}
		if err := stageAdminMFAResetFactorEffect(context.Background(), store, e); err != nil {
			t.Fatal(err)
		}
		want := []string{adminMFAResetEffectTOTPEraseSQL}
		if target == mfa.AllFactors {
			want = append(want, adminMFAResetEffectOTPEraseSQL)
		}
		want = append(want, adminMFAResetEffectRecoveryRetireSQL, adminMFAResetEffectDeviceRevokeSQL, adminMFAResetEffectAdvanceSQL)
		if !reflect.DeepEqual(statements, want) || !reflect.DeepEqual(authorityArgs, []any{"tenant", "target", "7", int32(1), int32(0)}) {
			t.Fatal("stage changed selected rows or advanced aggregate authority more than once")
		}
	}
}

func TestAdminMFAResetFactorEffectRejectsForeignScopeUnsupportedMethodsAndBadCountsBeforeWriting(t *testing.T) {
	for name, mutate := range map[string]func(*adminMFAResetFactorEffect){
		"foreign tenant":          func(e *adminMFAResetFactorEffect) { e.command.TenantID = "foreign" },
		"foreign user":            func(e *adminMFAResetFactorEffect) { e.command.UserID = "foreign" },
		"foreign actor":           func(e *adminMFAResetFactorEffect) { e.command.ActorID = "foreign" },
		"self-service":            func(e *adminMFAResetFactorEffect) { e.command.OperationID = "identity.mfa.disable" },
		"no authority":            func(e *adminMFAResetFactorEffect) { e.before = 0 },
		"different authority":     func(e *adminMFAResetFactorEffect) { e.before++ },
		"exhausted row":           func(e *adminMFAResetFactorEffect) { e.factors[0].version = math.MaxUint64 },
		"terminal row":            func(e *adminMFAResetFactorEffect) { e.factors[0].state = 3 },
		"external key":            func(e *adminMFAResetFactorEffect) { e.factors[0].method = "security-key" },
		"duplicate factor":        func(e *adminMFAResetFactorEffect) { e.factors = append(e.factors, e.factors[0]) },
		"wrong factor":            func(e *adminMFAResetFactorEffect) { e.factors[0].id = "AAAAAAAAAAAAAAAAAAAACA" },
		"missing factor":          func(e *adminMFAResetFactorEffect) { e.factors = nil },
		"impossible active count": func(e *adminMFAResetFactorEffect) { e.activeBefore = 0 },
		"invalid device state":    func(e *adminMFAResetFactorEffect) { e.devices[0].state = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			e := resetFactorEffectFixture(t, mfa.OneFactor)
			mutate(&e)
			writes := 0
			store := adminMFAResetFactorEffectStore{exec: func(context.Context, string, ...any) (int64, error) { writes++; return 1, nil }}
			if err := stageAdminMFAResetFactorEffect(context.Background(), store, e); err == nil || writes != 0 {
				t.Fatal("invalid effect started mutation")
			}
		})
	}
}

func TestAdminMFAResetFactorEffectOnePreservesUnselectedActiveFactorCount(t *testing.T) {
	e := resetFactorEffectFixture(t, mfa.OneFactor)
	e.activeBefore = 3
	var after int32
	store := adminMFAResetFactorEffectStore{exec: func(_ context.Context, sql string, args ...any) (int64, error) {
		if sql == adminMFAResetEffectAdvanceSQL {
			after = args[4].(int32)
		}
		return 1, nil
	}}
	if err := stageAdminMFAResetFactorEffect(context.Background(), store, e); err != nil || after != 2 {
		t.Fatal("one-scope reset removed unrelated active authority", err)
	}
}

func TestAdminMFAResetFactorEffectAllRequiresCompleteNativeActiveCount(t *testing.T) {
	e := resetFactorEffectFixture(t, mfa.AllFactors)
	e.activeBefore++
	if err := e.validate(); err == nil {
		t.Fatal("all-scope projection silently omitted an active factor")
	}
}

func TestAdminMFAResetFactorEffectConflictStopsFurtherStaging(t *testing.T) {
	e := resetFactorEffectFixture(t, mfa.AllFactors)
	writes := 0
	store := adminMFAResetFactorEffectStore{exec: func(context.Context, string, ...any) (int64, error) { writes++; return 0, nil }}
	var conflict identity.ConflictError
	if err := stageAdminMFAResetFactorEffect(context.Background(), store, e); !errors.As(err, &conflict) || writes != 1 {
		t.Fatal("row conflict did not stop provisional staging")
	}
	// Already staged changes require owning Work rollback; this test does not
	// claim a mock callback proves transaction atomicity or rollback behavior.
}

type resetEffectRowsFixture struct {
	values [][]any
	offset int
	closed bool
}

func (r *resetEffectRowsFixture) Next() bool {
	if r.offset >= len(r.values) {
		return false
	}
	r.offset++
	return true
}
func (r *resetEffectRowsFixture) Scan(dest ...any) error {
	for i, value := range r.values[r.offset-1] {
		reflect.ValueOf(dest[i]).Elem().Set(reflect.ValueOf(value))
	}
	return nil
}
func (*resetEffectRowsFixture) Err() error { return nil }
func (r *resetEffectRowsFixture) Close()   { r.closed = true }

func TestAdminMFAResetFactorEffectLockDeniesExternalAllBeforeMutation(t *testing.T) {
	e := resetFactorEffectFixture(t, mfa.AllFactors)
	writes, queries := 0, 0
	store := adminMFAResetFactorEffectStore{
		query: func(context.Context, string, ...any) (adminMFAResetEffectRows, error) {
			queries++
			return &resetEffectRowsFixture{values: [][]any{{"7", int32(1), true}}}, nil
		},
		exec: func(context.Context, string, ...any) (int64, error) { writes++; return 1, nil },
	}
	if _, err := lockAdminMFAResetFactorEffect(context.Background(), store, e.command, e.intent, FactorProfiles{}); !errors.Is(err, identity.ForbiddenError{}) || queries != 1 || writes != 0 {
		t.Fatal("native-all silently selected external key scope")
	}
}

func TestAdminMFAResetFactorEffectLockBindsExactOneAndNativeAllProjection(t *testing.T) {
	for _, target := range []mfa.FactorTarget{mfa.OneFactor, mfa.AllFactors} {
		want := resetFactorEffectFixture(t, target)
		store := adminMFAResetFactorEffectStore{
			query: func(_ context.Context, sql string, args ...any) (adminMFAResetEffectRows, error) {
				if args[0] != "tenant" || args[1] != "target" {
					t.Fatal("lock query changed tenant or target")
				}
				rows := &resetEffectRowsFixture{}
				switch sql {
				case adminMFAResetEffectAuthoritySQL:
					rows.values = [][]any{{"7", int32(1), false}}
				case adminMFAResetEffectTOTPLockSQL, adminMFAResetEffectOTPLockSQL:
					factor := ""
					if target == mfa.OneFactor {
						factor = "AAAAAAAAAAAAAAAAAAAABA"
					}
					if args[2] != factor {
						t.Fatal("lock query changed exact one/all selection")
					}
					if sql == adminMFAResetEffectTOTPLockSQL {
						rows.values = [][]any{{"AAAAAAAAAAAAAAAAAAAABA", int16(2), "5"}}
					}
					if sql == adminMFAResetEffectOTPLockSQL && target == mfa.AllFactors {
						rows.values = [][]any{{"AAAAAAAAAAAAAAAAAAAABw", int16(1), "2"}}
					}
				case adminMFAResetEffectRecoveryLockSQL:
					rows.values = [][]any{{"AAAAAAAAAAAAAAAAAAAABQ", int16(2), "3"}}
				case adminMFAResetEffectDeviceLockSQL:
					rows.values = [][]any{{"AAAAAAAAAAAAAAAAAAAABg", int16(2), "9"}}
				default:
					t.Fatal("unexpected lock query")
				}
				return rows, nil
			},
			exec: func(context.Context, string, ...any) (int64, error) {
				t.Fatal("lock phase mutated storage")
				return 0, nil
			},
		}
		got, err := lockAdminMFAResetFactorEffect(context.Background(), store, want.command, want.intent, FactorProfiles{})
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("lock lost exact provisional native scope: %v", err)
		}
	}
}

func TestAdminMFAResetFactorEffectLockRejectsOverBoundBeforeMutation(t *testing.T) {
	e := resetFactorEffectFixture(t, mfa.AllFactors)
	writes := 0
	store := adminMFAResetFactorEffectStore{
		query: func(_ context.Context, sql string, _ ...any) (adminMFAResetEffectRows, error) {
			if sql == adminMFAResetEffectAuthoritySQL {
				return &resetEffectRowsFixture{values: [][]any{{"7", int32(1), false}}}, nil
			}
			rows := make([][]any, 65)
			for i := range rows {
				rows[i] = []any{"AAAAAAAAAAAAAAAAAAAABA", int16(2), "1"}
			}
			return &resetEffectRowsFixture{values: rows}, nil
		},
		exec: func(context.Context, string, ...any) (int64, error) { writes++; return 1, nil },
	}
	if _, err := lockAdminMFAResetFactorEffect(context.Background(), store, e.command, e.intent, FactorProfiles{}); err == nil || writes != 0 {
		t.Fatal("over-bound selection reached mutation")
	}
}

func TestAdminMFAResetFactorEffectCancellationDoesNotWrite(t *testing.T) {
	e := resetFactorEffectFixture(t, mfa.OneFactor)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	writes := 0
	store := adminMFAResetFactorEffectStore{exec: func(context.Context, string, ...any) (int64, error) { writes++; return 1, nil }}
	if err := stageAdminMFAResetFactorEffect(ctx, store, e); !errors.Is(err, context.Canceled) || writes != 0 {
		t.Fatal("canceled effect changed storage")
	}
}
