package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/jackc/pgx/v5"
)

func resetApprovalOriginalFixture(t *testing.T) adminMFAResetApprovalOriginal {
	t.Helper()
	ref, err := mfa.ParseAdminMFAResetApprovalReference("AAAAAAAAAAAAAAAAAAAABQ")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := mfa.NewAdminMFAResetIntent(mfa.AdminMFAResetIntentSpec{TenantID: "tenant", UserID: "target", AdministratorID: "administrator", ApproverID: "approver", Target: mfa.OneFactor, FactorID: "AAAAAAAAAAAAAAAAAAAABA", ExpectedAuthorityVersion: 7, Reason: "verified recovery request"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	return adminMFAResetApprovalOriginal{reference: ref, intent: intent, policyID: "recovery-policy", policyVersion: 3, authorityNamespace: "identity", approverUserVersion: 4, approverAuthorityVersion: 5, capturedAt: now, validUntil: now.Add(time.Minute)}
}

func resetApprovalCommandFixture(o adminMFAResetApprovalOriginal) identity.CommandBinding {
	s := o.intent.Spec()
	return identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: s.TenantID, UserID: s.UserID, ActorID: s.AdministratorID, ActorKind: authorization.SubjectUser, OperationID: "identity.admin.mfa-reset", PolicyID: o.policyID, PolicyVersion: o.policyVersion}
}

func TestAdminMFAResetApprovalDigestBindsEveryApprovedIntentField(t *testing.T) {
	o := resetApprovalOriginalFixture(t)
	original, err := o.digest()
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*mfa.AdminMFAResetIntentSpec){
		"tenant":    func(s *mfa.AdminMFAResetIntentSpec) { s.TenantID = "other-tenant" },
		"target":    func(s *mfa.AdminMFAResetIntentSpec) { s.UserID = "other-target" },
		"initiator": func(s *mfa.AdminMFAResetIntentSpec) { s.AdministratorID = "other-admin" },
		"approver":  func(s *mfa.AdminMFAResetIntentSpec) { s.ApproverID = "other-approver" },
		"all scope": func(s *mfa.AdminMFAResetIntentSpec) { s.Target = mfa.AllFactors; s.FactorID = "" },
		"factor":    func(s *mfa.AdminMFAResetIntentSpec) { s.FactorID = "AAAAAAAAAAAAAAAAAAAABg" },
		"authority": func(s *mfa.AdminMFAResetIntentSpec) { s.ExpectedAuthorityVersion++ },
		"reason":    func(s *mfa.AdminMFAResetIntentSpec) { s.Reason = "different reason" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := o
			spec := o.intent.Spec()
			mutate(&spec)
			changed.intent, err = mfa.NewAdminMFAResetIntent(spec)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := changed.digest()
			if err != nil || digest == original {
				t.Fatalf("changed approved intent was not bound: %v", err)
			}
		})
	}
}

func TestAdminMFAResetApprovalOriginalRejectsAbsentAuthorityAndLossyCutoff(t *testing.T) {
	original := resetApprovalOriginalFixture(t)
	for name, mutate := range map[string]func(*adminMFAResetApprovalOriginal){
		"zero reference":  func(o *adminMFAResetApprovalOriginal) { o.reference = mfa.AdminMFAResetApprovalReference{} },
		"zero intent":     func(o *adminMFAResetApprovalOriginal) { o.intent = mfa.AdminMFAResetIntent{} },
		"policy":          func(o *adminMFAResetApprovalOriginal) { o.policyID = "" },
		"policy version":  func(o *adminMFAResetApprovalOriginal) { o.policyVersion = 0 },
		"namespace":       func(o *adminMFAResetApprovalOriginal) { o.authorityNamespace = "" },
		"user epoch":      func(o *adminMFAResetApprovalOriginal) { o.approverUserVersion = 0 },
		"authority epoch": func(o *adminMFAResetApprovalOriginal) { o.approverAuthorityVersion = 0 },
		"zero capture":    func(o *adminMFAResetApprovalOriginal) { o.capturedAt = time.Time{} },
		"zero cutoff":     func(o *adminMFAResetApprovalOriginal) { o.validUntil = time.Time{} },
		"exact cutoff":    func(o *adminMFAResetApprovalOriginal) { o.validUntil = o.capturedAt },
		"lossy capture":   func(o *adminMFAResetApprovalOriginal) { o.capturedAt = o.capturedAt.Add(time.Nanosecond) },
		"lossy cutoff":    func(o *adminMFAResetApprovalOriginal) { o.validUntil = o.validUntil.Add(time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			o := original
			mutate(&o)
			if o.validate() == nil {
				t.Fatal("invalid original custody accepted")
			}
			if args, err := o.args(); err == nil || args != nil {
				t.Fatal("invalid original emitted storage arguments")
			}
		})
	}
}

// This in-memory SQL seam tests the private storage algorithm, not PostgreSQL
// locking, rollback, authentication, plans or native Work admission. No probe
// claims to issue an approval. Production has no exported route to this store.
type resetApprovalSQLFixture struct {
	originalArgs  []any
	reserved      []byte
	now           time.Time
	reserveWrites int
	queryErr      error
}

func newResetApprovalSQLFixture(t *testing.T, o adminMFAResetApprovalOriginal) *resetApprovalSQLFixture {
	t.Helper()
	args, err := o.args()
	if err != nil {
		t.Fatal(err)
	}
	return &resetApprovalSQLFixture{originalArgs: args, now: o.capturedAt.Add(time.Second)}
}

func (f *resetApprovalSQLFixture) store() adminMFAResetApprovalStore {
	return adminMFAResetApprovalStore{sql: totpAttemptSQL{
		query: func(ctx context.Context, sql string, args []any, dest ...any) error {
			if f.queryErr != nil {
				return f.queryErr
			}
			switch sql {
			case adminMFAResetApprovalLockSQL:
				if !reflect.DeepEqual(args, f.originalArgs) {
					return pgx.ErrNoRows
				}
				*dest[0].(*[]byte) = append([]byte(nil), f.reserved...)
			case `SELECT clock_timestamp()`:
				*dest[0].(*time.Time) = f.now
			default:
				return errors.New("unexpected storage statement")
			}
			return nil
		},
		exec: func(ctx context.Context, sql string, args ...any) (int64, error) {
			switch sql {
			case adminMFAResetApprovalInsertSQL:
				return 0, nil // Existing retained row: must match without update.
			case adminMFAResetApprovalReserveSQL:
				if len(args) != 17 || !reflect.DeepEqual(args[:16], f.originalArgs) || f.reserved != nil {
					return 0, nil
				}
				f.reserved = append([]byte(nil), args[16].([]byte)...)
				f.reserveWrites++
				return 1, nil
			}
			return 0, errors.New("unexpected storage statement")
		},
	}}
}

func TestAdminMFAResetApprovalRetainCannotRenewOriginal(t *testing.T) {
	o := resetApprovalOriginalFixture(t)
	f := newResetApprovalSQLFixture(t, o)
	if err := retainAdminMFAResetApproval(context.Background(), f.store(), o); err != nil {
		t.Fatal(err)
	}
	changed := o
	changed.validUntil = o.validUntil.Add(time.Second)
	if err := retainAdminMFAResetApproval(context.Background(), f.store(), changed); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatalf("existing approval deadline renewed: %v", err)
	}
	if f.reserveWrites != 0 {
		t.Fatal("retention reserved approval")
	}
}

func TestAdminMFAResetApprovalOriginalMatchRejectsChangedCustody(t *testing.T) {
	o := resetApprovalOriginalFixture(t)
	for name, mutate := range map[string]func(*adminMFAResetApprovalOriginal){
		"policy":          func(r *adminMFAResetApprovalOriginal) { r.policyID = "other-policy" },
		"policy revision": func(r *adminMFAResetApprovalOriginal) { r.policyVersion++ },
		"namespace":       func(r *adminMFAResetApprovalOriginal) { r.authorityNamespace = "other" },
		"user epoch":      func(r *adminMFAResetApprovalOriginal) { r.approverUserVersion++ },
		"authority epoch": func(r *adminMFAResetApprovalOriginal) { r.approverAuthorityVersion++ },
		"capture":         func(r *adminMFAResetApprovalOriginal) { r.capturedAt = r.capturedAt.Add(time.Second) },
		"cutoff":          func(r *adminMFAResetApprovalOriginal) { r.validUntil = r.validUntil.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newResetApprovalSQLFixture(t, o)
			changed := o
			mutate(&changed)
			if err := retainAdminMFAResetApproval(context.Background(), f.store(), changed); !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatalf("changed custody accepted: %v", err)
			}
		})
	}
}

func TestAdminMFAResetApprovalReservationIsExactAndNotReusable(t *testing.T) {
	o := resetApprovalOriginalFixture(t)
	f := newResetApprovalSQLFixture(t, o)
	command := resetApprovalCommandFixture(o)
	if err := reserveOriginalAdminMFAResetApproval(context.Background(), f.store(), o, command); err != nil {
		t.Fatal(err)
	}
	if err := reserveOriginalAdminMFAResetApproval(context.Background(), f.store(), o, command); err != nil || f.reserveWrites != 1 {
		t.Fatalf("exact retry rewrote original reservation: %v", err)
	}
	other := command
	other.CommandID = "AAAAAAAAAAAAAAAAAAAAAg"
	if err := reserveOriginalAdminMFAResetApproval(context.Background(), f.store(), o, other); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatalf("another reset reused approval: %v", err)
	}
	if got := identity.CommandID(base64.RawURLEncoding.EncodeToString(f.reserved)); got != command.CommandID {
		t.Fatal("original reservation changed")
	}
}

func TestAdminMFAResetApprovalReservationChecksTimeAfterLock(t *testing.T) {
	o := resetApprovalOriginalFixture(t)
	for _, now := range []time.Time{o.capturedAt.Add(-time.Microsecond), o.validUntil, o.validUntil.Add(time.Second)} {
		f := newResetApprovalSQLFixture(t, o)
		f.now = now
		if err := reserveOriginalAdminMFAResetApproval(context.Background(), f.store(), o, resetApprovalCommandFixture(o)); !errors.Is(err, identity.ForbiddenError{}) || f.reserveWrites != 0 {
			t.Fatalf("non-current approval reserved: %v", err)
		}
	}
}

func TestAdminMFAResetApprovalReservationRejectsForeignOperationActorTargetAndPolicy(t *testing.T) {
	o := resetApprovalOriginalFixture(t)
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"tenant":          func(b *identity.CommandBinding) { b.TenantID = "other" },
		"target":          func(b *identity.CommandBinding) { b.UserID = "other" },
		"actor":           func(b *identity.CommandBinding) { b.ActorID = "other" },
		"non-human":       func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectAPIKey },
		"self-service":    func(b *identity.CommandBinding) { b.OperationID = "identity.mfa.disable" },
		"impersonation":   func(b *identity.CommandBinding) { b.OperationID = "identity.impersonation.start" },
		"recovery issue":  func(b *identity.CommandBinding) { b.OperationID = "identity.admin.mfa-recovery-issue" },
		"policy":          func(b *identity.CommandBinding) { b.PolicyVersion++ },
		"missing command": func(b *identity.CommandBinding) { b.CommandID = "" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newResetApprovalSQLFixture(t, o)
			command := resetApprovalCommandFixture(o)
			mutate(&command)
			if err := reserveOriginalAdminMFAResetApproval(context.Background(), f.store(), o, command); err == nil || f.reserveWrites != 0 {
				t.Fatal("foreign reset scope reserved approval")
			}
		})
	}
}

func TestAdminMFAResetApprovalCancellationDoesNotReserve(t *testing.T) {
	o := resetApprovalOriginalFixture(t)
	f := newResetApprovalSQLFixture(t, o)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := reserveOriginalAdminMFAResetApproval(ctx, f.store(), o, resetApprovalCommandFixture(o)); !errors.Is(err, context.Canceled) || f.reserveWrites != 0 {
		t.Fatal("canceled operation reserved approval")
	}
}
