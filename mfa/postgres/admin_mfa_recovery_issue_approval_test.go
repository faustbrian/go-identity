package mfapostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/jackc/pgx/v5"
)

func recoveryIssueApprovalOriginalFixture(t *testing.T) adminMFARecoveryIssueApprovalOriginal {
	t.Helper()
	ref, err := mfa.ParseAdminMFARecoveryIssueApprovalReference("mfa-recovery-issue-approval.v1.AAAAAAAAAAAAAAAAAAAABQ")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := mfa.NewAdminMFARecoveryIssueIntent(mfa.AdminMFARecoveryIssueIntentSpec{
		TenantID: "tenant", UserID: "target", AdministratorID: "administrator", ApproverID: "approver",
		ResetCommandID: "AAAAAAAAAAAAAAAAAAAAAQ", ResetFactorAuthorityVersion: 8,
		ResetCascadeID: "AAAAAAAAAAAAAAAAAAAABA", ResetCascadeGeneration: 1,
		IdentifierKind: identity.IdentifierEmail, IdentifierID: "verified-channel", IdentifierVersion: 3, VerificationVersion: 5,
		Reason: "separately approved recovery issuance",
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	return adminMFARecoveryIssueApprovalOriginal{
		reference: ref, intent: intent, policyID: "recovery-policy", policyVersion: 3,
		authorityNamespace: "identity", approverUserVersion: 4, approverAuthorityVersion: 5,
		capturedAt: now, validUntil: now.Add(time.Minute),
	}
}

func recoveryIssueApprovalCommandFixture(o adminMFARecoveryIssueApprovalOriginal) identity.CommandBinding {
	s := o.intent.Spec()
	return identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAABg", TenantID: s.TenantID, UserID: s.UserID,
		ActorID: s.AdministratorID, ActorKind: authorization.SubjectUser,
		OperationID: "identity.admin.mfa-recovery-issue", PolicyID: o.policyID, PolicyVersion: o.policyVersion,
		SchemaID: "mfa-admin-recovery-issue", SchemaVersion: 1, CorrelationID: "correlation", RecordID: string(s.UserID),
	}
}

func TestAdminMFARecoveryIssueApprovalRejectsAbsentOrLossyOriginalCustody(t *testing.T) {
	original := recoveryIssueApprovalOriginalFixture(t)
	for name, mutate := range map[string]func(*adminMFARecoveryIssueApprovalOriginal){
		"reference": func(o *adminMFARecoveryIssueApprovalOriginal) {
			o.reference = mfa.AdminMFARecoveryIssueApprovalReference{}
		},
		"intent":         func(o *adminMFARecoveryIssueApprovalOriginal) { o.intent = mfa.AdminMFARecoveryIssueIntent{} },
		"policy":         func(o *adminMFARecoveryIssueApprovalOriginal) { o.policyID = "" },
		"revision":       func(o *adminMFARecoveryIssueApprovalOriginal) { o.policyVersion = 0 },
		"namespace":      func(o *adminMFARecoveryIssueApprovalOriginal) { o.authorityNamespace = "" },
		"user epoch":     func(o *adminMFARecoveryIssueApprovalOriginal) { o.approverUserVersion = 0 },
		"authority":      func(o *adminMFARecoveryIssueApprovalOriginal) { o.approverAuthorityVersion = 0 },
		"capture":        func(o *adminMFARecoveryIssueApprovalOriginal) { o.capturedAt = time.Time{} },
		"cutoff":         func(o *adminMFARecoveryIssueApprovalOriginal) { o.validUntil = time.Time{} },
		"equal cutoff":   func(o *adminMFARecoveryIssueApprovalOriginal) { o.validUntil = o.capturedAt },
		"lossy capture":  func(o *adminMFARecoveryIssueApprovalOriginal) { o.capturedAt = o.capturedAt.Add(time.Nanosecond) },
		"lossy deadline": func(o *adminMFARecoveryIssueApprovalOriginal) { o.validUntil = o.validUntil.Add(time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			o := original
			mutate(&o)
			if o.validate() == nil {
				t.Fatal("incomplete original custody accepted")
			}
			if args, err := o.args(); err == nil || args != nil {
				t.Fatal("invalid custody emitted storage arguments")
			}
		})
	}
}

func TestAdminMFARecoveryIssueApprovalStoresCanonicalIssueDigestNotReason(t *testing.T) {
	o := recoveryIssueApprovalOriginalFixture(t)
	args, err := o.args()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := o.intent.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 21 || !bytes.Equal(args[13].([]byte), digest[:]) || args[6] != "8" || args[8] != "1" || args[9] != "email" || args[10] != "verified-channel" || args[11] != "3" || args[12] != "5" {
		t.Fatal("storage lost exact generation/channel or canonical issue digest")
	}
	for _, arg := range args {
		if text, ok := arg.(string); ok && strings.Contains(text, o.intent.Spec().Reason) {
			t.Fatal("sensitive reason was persisted instead of its canonical binding")
		}
	}
}

// This seam checks only the private storage algorithm and argument matching.
// It proves no PostgreSQL constraints, locks, rollback, authentication, committed
// reset generation, keyed journal admission, or successful recovery issuance.
type recoveryIssueApprovalSQLFixture struct {
	originalArgs []any
	reserved     []byte
	now          time.Time
	afterLock    func()
	writes       int
	queryError   error
}

func newRecoveryIssueApprovalSQLFixture(t *testing.T, o adminMFARecoveryIssueApprovalOriginal) *recoveryIssueApprovalSQLFixture {
	t.Helper()
	args, err := o.args()
	if err != nil {
		t.Fatal(err)
	}
	return &recoveryIssueApprovalSQLFixture{originalArgs: args, now: o.capturedAt.Add(time.Second)}
}

func (f *recoveryIssueApprovalSQLFixture) store() adminMFARecoveryIssueApprovalStore {
	return adminMFARecoveryIssueApprovalStore{sql: totpAttemptSQL{
		query: func(_ context.Context, sql string, args []any, dest ...any) error {
			if f.queryError != nil {
				return f.queryError
			}
			switch sql {
			case adminMFARecoveryIssueApprovalLockSQL:
				if !reflect.DeepEqual(args, f.originalArgs) {
					return pgx.ErrNoRows
				}
				*dest[0].(*[]byte) = append([]byte(nil), f.reserved...)
				if f.afterLock != nil {
					f.afterLock()
				}
			case `SELECT clock_timestamp()`:
				*dest[0].(*time.Time) = f.now
			default:
				return errors.New("unexpected storage statement")
			}
			return nil
		},
		exec: func(_ context.Context, sql string, args ...any) (int64, error) {
			switch sql {
			case adminMFARecoveryIssueApprovalInsertSQL:
				return 0, nil // Existing retained row: must match without update.
			case adminMFARecoveryIssueApprovalReserveSQL:
				if len(args) != 22 || !reflect.DeepEqual(args[:21], f.originalArgs) || f.reserved != nil {
					return 0, nil
				}
				f.reserved = append([]byte(nil), args[21].([]byte)...)
				f.writes++
				return 1, nil
			default:
				return 0, errors.New("unexpected storage statement")
			}
		},
	}}
}

func TestAdminMFARecoveryIssueApprovalRetainMatchesOriginalWithoutRenewal(t *testing.T) {
	o := recoveryIssueApprovalOriginalFixture(t)
	f := newRecoveryIssueApprovalSQLFixture(t, o)
	if err := retainAdminMFARecoveryIssueApproval(t.Context(), f.store(), o); err != nil {
		t.Fatal(err)
	}
	changed := o
	changed.validUntil = changed.validUntil.Add(time.Second)
	if err := retainAdminMFARecoveryIssueApproval(t.Context(), f.store(), changed); !errors.Is(err, identity.ForbiddenError{}) || f.writes != 0 {
		t.Fatal("retention renewed or reserved original approval")
	}
}

func TestAdminMFARecoveryIssueApprovalMatchesAllIntentAndCapturedBindings(t *testing.T) {
	o := recoveryIssueApprovalOriginalFixture(t)
	for name, mutate := range map[string]func(*mfa.AdminMFARecoveryIssueIntentSpec){
		"tenant":             func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.TenantID = "other-tenant" },
		"target":             func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.UserID = "other-target" },
		"administrator":      func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.AdministratorID = "other-administrator" },
		"approver":           func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ApproverID = "other-approver" },
		"reset command":      func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCommandID = "AAAAAAAAAAAAAAAAAAAACQ" },
		"factor successor":   func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetFactorAuthorityVersion++ },
		"cascade":            func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCascadeID = "AAAAAAAAAAAAAAAAAAAACg" },
		"cascade generation": func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCascadeGeneration++ },
		"channel":            func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierKind = identity.IdentifierPhone },
		"identifier":         func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierID = "other-verified-channel" },
		"identifier version": func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierVersion++ },
		"verification":       func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.VerificationVersion++ },
		"reason":             func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.Reason = "different original reason" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newRecoveryIssueApprovalSQLFixture(t, o)
			changed := o
			spec := o.intent.Spec()
			mutate(&spec)
			var err error
			changed.intent, err = mfa.NewAdminMFARecoveryIssueIntent(spec)
			if err != nil {
				t.Fatal(err)
			}
			if err := retainAdminMFARecoveryIssueApproval(t.Context(), f.store(), changed); !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatalf("changed original intent matched retained row: %v", err)
			}
		})
	}
	for name, mutate := range map[string]func(*adminMFARecoveryIssueApprovalOriginal){
		"policy":    func(r *adminMFARecoveryIssueApprovalOriginal) { r.policyID = "other-policy" },
		"revision":  func(r *adminMFARecoveryIssueApprovalOriginal) { r.policyVersion++ },
		"namespace": func(r *adminMFARecoveryIssueApprovalOriginal) { r.authorityNamespace = "other" },
		"user":      func(r *adminMFARecoveryIssueApprovalOriginal) { r.approverUserVersion++ },
		"authority": func(r *adminMFARecoveryIssueApprovalOriginal) { r.approverAuthorityVersion++ },
		"capture":   func(r *adminMFARecoveryIssueApprovalOriginal) { r.capturedAt = r.capturedAt.Add(time.Second) },
		"cutoff":    func(r *adminMFARecoveryIssueApprovalOriginal) { r.validUntil = r.validUntil.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newRecoveryIssueApprovalSQLFixture(t, o)
			changed := o
			mutate(&changed)
			if err := retainAdminMFARecoveryIssueApproval(t.Context(), f.store(), changed); !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatalf("changed captured custody matched retained row: %v", err)
			}
		})
	}
}

func TestAdminMFARecoveryIssueApprovalReservationIsSingleExactIssueCommand(t *testing.T) {
	o := recoveryIssueApprovalOriginalFixture(t)
	f := newRecoveryIssueApprovalSQLFixture(t, o)
	command := recoveryIssueApprovalCommandFixture(o)
	if err := reserveOriginalAdminMFARecoveryIssueApproval(t.Context(), f.store(), o, command); err != nil {
		t.Fatal(err)
	}
	if err := reserveOriginalAdminMFARecoveryIssueApproval(t.Context(), f.store(), o, command); err != nil || f.writes != 1 {
		t.Fatalf("exact retry rewrote reservation: %v", err)
	}
	other := command
	other.CommandID = "AAAAAAAAAAAAAAAAAAAACQ"
	if err := reserveOriginalAdminMFARecoveryIssueApproval(t.Context(), f.store(), o, other); !errors.Is(err, identity.ForbiddenError{}) || f.writes != 1 {
		t.Fatal("another issue command reused approval")
	}
	if got := identity.CommandID(base64.RawURLEncoding.EncodeToString(f.reserved)); got != command.CommandID {
		t.Fatal("original reservation changed")
	}
}

func TestAdminMFARecoveryIssueApprovalChecksExclusiveCutoffAfterLock(t *testing.T) {
	o := recoveryIssueApprovalOriginalFixture(t)
	f := newRecoveryIssueApprovalSQLFixture(t, o)
	f.afterLock = func() { f.now = o.validUntil }
	if err := reserveOriginalAdminMFARecoveryIssueApproval(t.Context(), f.store(), o, recoveryIssueApprovalCommandFixture(o)); !errors.Is(err, identity.ForbiddenError{}) || f.writes != 0 {
		t.Fatal("time observed before lock allowed expired approval")
	}
	f.afterLock = nil
	f.now = o.capturedAt.Add(-time.Microsecond)
	if err := reserveOriginalAdminMFARecoveryIssueApproval(t.Context(), f.store(), o, recoveryIssueApprovalCommandFixture(o)); !errors.Is(err, identity.ForbiddenError{}) || f.writes != 0 {
		t.Fatal("future captured approval reserved")
	}
}

func TestAdminMFARecoveryIssueApprovalRejectsForeignCommandAndResetReuse(t *testing.T) {
	o := recoveryIssueApprovalOriginalFixture(t)
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"tenant":          func(b *identity.CommandBinding) { b.TenantID = "other" },
		"target":          func(b *identity.CommandBinding) { b.UserID = "other" },
		"actor":           func(b *identity.CommandBinding) { b.ActorID = "other" },
		"non-human":       func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectAPIKey },
		"reset operation": func(b *identity.CommandBinding) { b.OperationID = "identity.admin.mfa-reset" },
		"schema":          func(b *identity.CommandBinding) { b.SchemaID = "mfa-admin-reset" },
		"record":          func(b *identity.CommandBinding) { b.RecordID = "other" },
		"policy":          func(b *identity.CommandBinding) { b.PolicyID = "other-policy" },
		"revision":        func(b *identity.CommandBinding) { b.PolicyVersion++ },
		"capture command": func(b *identity.CommandBinding) { b.CommandID = o.reference.ID() },
		"reset command":   func(b *identity.CommandBinding) { b.CommandID = o.intent.Spec().ResetCommandID },
		"missing command": func(b *identity.CommandBinding) { b.CommandID = "" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newRecoveryIssueApprovalSQLFixture(t, o)
			command := recoveryIssueApprovalCommandFixture(o)
			mutate(&command)
			if err := reserveOriginalAdminMFARecoveryIssueApproval(t.Context(), f.store(), o, command); err == nil || f.writes != 0 {
				t.Fatal("foreign command reserved issuance approval")
			}
		})
	}
}

func TestAdminMFARecoveryIssueApprovalFailsClosedWithoutLiveStoreOrOnCancellation(t *testing.T) {
	o := recoveryIssueApprovalOriginalFixture(t)
	if err := retainAdminMFARecoveryIssueApproval(t.Context(), adminMFARecoveryIssueApprovalStore{}, o); err == nil {
		t.Fatal("missing borrowed transaction accepted")
	}
	f := newRecoveryIssueApprovalSQLFixture(t, o)
	//glippy:ignore nil-context -- this test proves a nil context cannot retain approval.
	if err := retainAdminMFARecoveryIssueApproval(nil, f.store(), o); err == nil {
		t.Fatal("nil context accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := reserveOriginalAdminMFARecoveryIssueApproval(ctx, f.store(), o, recoveryIssueApprovalCommandFixture(o)); !errors.Is(err, context.Canceled) || f.writes != 0 {
		t.Fatal("canceled operation reserved approval")
	}
	f.queryError = errors.New("unavailable storage")
	if err := reserveOriginalAdminMFARecoveryIssueApproval(t.Context(), f.store(), o, recoveryIssueApprovalCommandFixture(o)); err == nil || f.writes != 0 {
		t.Fatal("failed storage accepted approval")
	}
}
