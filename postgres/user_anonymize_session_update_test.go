package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// Reuse the kernel's feature fixture and codecs so accepted history is a real
// typed claim, frozen feature plan and terminal receipt, not invented bytes.
func anonymizeSessionUpdateHistory(t *testing.T, edit func(*identity.FeatureCommandSpec, *CommandPlan)) (identity.CommandBinding, commandObservation) {
	t.Helper()
	_, command, plan, _ := finalFeatureFixture(t)
	spec, _ := command.Feature()
	spec.Operation = identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.update", SchemaID: "session-update", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	spec.Binding.ActorKind, spec.Binding.ActorID = authorization.SubjectUser, identity.ActorID(spec.Binding.UserID)
	plan.Feature.Operation = spec.Operation
	oldContributor := plan.Feature.Contributor
	plan.Feature.Contributor = ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}
	for i, contributor := range plan.Contributors {
		if contributor == oldContributor {
			plan.Contributors[i] = plan.Feature.Contributor
		}
	}
	plan.SubjectType = "session"
	plan.Lifecycle = &LifecyclePlan{EventType: "session.updated.v1", BeforeVersion: 4, AfterVersion: 5}
	plan.Audits[0].EventType = "identity.session.update"
	plan.Audits[0].RetentionClass = "standard"
	if edit != nil {
		edit(&spec, &plan)
	}
	seed, err := securityMutationAudit(t.Context(), spec.Binding, plan.Lifecycle.BeforeVersion, plan.Lifecycle.AfterVersion,
		time.Now().UTC().Truncate(time.Microsecond), "committed", plan.Audits[0].EventType, "session", spec.Binding.RecordID, plan.Audits[0].RetentionClass, true)
	if err != nil {
		t.Fatal("build exact session-update audit binding", err)
	}
	plan.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(spec.Binding, spec.Operation, "session", seed)
	if err != nil {
		t.Fatal("bind the original native session audit", err)
	}
	claim, err := prepareClaim(featureCodecCommand(t, spec), [32]byte{1})
	if err != nil {
		t.Fatal("prepare typed session-update history", err)
	}
	fingerprint := claimFingerprint([32]byte{1}, claim.canonical)
	planWire, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal("freeze session-update history", err)
	}
	result := identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "session-update-audit",
		Feature: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: plan.Lifecycle.BeforeVersion, AfterVersion: plan.Lifecycle.AfterVersion}}
	body, err := encodeJournalResult(claim, result)
	if err != nil {
		t.Fatal("encode terminal session-update history", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	state, class, version := "committed", "committed", int32(1)
	observed := commandObservation{tenant: string(spec.Binding.TenantID), purpose: spec.Binding.OperationID,
		scope: claim.safeFields, fingerprint: bytes.Clone(fingerprint[:]), fingerprintKeyVersion: 1,
		state: &state, until: &now, now: now, resultVersion: &version, class: &class, result: body, plan: planWire}
	q := identity.RecoveryQuery{CommandID: spec.Binding.CommandID, TenantID: spec.Binding.TenantID, UserID: spec.Binding.UserID,
		ActorID: spec.Binding.ActorID, ActorKind: spec.Binding.ActorKind, OperationID: spec.Binding.OperationID, RecordID: spec.Binding.RecordID}
	if got, err := commandReceipt(q, observed, nil); err != nil || got.Binding != spec.Binding || got.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("fixture did not produce genuine committed kernel history", err)
	}
	return spec.Binding, observed
}

type anonymizeSessionUpdateTx struct {
	pgx.Tx
	observation commandObservation
	failure     error
	reads       int
	beforeRead  func(context.Context)
}

func (tx *anonymizeSessionUpdateTx) QueryRow(ctx context.Context, _ string, _ ...any) pgx.Row {
	tx.reads++
	if tx.beforeRead != nil {
		tx.beforeRead(ctx)
	}
	return anonymizeSessionUpdateRow{tx}
}

type anonymizeSessionUpdateRow struct{ tx *anonymizeSessionUpdateTx }

func (r anonymizeSessionUpdateRow) Scan(dest ...any) error {
	if r.tx.failure != nil {
		return r.tx.failure
	}
	o := r.tx.observation
	values := []any{o.tenant, o.purpose, bytes.Clone(o.scope), o.retired, o.state, o.until, o.now, o.resultVersion, o.class,
		bytes.Clone(o.result), bytes.Clone(o.plan), bytes.Clone(o.fingerprint), o.fingerprintKeyVersion}
	if len(dest) != len(values) {
		return errors.New("unexpected session-update observation shape")
	}
	for i, value := range values {
		reflect.ValueOf(dest[i]).Elem().Set(reflect.ValueOf(value))
	}
	return nil
}

func anonymizeSessionUpdateBorrow(ctx context.Context, tx pgx.Tx, b identity.CommandBinding, held bool) UserAnonymizeSessionUpdateWork {
	return UserAnonymizeSessionUpdateWork{state: &userAnonymizeSessionCommandState{ctx: ctx, tx: tx,
		scope: UserAnonymizeCascadeScope{TenantID: b.TenantID, UserID: b.UserID}, held: held}}
}

func TestUserAnonymizeSessionUpdateWorkPreservesCommittedBinding(t *testing.T) {
	b, observed := anonymizeSessionUpdateHistory(t, nil)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	tx := &anonymizeSessionUpdateTx{observation: observed}
	w := anonymizeSessionUpdateBorrow(ctx, tx, b, false)
	got, err := w.CommittedUpdate(t.Context(), b.CommandID, b.RecordID, 4, 5)
	if err != nil || got != b || tx.reads != 1 || w.Held() {
		t.Fatal("exact committed update lost its original binding or read outside borrowed history", err)
	}
	if strings.Contains(fmt.Sprintf("%+v", w), string(b.UserID)) || strings.Contains(fmt.Sprintf("%#v", w), b.RecordID) {
		t.Fatal("borrowed custody leaked in diagnostics")
	}
}

func TestUserAnonymizeSessionUpdateWorkDeniesHistoryOutsideBorrow(t *testing.T) {
	b, observed := anonymizeSessionUpdateHistory(t, nil)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, mode := range []string{"zero", "held", "nil context", "cancelled origin", "cancelled call", "bad command", "empty session", "zero before", "wrong successor", "overflow"} {
		t.Run(mode, func(t *testing.T) {
			tx := &anonymizeSessionUpdateTx{observation: observed}
			w := anonymizeSessionUpdateBorrow(ctx, tx, b, mode == "held")
			call, command, sessionID, before, after := t.Context(), b.CommandID, b.RecordID, uint64(4), uint64(5)
			switch mode {
			case "zero":
				w = UserAnonymizeSessionUpdateWork{}
			case "nil context":
				call = nil
			case "cancelled origin", "cancelled call":
				stopped, stop := context.WithCancel(ctx)
				stop()
				if mode == "cancelled origin" {
					w.state.ctx = stopped
				} else {
					call = stopped
				}
			case "bad command":
				command = "private-invalid-command"
			case "empty session":
				sessionID = ""
			case "zero before":
				before, after = 0, 1
			case "wrong successor":
				after = 6
			case "overflow":
				before, after = ^uint64(0), 0
			}
			got, err := w.CommittedUpdate(call, command, sessionID, before, after)
			if err == nil || got != (identity.CommandBinding{}) || tx.reads != 0 {
				t.Fatal("invalid, held or expired borrow touched history or returned custody", err)
			}
			if mode == "held" && !w.Held() || mode == "zero" && !w.Held() {
				t.Fatal("non-actionable borrow did not fail closed as held")
			}
		})
	}
}

func TestUserAnonymizeSessionUpdateWorkRejectsNonmatchingHistory(t *testing.T) {
	b, _ := anonymizeSessionUpdateHistory(t, nil)
	for _, mode := range []string{"foreign tenant", "foreign user", "foreign actor", "foreign session", "wrong owner", "wrong operation", "wrong schema version", "wrong versions", "pending", "aborted", "corrupt plan", "corrupt receipt", "retired", "missing", "closed tx"} {
		t.Run(mode, func(t *testing.T) {
			_, observed := anonymizeSessionUpdateHistory(t, func(s *identity.FeatureCommandSpec, p *CommandPlan) {
				switch mode {
				case "foreign tenant":
					s.Binding.TenantID = "foreign-tenant"
				case "foreign user":
					s.Binding.UserID, s.Binding.ActorID = "foreign-user", "foreign-user"
				case "foreign actor":
					s.Binding.ActorID = "foreign-actor"
				case "foreign session":
					s.Binding.RecordID = "foreign-session"
				case "wrong owner":
					s.Operation.Owner = "identity/other"
					old := p.Feature.Contributor
					p.Feature.Contributor.Owner = "identity/other/postgres"
					for i, contributor := range p.Contributors {
						if contributor == old {
							p.Contributors[i] = p.Feature.Contributor
						}
					}
				case "wrong operation":
					s.Operation.OperationID, s.Binding.OperationID = "identity.session.refresh", "identity.session.refresh"
				case "wrong schema version":
					s.Operation.SchemaVersion, s.Binding.SchemaVersion = 2, 2
				case "wrong versions":
					p.Lifecycle.BeforeVersion, p.Lifecycle.AfterVersion = 5, 6
				}
				p.Feature.Operation = s.Operation
			})
			tx := &anonymizeSessionUpdateTx{observation: observed}
			switch mode {
			case "pending":
				tx.observation.state = new("pending")
				tx.observation.result, tx.observation.resultVersion, tx.observation.class = nil, nil, nil
			case "aborted":
				tx.observation.state = new("aborted")
			case "corrupt plan":
				tx.observation.plan = []byte("private-corruption")
			case "corrupt receipt":
				tx.observation.result = []byte("private-corruption")
			case "retired":
				tx.observation.retired = true
			case "missing":
				tx.failure = pgx.ErrNoRows
			case "closed tx":
				tx.failure = pgx.ErrTxClosed
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			w := anonymizeSessionUpdateBorrow(ctx, tx, b, false)
			got, err := w.CommittedUpdate(t.Context(), b.CommandID, b.RecordID, 4, 5)
			if err == nil || got != (identity.CommandBinding{}) || tx.reads != 1 {
				t.Fatal("nonmatching or incomplete history returned terminal custody", err)
			}
			if mode == "pending" && !errors.As(err, new(identity.ConflictError)) {
				t.Fatal("clean pending history was not a retryable conflict", err)
			}
			if strings.Contains(err.Error(), "private") || errors.Is(err, pgx.ErrTxClosed) || errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("driver or retained history escaped typed redaction")
			}
		})
	}
}

func TestUserAnonymizeSessionUpdateWorkRetainsOriginDeadline(t *testing.T) {
	b, observed := anonymizeSessionUpdateHistory(t, nil)
	origin, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	tx := &anonymizeSessionUpdateTx{observation: observed, beforeRead: func(read context.Context) {
		deadline, ok := read.Deadline()
		original, _ := origin.Deadline()
		if !ok || deadline.After(original) {
			t.Fatal("call extended the finite borrowing owner's deadline")
		}
		cancel()
	}}
	w := anonymizeSessionUpdateBorrow(origin, tx, b, false)
	if got, err := w.CommittedUpdate(context.Background(), b.CommandID, b.RecordID, 4, 5); !errors.As(err, new(identity.CancelledError)) || got != (identity.CommandBinding{}) {
		t.Fatal("origin cancellation during history read returned custody", err)
	}
}

func TestUserAnonymizeSessionUpdateLockRejectsOtherConsumer(t *testing.T) {
	tx := &anonymizeSessionUpdateTx{}
	selection := UserAnonymizeConsumerSelection{ID: "identity/oauth"}
	if got, err := LockUserAnonymizeSessionUpdates(t.Context(), tx, UserAnonymizeCascadeScope{}, selection); err == nil || got != (UserAnonymizeSessionUpdateWork{}) || tx.reads != 0 {
		t.Fatal("a non-session consumer reached identity admission", err)
	}
}
