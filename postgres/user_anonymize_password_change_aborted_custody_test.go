package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestPasswordChangeAbortedCustodyAuthenticatesOriginalNegativeDeclaration(t *testing.T) {
	c, _, _, original := passwordChangeRetirementFixture(t)
	observed := passwordChangeAbortedCustodyObservation(t, original)
	binding, err := c.passwordChangeAbortedCustodyBinding(observed, signupMaterialScope().TenantID, original)
	if err != nil || binding.CommandID != original || binding.UserID != signupMaterialScope().UserID {
		t.Fatal("original audited dependency-failure declaration was not admitted", err)
	}
	for _, mode := range []string{"committed", "pending", "other-class", "retired", "profile2", "attached", "foreign-claim", "foreign-fingerprint", "foreign-result", "no-counters", "missing-receipt", "unretained-key"} {
		t.Run(mode, func(t *testing.T) {
			candidate := passwordChangeAbortedCustodyObservation(t, original)
			switch mode {
			case "committed", "pending":
				candidate.state = &mode
			case "other-class":
				class := "cancelled"
				candidate.class = &class
			case "retired":
				candidate.retired = true
			case "profile2":
				profile := int16(2)
				candidate.preparationProfile = &profile
			case "attached":
				candidate.plan = candidate.declaration
			case "foreign-claim":
				candidate.tenant = "another-tenant"
			case "foreign-fingerprint":
				candidate.fingerprint = make([]byte, 32)
			case "foreign-result":
				candidate.result = []byte(`{}`)
			case "no-counters":
				candidate.declaration = nil
			case "missing-receipt":
				candidate.resultVersion = nil
			case "unretained-key":
				candidate.fingerprintKeyVersion = 2
			}
			if _, err := c.passwordChangeAbortedCustodyBinding(candidate, signupMaterialScope().TenantID, original); err == nil {
				t.Fatal("unsupported original acquired erasure authority")
			}
		})
	}
}

func passwordChangeAbortedCustodyObservation(t *testing.T, original identity.CommandID) commandObservation {
	return passwordChangeAbortedCustodyObservationFor(t, signupMaterialScope(), original)
}

func passwordChangeAbortedCustodyObservationFor(t *testing.T, scope UserAnonymizeCascadeScope, original identity.CommandID) commandObservation {
	t.Helper()
	b := codecBinding()
	b.CommandID, b.TenantID, b.UserID = original, scope.TenantID, scope.UserID
	b.ActorID, b.RecordID = identity.ActorID(b.UserID), "original-password"
	op := passwordChangeInputRegistration.Operation
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	_, _, plan := featurePlanFixture(t)
	plan.Feature, plan.SubjectType = &passwordChangeInputRegistration, "credential"
	plan.Contributors[3] = passwordChangeInputRegistration.Contributor
	plan.Contributors = append(plan.Contributors, ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1})
	plan.CommandCounters = &CommandCounterPlan{PolicyVersion: 3, Fingerprint: [32]byte{9}}
	plan.Lifecycle = &LifecyclePlan{EventType: "password.changed.v1", BeforeVersion: 7, AfterVersion: 8}
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = op.OperationID, "protected"
	fp := [32]byte{1}
	declaration, err := encodeFeaturePlan(b, fp, plan)
	if err != nil {
		t.Fatal("native password declaration", err)
	}
	safe := commandSafeFields(b, &op)
	result := identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeNotCommitted, Feature: &identity.FeatureReceipt{Operation: op}}
	body, err := encodeJournalResultFailure(claimRequest{safeFields: safe, feature: &op}, result, 0, "dependency-failure")
	if err != nil {
		t.Fatal("original negative receipt", err)
	}
	state, class, profile, version := "aborted", "dependency-failure", int16(4), int32(1)
	now := time.Now().UTC().Truncate(time.Microsecond)
	return commandObservation{tenant: string(b.TenantID), purpose: b.OperationID, scope: safe, fingerprint: fp[:], fingerprintKeyVersion: 1,
		state: &state, until: &now, now: now, resultVersion: &version, class: &class, result: body, preparationProfile: &profile, declaration: declaration}
}

func TestPasswordChangeAbortedCustodyNeedsFiniteContext(t *testing.T) {
	c, tx, owner, original := passwordChangeRetirementFixture(t)
	for _, ctx := range []context.Context{nil, context.Background()} {
		got, err := c.StageUserAnonymizePasswordChangeAbortedCustodyErasure(ctx, tx, signupMaterialScope(), signupMaterialSelection(), original, owner)
		if got != 0 || !errors.As(err, new(identity.InvalidInputError)) || tx.begun {
			t.Fatal("unbounded staging acquired custody", got, err)
		}
	}
}

func TestPasswordChangeAbortedCustodyStagesBothAndRetriesWithoutInput(t *testing.T) {
	c, tx, owner, original := passwordChangeAbortedCustodyFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	got, err := c.StageUserAnonymizePasswordChangeAbortedCustodyErasure(ctx, tx, signupMaterialScope(), signupMaterialSelection(), original, owner)
	if err != nil || got != UserAnonymizePasswordChangeAbortedCustodyErasureStaged || !tx.outputErased || !tx.erased || !tx.released || tx.rolledBack || owner.calls != 1 || !owner.authenticated {
		t.Fatal("original did not stage both ciphertext drops", got, err)
	}
	if tx.claim || tx.claimReads != 1 || tx.journalReads != 1 || tx.reads != 1 {
		t.Fatal("erasure minted a claim or did not use exact original custody")
	}
	// Retrying the identical disposition must authenticate retained metadata,
	// without projecting or opening either already-erased ciphertext.
	tx.released, tx.outputErased, tx.erased = false, false, false
	tx.existing = true
	tx.claimReads, tx.journalReads, tx.reads, tx.calls = 0, 0, 0, 0
	tx.journal[10], tx.journal[11] = (*string)(nil), false
	cascade, generation := string(signupMaterialScope().CascadeID), "1"
	tx.journal[12], tx.journal[13] = &cascade, &generation
	tx.row[6], tx.row[7], tx.row[8] = []byte(nil), false, tx.marker
	owner.calls = 0
	got, err = c.StageUserAnonymizePasswordChangeAbortedCustodyErasure(ctx, tx, signupMaterialScope(), signupMaterialSelection(), original, owner)
	if err != nil || got != UserAnonymizePasswordChangeAbortedCustodyErasureStaged || tx.outputErased || tx.erased || !tx.released || owner.calls != 0 || tx.projectedInput {
		t.Fatal("exact retry reopened input or rewrote original custody", got, err)
	}
}

func TestPasswordChangeAbortedCustodyHoldOtherAndFailuresLeaveNoEffects(t *testing.T) {
	for _, mode := range []string{"hold", "other", "missing-claim", "live-journal", "committed", "missing-storage", "missing-map", "foreign-input", "codec-error", "codec-panic", "output-conflict", "input-conflict", "partial-marker", "generation-mismatch", "unexpected-replacement", "missing-terminal"} {
		t.Run(mode, func(t *testing.T) {
			c, tx, owner, original := passwordChangeAbortedCustodyFixture(t)
			want := UserAnonymizePasswordChangeAbortedCustodyErasure(0)
			switch mode {
			case "hold":
				tx.held, want = true, UserAnonymizePasswordChangeAbortedCustodyErasureHeld
			case "other":
				owner.matched, want = false, UserAnonymizePasswordChangeAbortedCustodyErasureOther
			case "missing-claim":
				tx.claimErr = pgx.ErrNoRows
			case "live-journal", "committed":
				state := "pending"
				if mode == "committed" {
					state = "committed"
				}
				tx.journal[0] = &state
			case "missing-storage":
				tx.notReady = true
			case "missing-map":
				tx.readErr = pgx.ErrNoRows
			case "foreign-input":
				tx.row[0] = "other"
			case "codec-error", "codec-panic":
				owner.mode = mode
			case "output-conflict":
				tx.outputRows = 0
			case "input-conflict":
				tx.eraseRows = 0
			case "partial-marker":
				cascade := string(signupMaterialScope().CascadeID)
				tx.journal[12] = &cascade
			case "generation-mismatch":
				generation := "2"
				tx.journal[10] = &generation
			case "unexpected-replacement":
				tx.journal[15] = false
			case "missing-terminal":
				tx.journal[14] = false
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			got, err := c.StageUserAnonymizePasswordChangeAbortedCustodyErasure(ctx, tx, signupMaterialScope(), signupMaterialSelection(), original, owner)
			if got != want || (err == nil) != (want != 0) || !tx.rolledBack || tx.outputErased || tx.erased || tx.released || tx.claim {
				t.Fatal("unsupported custody retained an erasure effect", got, err)
			}
			if mode == "hold" && (tx.journalReads != 0 || tx.reads != 0 || tx.storage != 0 || owner.calls != 0) {
				t.Fatal("hold did not precede declaration/input inspection")
			}
		})
	}
}

func passwordChangeAbortedCustodyFixture(t *testing.T) (*Coordinator, *passwordChangeAbortedCustodyTx, *passwordChangeRetirementOwner, identity.CommandID) {
	t.Helper()
	c, base, owner, original := passwordChangeRetirementFixture(t)
	o := passwordChangeAbortedCustodyObservation(t, original)
	owner.matched = true
	generation := "1"
	return c, &passwordChangeAbortedCustodyTx{passwordChangeRetirementTx: base, outputRows: 1,
		claimRow: []any{o.tenant, o.purpose, o.scope, o.retired, o.fingerprint, o.fingerprintKeyVersion},
		journal: []any{o.state, o.until, o.now, o.resultVersion, o.class, o.result, o.plan, o.preparationProfile, o.declaration,
			&generation, &generation, true, (*string)(nil), (*string)(nil), true, true}}, owner, original
}

type passwordChangeAbortedCustodyTx struct {
	*passwordChangeRetirementTx
	claimRow, journal            []any
	claimErr                     error
	claimReads, journalReads     int
	outputErased, projectedInput bool
	outputRows                   int64
}

func (tx *passwordChangeAbortedCustodyTx) Begin(context.Context) (pgx.Tx, error) {
	tx.begun = true
	return tx, nil
}

func (tx *passwordChangeAbortedCustodyTx) Rollback(ctx context.Context) error {
	tx.outputErased = false
	return tx.passwordChangeRetirementTx.Rollback(ctx)
}

func (tx *passwordChangeAbortedCustodyTx) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	switch query {
	case lockPasswordChangeAbortedCustodyClaimSQL:
		if tx.calls != 0 || tx.journalReads != 0 || tx.reads != 0 {
			return signupMaterialObservationRow{err: errors.New("claim lock followed root")}
		}
		tx.claimReads++
		return signupMaterialObservationRow{values: tx.claimRow, err: tx.claimErr}
	case lockPasswordChangeAbortedCustodyJournalSQL:
		if tx.claimReads != 1 || tx.calls == 0 {
			return signupMaterialObservationRow{err: errors.New("journal lock preceded claim/current admission")}
		}
		tx.journalReads++
		return signupMaterialObservationRow{values: tx.journal}
	case lockPasswordChangeAbortedCustodyMappingSQL:
		if tx.journalReads != 1 {
			return signupMaterialObservationRow{err: errors.New("mapping lock preceded journal")}
		}
		tx.reads++
		tx.projectedInput = args[3].(bool)
		return signupMaterialObservationRow{values: tx.row, err: tx.readErr}
	case passwordChangeAbortedCustodyStorageSQL:
		return signupMaterialObservationRow{values: []any{!tx.notReady}}
	}
	return tx.passwordChangeRetirementTx.QueryRow(ctx, query, args...)
}

func (tx *passwordChangeAbortedCustodyTx) Exec(ctx context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	if query == erasePasswordChangeAbortedCustodyOutputSQL {
		if tx.outputRows == 1 {
			tx.outputErased = true
			return pgconn.NewCommandTag("UPDATE 1"), nil
		}
		return pgconn.NewCommandTag("UPDATE 0"), nil
	}
	if query == erasePasswordChangeRetirementInputSQL && !tx.outputErased {
		return pgconn.CommandTag{}, errors.New("input erasure preceded output")
	}
	return tx.passwordChangeRetirementTx.Exec(ctx, query, args...)
}
