package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeSignupMaterialObservationReadsBothOriginalPayloads(t *testing.T) {
	for _, output := range []bool{false, true} {
		for _, input := range []bool{false, true} {
			tx := signupMaterialObservationFixture()
			tx.output = signupMaterialOutputRow(output)
			tx.input = signupMaterialInputRow(input)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			got, err := observeUserAnonymizeSignupMaterial(ctx, tx, signupMaterialScope(), signupMaterialSelection())
			cancel()
			want := userAnonymizeSignupMaterialClear
			if output || input {
				want = userAnonymizeSignupMaterialRemaining
			}
			if err != nil || got != want || tx.outputReads != 1 || tx.inputReads != 1 || tx.readiness != 6 {
				t.Fatal("original input and output were not independently observed after complete readiness", output, input, got, err)
			}
		}
	}
}

func TestUserAnonymizeSignupMaterialObservationHoldSkipsAllMaterial(t *testing.T) {
	tx := signupMaterialObservationFixture()
	tx.held = true
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	got, err := observeUserAnonymizeSignupMaterial(ctx, tx, signupMaterialScope(), signupMaterialSelection())
	if err != nil || got != userAnonymizeSignupMaterialHeld || tx.readiness != 0 || tx.outputReads != 0 || tx.inputReads != 0 {
		t.Fatal("current hold did not prevent physical and payload inspection", got, err)
	}
}

func TestUserAnonymizeSignupMaterialObservationUnavailableStorageCannotClear(t *testing.T) {
	for missing := 1; missing <= 6; missing++ {
		tx := signupMaterialObservationFixture()
		tx.missing = missing
		tx.outputErr, tx.inputErr = pgx.ErrNoRows, pgx.ErrNoRows
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := observeUserAnonymizeSignupMaterial(ctx, tx, signupMaterialScope(), signupMaterialSelection())
		cancel()
		if _, ok := errors.AsType[identity.UnavailableError](err); !ok || got != 0 || tx.outputReads != 0 || tx.inputReads != 0 {
			t.Fatal("missing selected storage became an empty signup inventory", missing, got, err)
		}
	}
}

func TestUserAnonymizeSignupMaterialObservationMissingRegistrationAndUnkeyedSignup(t *testing.T) {
	for _, absentRegistration := range []bool{false, true} {
		tx := signupMaterialObservationFixture()
		if absentRegistration {
			tx.outputErr, tx.inputErr = pgx.ErrNoRows, pgx.ErrNoRows
		} else {
			tx.input = []any{true, false, false, false, false, false, false, false, true}
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := observeUserAnonymizeSignupMaterial(ctx, tx, signupMaterialScope(), signupMaterialSelection())
		cancel()
		if err != nil || got != userAnonymizeSignupMaterialClear || tx.outputReads != 1 || tx.inputReads != 1 || tx.readiness != 6 {
			t.Fatal("selected missing or unkeyed signup was not checked through both exact subject reads", got, err)
		}
	}
}

func TestUserAnonymizeSignupMaterialObservationSupportsUnpreparedSignup(t *testing.T) {
	tx := signupMaterialObservationFixture()
	var profile *int16
	var metadata *string
	tx.output = []any{true, true, false, false, profile, metadata, metadata, metadata, metadata}
	tx.input = []any{true, true, true, false, false, false, false, false, true}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if got, err := observeUserAnonymizeSignupMaterial(ctx, tx, signupMaterialScope(), signupMaterialSelection()); err != nil || got != userAnonymizeSignupMaterialClear {
		t.Fatal("original signup without prepared material was not clear", got, err)
	}
}

func TestUserAnonymizeSignupMaterialObservationRejectsMalformedOriginalCustody(t *testing.T) {
	for _, corrupt := range []func(*signupMaterialObservationTx){
		func(tx *signupMaterialObservationTx) { tx.output[0] = false },
		func(tx *signupMaterialObservationTx) { tx.output[1] = false },
		func(tx *signupMaterialObservationTx) { tx.output[4] = new(int16(9)) },
		func(tx *signupMaterialObservationTx) { tx.output[5] = new("0") },
		func(tx *signupMaterialObservationTx) { tx.output[6] = new("1") },
		func(tx *signupMaterialObservationTx) { tx.output[7] = new("invalid-cascade") },
		func(tx *signupMaterialObservationTx) { tx.output[8] = new("01") },
		func(tx *signupMaterialObservationTx) { tx.input[0] = false },
		func(tx *signupMaterialObservationTx) { tx.input[2] = false },
		func(tx *signupMaterialObservationTx) { tx.input[4] = false },
		func(tx *signupMaterialObservationTx) { tx.input[6] = false },
		func(tx *signupMaterialObservationTx) { tx.input[7] = false },
		func(tx *signupMaterialObservationTx) { tx.input[8] = false },
	} {
		tx := signupMaterialObservationFixture()
		corrupt(tx)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := observeUserAnonymizeSignupMaterial(ctx, tx, signupMaterialScope(), signupMaterialSelection())
		cancel()
		if _, ok := errors.AsType[identity.UnavailableError](err); !ok || got != 0 {
			t.Fatal("malformed original custody became signup clearance", got, err)
		}
	}
}

func TestUserAnonymizeSignupMaterialObservationDoesNotShortCircuitInputFailure(t *testing.T) {
	tx := signupMaterialObservationFixture()
	tx.output = signupMaterialOutputRow(true)
	tx.inputErr = errors.New("private original material diagnostic")
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	got, err := observeUserAnonymizeSignupMaterial(ctx, tx, signupMaterialScope(), signupMaterialSelection())
	if _, ok := errors.AsType[identity.UnavailableError](err); !ok || got != 0 || tx.inputReads != 1 || strings.Contains(err.Error(), "private") {
		t.Fatal("retained output hid an input read failure or leaked storage diagnostics", got, err)
	}
}

func TestUserAnonymizeSignupMaterialObservationRequiresExactBoundedAdmission(t *testing.T) {
	tx := signupMaterialObservationFixture()
	for _, ctx := range []context.Context{nil, context.Background()} {
		if got, err := observeUserAnonymizeSignupMaterial(ctx, tx, signupMaterialScope(), signupMaterialSelection()); err == nil || got != 0 || tx.calls != 0 {
			t.Fatal("unbounded observation reached storage", got, err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, mutate := range []func(*UserAnonymizeCascadeScope, *UserAnonymizeConsumerSelection){
		func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeConsumerSelection) { s.ID = "identity/session" },
		func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeConsumerSelection) { s.Contract.Version++ },
		func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeConsumerSelection) { s.Contract.Fingerprint[0]++ },
		func(_ *UserAnonymizeCascadeScope, s *UserAnonymizeConsumerSelection) { s.RetentionPolicyVersion++ },
		func(s *UserAnonymizeCascadeScope, _ *UserAnonymizeConsumerSelection) { s.Generation++ },
	} {
		tx := signupMaterialObservationFixture()
		scope, selection := signupMaterialScope(), signupMaterialSelection()
		mutate(&scope, &selection)
		if got, err := observeUserAnonymizeSignupMaterial(ctx, tx, scope, selection); err == nil || got != 0 || tx.readiness != 0 {
			t.Fatal("foreign consumer, generation or frozen configuration reached material", got, err)
		}
	}
	if got, err := observeUserAnonymizeSignupMaterial(ctx, nil, signupMaterialScope(), signupMaterialSelection()); err == nil || got != 0 {
		t.Fatal("absent transaction returned an observation", got, err)
	}
	tx = signupMaterialObservationFixture()
	tx.afterInput = cancel
	if got, err := observeUserAnonymizeSignupMaterial(ctx, tx, signupMaterialScope(), signupMaterialSelection()); err == nil || got != 0 {
		t.Fatal("cancellation during the final read returned clearance", got, err)
	}
}

func signupMaterialScope() UserAnonymizeCascadeScope {
	return UserAnonymizeCascadeScope{TenantID: "signup-material-tenant", UserID: "signup-material-subject", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
}

func signupMaterialSelection() UserAnonymizeConsumerSelection {
	return UserAnonymizeConsumerSelection{ID: passwordOutputConsumer, Contract: StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}, RetentionPolicyVersion: 7}
}

func signupMaterialOutputRow(present bool) []any {
	var provenance, cascade, generation *string
	if present {
		provenance = new("1")
	} else {
		// A historical disposition is not an acknowledgement for this cut.
		cascade, generation = new("AwMDAwMDAwMDAwMDAwMDAw"), new("2")
	}
	return []any{true, true, present, true, new(int16(1)), new("1"), provenance, cascade, generation}
}

func signupMaterialInputRow(present bool) []any {
	return []any{true, true, true, true, true, present, !present, !present, true}
}

type signupMaterialObservationTx struct {
	pgx.Tx
	held                                               bool
	missing, calls, readiness, outputReads, inputReads int
	output, input                                      []any
	outputErr, inputErr                                error
	afterInput                                         func()
}

func signupMaterialObservationFixture() *signupMaterialObservationTx {
	return &signupMaterialObservationTx{output: signupMaterialOutputRow(false), input: signupMaterialInputRow(false)}
}

func (tx *signupMaterialObservationTx) QueryRow(_ context.Context, query string, args ...any) pgx.Row {
	tx.calls++
	scope, selection := signupMaterialScope(), signupMaterialSelection()
	switch query {
	case lockPrivacyPublicationUserSQL:
		return signupMaterialObservationRow{values: []any{"suspended", "anonymization-pending", "2", "2", "2", tx.held, "1"}}
	case lockAnonymizedExportCutSQL:
		if args[2] != "1" {
			return signupMaterialObservationRow{err: pgx.ErrNoRows}
		}
		return signupMaterialObservationRow{values: []any{string(scope.UserID), "2", "2", "2", tx.held, "1"}}
	case lockUserAnonymizeConsumerSQL:
		if !reflect.DeepEqual(args, []any{string(scope.TenantID), string(scope.CascadeID), "1", passwordOutputConsumer, "7"}) {
			return signupMaterialObservationRow{err: pgx.ErrNoRows}
		}
		key := []byte{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}
		command := identity.CommandID(base64.RawURLEncoding.EncodeToString(key))
		return signupMaterialObservationRow{values: []any{key, lifecycleEventID(command, 0), uint16(1), time.Now().UTC().Truncate(time.Microsecond), selection.Contract.Version, selection.Contract.Fingerprint[:]}}
	case userAnonymizeSignupOutputObservationSQL:
		tx.outputReads++
		if !reflect.DeepEqual(args, []any{string(scope.TenantID), string(scope.UserID)}) {
			return signupMaterialObservationRow{err: errors.New("foreign original subject")}
		}
		return signupMaterialObservationRow{values: tx.output, err: tx.outputErr}
	case userAnonymizeSignupInputObservationSQL:
		tx.inputReads++
		if !reflect.DeepEqual(args, []any{string(scope.TenantID), string(scope.UserID), signupInputPreparationIdentity[:]}) {
			return signupMaterialObservationRow{err: errors.New("foreign original subject")}
		}
		return signupMaterialObservationRow{values: tx.input, err: tx.inputErr, after: tx.afterInput}
	default:
		if !strings.Contains(query, "pg_catalog") {
			return signupMaterialObservationRow{err: errors.New("unexpected material query")}
		}
		tx.readiness++
		return signupMaterialObservationRow{values: []any{tx.readiness != tx.missing}}
	}
}

type signupMaterialObservationRow struct {
	values []any
	err    error
	after  func()
}

func (r signupMaterialObservationRow) Scan(dest ...any) error {
	if r.after != nil {
		r.after()
	}
	if r.err != nil {
		return r.err
	}
	if len(dest) != len(r.values) {
		return errors.New("unexpected observation projection")
	}
	for i, value := range r.values {
		reflect.ValueOf(dest[i]).Elem().Set(reflect.ValueOf(value))
	}
	return nil
}
