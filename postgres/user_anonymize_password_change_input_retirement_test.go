package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizePasswordChangeUnclaimedInputRetirementStagesAuthenticatedOriginal(t *testing.T) {
	c, tx, owner, original := passwordChangeRetirementFixture(t)
	owner.matched = true
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	got, err := c.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(ctx, tx, signupMaterialScope(), signupMaterialSelection(), original, owner)
	if err != nil || got != UserAnonymizePasswordChangeUnclaimedInputRetirementStaged || !tx.claim || !tx.erased || !tx.released || tx.rolledBack || owner.calls != 1 || !owner.authenticated {
		t.Fatal("authenticated original did not stage atomic refusal and erasure", got, err)
	}
	if !bytes.Equal(tx.input, make([]byte, len(tx.input))) {
		t.Fatal("borrowed ciphertext was not cleared")
	}
}

func TestUserAnonymizePasswordChangeUnclaimedInputRetirementHoldAndOtherLeaveNoClaim(t *testing.T) {
	for _, held := range []bool{false, true} {
		c, tx, owner, original := passwordChangeRetirementFixture(t)
		tx.held = held
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := c.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(ctx, tx, signupMaterialScope(), signupMaterialSelection(), original, owner)
		cancel()
		want := UserAnonymizePasswordChangeUnclaimedInputRetirementOther
		if held {
			want = UserAnonymizePasswordChangeUnclaimedInputRetirementHeld
		}
		if err != nil || got != want || tx.claim || tx.erased || tx.released || !tx.rolledBack {
			t.Fatal("held or other input retained speculative refusal", got, err)
		}
		if held && (tx.reads != 0 || tx.storage != 0 || owner.calls != 0) {
			t.Fatal("live hold did not precede input inspection")
		}
	}
}

func TestUserAnonymizePasswordChangeUnclaimedInputRetirementRequiresNativeReadinessBeforeInput(t *testing.T) {
	for _, queryErr := range []error{nil, errors.New("private storage diagnostic")} {
		c, tx, owner, original := passwordChangeRetirementFixture(t)
		tx.notReady, tx.storageErr = true, queryErr
		owner.matched = true
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := c.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(ctx, tx, signupMaterialScope(), signupMaterialSelection(), original, owner)
		cancel()
		if got != 0 || err == nil || tx.storage != 1 || tx.reads != 0 || owner.calls != 0 || tx.claim || tx.erased || !tx.rolledBack || strings.Contains(err.Error(), "private") {
			t.Fatal("unvalidated or unavailable native guards reached input or retained refusal", got, err)
		}
	}
}

func TestUserAnonymizePasswordChangeUnclaimedInputRetirementExactRetryDoesNotOpenInput(t *testing.T) {
	c, tx, owner, original := passwordChangeRetirementFixture(t)
	tx.existing, tx.claim, tx.erased = true, true, true
	tx.row[6], tx.row[7], tx.row[8] = []byte(nil), false, tx.marker
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	got, err := c.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(ctx, tx, signupMaterialScope(), signupMaterialSelection(), original, owner)
	if err != nil || got != UserAnonymizePasswordChangeUnclaimedInputRetirementStaged || owner.calls != 0 || !tx.released || tx.rolledBack {
		t.Fatal("same-admission retry required erased input or altered custody", got, err)
	}
}

func TestUserAnonymizePasswordChangeUnclaimedInputRetirementConflictsRollBack(t *testing.T) {
	for _, mode := range []string{"live-claim", "foreign-marker", "missing-map", "undisposed-retry", "codec-error", "codec-panic", "erase-conflict", "admission-conflict", "retargeted-actor", "foreign-owner", "foreign-namespace", "unretained-key", "malformed-safe", "missing-input", "oversized-input"} {
		t.Run(mode, func(t *testing.T) {
			c, tx, owner, original := passwordChangeRetirementFixture(t)
			owner.matched = true
			switch mode {
			case "live-claim":
				tx.existing, tx.retired = true, false
			case "foreign-marker":
				tx.existing, tx.claimMarker = true, bytes.Repeat([]byte{9}, 16)
			case "missing-map":
				tx.readErr = pgx.ErrNoRows
			case "undisposed-retry":
				tx.existing = true
			case "codec-error", "codec-panic":
				owner.mode = mode
			case "erase-conflict":
				tx.eraseRows = 0
			case "admission-conflict":
				tx.admissionMismatch = true
			case "retargeted-actor":
				tx.row[0] = "different-subject"
			case "foreign-owner":
				tx.row[4] = bytes.Repeat([]byte{9}, 32)
			case "foreign-namespace":
				tx.row[5] = bytes.Repeat([]byte{9}, 32)
			case "unretained-key":
				c.keys.retained = nil
			case "malformed-safe":
				tx.row[1] = []byte{0xa0}
			case "missing-input":
				tx.row[6] = []byte(nil)
			case "oversized-input":
				tx.row[6] = make([]byte, 1048577)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			got, err := c.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(ctx, tx, signupMaterialScope(), signupMaterialSelection(), original, owner)
			if got != 0 || err == nil || tx.released || !tx.rolledBack || strings.Contains(err.Error(), "private") {
				t.Fatal("unknown custody became retirement or disclosed input", got, err)
			}
			if !tx.existing && (tx.claim || tx.erased) {
				t.Fatal("failure retained a new retirement claim")
			}
		})
	}
}

func TestUserAnonymizePasswordChangeUnclaimedInputRetirementRequiresBoundedExactScope(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		c, tx, owner, original := passwordChangeRetirementFixture(t)
		if got, err := c.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(ctx, tx, signupMaterialScope(), signupMaterialSelection(), original, owner); got != 0 || err == nil || tx.begun {
			t.Fatal("unbounded staging reached transaction")
		}
	}
	c, tx, owner, original := passwordChangeRetirementFixture(t)
	selection := signupMaterialSelection()
	selection.ID = "identity.session"
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if got, err := c.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(ctx, tx, signupMaterialScope(), selection, original, owner); got != 0 || err == nil || tx.begun {
		t.Fatal("wrong consumer reached transaction")
	}
	for _, value := range []UserAnonymizePasswordChangeUnclaimedInputRetirement{0, 1, 2, 3} {
		if got := fmt.Sprintf("%v", value); got != "postgres.UserAnonymizePasswordChangeUnclaimedInputRetirement(redacted)" {
			t.Fatal("diagnostics disclosed retirement state")
		}
	}
}

type passwordChangeRetirementOwner struct {
	requestPreparationParticipant
	expected               RequestKeyPreparationBinding
	matched, authenticated bool
	calls                  int
	mode                   string
}

func (*passwordChangeRetirementOwner) Descriptor() ContributorDescriptor {
	return passwordChangeInputRegistration.Contributor
}

func (*passwordChangeRetirementOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{passwordChangeInputRegistration.Operation}
}

func (o *passwordChangeRetirementOwner) MatchPasswordChangeRequestKeySubject(_ context.Context, b RequestKeyPreparationBinding, input []byte, subject identity.UserID) (bool, error) {
	o.calls++
	o.authenticated = b == o.expected && bytes.Equal(input, []byte("opaque-password-change-input")) && subject == signupMaterialScope().UserID
	switch o.mode {
	case "codec-error":
		return false, errors.New("private codec error")
	case "codec-panic":
		panic("private codec error")
	}
	if !o.authenticated {
		return false, errors.New("private wrong binding")
	}
	return o.matched, nil
}

func passwordChangeRetirementFixture(t *testing.T) (*Coordinator, *passwordChangeRetirementTx, *passwordChangeRetirementOwner, identity.CommandID) {
	t.Helper()
	c, _, _, original := historicalPhoneObservationFixture(t)
	owner := &passwordChangeRetirementOwner{}
	registry, err := NewContributorRegistry([]Contributor{owner})
	if err != nil {
		t.Fatal(err)
	}
	c.registry = registry
	scope := RequestKeyScope{TenantID: signupMaterialScope().TenantID, ActorID: identity.ActorID(signupMaterialScope().UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: passwordChangeOutputPurpose}
	digest, safe, err := requestIntentFingerprint(scope, nil, 7, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	namespace := c.requestNamespaceIdentity()
	owner.expected = RequestKeyPreparationBinding{Namespace: c.requestKeys.Namespace, Scope: scope, Admission: RequestKeyAdmission{CommandID: original, FingerprintKeyVersion: 1}, Feature: passwordChangeInputRegistration, PolicyVersion: 7, IntentDigest: digest}
	marker := bytes.Repeat([]byte{1}, 16)
	input := []byte("opaque-password-change-input")
	tx := &passwordChangeRetirementTx{signupMaterialObservationTx: signupMaterialObservationFixture(), marker: marker, claimMarker: marker, retired: true, eraseRows: 1, input: input,
		row: []any{string(scope.ActorID), safe, digest[:], int64(1), passwordChangeInputPreparationIdentity[:], namespace[:], input, true, []byte(nil)}}
	return c, tx, owner, original
}

type passwordChangeRetirementTx struct {
	*signupMaterialObservationTx
	marker, claimMarker, input                                                       []byte
	existing, retired, claim, erased, begun, released, rolledBack, admissionMismatch bool
	reads, storage                                                                   int
	notReady                                                                         bool
	row                                                                              []any
	readErr, storageErr                                                              error
	eraseRows                                                                        int64
}

func (tx *passwordChangeRetirementTx) Begin(context.Context) (pgx.Tx, error) {
	tx.begun = true
	return tx, nil
}
func (tx *passwordChangeRetirementTx) Commit(context.Context) error { tx.released = true; return nil }
func (tx *passwordChangeRetirementTx) Rollback(context.Context) error {
	tx.rolledBack = true
	if !tx.existing {
		tx.claim, tx.erased = false, false
	}
	return nil
}
func (tx *passwordChangeRetirementTx) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	switch query {
	case passwordChangeRetirementStorageSQL:
		tx.storage++
		return signupMaterialObservationRow{values: []any{!tx.notReady}, err: tx.storageErr}
	case passwordChangeRetirementAdmissionKeySQL:
		return signupMaterialObservationRow{values: []any{tx.marker}}
	case lockPasswordChangeRetirementClaimSQL:
		return signupMaterialObservationRow{values: []any{tx.retired, tx.claimMarker}}
	case lockPasswordChangeRetirementMappingSQL:
		tx.reads++
		return signupMaterialObservationRow{values: tx.row, err: tx.readErr}
	case lockUserAnonymizeConsumerSQL:
		if tx.admissionMismatch {
			return signupMaterialObservationRow{err: pgx.ErrNoRows}
		}
	}
	return tx.signupMaterialObservationTx.QueryRow(ctx, query, args...)
}
func (tx *passwordChangeRetirementTx) Exec(_ context.Context, query string, _ ...any) (pgconn.CommandTag, error) {
	switch query {
	case insertPasswordChangeRetirementClaimSQL:
		if tx.calls != 0 || tx.reads != 0 {
			return pgconn.CommandTag{}, errors.New("claim arbitration followed root locks")
		}
		if tx.existing {
			return pgconn.NewCommandTag("INSERT 0 0"), nil
		}
		tx.claim = true
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	case erasePasswordChangeRetirementInputSQL:
		if tx.eraseRows == 1 {
			tx.erased = true
			return pgconn.NewCommandTag("UPDATE 1"), nil
		}
		return pgconn.NewCommandTag("UPDATE 0"), nil
	}
	return pgconn.CommandTag{}, errors.New("unexpected retirement effect")
}
