package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizePhoneResetRequestHistoricalInputObservation(t *testing.T) {
	for _, matched := range []bool{false, true} {
		c, tx, owner, original := historicalPhoneObservationFixture(t)
		owner.matched = matched
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := c.ObserveUserAnonymizePhoneResetRequestHistoricalInput(ctx, tx, signupMaterialScope(), historicalPhoneSelection(), original, owner)
		cancel()
		want := UserAnonymizePhoneResetRequestHistoricalInputOther
		if matched {
			want = UserAnonymizePhoneResetRequestHistoricalInputMatch
		}
		if err != nil || got != want || owner.calls != 1 || !owner.authenticated || !bytes.Equal(tx.input, make([]byte, len(tx.input))) {
			t.Fatal("original subject was not matched with private, cleared custody", got, err)
		}
	}
}

func TestUserAnonymizePhoneResetRequestHistoricalInputHoldPrecedesStorage(t *testing.T) {
	c, tx, owner, original := historicalPhoneObservationFixture(t)
	tx.held = true
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	got, err := c.ObserveUserAnonymizePhoneResetRequestHistoricalInput(ctx, tx, signupMaterialScope(), historicalPhoneSelection(), original, owner)
	if err != nil || got != UserAnonymizePhoneResetRequestHistoricalInputHeld || tx.storage != 0 || tx.reads != 0 || owner.calls != 0 {
		t.Fatal("hold did not prevent storage and cryptographic inspection", got, err)
	}
}

func TestUserAnonymizePhoneResetRequestHistoricalInputRejectsUnprovedCustody(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Coordinator, *historicalPhoneObservationTx, *historicalPhoneObservationOwner)
	}{
		{"missing-cutoff", func(_ *Coordinator, tx *historicalPhoneObservationTx, _ *historicalPhoneObservationOwner) {
			tx.ready = false
		}},
		{"missing-mapping", func(_ *Coordinator, tx *historicalPhoneObservationTx, _ *historicalPhoneObservationOwner) {
			tx.err = pgx.ErrNoRows
		}},
		{"storage-failure", func(_ *Coordinator, tx *historicalPhoneObservationTx, _ *historicalPhoneObservationOwner) {
			tx.err = errors.New("private storage")
		}},
		{"foreign-actor", func(_ *Coordinator, tx *historicalPhoneObservationTx, _ *historicalPhoneObservationOwner) {
			tx.row[0] = ""
		}},
		{"retargeted-actor", func(_ *Coordinator, tx *historicalPhoneObservationTx, _ *historicalPhoneObservationOwner) {
			tx.row[0] = "different-valid-service"
		}},
		{"corrupt-safe-fields", func(_ *Coordinator, tx *historicalPhoneObservationTx, _ *historicalPhoneObservationOwner) {
			tx.row[1] = []byte{0xa0}
		}},
		{"corrupt-fingerprint", func(_ *Coordinator, tx *historicalPhoneObservationTx, _ *historicalPhoneObservationOwner) {
			tx.row[2] = []byte{1}
		}},
		{"zero-key-version", func(_ *Coordinator, tx *historicalPhoneObservationTx, _ *historicalPhoneObservationOwner) {
			tx.row[3] = int64(0)
		}},
		{"overflow-key-version", func(_ *Coordinator, tx *historicalPhoneObservationTx, _ *historicalPhoneObservationOwner) {
			tx.row[3] = int64(math.MaxUint32) + 1
		}},
		{"unretained-key", func(c *Coordinator, _ *historicalPhoneObservationTx, _ *historicalPhoneObservationOwner) {
			c.keys.retained = nil
		}},
		{"foreign-owner", func(_ *Coordinator, tx *historicalPhoneObservationTx, _ *historicalPhoneObservationOwner) {
			tx.row[4] = bytes.Repeat([]byte{9}, 32)
		}},
		{"foreign-namespace", func(_ *Coordinator, tx *historicalPhoneObservationTx, _ *historicalPhoneObservationOwner) {
			tx.row[5] = bytes.Repeat([]byte{9}, 32)
		}},
		{"missing-input", func(_ *Coordinator, tx *historicalPhoneObservationTx, _ *historicalPhoneObservationOwner) {
			tx.row[6] = []byte(nil)
		}},
		{"oversized-input", func(_ *Coordinator, tx *historicalPhoneObservationTx, _ *historicalPhoneObservationOwner) {
			tx.row[6] = make([]byte, 1048577)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, tx, owner, original := historicalPhoneObservationFixture(t)
			tc.change(c, tx, owner)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			got, err := c.ObserveUserAnonymizePhoneResetRequestHistoricalInput(ctx, tx, signupMaterialScope(), historicalPhoneSelection(), original, owner)
			if got != 0 || err == nil || owner.calls != 0 || strings.Contains(err.Error(), "private") {
				t.Fatal("unproved original became subject attribution or exposed diagnostics", got, err)
			}
		})
	}
}

func TestUserAnonymizePhoneResetRequestHistoricalInputMatcherFailureIsNotOther(t *testing.T) {
	for _, mode := range []string{"error", "panic", "cancel"} {
		c, tx, owner, original := historicalPhoneObservationFixture(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		owner.mode, owner.cancel = mode, cancel
		got, err := c.ObserveUserAnonymizePhoneResetRequestHistoricalInput(ctx, tx, signupMaterialScope(), historicalPhoneSelection(), original, owner)
		cancel()
		if got != 0 || err == nil || strings.Contains(err.Error(), "private") || !bytes.Equal(tx.input, make([]byte, len(tx.input))) {
			t.Fatal("unproved matcher result escaped as other subject or retained input", mode, got, err)
		}
	}
}

func TestUserAnonymizePhoneResetRequestHistoricalInputRequiresExactAdmission(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		c, tx, owner, original := historicalPhoneObservationFixture(t)
		if got, err := c.ObserveUserAnonymizePhoneResetRequestHistoricalInput(ctx, tx, signupMaterialScope(), historicalPhoneSelection(), original, owner); got != 0 || err == nil || tx.calls != 0 {
			t.Fatal("unbounded context inspected storage")
		}
	}
	for _, change := range []func(*UserAnonymizeCascadeScope, *UserAnonymizePhoneResetRequestInputSelection){
		func(s *UserAnonymizeCascadeScope, _ *UserAnonymizePhoneResetRequestInputSelection) { s.Generation++ },
		func(_ *UserAnonymizeCascadeScope, s *UserAnonymizePhoneResetRequestInputSelection) {
			s.Contract.Version++
		},
		func(_ *UserAnonymizeCascadeScope, s *UserAnonymizePhoneResetRequestInputSelection) {
			s.Contract.Fingerprint[0]++
		},
		func(_ *UserAnonymizeCascadeScope, s *UserAnonymizePhoneResetRequestInputSelection) {
			s.RetentionPolicyVersion++
		},
	} {
		c, tx, owner, original := historicalPhoneObservationFixture(t)
		scope, selection := signupMaterialScope(), historicalPhoneSelection()
		change(&scope, &selection)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := c.ObserveUserAnonymizePhoneResetRequestHistoricalInput(ctx, tx, scope, selection, original, owner)
		cancel()
		if got != 0 || err == nil || tx.storage != 0 || tx.reads != 0 || owner.calls != 0 {
			t.Fatal("foreign admission inspected original custody", got, err)
		}
	}
}

func TestUserAnonymizePhoneResetRequestHistoricalInputRequiresRegisteredOwner(t *testing.T) {
	for _, variant := range []string{"nil", "typed-nil", "other", "missing-matcher", "nil-coordinator", "missing-config"} {
		c, tx, owner, original := historicalPhoneObservationFixture(t)
		var selected RequestKeyPreparationContributor = owner
		switch variant {
		case "nil":
			selected = nil
		case "typed-nil":
			selected = (*historicalPhoneObservationOwner)(nil)
		case "other":
			selected = &historicalPhoneObservationOwner{}
		case "missing-matcher":
			selected = &legacyPhonePreparationParticipant{}
		case "nil-coordinator":
			c = nil
		case "missing-config":
			c.requestKeys = nil
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := c.ObserveUserAnonymizePhoneResetRequestHistoricalInput(ctx, tx, signupMaterialScope(), historicalPhoneSelection(), original, selected)
		cancel()
		if got != 0 || err == nil || owner.calls != 0 {
			t.Fatal("foreign or missing native owner attributed a subject", variant, got, err)
		}
	}
}

func TestUserAnonymizePhoneResetRequestHistoricalInputDiagnostics(t *testing.T) {
	for _, status := range []UserAnonymizePhoneResetRequestHistoricalInputObservation{0, UserAnonymizePhoneResetRequestHistoricalInputMatch, UserAnonymizePhoneResetRequestHistoricalInputOther, UserAnonymizePhoneResetRequestHistoricalInputHeld} {
		if got := fmt.Sprintf("%v %#v %+v", status, status, status); got != strings.Repeat("postgres.UserAnonymizePhoneResetRequestHistoricalInputObservation(redacted) ", 2)+"postgres.UserAnonymizePhoneResetRequestHistoricalInputObservation(redacted)" {
			t.Fatal("diagnostics exposed attribution")
		}
	}
}

type historicalPhoneObservationOwner struct {
	legacyPhonePreparationParticipant
	expected               RequestKeyPreparationBinding
	matched, authenticated bool
	calls                  int
	mode                   string
	cancel                 context.CancelFunc
}

func (o *historicalPhoneObservationOwner) MatchPhonePasswordResetRequestKeySubject(_ context.Context, b RequestKeyPreparationBinding, input []byte, subject identity.UserID) (bool, error) {
	o.calls++
	o.authenticated = b == o.expected && bytes.Equal(input, []byte("opaque-native-original")) && subject == signupMaterialScope().UserID
	switch o.mode {
	case "error":
		return false, errors.New("private codec diagnostic")
	case "panic":
		panic("private codec diagnostic")
	case "cancel":
		o.cancel()
	}
	return o.matched && o.authenticated, nil
}

type historicalPhoneObservationTx struct {
	*signupMaterialObservationTx
	ready          bool
	storage, reads int
	suppression    historicalPhoneInputStorage
	locks          int
	row            []any
	input          []byte
	err            error
}

func (tx *historicalPhoneObservationTx) Exec(ctx context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	if query == historicalPhoneInputStorageLockSQL && len(args) == 0 {
		tx.locks++
		return pgconn.NewCommandTag("LOCK TABLE"), nil
	}
	return pgconn.CommandTag{}, errors.New("unexpected historical phone statement")
}

func (tx *historicalPhoneObservationTx) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	switch query {
	case userAnonymizePhoneResetRequestHistoricalInputStorageSQL:
		tx.storage++
		return signupMaterialObservationRow{values: []any{tx.ready}}
	case historicalPhoneInputStorageSQL:
		if tx.locks == 0 {
			return signupMaterialObservationRow{err: errors.New("storage catalog read before the mappings lock")}
		}
		return signupMaterialObservationRow{values: []any{tx.suppression.marker, tx.suppression.index}}
	case userAnonymizePhoneResetRequestHistoricalInputObservationSQL, userAnonymizePhoneResetRequestHistoricalInputMarkedObservationSQL:
		if (query == userAnonymizePhoneResetRequestHistoricalInputMarkedObservationSQL) != tx.suppression.marker {
			return signupMaterialObservationRow{err: errors.New("observation ignored the suppression marker")}
		}
		tx.reads++
		if len(args) != 3 || !reflect.DeepEqual(args, []any{bytes.Repeat([]byte{2}, 16), string(signupMaterialScope().TenantID), "historical-phone"}) {
			return signupMaterialObservationRow{err: errors.New("unexpected scope")}
		}
		return signupMaterialObservationRow{values: tx.row, err: tx.err}
	default:
		return tx.signupMaterialObservationTx.QueryRow(ctx, query, args...)
	}
}

func historicalPhoneSelection() UserAnonymizePhoneResetRequestInputSelection {
	s := signupMaterialSelection()
	return UserAnonymizePhoneResetRequestInputSelection{Contract: s.Contract, RetentionPolicyVersion: s.RetentionPolicyVersion}
}

func historicalPhoneObservationFixture(t *testing.T) (*Coordinator, *historicalPhoneObservationTx, *historicalPhoneObservationOwner, identity.CommandID) {
	t.Helper()
	owner := &historicalPhoneObservationOwner{}
	registry, err := NewContributorRegistry([]Contributor{owner})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := NewRequestKeyConfig("historical-phone", [32]byte{8}, CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	c := &Coordinator{registry: registry, requestKeys: &keys, maximumDuration: time.Second, keys: claimKeys{current: 1, retained: map[uint32][32]byte{1: {1}}}}
	original := identity.CommandID(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 16)))
	scope := RequestKeyScope{TenantID: signupMaterialScope().TenantID, ActorID: "initiator-not-subject", ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: phoneResetRequestOutputPurpose}
	digest, safe, err := requestIntentFingerprint(scope, nil, 7, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	namespace := c.requestNamespaceIdentity()
	owner.expected = RequestKeyPreparationBinding{Namespace: keys.Namespace, Scope: scope, Admission: RequestKeyAdmission{CommandID: original, FingerprintKeyVersion: 1}, Feature: phoneResetRequestInputRegistration, PolicyVersion: 7, IntentDigest: digest}
	input := []byte("opaque-native-original")
	tx := &historicalPhoneObservationTx{signupMaterialObservationTx: signupMaterialObservationFixture(), ready: true, input: input,
		row: []any{string(scope.ActorID), safe, digest[:], int64(1), phoneResetRequestInputIdentity[:], namespace[:], input}}
	return c, tx, owner, original
}
