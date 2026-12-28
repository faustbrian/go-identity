package postgres

import (
	"context"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeSignupInputRedactsCustody(t *testing.T) {
	for _, value := range []encoding.TextMarshaler{
		UserAnonymizeSignupInputCustody{Ciphertext: []byte("fixture-private-input")},
		UserAnonymizeSignupInputProof{Ciphertext: []byte("fixture-private-proof")},
	} {
		if printed := fmt.Sprintf("%s %+v %#v", value, value, value); strings.Contains(printed, "fixture-private") || !strings.Contains(printed, "redacted") {
			t.Fatal("signup-input custody escaped redaction")
		}
		if wire, err := json.Marshal(value); err == nil || len(wire) != 0 {
			t.Fatal("signup-input custody accepted implicit JSON serialization")
		}
		if wire, err := value.MarshalText(); err == nil || len(wire) != 0 {
			t.Fatal("signup-input custody accepted implicit text serialization")
		}
	}
}

func TestUserAnonymizeSignupInputRequiresBoundedTransaction(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.WithoutCancel(t.Context())} {
		result, err := StageUserAnonymizeSignupInputErasure(ctx, nil, UserAnonymizeCascadeScope{}, UserAnonymizeSignupInputSelection{}, UserAnonymizeSignupInputProof{})
		invalid, ok := errors.AsType[identity.InvalidInputError](err)
		if !ok || invalid.Field != "user_anonymize_signup_input" || result != (UserAnonymizeSignupInputResult{}) {
			t.Fatal("an absent or unbounded context reached input custody", err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if result, err := StageUserAnonymizeSignupInputErasure(ctx, nil, UserAnonymizeCascadeScope{}, UserAnonymizeSignupInputSelection{}, UserAnonymizeSignupInputProof{}); err == nil || result != (UserAnonymizeSignupInputResult{}) {
		t.Fatal("an absent transaction reported input disposal", err)
	}
	cancel()
	if result, err := StageUserAnonymizeSignupInputErasure(ctx, nil, UserAnonymizeCascadeScope{}, UserAnonymizeSignupInputSelection{}, UserAnonymizeSignupInputProof{}); !errors.Is(err, context.Canceled) || result != (UserAnonymizeSignupInputResult{}) {
		t.Fatal("cancellation did not prevent input custody access", err)
	}
}

func TestUserAnonymizeSignupInputMigrationPreservesForwardHistory(t *testing.T) {
	history := signupInputTestHistory(t)
	source := UserAnonymizeSignupInputMigrationSource{
		Base: signupInputTestSource(func(context.Context) ([]migrations.Migration, error) { return history, nil }), Version: 4,
	}
	steps, err := source.Load(t.Context())
	if err != nil || len(steps) != len(history)+1 || !slices.Equal(steps[:len(history)], history) {
		t.Fatal("signup input disposition changed predecessor history", err)
	}
	if steps[3].Name() != "identity_signup_input_disposition_composing" || steps[3].Version() != 4 || steps[3].DownSQL() != "" {
		t.Fatal("signup input disposition lost its forward-only identity")
	}
	repeated, err := source.Load(t.Context())
	if err != nil || !slices.Equal(steps, repeated) {
		t.Fatal("loading signup input disposition changed installed migration bytes", err)
	}
	steps[0] = steps[3]
	if !slices.Equal(history, repeated[:len(history)]) {
		t.Fatal("a caller can mutate the source's predecessor history")
	}
}

func TestUserAnonymizeSignupInputMigrationRejectsMissingOrChangedGuards(t *testing.T) {
	history := signupInputTestHistory(t)
	forged, err := migrations.NewMigration(3, history[2].Name(), migrations.TransactionModeDefault, "SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		history []migrations.Migration
		version migrations.Version
	}{
		{"empty history", nil, 4},
		{"missing shared guards", history[2:], 4},
		{"missing password change guard", history[:2], 4},
		{"changed password change guard", []migrations.Migration{history[0], history[1], forged}, 4},
		{"reordered guards", []migrations.Migration{history[1], history[0], history[2]}, 4},
		{"duplicate guard", []migrations.Migration{history[0], history[1], history[2], history[2]}, 4},
		{"overlapping version", history, 3},
		{"zero version", history, 0},
		{"overflowing version", history, migrations.Version(math.MaxInt64) + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := UserAnonymizeSignupInputMigrationSource{
				Base: signupInputTestSource(func(context.Context) ([]migrations.Migration, error) { return tc.history, nil }), Version: tc.version,
			}
			if steps, err := source.Load(t.Context()); err == nil || steps != nil {
				t.Fatal("incompatible disposition guards exposed executable history", err)
			}
		})
	}
	if steps, err := (UserAnonymizeSignupInputMigrationSource{Version: 4}).Load(t.Context()); err == nil || steps != nil {
		t.Fatal("a missing source exposed disposition history", err)
	}
	valid := UserAnonymizeSignupInputMigrationSource{
		Base: signupInputTestSource(func(context.Context) ([]migrations.Migration, error) { return history, nil }), Version: 4,
	}
	if steps, err := valid.Load(nil); err == nil || steps != nil {
		t.Fatal("a nil context exposed disposition history", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if steps, err := valid.Load(ctx); !errors.Is(err, context.Canceled) || steps != nil {
		t.Fatal("cancelled migration loading exposed disposition history", err)
	}
}

func signupInputTestHistory(t *testing.T) []migrations.Migration {
	t.Helper()
	var history []migrations.Migration
	for i, phase := range []struct{ name, sql string }{
		{"identity_scim_standalone_preparation_disposition", scimStandalonePreparationDispositionSQL},
		{"identity_scim_standalone_preparation_validate", scimStandalonePreparationValidationSQL},
		{"identity_password_change_input_disposition", passwordChangeInputDispositionSQL},
	} {
		step, err := migrations.NewMigration(migrations.Version(i+1), phase.name, migrations.TransactionModeDefault, phase.sql, "")
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, step)
	}
	return history
}

type signupInputTestSource func(context.Context) ([]migrations.Migration, error)

func (s signupInputTestSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return s(ctx)
}
