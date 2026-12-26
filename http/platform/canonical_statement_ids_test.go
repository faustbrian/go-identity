package platformhttp

import (
	"errors"
	"slices"
	"testing"

	authorization "github.com/faustbrian/go-authorization/v5"
)

func TestCanonicalStatementIDsSortsAndRefusesRepeats(t *testing.T) {
	a, b := authorization.StatementID("AAAAAAAAAAAAAAAAAAAAAA"), authorization.StatementID("_____________________w")
	input := []authorization.StatementID{b, a}
	got, err := canonicalStatementIDs(input)
	if err != nil || !slices.Equal(got, []authorization.StatementID{a, b}) || input[0] != b {
		t.Fatal("unsorted IDs were not sorted into a copy", got, err)
	}
	if got, err := canonicalStatementIDs([]authorization.StatementID{}); err != nil || got == nil || len(got) != 0 {
		t.Fatal("the empty set was not kept empty and non-nil", got, err)
	}
	_, err = canonicalStatementIDs([]authorization.StatementID{b, a, b})
	var failure requestFailure
	if !errors.Is(err, ErrDuplicateStatementIDs) || !errors.As(err, &failure) || failure.status != 400 || failure.code != "invalid_request" || failure.field != "statement_ids" {
		t.Fatal("a repeated ID was not refused as an invalid statement_ids field", err)
	}
}
