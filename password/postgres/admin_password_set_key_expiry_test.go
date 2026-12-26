package passwordpostgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// Each expiry answer lands in exactly one counter; an undated (schema-1)
// input's typed refusal is Unexpirable and an unknown fence outcome is
// Unknown, never Live.
func TestAdminPasswordSetKeyExpiryCounters(t *testing.T) {
	for name, row := range map[string]struct {
		result identity.CommandResult
		err    error
		want   AdminPasswordSetKeyExpiryResult
	}{
		"fenced":             {identity.CommandResult{Outcome: identity.CommitOutcomeNotCommitted}, nil, AdminPasswordSetKeyExpiryResult{Expired: 1}},
		"started":            {identity.CommandResult{Outcome: identity.CommitOutcomeInProgress}, nil, AdminPasswordSetKeyExpiryResult{Started: 1}},
		"before deadline":    {identity.CommandResult{}, identity.InProgressError{}, AdminPasswordSetKeyExpiryResult{Live: 1}},
		"lost fence ack":     {identity.CommandResult{Outcome: identity.CommitOutcomeUnknown}, identity.UnknownCommitError{}, AdminPasswordSetKeyExpiryResult{Unknown: 1}},
		"schema-1 input":     {identity.CommandResult{}, identity.ForbiddenError{}, AdminPasswordSetKeyExpiryResult{Unexpirable: 1}},
		"invalid key":        {identity.CommandResult{}, identity.InvalidInputError{}, AdminPasswordSetKeyExpiryResult{Unexpirable: 1}},
		"database outage":    {identity.CommandResult{}, identity.UnavailableError{}, AdminPasswordSetKeyExpiryResult{Contended: 1}},
		"unexpected failure": {identity.CommandResult{}, errors.New("unexpected"), AdminPasswordSetKeyExpiryResult{Contended: 1}},
	} {
		var got AdminPasswordSetKeyExpiryResult
		countAdminPasswordSetKeyExpiry(&got, row.result, row.err)
		if got != row.want {
			t.Error(name, got)
		}
	}
}
