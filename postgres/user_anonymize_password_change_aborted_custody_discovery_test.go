package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestPasswordChangeAbortedCustodyDiscoveryRequiresFinitePage(t *testing.T) {
	c, tx, owner, _ := passwordChangeRetirementFixture(t)
	for _, ctx := range []context.Context{nil, context.Background()} {
		got, err := c.ListUserAnonymizePasswordChangeAbortedCustodyCandidates(ctx, tx, signupMaterialScope(), signupMaterialSelection(), "", 1, owner)
		if !errors.As(err, new(identity.InvalidInputError)) || len(got.Originals) != 0 || got.More || got.Held || got.NextAfter != "" || tx.calls != 0 {
			t.Fatal("unbounded discovery reached admission or disclosed custody", got, err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, limit := range []int{0, 17} {
		got, err := c.ListUserAnonymizePasswordChangeAbortedCustodyCandidates(ctx, tx, signupMaterialScope(), signupMaterialSelection(), "", limit, owner)
		if !errors.As(err, new(identity.InvalidInputError)) || len(got.Originals) != 0 || tx.calls != 0 {
			t.Fatal("unbounded page reached admission", got, err)
		}
	}
	got, err := c.ListUserAnonymizePasswordChangeAbortedCustodyCandidates(ctx, tx, signupMaterialScope(), signupMaterialSelection(), "not-a-command", 1, owner)
	if !errors.As(err, new(identity.InvalidInputError)) || len(got.Originals) != 0 || tx.calls != 0 {
		t.Fatal("invalid cursor reached admission", got, err)
	}
}

func TestPasswordChangeAbortedCustodyDiscoveryRedactsDiagnostics(t *testing.T) {
	got := UserAnonymizePasswordChangeAbortedCustodyCandidates{Originals: []identity.CommandID{"private"}, NextAfter: "private", More: true, Held: true}
	if fmt.Sprintf("%+v", got) != "postgres.UserAnonymizePasswordChangeAbortedCustodyCandidates(redacted)" {
		t.Fatal("discovery diagnostics disclosed originals or progress")
	}
}
