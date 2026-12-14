package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestTOTPUnattachedEnrollmentOutputDiscoveryRequiresFinitePage(t *testing.T) {
	c, tx, _, _ := passwordChangeRetirementFixture(t)
	owner := &totpAbortedEnrollmentOwner{}
	selection := UserAnonymizeConsumerSelection{ID: "identity/mfa"}
	for _, ctx := range []context.Context{nil, context.Background()} {
		got, err := c.ListUserAnonymizeTOTPUnattachedEnrollmentOutputCandidates(ctx, tx, signupMaterialScope(), selection, "", 1, owner)
		if !errors.As(err, new(identity.InvalidInputError)) || len(got.Originals) != 0 || got.More || got.Held || got.NextAfter != "" || tx.calls != 0 {
			t.Fatal("unbounded discovery reached admission or disclosed custody", got, err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, limit := range []int{0, 17} {
		got, err := c.ListUserAnonymizeTOTPUnattachedEnrollmentOutputCandidates(ctx, tx, signupMaterialScope(), selection, "", limit, owner)
		if !errors.As(err, new(identity.InvalidInputError)) || len(got.Originals) != 0 || tx.calls != 0 {
			t.Fatal("invalid page reached admission", got, err)
		}
	}
	got, err := c.ListUserAnonymizeTOTPUnattachedEnrollmentOutputCandidates(ctx, tx, signupMaterialScope(), selection, "not-a-command", 1, owner)
	if !errors.As(err, new(identity.InvalidInputError)) || len(got.Originals) != 0 || tx.calls != 0 {
		t.Fatal("malformed original cursor reached admission", got, err)
	}
	selection.ID = "identity/password"
	got, err = c.ListUserAnonymizeTOTPUnattachedEnrollmentOutputCandidates(ctx, tx, signupMaterialScope(), selection, "", 1, owner)
	if !errors.As(err, new(identity.InvalidInputError)) || len(got.Originals) != 0 || tx.calls != 0 {
		t.Fatal("another consumer acquired MFA discovery", got, err)
	}
}

func TestTOTPUnattachedEnrollmentOutputDiscoveryRedactsDiagnostics(t *testing.T) {
	got := UserAnonymizeTOTPUnattachedEnrollmentOutputCandidates{Originals: []identity.CommandID{"private"}, NextAfter: "private", More: true, Held: true}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if fmt.Sprintf(verb, got) != "postgres.UserAnonymizeTOTPUnattachedEnrollmentOutputCandidates(redacted)" {
			t.Fatal("discovery diagnostics disclosed originals or progress")
		}
	}
}
