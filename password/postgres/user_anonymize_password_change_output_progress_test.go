package passwordpostgres

import (
	"context"
	"fmt"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizePasswordChangeOutputProgressRejectsUnusableWork(t *testing.T) {
	var repository *Repository
	for _, ctx := range []context.Context{nil, t.Context()} {
		got, err := repository.StageUserAnonymizePasswordChangeOutputProgress(ctx, nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{}, "", 1)
		if err == nil || got != (UserAnonymizePasswordChangeOutputProgressResult{}) {
			t.Fatal("unconfigured work returned generated-output progress")
		}
	}
}

func TestUserAnonymizePasswordChangeOutputProgressRedactsOriginalCursor(t *testing.T) {
	got := UserAnonymizePasswordChangeOutputProgressResult{After: "sensitive", Exhausted: true, Disposed: 1}
	if fmt.Sprintf("%+v", got) != "passwordpostgres.UserAnonymizePasswordChangeOutputProgressResult(redacted)" {
		t.Fatal("generated-output progress diagnostics exposed original command custody")
	}
}
