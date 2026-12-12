package passwordpostgres

import (
	"context"
	"fmt"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizePasswordResetRequestOutputProgressRejectsUnusableWork(t *testing.T) {
	var repository *Repository
	for _, ctx := range []context.Context{nil, t.Context()} {
		got, err := repository.StageUserAnonymizePasswordResetRequestOutputProgress(ctx, nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{}, "", 1)
		if err == nil || got != (UserAnonymizePasswordResetRequestOutputProgressResult{}) {
			t.Fatal("unconfigured work returned email reset-request output progress")
		}
	}
}

func TestUserAnonymizePasswordResetRequestOutputProgressRedactsOriginalCursor(t *testing.T) {
	got := UserAnonymizePasswordResetRequestOutputProgressResult{After: "sensitive", Exhausted: true, Disposed: 1}
	if fmt.Sprintf("%+v", got) != "passwordpostgres.UserAnonymizePasswordResetRequestOutputProgressResult(redacted)" {
		t.Fatal("email reset-request progress diagnostics exposed original command custody")
	}
}
