package passwordpostgres

import (
	"context"
	"fmt"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizePasswordResetCompletionOutputProgressRejectsUnusableWork(t *testing.T) {
	var repository *Repository
	for _, ctx := range []context.Context{nil, t.Context()} {
		got, err := repository.StageUserAnonymizePasswordResetCompletionOutputProgress(ctx, nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{}, "", 1)
		if err == nil || got != (UserAnonymizePasswordResetCompletionOutputProgressResult{}) {
			t.Fatal("unconfigured work returned email reset-completion output progress")
		}
	}
}

func TestUserAnonymizePasswordResetCompletionOutputProgressRedactsOriginalCursor(t *testing.T) {
	got := UserAnonymizePasswordResetCompletionOutputProgressResult{After: "sensitive", Exhausted: true, Disposed: 1}
	if fmt.Sprintf("%+v", got) != "passwordpostgres.UserAnonymizePasswordResetCompletionOutputProgressResult(redacted)" {
		t.Fatal("email reset-completion progress diagnostics exposed original command custody")
	}
}
