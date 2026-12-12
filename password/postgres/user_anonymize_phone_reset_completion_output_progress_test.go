package passwordpostgres

import (
	"context"
	"fmt"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizePhoneResetCompletionOutputProgressRejectsUnusableWork(t *testing.T) {
	var repository *Repository
	for _, ctx := range []context.Context{nil, t.Context()} {
		got, err := repository.StageUserAnonymizePhoneResetCompletionOutputProgress(ctx, nil, kernel.UserAnonymizeCascadeScope{}, UserAnonymizeMaterialSelection{}, "", 1)
		if err == nil || got != (UserAnonymizePhoneResetCompletionOutputProgressResult{}) {
			t.Fatal("unconfigured work returned phone reset-completion output progress")
		}
	}
}

func TestUserAnonymizePhoneResetCompletionOutputProgressRedactsOriginalCursor(t *testing.T) {
	got := UserAnonymizePhoneResetCompletionOutputProgressResult{After: "sensitive", Exhausted: true, Disposed: 1}
	if fmt.Sprintf("%+v", got) != "passwordpostgres.UserAnonymizePhoneResetCompletionOutputProgressResult(redacted)" {
		t.Fatal("phone reset-completion progress diagnostics exposed original command custody")
	}
}
