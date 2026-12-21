package postgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestEmailOTPResetOutputErasureRequiresOwnedTransaction(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	stop()
	for _, call := range []context.Context{nil, context.Background(), ctx} {
		if got, err := StageUserAnonymizeEmailOTPResetRequestOutputErasure(call, nil, UserAnonymizeCascadeScope{}, identity.CommandID(""), UserAnonymizePasswordResetRequestOutputSelection{}); err == nil || got != (UserAnonymizePasswordResetRequestOutputResult{}) {
			t.Fatal("selected request output erased without owned bounded admission")
		}
		if got, err := StageUserAnonymizeEmailOTPResetCompletionOutputErasure(call, nil, UserAnonymizeCascadeScope{}, identity.CommandID(""), UserAnonymizePasswordResetCompletionOutputSelection{}); err == nil || got != (UserAnonymizePasswordResetCompletionOutputResult{}) {
			t.Fatal("selected completion output erased without owned bounded admission")
		}
	}
}

func TestEmailOTPResetOutputMigrationLoadsOriginalGuardExtension(t *testing.T) {
	source := UserAnonymizeEmailOTPResetOutputMigrationSource{Version: 29, ValidationVersion: 30}
	steps, err := source.Load(context.Background())
	if err != nil || len(steps) != 2 || steps[0].DownSQL() != "" || steps[1].DownSQL() != "" {
		t.Fatal("selected output suffix could not retain its forward-only phases", err)
	}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if steps, err := source.Load(ctx); err != context.Canceled || len(steps) != 0 {
		t.Fatal("canceled selected source exposed partial history")
	}
}
