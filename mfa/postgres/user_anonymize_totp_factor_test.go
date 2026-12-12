package mfapostgres

import (
	"context"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeTOTPFactorPageRejectsUnboundAdmission(t *testing.T) {
	selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa"}
	for _, page := range []UserAnonymizeTOTPFactorPage{{}, {Limit: 65}, {Limit: 1, AfterFactorID: "invalid"}, {Limit: 1}} {
		for _, ctx := range []context.Context{nil, context.Background()} {
			got, err := EraseUserAnonymizeTOTPFactorPage(ctx, nil, kernel.UserAnonymizeCascadeScope{}, selection, page)
			if err == nil || got != (UserAnonymizeTOTPFactorPageResult{}) {
				t.Fatal("invalid page or missing native transaction produced erasure authority", err)
			}
		}
	}
	selection.ID = "identity/session"
	if got, err := EraseUserAnonymizeTOTPFactorPage(context.Background(), nil, kernel.UserAnonymizeCascadeScope{}, selection, UserAnonymizeTOTPFactorPage{Limit: 1}); err == nil || got != (UserAnonymizeTOTPFactorPageResult{}) {
		t.Fatal("another frozen consumer could select TOTP erasure", err)
	}
}
