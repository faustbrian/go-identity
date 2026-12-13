package mfapostgres

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeTOTPURIOutputPageRejectsUnboundAdmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, page := range []UserAnonymizeTOTPURIOutputPage{
		{Limit: 0}, {Limit: 65}, {AfterFactorID: "invalid", Limit: 1}, {Limit: 1},
	} {
		for _, call := range []context.Context{nil, context.Background(), ctx} {
			for _, consumer := range []string{"identity/mfa", "identity/password"} {
				got, err := EraseUserAnonymizeTOTPURIOutputPage(call, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{ID: consumer}, page)
				if err == nil || got != (UserAnonymizeTOTPURIOutputPageResult{}) {
					t.Fatal("unbound URI page granted output disposal", got, err)
				}
			}
		}
	}
}

func TestUserAnonymizeTOTPURIOutputPageDiagnosticsAreRedacted(t *testing.T) {
	for _, value := range []any{
		UserAnonymizeTOTPURIOutputPage{AfterFactorID: "private-factor", Limit: 1},
		UserAnonymizeTOTPURIOutputPageResult{NextFactorID: "private-factor", Examined: 1, Staged: 1},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if strings.Contains(fmt.Sprintf(verb, value), "private-factor") {
				t.Fatal("URI page diagnostics disclosed retained native origin")
			}
		}
	}
}
