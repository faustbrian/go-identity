package mfapostgres

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeReplacementOutputPagesRejectUnboundAdmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, candidate := range []struct {
		after string
		limit uint16
	}{{"", 0}, {"", 65}, {"invalid", 1}, {"", 1}} {
		for _, call := range []context.Context{nil, context.Background(), ctx} {
			selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa"}
			got, err := EraseUserAnonymizeTOTPReplacementOutputPage(call, nil, kernel.UserAnonymizeCascadeScope{}, selection,
				UserAnonymizeTOTPReplacementOutputPage{AfterFactorID: candidate.after, Limit: candidate.limit})
			if err == nil || got != (UserAnonymizeReplacementOutputPageResult{}) {
				t.Fatal("unbound TOTP page granted output disposal", got, err)
			}
			got, err = EraseUserAnonymizeOTPReplacementOutputPage(call, nil, kernel.UserAnonymizeCascadeScope{}, selection,
				UserAnonymizeOTPReplacementOutputPage{AfterFactorID: candidate.after, Limit: candidate.limit})
			if err == nil || got != (UserAnonymizeReplacementOutputPageResult{}) {
				t.Fatal("unbound OTP page granted output disposal", got, err)
			}
		}
	}
}

func TestUserAnonymizeReplacementOutputPageDiagnosticsAreRedacted(t *testing.T) {
	for _, value := range []any{
		UserAnonymizeTOTPReplacementOutputPage{AfterFactorID: "private-factor", Limit: 1},
		UserAnonymizeOTPReplacementOutputPage{AfterFactorID: "private-factor", Limit: 1},
		UserAnonymizeReplacementOutputPageResult{NextFactorID: "private-factor", Examined: 1, Staged: 1},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if strings.Contains(fmt.Sprintf(verb, value), "private-factor") {
				t.Fatal("page diagnostics disclosed retained factor identity")
			}
		}
	}
}
