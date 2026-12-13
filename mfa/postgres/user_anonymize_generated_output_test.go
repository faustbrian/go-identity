package mfapostgres

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeGeneratedOutputPagesRejectUnboundAdmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, candidate := range []struct {
		after string
		limit uint16
	}{{"", 0}, {"", 65}, {"invalid", 1}, {"", 1}} {
		for _, call := range []context.Context{nil, context.Background(), ctx} {
			selection := kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa"}
			got, err := EraseUserAnonymizeTOTPEnrollmentOutputPage(call, nil, kernel.UserAnonymizeCascadeScope{}, selection,
				UserAnonymizeTOTPEnrollmentOutputPage{AfterFactorID: candidate.after, Limit: candidate.limit})
			if err == nil || got != (UserAnonymizeEnrollmentOutputPageResult{}) {
				t.Fatal("unbound TOTP enrollment page granted output disposal", got, err)
			}
			got, err = EraseUserAnonymizeOTPEnrollmentOutputPage(call, nil, kernel.UserAnonymizeCascadeScope{}, selection,
				UserAnonymizeOTPEnrollmentOutputPage{AfterFactorID: candidate.after, Limit: candidate.limit})
			if err == nil || got != (UserAnonymizeEnrollmentOutputPageResult{}) {
				t.Fatal("unbound OTP enrollment page granted output disposal", got, err)
			}
			regenerated, err := EraseUserAnonymizeRecoveryRegenerationOutputPage(call, nil, kernel.UserAnonymizeCascadeScope{}, selection,
				UserAnonymizeRecoveryRegenerationOutputPage{AfterSetID: candidate.after, Limit: candidate.limit})
			if err == nil || regenerated != (UserAnonymizeRecoveryRegenerationOutputPageResult{}) {
				t.Fatal("unbound regeneration page granted output disposal", regenerated, err)
			}
		}
	}
}

func TestUserAnonymizeGeneratedOutputPageDiagnosticsAreRedacted(t *testing.T) {
	for _, value := range []any{
		UserAnonymizeTOTPEnrollmentOutputPage{AfterFactorID: "private-origin", Limit: 1},
		UserAnonymizeOTPEnrollmentOutputPage{AfterFactorID: "private-origin", Limit: 1},
		UserAnonymizeEnrollmentOutputPageResult{NextFactorID: "private-origin", Examined: 1, Staged: 1},
		UserAnonymizeRecoveryRegenerationOutputPage{AfterSetID: "private-origin", Limit: 1},
		UserAnonymizeRecoveryRegenerationOutputPageResult{NextSetID: "private-origin", Examined: 1, Staged: 1},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if strings.Contains(fmt.Sprintf(verb, value), "private-origin") {
				t.Fatal("page diagnostics disclosed retained native origin")
			}
		}
	}
}
