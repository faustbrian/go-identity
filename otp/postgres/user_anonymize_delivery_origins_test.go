package postgres

import (
	"context"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeDeliveryOriginsRejectsMissingBorrowedAdmission(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		page, err := ReadUserAnonymizeDeliveryOrigins(ctx, nil, "otp_store", kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{}, "", 1)
		if err == nil || len(page.Origins) != 0 || page.More || page.Held || page.NextAfter != "" {
			t.Fatal("missing borrowed transaction returned origins")
		}
	}
}

func TestUserAnonymizeDeliveryOriginDiagnosticsRedacted(t *testing.T) {
	origin := UserAnonymizeDeliveryOrigin{CommandID: identity.CommandID("original-command"), ChallengeID: "challenge-secret", EffectID: "effect-secret", CommandFingerprint: [32]byte{17}, CommandGeneration: 7}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		for _, value := range []any{origin, UserAnonymizeDeliveryOrigins{Origins: []UserAnonymizeDeliveryOrigin{origin}, NextAfter: origin.CommandID}} {
			got := fmt.Sprintf(format, value)
			if !strings.Contains(got, "redacted") || strings.Contains(got, "original-command") || strings.Contains(got, "challenge-secret") || strings.Contains(got, "effect-secret") {
				t.Fatal("origin diagnostics exposed original identifiers")
			}
		}
	}
}
