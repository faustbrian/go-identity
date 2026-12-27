package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// Only a wired consumer has an owner-application read; an unknown consumer is
// refused rather than read through the session's SQL.
func TestUserAnonymizeApplicationReadRefusesUnknownConsumer(t *testing.T) {
	for consumer, want := range map[string]string{
		userAnonymizeAppliedSessionConsumer:      readUserAnonymizeSessionApplicationSQL,
		userAnonymizeAppliedSessionCacheConsumer: readUserAnonymizeSessionCacheApplicationSQL,
		userAnonymizeAppliedLocaleConsumer:       readUserAnonymizeLocaleApplicationSQL,
		userAnonymizeAppliedMFAConsumer:          readUserAnonymizeMFAApplicationSQL,
		userAnonymizeAppliedEmailConsumer:        readUserAnonymizeEmailApplicationSQL,
		userAnonymizeAppliedPhoneConsumer:        readUserAnonymizePhoneApplicationSQL,
		userAnonymizeAppliedOTPConsumer:          readUserAnonymizeOTPApplicationSQL,
		userAnonymizeAppliedPasswordConsumer:     readUserAnonymizePasswordApplicationSQL,
		userAnonymizeAppliedOAuthConsumer:        readUserAnonymizeOAuthApplicationSQL,
		userAnonymizeAppliedOneTapConsumer:       readUserAnonymizeOneTapApplicationSQL,
		userAnonymizeAppliedOAuthProxyConsumer:   readUserAnonymizeOAuthProxyApplicationSQL,
		userAnonymizeAppliedCapabilityConsumer:   readUserAnonymizeCapabilityApplicationSQL,
		userAnonymizeAppliedSSOConsumer:          readUserAnonymizeSSOApplicationSQL,
		userAnonymizeAuthorizationConsumer:       readUserAnonymizeAuthorizationApplicationSQL,
		userAnonymizeAuthorizationCacheConsumer:  readUserAnonymizeAuthorizationCacheApplicationSQL,
	} {
		if got, err := userAnonymizeApplicationReadSQL(consumer); err != nil || got != want {
			t.Fatal("wired consumer lost its own read", consumer, err)
		}
	}
	var invalid identity.InvalidInputError
	for _, consumer := range []string{"", "scim", "identity/session/", "identity/oauth/onetap/"} {
		if got, err := userAnonymizeApplicationReadSQL(consumer); got != "" || !errors.As(err, &invalid) {
			t.Fatal("unknown consumer fell back to another read", consumer, err)
		}
	}
}
