package reference

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Authorization is always composed, so a user anonymization graph without the
// authorization owner's keys is refused rather than left pending forever.
func TestUserAnonymizationAuthorizationIsMandatory(t *testing.T) {
	_, _, _, err := composeUserAnonymizationAuthorization(ReferenceDependencies{}, &UserAnonymizationConfiguration{}, time.Second)
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_authorization" {
		t.Fatal("a graph without authorization keys composed", err)
	}
}
