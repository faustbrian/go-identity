package magiclink_test

import (
	"errors"
	"fmt"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/magiclink"
)

func TestRiskDeniedErrorIsRedactedAndPreservesDenial(t *testing.T) {
	err := fmt.Errorf("consume policy: %w", magiclink.RiskDeniedError{})
	var specific magiclink.RiskDeniedError
	var denied identity.ForbiddenError
	if !errors.As(err, &specific) || !errors.As(err, &denied) || specific.Error() != "magiclink: risk denied" {
		t.Fatal("fresh risk refusal lost typed redacted denial")
	}
}
