package postgres

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/apikey"
)

// The store's horizon sentinel is the domain one, so domain-only transports
// recognise it and nativeError keeps it.
func TestRetryHorizonIsTheDomainSentinel(t *testing.T) {
	if ErrRetryHorizonExpired != apikey.ErrRetryHorizonExpired {
		t.Fatal("the store horizon sentinel is not the domain one")
	}
	if got := nativeError(t.Context(), ErrRetryHorizonExpired); !errors.Is(got, apikey.ErrRetryHorizonExpired) {
		t.Fatal("native error mapping lost the retry horizon", got)
	}
}
