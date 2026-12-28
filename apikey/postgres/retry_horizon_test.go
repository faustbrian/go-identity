package postgres

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/apikey"
)

// The store's horizon sentinel is the domain one, so domain-only transports
// recognise it and nativeError keeps it.
func TestRetryHorizonIsTheDomainSentinel(t *testing.T) {
	if !errors.Is(ErrRetryHorizonExpired, apikey.ErrRetryHorizonExpired) || !errors.Is(apikey.ErrRetryHorizonExpired, ErrRetryHorizonExpired) {
		t.Fatal("the store and domain horizon sentinels diverged")
	}
	if got := nativeError(t.Context(), ErrRetryHorizonExpired); !errors.Is(got, apikey.ErrRetryHorizonExpired) {
		t.Fatal("native error mapping lost the retry horizon", got)
	}
}
