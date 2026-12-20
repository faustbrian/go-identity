package apikey_test

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-identity/apikey"
)

func TestQuotaCapacityUpdateIsExplicitAndBounded(t *testing.T) {
	r := updateRequest(t)
	r.QuotaCapacity = new(uint64(2))
	if r.Validate() != nil {
		t.Fatal("bounded explicit quota capacity rejected")
	}
	for _, capacity := range []uint64{0, 1_000_001, ^uint64(0)} {
		r.QuotaCapacity = new(capacity)
		if !errors.Is(r.Validate(), apikey.ErrInvalid) {
			t.Fatal("invalid quota capacity accepted")
		}
	}
	r = updateRequest(t)
	if r.Validate() != nil {
		t.Fatal("omitted quota changed ordinary update")
	}
}
