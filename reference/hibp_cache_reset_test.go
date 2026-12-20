package reference

import (
	"context"
	"testing"

	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/hibp"
)

func TestHIBPCacheLifecycleCannotSelectWithoutNativeAuthority(t *testing.T) {
	owner, err := NewHIBPCacheScreening(t.Context(), HIBPConfiguration{}, nil, nil, risk.Policy{}, nil)
	if err == nil || owner != nil {
		t.Fatal("missing current native authority selected a cache owner")
	}
	var zero *HIBPCacheScreening
	if err := zero.ResetCache(t.Context(), ""); err == nil {
		t.Fatal("zero cache reset admitted")
	}
	if _, err := zero.Assess(t.Context(), hibp.CheckRequest{}); err == nil {
		t.Fatal("zero provider admitted")
	}
	if err := zero.Close(context.Background()); err == nil {
		t.Fatal("zero close admitted")
	}
}
