package mfapostgres

import (
	"context"
	"errors"
	"math"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeFactorRequiresOriginalOwnerWork(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		if err := AdvanceUserAnonymizeFactor(ctx, kernel.UserAnonymizeAuthorityWork{}); err == nil {
			t.Fatal("factor authority advanced without the original owner invocation")
		}
	}
	if root, err := readUserAnonymizeFactorRoot(&kernel.WorkRows{}); err == nil || root != (userAnonymizeFactorRoot{}) {
		t.Fatal("an unusable cursor became authoritative factor absence")
	}
}

func TestUserAnonymizeFactorRetainsCurrentCountAndGeneration(t *testing.T) {
	for _, active := range []int32{0, 1, 64} {
		for _, version := range []uint64{1, math.MaxUint64 - 1} {
			root, err := parseUserAnonymizeFactorRoot(strconv.FormatUint(version, 10), active)
			if err != nil || root.presence != userAnonymizeFactorPresent || root.version != version || root.active != active {
				t.Fatal("native factor root lost its generation or active count", err)
			}
		}
	}
}

func TestUserAnonymizeFactorRejectsUnknownCorruptOrExhaustedRoot(t *testing.T) {
	for _, stored := range []struct {
		version string
		active  int32
	}{{"", 0}, {"0", 0}, {"01", 0}, {"+1", 0}, {"18446744073709551616", 0}, {"1", -1}, {"1", 65}} {
		root, err := parseUserAnonymizeFactorRoot(stored.version, stored.active)
		var unavailable identity.UnavailableError
		if !errors.As(err, &unavailable) || root != (userAnonymizeFactorRoot{}) {
			t.Fatal("corrupt factor state became an empty or usable generation", err)
		}
	}
	root, err := parseUserAnonymizeFactorRoot(strconv.FormatUint(math.MaxUint64, 10), 1)
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) || root != (userAnonymizeFactorRoot{}) {
		t.Fatal("exhausted factor generation was permitted to wrap or reset", err)
	}
}
