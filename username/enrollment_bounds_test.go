package username_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/faustbrian/go-identity/username"
)

func TestConfiguredEnrollmentBoundsRetainLookupAfterNarrowing(t *testing.T) {
	ctx := t.Context()
	wide, err := username.NewPolicyWithEnrollmentBounds(username.ReferencePolicySpec(), username.EnrollmentBounds{MinimumCodepoints: 4, MaximumCodepoints: 40})
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", 39) + "B"
	name, err := wide.Validate(ctx, long)
	if err != nil || name.Record().Canonical != strings.ToLower(long) || name.Display() != long {
		t.Fatal("explicit configured 40-codepoint enrollment", err)
	}
	narrow, err := username.NewPolicyWithEnrollmentBounds(username.ReferencePolicySpec(), username.EnrollmentBounds{MinimumCodepoints: 6, MaximumCodepoints: 12})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := narrow.Validate(ctx, long); !errors.Is(err, username.ErrInvalid) {
		t.Fatal("narrowed enrollment admitted a new long name", err)
	}
	looked, err := narrow.Canonicalize(ctx, long)
	if err != nil || !looked.Equal(name) {
		t.Fatal("enrollment narrowing stranded original lookup", err)
	}
	restored, err := narrow.Restore(ctx, name.Record())
	if err != nil || !restored.Equal(name) {
		t.Fatal("enrollment narrowing stranded original persistence", err)
	}
	for _, candidate := range []string{"abc", strings.Repeat("a", 41), strings.Repeat("ß", 21)} {
		if n, err := wide.Validate(ctx, candidate); !errors.Is(err, username.ErrInvalid) || n != (username.Name{}) {
			t.Fatal("configured before/after normalization bound admitted", err)
		}
	}
	legacy, err := username.NewPolicy(username.ReferencePolicySpec())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Validate(ctx, long); !errors.Is(err, username.ErrInvalid) {
		t.Fatal("configured profile broadened unselected default", err)
	}
	if _, err := legacy.Restore(ctx, name.Record()); !errors.Is(err, username.ErrInvalid) {
		t.Fatal("legacy profile silently reinterpreted configured persistence", err)
	}
	short, err := wide.Validate(ctx, "Alice")
	if err != nil {
		t.Fatal(err)
	}
	legacyShort, err := legacy.Validate(ctx, "Alice")
	if err != nil || short.Equal(legacyShort) || short.Record().Canonical != legacyShort.Record().Canonical {
		t.Fatal("explicit profile lost exact identity or canonical compatibility", err)
	}
}

func TestConfiguredEnrollmentBoundsRejectInvalidPolicy(t *testing.T) {
	for _, bounds := range []username.EnrollmentBounds{{}, {0, 32}, {33, 64}, {1, 2}, {1, 65}, {10, 9}, {-1, 32}} {
		if policy, err := username.NewPolicyWithEnrollmentBounds(username.ReferencePolicySpec(), bounds); !errors.Is(err, username.ErrPolicy) || policy != nil {
			t.Fatal("invalid configured enrollment bounds accepted", err)
		}
	}
	for _, bounds := range []username.EnrollmentBounds{{1, 3}, {32, 64}} {
		policy, err := username.NewPolicyWithEnrollmentBounds(username.ReferencePolicySpec(), bounds)
		if err != nil {
			t.Fatal("valid catalog endpoint rejected", err)
		}
		if _, err := policy.Validate(context.Background(), strings.Repeat("a", bounds.MinimumCodepoints)); err != nil {
			t.Fatal("valid catalog minimum rejected", err)
		}
	}
}

func FuzzConfiguredEnrollmentBounds(f *testing.F) {
	f.Add(strings.Repeat("a", 40), uint8(4), uint8(40))
	f.Add("Straße", uint8(3), uint8(32))
	f.Add("e\u0301x", uint8(1), uint8(3))
	f.Fuzz(func(t *testing.T, input string, minimum, maximum uint8) {
		if len(input) > username.MaximumBytes+1 {
			return
		}
		bounds := username.EnrollmentBounds{MinimumCodepoints: int(minimum), MaximumCodepoints: int(maximum)}
		policy, err := username.NewPolicyWithEnrollmentBounds(username.ReferencePolicySpec(), bounds)
		valid := minimum >= 1 && minimum <= 32 && maximum >= 3 && maximum <= 64 && minimum <= maximum
		if !valid {
			if !errors.Is(err, username.ErrPolicy) || policy != nil {
				t.Fatal("invalid bounds returned policy")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		name, err := policy.Validate(t.Context(), input)
		if err != nil {
			if name != (username.Name{}) {
				t.Fatal("denial returned partial name")
			}
			return
		}
		record := name.Record()
		before, after := utf8.RuneCountInString(input), utf8.RuneCountInString(record.Canonical)
		if before < int(minimum) || before > int(maximum) || after < int(minimum) || after > int(maximum) || record.ProfileID != username.BoundedProfileID || record.Display != input {
			t.Fatal("configured canonical/display bounds drifted")
		}
		restored, err := policy.Restore(t.Context(), record)
		if err != nil || !restored.Equal(name) {
			t.Fatal("configured persistence failed roundtrip", err)
		}
	})
}
