package passwordhttp

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestSignupDeliveryLocaleOpenAPIIsOptIn(t *testing.T) {
	for _, tc := range []struct {
		name, wantDescription string
		delivery, errors      bool
	}{
		{name: "disabled"},
		{name: "email only", delivery: true, wantDescription: "verification email"},
		{name: "error text only", errors: true, wantDescription: "public signup error text"},
		{name: "combined", delivery: true, errors: true, wantDescription: "Also used for optional public error text"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c SignupConfig
			if tc.delivery {
				c.DeliveryLocales = &SignupDeliveryLocaleConfig{SupportedLocales: []string{"en"}, DefaultLocale: "en"}
			}
			var doc struct {
				Parameters []struct{ Name, Description string }
			}
			if err := json.Unmarshal(signupWireProfileLocalized(c, false, tc.errors).Definition, &doc); err != nil {
				t.Fatal(err)
			}
			found := 0
			for _, parameter := range doc.Parameters {
				if parameter.Name == "Accept-Language" {
					found++
					if !strings.Contains(parameter.Description, tc.wantDescription) {
						t.Fatal("header advertises a different locale policy")
					}
				}
			}
			if want := tc.delivery || tc.errors; found > 1 || (found == 1) != want {
				t.Fatalf("advertised %d language headers, enabled = %t", found, want)
			}
		})
	}
}

func TestSignupDeliveryLocaleSelection(t *testing.T) {
	config := SignupDeliveryLocaleConfig{SupportedLocales: []string{"en", "fi", "sv"}, DefaultLocale: "en"}
	selector, err := newDeliveryLocaleSelector(config.SupportedLocales, config.DefaultLocale)
	if err != nil {
		t.Fatal(err)
	}
	config.SupportedLocales[1] = "fr" // Startup input is copied.
	for _, tc := range []struct {
		name   string
		header []string
		want   []string
	}{
		{"default", nil, []string{"en", "fi", "sv"}},
		{"regional and weighted", []string{"sv;q=0.3, fi-FI;q=0.9"}, []string{"fi", "sv", "en"}},
		{"equivalent spelling", []string{"FI-fi;q=0.90,sv;q=0.30"}, []string{"fi", "sv", "en"}},
		{"exclude fallback", []string{"fi,en;q=0"}, []string{"fi", "sv"}},
		{"specific override", []string{"*;q=0, fi;q=0.2"}, []string{"fi"}},
		{"exclude all", []string{"*;q=0"}, nil},
		{"unsupported", []string{"de"}, []string{"en", "fi", "sv"}},
		{"malformed", []string{"fi;q=1.5"}, []string{"en", "fi", "sv"}},
		{"duplicate ranges", []string{"fi, FI;q=0"}, []string{"en", "fi", "sv"}},
		{"duplicate header", []string{"fi", "sv"}, []string{"en", "fi", "sv"}},
		{"oversized", []string{strings.Repeat("x", 4097)}, []string{"en", "fi", "sv"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selector.selectLocales(http.Header{"Accept-Language": tc.header})
			if tc.want == nil {
				if err == nil || got != nil {
					t.Fatal("an explicit exclusion of every locale fell back")
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("locale selection = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}
