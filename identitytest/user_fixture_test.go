package identitytest_test

import (
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestNewUserFixtureDataParallelDefaults(t *testing.T) {
	const subtests = 16
	const fixturesPerSubtest = 2
	fixtures := make(chan identitytest.UserFixtureData, subtests*fixturesPerSubtest)

	t.Run("parallel", func(t *testing.T) {
		for i := range subtests {
			t.Run(fmt.Sprintf("fixture-%d", i), func(t *testing.T) {
				t.Parallel()
				for range fixturesPerSubtest {
					data, err := identitytest.NewUserFixtureData(t, identitytest.UserFixtureOptions{})
					if err != nil {
						t.Fatal(err)
					}
					address, err := mail.ParseAddress(data.Email)
					if err != nil || address.Address != data.Email || data.Name != "Identity test user" || !strings.HasSuffix(data.Email, "@example.invalid") {
						t.Fatalf("invalid default fixture data: %+v", data)
					}
					fixtures <- data
				}
			})
		}
	})
	close(fixtures)
	seen := make(map[string]bool)
	for data := range fixtures {
		if seen[data.Email] {
			t.Fatalf("duplicate generated recipient: %q", data.Email)
		}
		seen[data.Email] = true
	}
	if len(seen) != subtests*fixturesPerSubtest {
		t.Fatalf("generated %d distinct fixtures, want %d", len(seen), subtests*fixturesPerSubtest)
	}
}

func TestNewUserFixtureDataOverrides(t *testing.T) {
	t.Run("name with generated email", func(t *testing.T) {
		data, err := identitytest.NewUserFixtureData(t, identitytest.UserFixtureOptions{Name: "Synthetic Jørgen"})
		if err != nil || data.Name != "Synthetic Jørgen" || !strings.HasSuffix(data.Email, "@example.invalid") {
			t.Fatalf("fixture defaults replaced or lost an explicit name: %+v, %v", data, err)
		}
	})
	t.Run("local part with default name", func(t *testing.T) {
		data, err := identitytest.NewUserFixtureData(t, identitytest.UserFixtureOptions{EmailLocalPart: "synthetic-controlled"})
		if err != nil || data.Name != "Identity test user" || data.Email != "synthetic-controlled@example.invalid" {
			t.Fatalf("fixture defaults replaced or lost an explicit local part: %+v, %v", data, err)
		}
	})
	t.Run("stable explicit data", func(t *testing.T) {
		options := identitytest.UserFixtureOptions{Name: "Synthetic exact name", EmailLocalPart: "synthetic-exact"}
		first, err := identitytest.NewUserFixtureData(t, options)
		if err != nil {
			t.Fatal(err)
		}
		second, err := identitytest.NewUserFixtureData(t, options)
		if err != nil || first != second || first.Name != options.Name || first.Email != options.EmailLocalPart+"@example.invalid" {
			t.Fatalf("explicit data was modified: %+v, %+v, %v", first, second, err)
		}
	})
	t.Run("supported boundaries", func(t *testing.T) {
		for _, options := range []identitytest.UserFixtureOptions{
			{Name: "n", EmailLocalPart: "1"},
			{Name: strings.Repeat("å", 2048), EmailLocalPart: strings.Repeat("s", 64)},
		} {
			data, err := identitytest.NewUserFixtureData(t, options)
			if err != nil || data.Name != options.Name || data.Email != options.EmailLocalPart+"@example.invalid" {
				t.Fatal("valid boundary fixture data was not preserved")
			}
		}
	})
}

func TestNewUserFixtureDataRejectsInvalidOwner(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		data, err := identitytest.NewUserFixtureData(owner, identitytest.UserFixtureOptions{})
		var invalid identity.InvalidInputError
		if data != (identitytest.UserFixtureData{}) || !errors.As(err, &invalid) || invalid.Field != "owner" {
			t.Fatal("expected invalid fixture owner")
		}
	}
}

func TestNewUserFixtureDataRejectsInvalidOverrides(t *testing.T) {
	for _, test := range []struct {
		label   string
		options identitytest.UserFixtureOptions
		field   string
	}{
		{"whitespace name", identitytest.UserFixtureOptions{Name: " "}, "user_fixture_name"},
		{"padded name", identitytest.UserFixtureOptions{Name: " name"}, "user_fixture_name"},
		{"control name", identitytest.UserFixtureOptions{Name: "line\nbreak"}, "user_fixture_name"},
		{"invalid UTF-8", identitytest.UserFixtureOptions{Name: "name\xff"}, "user_fixture_name"},
		{"oversized name", identitytest.UserFixtureOptions{Name: strings.Repeat("n", 4097)}, "user_fixture_name"},
		{"uppercase local part", identitytest.UserFixtureOptions{EmailLocalPart: "Uppercase"}, "user_fixture_email_local_part"},
		{"oversized local part", identitytest.UserFixtureOptions{EmailLocalPart: strings.Repeat("s", 65)}, "user_fixture_email_local_part"},
		{"leading separator", identitytest.UserFixtureOptions{EmailLocalPart: "-leading"}, "user_fixture_email_local_part"},
		{"trailing separator", identitytest.UserFixtureOptions{EmailLocalPart: "trailing-"}, "user_fixture_email_local_part"},
		{"local part contains domain", identitytest.UserFixtureOptions{EmailLocalPart: "other@example.org"}, "user_fixture_email_local_part"},
		{"unsupported punctuation", identitytest.UserFixtureOptions{EmailLocalPart: "synthetic+other"}, "user_fixture_email_local_part"},
	} {
		t.Run(test.label, func(t *testing.T) {
			data, err := identitytest.NewUserFixtureData(t, test.options)
			var invalid identity.InvalidInputError
			if data != (identitytest.UserFixtureData{}) || !errors.As(err, &invalid) || invalid.Field != test.field {
				t.Fatal("invalid fixture input was accepted or not identified")
			}
		})
	}
}

func ExampleNewUserFixtureData() {
	// This function represents an ordinary application test, with disposal of
	// any persisted records owned by its existing fixture lifecycle.
	prepareUser := func(t testing.TB) identitytest.UserFixtureData {
		t.Helper()
		data, err := identitytest.NewUserFixtureData(t, identitytest.UserFixtureOptions{
			Name:           "Synthetic customer",
			EmailLocalPart: "customer-profile-scenario",
		})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	_ = prepareUser
}
