package identitytest_test

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestNewOrganizationFixtureDataParallelDefaults(t *testing.T) {
	const subtests = 16
	const fixturesPerSubtest = 2
	fixtures := make(chan identitytest.OrganizationFixtureData, subtests*fixturesPerSubtest)
	validSlug := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

	t.Run("parallel", func(t *testing.T) {
		for i := range subtests {
			t.Run(fmt.Sprintf("fixture-%d", i), func(t *testing.T) {
				t.Parallel()
				for range fixturesPerSubtest {
					data, err := identitytest.NewOrganizationFixtureData(t, identitytest.OrganizationFixtureOptions{})
					if err != nil {
						t.Fatal(err)
					}
					if data.Name == "" || !validSlug.MatchString(data.Slug) {
						t.Fatalf("invalid default organization data: %+v", data)
					}
					fixtures <- data
				}
			})
		}
	})
	close(fixtures)
	seen := make(map[string]bool)
	for data := range fixtures {
		if seen[data.Slug] {
			t.Fatalf("duplicate generated fixture slug: %q", data.Slug)
		}
		seen[data.Slug] = true
	}
	if len(seen) != subtests*fixturesPerSubtest {
		t.Fatalf("generated %d distinct fixtures, want %d", len(seen), subtests*fixturesPerSubtest)
	}
}

func TestNewOrganizationFixtureDataOverrides(t *testing.T) {
	t.Run("explicit name with generated slug", func(t *testing.T) {
		data, err := identitytest.NewOrganizationFixtureData(t, identitytest.OrganizationFixtureOptions{Name: "Synthetic Örganization & Co."})
		if err != nil || data.Name != "Synthetic Örganization & Co." || data.Slug == "" {
			t.Fatalf("fixture defaults replaced or lost an explicit name: %+v, %v", data, err)
		}
	})
	t.Run("explicit slug with default name", func(t *testing.T) {
		data, err := identitytest.NewOrganizationFixtureData(t, identitytest.OrganizationFixtureOptions{Slug: "synthetic-controlled-slug"})
		if err != nil || data.Name == "" || data.Slug != "synthetic-controlled-slug" {
			t.Fatalf("fixture defaults replaced or lost an explicit slug: %+v, %v", data, err)
		}
	})
	t.Run("explicit data stays deterministic", func(t *testing.T) {
		options := identitytest.OrganizationFixtureOptions{Name: "Synthetic exact name", Slug: "synthetic-exact-slug"}
		first, err := identitytest.NewOrganizationFixtureData(t, options)
		if err != nil {
			t.Fatal(err)
		}
		second, err := identitytest.NewOrganizationFixtureData(t, options)
		if err != nil || first != second || first.Name != options.Name || first.Slug != options.Slug {
			t.Fatalf("explicit data was modified: %+v, %+v, %v", first, second, err)
		}
	})
	t.Run("native maximum lengths", func(t *testing.T) {
		options := identitytest.OrganizationFixtureOptions{Name: strings.Repeat("n", 256), Slug: strings.Repeat("s", 63)}
		data, err := identitytest.NewOrganizationFixtureData(t, options)
		if err != nil || data.Name != options.Name || data.Slug != options.Slug {
			t.Fatalf("valid maximum native field lengths were not preserved: %+v, %v", data, err)
		}
	})
}

func TestNewOrganizationFixtureDataRejectsInvalidOwnerAndOverrides(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		data, err := identitytest.NewOrganizationFixtureData(owner, identitytest.OrganizationFixtureOptions{})
		var invalid identity.InvalidInputError
		if data != (identitytest.OrganizationFixtureData{}) || !errors.As(err, &invalid) || invalid.Field != "owner" {
			t.Fatalf("unexpected result without test ownership: %+v, %v", data, err)
		}
	}
	for _, options := range []identitytest.OrganizationFixtureOptions{
		{Name: " padded name"},
		{Name: "line\nbreak"},
		{Name: strings.Repeat("n", 257)},
		{Slug: "Uppercase"},
		{Slug: "trailing-"},
		{Slug: strings.Repeat("s", 64)},
	} {
		data, err := identitytest.NewOrganizationFixtureData(t, options)
		var invalid identity.InvalidInputError
		if data != (identitytest.OrganizationFixtureData{}) || !errors.As(err, &invalid) {
			t.Fatalf("unexpected result for invalid organization fields: %+v, %v", data, err)
		}
	}
}

func ExampleNewOrganizationFixtureData() {
	// This is an ordinary test helper. The runtime owning the test data is
	// supplied separately and remains responsible for server-side cleanup.
	prepareOrganization := func(t testing.TB, request identitytest.OrganizationCreateRequest) identitytest.OrganizationCreateRequest {
		t.Helper()
		data, err := identitytest.NewOrganizationFixtureData(t, identitytest.OrganizationFixtureOptions{Name: "Customer support scenario"})
		if err != nil {
			t.Fatal(err)
		}
		request.Name = data.Name
		request.Slug = data.Slug
		return request
	}
	_ = prepareOrganization
}
