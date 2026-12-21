package identitytest_test

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	oauthserver "github.com/faustbrian/go-oauth-server"
)

func TestNewPublicClientFixtureDataParallelDefaults(t *testing.T) {
	const parallelTests = 16
	fixtures := make(chan identitytest.PublicClientFixtureData, parallelTests*2)
	t.Run("parallel", func(t *testing.T) {
		for i := range parallelTests {
			t.Run(fmt.Sprintf("fixture-%d", i), func(t *testing.T) {
				t.Parallel()
				for range 2 {
					data, err := identitytest.NewPublicClientFixtureData(t, identitytest.PublicClientFixtureOptions{})
					if err != nil {
						t.Fatal(err)
					}
					validated, err := oauthserver.ValidateClient(data.Client)
					if err != nil || !reflect.DeepEqual(validated, data.Client) {
						t.Fatalf("default is not valid native client metadata: %v", err)
					}
					if data.Name == "" || !data.Client.Public || data.Client.AuthenticationMethod != "none" || data.Client.Version != 1 {
						t.Fatal("default must be named public metadata with method none and version one")
					}
					if !reflect.DeepEqual(data.Client.Redirects, []string{"https://client.example.invalid/callback"}) || data.Client.Resource != "https://resource.example.invalid" || !reflect.DeepEqual(data.Client.Scopes, []string{"identity:read"}) {
						t.Fatal("default must retain the inert reserved-domain profile")
					}
					if data.Client.Workload != nil || data.Client.SubjectRegistration != nil || data.Client.DeviceAuthorization || data.Client.HumanCodeExchange || data.Client.APIKeyExchange || len(data.Client.PostLogoutRedirects) != 0 {
						t.Fatal("ordinary fixture unexpectedly selected an additional client profile")
					}
					fixtures <- data
				}
			})
		}
	})
	close(fixtures)
	names, ids, owners := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for data := range fixtures {
		owner := data.Client.Owner.PlatformID()
		if names[data.Name] || ids[data.Client.ID] || owners[owner] {
			t.Fatal("parallel default fixture metadata collided")
		}
		names[data.Name], ids[data.Client.ID], owners[owner] = true, true, true
	}
	if len(ids) != parallelTests*2 {
		t.Fatalf("got %d independent clients, want %d", len(ids), parallelTests*2)
	}
}

func TestNewPublicClientFixtureDataOverrides(t *testing.T) {
	for _, options := range []identitytest.PublicClientFixtureOptions{
		{Name: "Synthetic exact name", ID: "synthetic-client", OwnerID: "synthetic-platform"},
		{Name: strings.Repeat("n", 256), ID: strings.Repeat("i", 128), OwnerID: strings.Repeat("o", 128)},
	} {
		first, err := identitytest.NewPublicClientFixtureData(t, options)
		if err != nil {
			t.Fatal(err)
		}
		second, err := identitytest.NewPublicClientFixtureData(t, options)
		if err != nil || !reflect.DeepEqual(first, second) || first.Name != options.Name || first.Client.ID != options.ID || first.Client.Owner.PlatformID() != options.OwnerID {
			t.Fatal("explicit metadata was not preserved reproducibly", err)
		}
		first.Client.Redirects[0] = "https://changed.example.invalid/callback"
		first.Client.Scopes[0] = "identity:write"
		if second.Client.Redirects[0] != "https://client.example.invalid/callback" || second.Client.Scopes[0] != "identity:read" {
			t.Fatal("independent client fixtures share mutable metadata")
		}
	}
	for _, options := range []identitytest.PublicClientFixtureOptions{
		{Name: "Only an explicit name"}, {ID: "only-explicit-id"}, {OwnerID: "only-explicit-owner"},
	} {
		data, err := identitytest.NewPublicClientFixtureData(t, options)
		if err != nil || data.Name == "" || data.Client.ID == "" || data.Client.Owner.PlatformID() == "" {
			t.Fatal("partial overrides lost required defaults", err)
		}
		if options.Name != "" && data.Name != options.Name || options.ID != "" && data.Client.ID != options.ID || options.OwnerID != "" && data.Client.Owner.PlatformID() != options.OwnerID {
			t.Fatal("partial override was replaced")
		}
	}
}

func TestNewPublicClientFixtureDataRejectsInvalidOwnerAndOverrides(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		data, err := identitytest.NewPublicClientFixtureData(owner, identitytest.PublicClientFixtureOptions{})
		var invalid identity.InvalidInputError
		if !reflect.DeepEqual(data, identitytest.PublicClientFixtureData{}) || !errors.As(err, &invalid) || invalid.Field != "owner" {
			t.Fatal("fixture without a test owner was not rejected", err)
		}
	}
	for _, options := range []identitytest.PublicClientFixtureOptions{
		{Name: strings.Repeat("n", 257)}, {Name: "line\nbreak"}, {Name: "non-ASCII ö"},
		{ID: strings.Repeat("i", 129)}, {ID: "space in id"}, {ID: "invalid/id"},
		{OwnerID: strings.Repeat("o", 129)}, {OwnerID: "space in owner"}, {OwnerID: "invalid/owner"},
	} {
		data, err := identitytest.NewPublicClientFixtureData(t, options)
		var invalid identity.InvalidInputError
		if !reflect.DeepEqual(data, identitytest.PublicClientFixtureData{}) || !errors.As(err, &invalid) {
			t.Fatal("invalid fixture metadata was not rejected atomically", err)
		}
	}
}

func ExampleNewPublicClientFixtureData() {
	prepareClient := func(t testing.TB) oauthserver.Client {
		t.Helper()
		data, err := identitytest.NewPublicClientFixtureData(t, identitytest.PublicClientFixtureOptions{Name: "Synthetic public client scenario"})
		if err != nil {
			t.Fatal(err)
		}
		// Pass metadata to the native test fixture's existing construction path.
		// No registration, authority, or external resource is created here.
		return data.Client
	}
	_ = prepareClient
}
